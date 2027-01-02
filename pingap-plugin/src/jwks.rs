// Copyright 2024-2025 Tree xie.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::claims::ClaimMap;
use arc_swap::ArcSwapOption;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::error;

/// What `exp` and `nbf` are given when `leeway` is not set.
pub(crate) const DEFAULT_LEEWAY: Duration = Duration::from_secs(60);

/// The claims type for the `jsonwebtoken` paths: those verify the signature
/// and the time claims themselves, and nothing here reads the rest.
#[derive(Deserialize)]
struct NoClaims {}

/// One key of a JWKS. `kid` is optional in RFC 7517, and a single-key set
/// often leaves it out; such keys used to be dropped at fetch time.
struct JwkEntry {
    kid: Option<String>,
    key: DecodingKey,
}

/// Cached JWKS decoding keys plus their expiry time.
struct JwksCache {
    keys: Vec<JwkEntry>,
    expires_at: Instant,
}

impl JwksCache {
    /// The keys a token may have been signed with: those under its `kid`,
    /// or every key when it names none.
    fn candidates<'a>(
        &'a self,
        kid: Option<&'a str>,
    ) -> impl Iterator<Item = &'a DecodingKey> {
        self.keys
            .iter()
            .filter(move |entry| {
                kid.is_none_or(|kid| entry.kid.as_deref() == Some(kid))
            })
            .map(|entry| &entry.key)
    }

    /// `Some` for a token one of the keys verifies, with its claims when
    /// they are asked for.
    fn verify(
        &self,
        token: &str,
        kid: Option<&str>,
        validation: &Validation,
        with_claims: bool,
    ) -> Option<Option<ClaimMap>> {
        self.candidates(kid).find_map(|key| {
            verify_with_key(token, key, validation, with_claims)
        })
    }
}

/// Clears a single-flight background refresh flag even on early return or panic.
pub(crate) struct RefreshGuard(Arc<AtomicBool>);

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Atomically claims a background refresh slot (`false -> true`), returning a
/// guard that clears the flag on drop.
pub(crate) fn try_claim_refresh(
    flag: &Arc<AtomicBool>,
) -> Option<RefreshGuard> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| RefreshGuard(Arc::clone(flag)))
}

/// Verifies `token` under `key`: `None` when it does not check out,
/// otherwise its claims when they are asked for. They are only put into a
/// map for a plugin that has rules about them.
pub(crate) fn verify_with_key(
    token: &str,
    key: &DecodingKey,
    validation: &Validation,
    with_claims: bool,
) -> Option<Option<ClaimMap>> {
    if with_claims {
        decode::<ClaimMap>(token, key, validation)
            .ok()
            .map(|data| Some(data.claims))
    } else {
        decode::<NoClaims>(token, key, validation)
            .ok()
            .map(|_| None)
    }
}

/// A remote JWKS endpoint with a TTL cache, single-flight refresh and key
/// rotation. Verification serves cached keys lock-free; routine TTL expiry
/// triggers a stale-while-revalidate background refresh while cold starts and
/// unknown `kid` misses refresh synchronously (rate-limited by `cooldown`).
pub(crate) struct JwksSource {
    url: String,
    ttl: Duration,
    /// Minimum spacing between refetches, to bound refetching on unknown kids.
    cooldown: Duration,
    client: reqwest::Client,
    /// See `JwtAuth::require_exp`.
    require_exp: bool,
    /// See `JwtAuth::leeway`.
    leeway: Duration,
    cache: Arc<ArcSwapOption<JwksCache>>,
    /// Serializes refetches, and holds when the last one was started.
    refresh_lock: Arc<tokio::sync::Mutex<Option<Instant>>>,
    /// Guards background stale-while-revalidate refresh spawning.
    refreshing: Arc<AtomicBool>,
}

async fn fetch_jwks(
    url: &str,
    ttl: Duration,
    client: &reqwest::Client,
) -> std::result::Result<JwksCache, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !resp.status().is_success() {
        return Err(format!("jwks endpoint answers {}", resp.status()));
    }
    let set = resp
        .json::<JwkSet>()
        .await
        .map_err(|e| e.without_url().to_string())?;
    let keys = set
        .keys
        .iter()
        .filter_map(|jwk| {
            DecodingKey::from_jwk(jwk).ok().map(|key| JwkEntry {
                kid: jwk.common.key_id.clone(),
                key,
            })
        })
        .collect();
    Ok(JwksCache {
        keys,
        expires_at: Instant::now() + ttl,
    })
}

async fn refresh_jwks(
    url: &str,
    ttl: Duration,
    cooldown: Duration,
    client: &reqwest::Client,
    cache: &ArcSwapOption<JwksCache>,
    refresh_lock: &tokio::sync::Mutex<Option<Instant>>,
) {
    let mut last_attempt = refresh_lock.lock().await;
    // Re-check after acquiring the lock: a peer may have just refreshed, or
    // we may still be inside the cooldown window (bounds unknown-kid churn).
    //
    // The window starts at the last attempt, whether it worked or not.
    // It used to start at the last success: while the endpoint was down
    // nothing ever opened it, and every request waited its turn at the
    // lock to spend the client's whole timeout on a fetch of its own.
    //
    // And it starts when the attempt is over. Counted from its start,
    // an endpoint that does not answer used up the window with the
    // attempt itself - the timeout of the client is as long - and
    // the next request in line made the next attempt at once.
    if last_attempt.is_some_and(|at| at.elapsed() < cooldown) {
        return;
    }
    match fetch_jwks(url, ttl, client).await {
        Ok(next) => cache.store(Some(Arc::new(next))),
        Err(e) => {
            error!(category = "jwt", error = e, "fetch jwks failed");
        },
    }
    *last_attempt = Some(Instant::now());
}

impl JwksSource {
    /// The keys at `url`, kept for an hour: for the `oidc` plugin, which
    /// learns where the keys of its provider are when it asks the
    /// provider.
    pub(crate) fn new(url: String, client: reqwest::Client) -> Self {
        Self::with_options(
            url,
            Duration::from_secs(3600),
            Duration::from_secs(10),
            client,
            true,
            DEFAULT_LEEWAY,
        )
    }

    pub(crate) fn with_options(
        url: String,
        ttl: Duration,
        cooldown: Duration,
        client: reqwest::Client,
        require_exp: bool,
        leeway: Duration,
    ) -> Self {
        Self {
            url,
            ttl,
            cooldown,
            client,
            require_exp,
            leeway,
            cache: Arc::new(ArcSwapOption::empty()),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The claims of `token`, when one of the keys verifies it under the
    /// validation that `validation` gives for its algorithm: the caller
    /// says what the token is held to beyond its signature.
    pub(crate) async fn verify_with(
        &self,
        token: &str,
        validation: impl Fn(Algorithm) -> Validation,
    ) -> Option<ClaimMap> {
        let header = decode_header(token).ok()?;
        // As in `verify_claims`: no token signed with a secret.
        if !is_asymmetric_alg(header.alg) {
            return None;
        }
        let validation = validation(header.alg);
        let kid = header.kid.as_deref();
        self.verify_with_validation(token, kid, &validation, true)
            .await
            .flatten()
    }

    /// A source that has the EC key of `public_key` already, and no
    /// address to ask for others.
    #[cfg(test)]
    pub(crate) fn with_ec_key(public_key: &str) -> Self {
        let source = Self::new(
            "http://127.0.0.1:1/jwks".to_string(),
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(1))
                .connect_timeout(Duration::from_secs(1))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
        );
        let keys = DecodingKey::from_ec_pem(public_key.as_bytes())
            .ok()
            .map(|key| JwkEntry { kid: None, key })
            .into_iter()
            .collect();
        source.cache.store(Some(Arc::new(JwksCache {
            keys,
            expires_at: Instant::now() + source.ttl,
        })));
        source
    }

    /// Refreshes the cache with single-flight + rate limiting. On fetch failure
    /// the previous cache is kept (graceful degradation).
    async fn refresh(&self) {
        refresh_jwks(
            &self.url,
            self.ttl,
            self.cooldown,
            &self.client,
            &self.cache,
            &self.refresh_lock,
        )
        .await;
    }

    fn spawn_refresh(&self) {
        if self.refreshing.load(Ordering::Acquire) {
            return;
        }
        if let Ok(last_attempt) = self.refresh_lock.try_lock()
            && last_attempt.is_some_and(|at| at.elapsed() < self.cooldown)
        {
            return;
        }
        let Some(guard) = try_claim_refresh(&self.refreshing) else {
            return;
        };
        let url = self.url.clone();
        let ttl = self.ttl;
        let cooldown = self.cooldown;
        let client = self.client.clone();
        let cache = Arc::clone(&self.cache);
        let refresh_lock = Arc::clone(&self.refresh_lock);
        tokio::spawn(async move {
            let _guard = guard;
            refresh_jwks(&url, ttl, cooldown, &client, &cache, &refresh_lock)
                .await;
        });
    }

    async fn verify_with_validation(
        &self,
        token: &str,
        kid: Option<&str>,
        validation: &Validation,
        with_claims: bool,
    ) -> Option<Option<ClaimMap>> {
        if let Some(cache) = self.cache.load_full() {
            let expired = Instant::now() >= cache.expires_at;
            if let Some(claims) =
                cache.verify(token, kid, validation, with_claims)
            {
                if expired {
                    self.spawn_refresh();
                }
                return Some(claims);
            }
        }
        // Cold start (`None`) or cache miss / rotated kid: refresh
        // synchronously (rate-limited), then retry with whatever we have.
        self.refresh().await;
        self.cache
            .load_full()
            .and_then(|cache| cache.verify(token, kid, validation, with_claims))
    }

    #[cfg(test)]
    pub(crate) async fn verify(&self, token: &str) -> bool {
        self.verify_claims(token, false).await.is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_cache_empty(&self) -> bool {
        self.cache.load().is_none()
    }

    /// `Some` for a token that checks out, with its claims when they are
    /// asked for.
    pub(crate) async fn verify_claims(
        &self,
        token: &str,
        with_claims: bool,
    ) -> Option<Option<ClaimMap>> {
        let header = decode_header(token).ok()?;
        // Only asymmetric algorithms are accepted, so a token cannot be signed
        // with symmetric HMAC using the public key as the secret (algorithm
        // confusion). `decode` also rejects an alg that mismatches the JWK's
        // key type.
        if !is_asymmetric_alg(header.alg) {
            return None;
        }
        let validation =
            jwks_validation(header.alg, self.require_exp, self.leeway);
        let kid = header.kid.as_deref();
        self.verify_with_validation(token, kid, &validation, with_claims)
            .await
    }
}

/// Validation pinned to the JWK's declared algorithm, enforcing signature,
/// `exp` and `nbf` while ignoring `aud`. Without `require_exp` a token may
/// leave `exp` out; one that has it is still held to it. `leeway` is what
/// the two claims are given, see `JwtAuth::leeway`.
pub(crate) fn jwks_validation(
    alg: Algorithm,
    require_exp: bool,
    leeway: Duration,
) -> Validation {
    let mut validation = Validation::new(alg);
    validation.validate_aud = false;
    validation.leeway = leeway.as_secs();
    if !require_exp {
        validation.required_spec_claims.clear();
    }
    // Off by default in the library, so a token that was not valid yet
    // passed here while the HMAC path refused it.
    validation.validate_nbf = true;
    validation
}

/// Returns true for signature algorithms usable with a public key.
pub(crate) fn is_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Tests remote-JWKS verification with a pre-populated (in-memory) cache,
    /// exercising kid selection and expiry without any network I/O.
    #[tokio::test]
    async fn test_jwt_jwks() {
        use jsonwebtoken::{EncodingKey, Header, encode};

        let public_key = r#"-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECE/4ox+pGq+yiB3RqIXINmlHJp+l
6V8vXffF5UzI/h3RPK3l9MphCKS2wg50uVoWlBITXMRhh5LVB/93vQZa0Q==
-----END PUBLIC KEY-----"#;
        // spellchecker:off
        let private_key = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6V2VwZk30Az6VKMF
Bt6nfEa2r4hCQuuMB6azsjMB7xmhRANCAAQIT/ijH6kar7KIHdGohcg2aUcmn6Xp
Xy9d98XlTMj+HdE8reX0ymEIpLbCDnS5WhaUEhNcxGGHktUH/3e9BlrR
-----END PRIVATE KEY-----"#;
        // spellchecker:on

        // A JWKS source with a pre-populated cache (no network): the URL
        // points nowhere, so a refetch fails and the cache stays as it is.
        let new_source = |keys: Vec<JwkEntry>| JwksSource {
            url: "http://127.0.0.1:1/jwks".to_string(),
            ttl: Duration::from_secs(3600),
            cooldown: Duration::from_secs(10),
            client: reqwest::Client::new(),
            require_exp: true,
            leeway: Duration::ZERO,
            cache: Arc::new(ArcSwapOption::new(Some(Arc::new(JwksCache {
                keys,
                expires_at: Instant::now() + Duration::from_secs(3600),
            })))),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        };
        let entry = |kid: Option<&str>| JwkEntry {
            kid: kid.map(|k| k.to_string()),
            key: DecodingKey::from_ec_pem(public_key.as_bytes()).unwrap(),
        };
        let source = new_source(vec![entry(Some("kid-1"))]);

        let sign_claims = |kid: Option<&str>, claims: serde_json::Value| {
            let mut header = Header::new(Algorithm::ES256);
            header.kid = kid.map(|k| k.to_string());
            encode(
                &header,
                &claims,
                &EncodingKey::from_ec_pem(private_key.as_bytes()).unwrap(),
            )
            .unwrap()
        };
        let sign = |kid: Option<&str>, exp: u64| {
            sign_claims(kid, serde_json::json!({ "sub": "u1", "exp": exp }))
        };

        // Regression: `nbf` was not looked at on this path. A token that
        // is not valid yet is rejected, one whose time has come is not.
        let now = pingap_core::now_sec();
        let not_yet = sign_claims(
            Some("kid-1"),
            serde_json::json!({ "exp": now + 7200, "nbf": now + 3600 }),
        );
        assert_eq!(false, source.verify(&not_yet).await);
        let started = sign_claims(
            Some("kid-1"),
            serde_json::json!({ "exp": now + 7200, "nbf": now - 3600 }),
        );
        assert_eq!(true, source.verify(&started).await);

        // Matching kid + valid signature + not expired -> accepted.
        let token = sign(Some("kid-1"), pingap_core::now_sec() + 3600);
        assert_eq!(true, source.verify(&token).await);

        // Expired -> rejected.
        let token = sign(Some("kid-1"), pingap_core::now_sec() - 3600);
        assert_eq!(false, source.verify(&token).await);

        // Unknown kid -> rejected (the cache has no such key).
        let token = sign(Some("kid-x"), pingap_core::now_sec() + 3600);
        assert_eq!(false, source.verify(&token).await);

        // A token without a kid is tried against every key.
        let token = sign(None, pingap_core::now_sec() + 3600);
        assert_eq!(true, source.verify(&token).await);

        // No `exp`: refused, unless the plugin was told not to ask for one,
        // and then a token that has one is still held to it.
        let no_exp =
            sign_claims(Some("kid-1"), serde_json::json!({ "sub": "u1" }));
        assert_eq!(false, source.verify(&no_exp).await);
        let lenient = JwksSource {
            require_exp: false,
            ..new_source(vec![entry(Some("kid-1"))])
        };
        assert_eq!(true, lenient.verify(&no_exp).await);
        let token = sign(Some("kid-1"), pingap_core::now_sec() - 3600);
        assert_eq!(false, lenient.verify(&token).await);

        // `leeway` here as on the other two paths: a token that expired
        // half a minute ago is taken with a minute of it, not with none.
        let just_expired = sign(Some("kid-1"), pingap_core::now_sec() - 30);
        assert_eq!(false, source.verify(&just_expired).await);
        let with_leeway = JwksSource {
            leeway: Duration::from_secs(60),
            ..new_source(vec![entry(Some("kid-1"))])
        };
        assert_eq!(true, with_leeway.verify(&just_expired).await);
        let not_yet = sign_claims(
            Some("kid-1"),
            serde_json::json!({ "exp": now + 7200, "nbf": now + 30 }),
        );
        assert_eq!(false, source.verify(&not_yet).await);
        assert_eq!(true, with_leeway.verify(&not_yet).await);

        // A key without a kid, the common single-key JWKS, is kept and
        // used; a token naming a kid still has to find it.
        let source = new_source(vec![entry(None)]);
        let token = sign(None, pingap_core::now_sec() + 3600);
        assert_eq!(true, source.verify(&token).await);
        let token = sign(Some("kid-1"), pingap_core::now_sec() + 3600);
        assert_eq!(false, source.verify(&token).await);
    }

    /// Regression: after a refetch that failed the next request tried
    /// again at once, and so did every request after it, one at a time,
    /// each for as long as the endpoint took to fail.
    #[tokio::test]
    async fn test_jwks_refetch_cools_down_after_a_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // An endpoint that takes the connection and closes it.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                drop(stream);
            }
        });

        let source = JwksSource {
            url: format!("http://{addr}/jwks"),
            ttl: Duration::from_secs(3600),
            cooldown: Duration::from_secs(60),
            client: reqwest::Client::new(),
            require_exp: true,
            leeway: Duration::ZERO,
            cache: Arc::new(ArcSwapOption::empty()),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        };
        for _ in 0..5 {
            source.refresh().await;
        }
        assert_eq!(1, attempts.load(Ordering::Relaxed));
        assert_eq!(true, source.cache.load().is_none());

        // Once the window has passed the endpoint is asked again.
        *source.refresh_lock.lock().await =
            Some(Instant::now() - Duration::from_secs(61));
        source.refresh().await;
        assert_eq!(2, attempts.load(Ordering::Relaxed));
    }

    /// Regression: the wait after a fetch that failed was counted from
    /// the start of the fetch. An endpoint that does not answer takes as
    /// long as the client waits, which is as long as that wait: it was
    /// over when the fetch was, and every request in line made a fetch
    /// of its own, each holding its client for the whole timeout.
    #[tokio::test]
    async fn test_jwks_cooldown_starts_when_the_attempt_is_over() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // An endpoint that takes the connection and says nothing.
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        tokio::spawn(async move {
            let mut held = vec![];
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                held.push(stream);
            }
        });
        let wait = Duration::from_millis(600);
        let source = JwksSource {
            url: format!("http://{addr}/jwks"),
            ttl: Duration::from_secs(3600),
            cooldown: wait,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(wait)
                .connect_timeout(wait.min(Duration::from_secs(5)))
                .build()
                .unwrap(),
            require_exp: true,
            leeway: Duration::ZERO,
            cache: Arc::new(ArcSwapOption::empty()),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        };
        let started = Instant::now();
        source.refresh().await;
        assert_eq!(true, started.elapsed() >= wait);
        assert_eq!(1, attempts.load(Ordering::Relaxed));
        // The next one in line does not ask again because the cooldown window
        // starts when the failed attempt completes.
        source.refresh().await;
        assert_eq!(1, attempts.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn test_jwks_swr_serves_expired_cache_without_stalling() {
        use jsonwebtoken::{EncodingKey, Header, encode};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let public_key_es = r#"-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECE/4ox+pGq+yiB3RqIXINmlHJp+l
6V8vXffF5UzI/h3RPK3l9MphCKS2wg50uVoWlBITXMRhh5LVB/93vQZa0Q==
-----END PUBLIC KEY-----"#;
        // spellchecker:off
        let private_key_es = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6V2VwZk30Az6VKMF
Bt6nfEa2r4hCQuuMB6azsjMB7xmhRANCAAQIT/ijH6kar7KIHdGohcg2aUcmn6Xp
Xy9d98XlTMj+HdE8reX0ymEIpLbCDnS5WhaUEhNcxGGHktUH/3e9BlrR
-----END PRIVATE KEY-----"#;
        let private_key_ed = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJJTTQkyOiwPTX0NvxGAoNi6WosIFJJbFpt9ivsmWJM6\n-----END PRIVATE KEY-----";
        let jwks_body = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"kid-2","x":"jKwmFJwgUVvShgVbDiUw8Er4IKACUnfHr9XbsU7SmTo"}]}"#;
        // spellchecker:on

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..n]);
                    }
                    counter.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        jwks_body.len(),
                        jwks_body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let source = Arc::new(JwksSource {
            url: format!("http://{addr}/jwks"),
            ttl: Duration::from_secs(60),
            cooldown: Duration::from_secs(10),
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .connect_timeout(Duration::from_secs(2))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            require_exp: true,
            leeway: Duration::ZERO,
            cache: Arc::new(ArcSwapOption::new(Some(Arc::new(JwksCache {
                keys: vec![JwkEntry {
                    kid: Some("kid-1".to_string()),
                    key: DecodingKey::from_ec_pem(public_key_es.as_bytes())
                        .unwrap(),
                }],
                // Already expired by 1s to trigger background SWR refresh.
                expires_at: Instant::now() - Duration::from_secs(1),
            })))),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        });

        let mut h1 = Header::new(Algorithm::ES256);
        h1.kid = Some("kid-1".to_string());
        let token_kid1 = encode(
            &h1,
            &serde_json::json!({
                "sub": "u-1",
                "exp": pingap_core::now_sec() + 3600,
            }),
            &EncodingKey::from_ec_pem(private_key_es.as_bytes()).unwrap(),
        )
        .unwrap();

        let mut h2 = Header::new(Algorithm::EdDSA);
        h2.kid = Some("kid-2".to_string());
        let token_kid2 = encode(
            &h2,
            &serde_json::json!({
                "sub": "u-2",
                "exp": pingap_core::now_sec() + 3600,
            }),
            &EncodingKey::from_ed_pem(private_key_ed.as_bytes()).unwrap(),
        )
        .unwrap();

        // Concurrent requests with valid cached kid-1 succeed immediately
        // without blocking on the 200ms remote JWKS fetch.
        let started = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let src = Arc::clone(&source);
            let tok = token_kid1.clone();
            tasks.push(tokio::spawn(async move { src.verify(&tok).await }));
        }
        for task in tasks {
            assert_eq!(true, task.await.unwrap());
        }
        assert_eq!(true, started.elapsed() < Duration::from_millis(100));

        // Wait for the single background refresh to complete and clear `refreshing`.
        for _ in 0..100 {
            if !source.refreshing.load(Ordering::Acquire)
                && hits.load(Ordering::Relaxed) >= 1
                && source.cache.load().as_ref().is_some_and(|c| {
                    c.keys.iter().any(|k| k.kid.as_deref() == Some("kid-2"))
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(1, hits.load(Ordering::Relaxed));
        assert_eq!(false, source.refreshing.load(Ordering::Acquire));
        assert_eq!(true, source.verify(&token_kid2).await);

        // Unknown-kid miss remains synchronous (blocks until fetch completes).
        let sync_source = JwksSource {
            url: format!("http://{addr}/jwks"),
            ttl: Duration::from_secs(60),
            cooldown: Duration::from_secs(10),
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .connect_timeout(Duration::from_secs(2))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            require_exp: true,
            leeway: Duration::ZERO,
            cache: Arc::new(ArcSwapOption::new(Some(Arc::new(JwksCache {
                keys: vec![JwkEntry {
                    kid: Some("kid-1".to_string()),
                    key: DecodingKey::from_ec_pem(public_key_es.as_bytes())
                        .unwrap(),
                }],
                expires_at: Instant::now() + Duration::from_secs(60),
            })))),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
        };
        let sync_start = Instant::now();
        assert_eq!(true, sync_source.verify(&token_kid2).await);
        assert_eq!(true, sync_start.elapsed() >= Duration::from_millis(180));
        assert_eq!(2, hits.load(Ordering::Relaxed));
    }

    #[test]
    fn test_refresh_guard_resets_flag_on_drop_and_panic() {
        let flag = Arc::new(AtomicBool::new(false));
        let guard = try_claim_refresh(&flag).expect("first claim succeeds");
        assert_eq!(true, flag.load(Ordering::Acquire));
        assert_eq!(true, try_claim_refresh(&flag).is_none());
        drop(guard);
        assert_eq!(false, flag.load(Ordering::Acquire));

        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = try_claim_refresh(&flag).unwrap();
                assert_eq!(true, flag.load(Ordering::Acquire));
                panic!("simulated background refresh panic");
            }));
        assert_eq!(true, panicked.is_err());
        assert_eq!(false, flag.load(Ordering::Acquire));
        assert_eq!(true, try_claim_refresh(&flag).is_some());
    }
}
