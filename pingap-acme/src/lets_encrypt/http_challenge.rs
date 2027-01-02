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

use super::super::{Error, LOG_TARGET, Result};
use crate::dns_manual::MANUAL_DNS_REMARK;
use parking_lot::Mutex;
use pingap_config::{Category, ConfigManager, StorageConf};
use pingap_core::{Ctx, HttpResponse};
use pingora::http::StatusCode;
use pingora::proxy::Session;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

static WELL_KNOWN_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// The remark every http-01 token is stored with; the cleanup below uses it to
/// tell tokens apart from storage entries a person created.
pub(super) static HTTP_01_TOKEN_REMARK: &str = "let's encrypt http-01 token";
/// How old a token has to be before cleanup may touch it. Validation completes
/// within minutes of `set_ready`, whichever instance wrote the token, so a day
/// is far outside any window in which another process could still need it.
const HTTP_01_TOKEN_MAX_AGE: u64 = 24 * 3600;
/// Cleanup cadence in service cycles (one cycle per minute).
pub(super) const TOKEN_CLEAR_INTERVAL: u32 = 60;

/// Removes http-01 challenge tokens, and the TXT values the manual DNS task
/// records, that no validation can still be using.
///
/// Tokens used to be stored and never deleted, piling up in the storage
/// category forever (one file per token in the separated layout). Removal is
/// by age rather than on order completion so it stays safe across processes:
/// deleting a day old token cannot sabotage an in-flight validation, no matter
/// which instance wrote it. A token without `created_at` predates the field
/// and is removed too - by the time this runs (an hour after start at the
/// earliest) no older-version instance can still be waiting on it.
pub(super) async fn clear_stale_http_tokens(
    config_manager: &Arc<ConfigManager>,
    now: u64,
) -> Result<u32> {
    let config = config_manager.load_all().await.map_err(|e| Error::Fail {
        category: "load_config".to_string(),
        message: e.to_string(),
    })?;
    let mut removed = 0;
    for (name, value) in config.storages.iter().flatten() {
        let Ok(conf) = value.clone().try_into::<StorageConf>() else {
            continue;
        };
        // The remark decides what is a token; entries people created through
        // the admin panel carry their own remarks and are never touched.
        if !matches!(
            conf.remark.as_deref(),
            Some(remark) if remark == HTTP_01_TOKEN_REMARK || remark == MANUAL_DNS_REMARK
        ) {
            continue;
        }
        let stale = conf.created_at.is_none_or(|created_at| {
            now.saturating_sub(created_at) > HTTP_01_TOKEN_MAX_AGE
        });
        if !stale {
            continue;
        }
        match config_manager.delete(Category::Storage, name).await {
            Ok(()) => {
                info!(
                    target: LOG_TARGET,
                    token = name.as_str(),
                    "remove stale http-01 challenge token"
                );
                removed += 1;
            },
            Err(e) => {
                // Keep going: the next hourly run retries whatever failed.
                error!(
                    target: LOG_TARGET,
                    error = %e,
                    token = name.as_str(),
                    "remove stale http-01 challenge token fail"
                );
            },
        }
    }
    Ok(removed)
}

/// Whether `path` is where a CA asks for the answer to an http-01
/// challenge.
pub fn is_http_challenge_path(path: &str) -> bool {
    path.starts_with(WELL_KNOWN_PATH_PREFIX)
}

/// ACME HTTP-01 tokens are base64url strings; anything else is rejected so the
/// token cannot be abused as a storage lookup key for path traversal.
fn is_valid_challenge_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Handles the HTTP-01 challenge verification for Let's Encrypt.
/// This function:
/// 1. Intercepts requests to /.well-known/acme-challenge/
/// 2. Extracts the challenge token from the URL path
/// 3. Loads the pre-stored token response from storage
/// 4. Returns the token response to validate domain ownership
///
/// The path is this function's while the running configuration has a
/// certificate that is ordered with this challenge, which a reload may
/// add or take away: whether it had one when the process started used to
/// decide for as long as it ran. Without such a certificate a request is
/// left to the locations, where something behind this proxy may be
/// ordering certificates of its own - and left to them at once, without
/// a look at the storage: a storage that is away must not hold up a
/// validation that is none of this proxy's. (But for the token of an
/// order of this process that is still on its way, which is in memory.)
pub async fn handle_lets_encrypt(
    config_manager: Arc<ConfigManager>,
    session: &mut Session,
    _ctx: &mut Ctx,
) -> pingora::Result<bool> {
    let path = session.req_header().uri.path();
    // lets encrypt acme challenge path
    let Some(token) = path.strip_prefix(WELL_KNOWN_PATH_PREFIX) else {
        return Ok(false);
    };
    {
        let expected = config_manager
            .get_current_config()
            .certificates
            .values()
            .any(|certificate| certificate.is_acme_http_challenge());
        if !expected && own_token(token).is_none() {
            return Ok(false);
        }
        // The token is attacker-controlled and used directly as a storage
        // lookup key. ACME HTTP-01 tokens are base64url strings, so reject
        // anything else up front: this blocks path traversal (`../certificate/
        // foo` and percent-encoded variants) and returns a clean 404 rather
        // than a storage error.
        if !is_valid_challenge_token(token) {
            HttpResponse {
                status: StatusCode::NOT_FOUND,
                ..Default::default()
            }
            .send(session)
            .await?;
            return Ok(true);
        }

        // A token of an order of this process is answered from memory.
        // Any other may be one of another instance on the same storage,
        // or of the process this one took over from: those are answered
        // from what the storage held when it was last read.
        let value = match own_token(token) {
            Some(value) => Ok(Some(value)),
            None => STORED_TOKENS.get(&config_manager, token).await,
        };
        let value = value.map_err(|e| {
            error!(
                target: LOG_TARGET,
                error = e,
                token,
                "load http-01 token fail"
            );
            pingora::Error::because(
                pingora::ErrorType::HTTPStatus(500),
                e,
                pingora::Error::new(pingora::ErrorType::InternalError),
            )
        })?;
        // The validation request normally comes from the CA; the address
        // tells scanner probes and misrouted requests apart from real ones.
        let remote_addr = pingap_core::get_remote_addr(session)
            .map(|(addr, port)| format!("{addr}:{port}"))
            .unwrap_or_default();
        let Some(value) = value else {
            // A token this instance never stored (or stored by a previous
            // order). Serving an empty 200 here - the old behaviour - could
            // never pass validation anyway, but it logged "success" and left
            // the CA reporting a key authorization mismatch that nothing on
            // this side accounted for. A 404 with a warning names the failure
            // where it happens.
            warn!(
                target: LOG_TARGET,
                token,
                remote_addr,
                "let's encrypt http-01 token not found"
            );
            HttpResponse {
                status: StatusCode::NOT_FOUND,
                ..Default::default()
            }
            .send(session)
            .await?;
            return Ok(true);
        };
        info!(
            target: LOG_TARGET,
            token,
            remote_addr,
            "let's encrypt http-01 challenge token served"
        );
        HttpResponse {
            status: StatusCode::OK,
            body: value.into(),
            ..Default::default()
        }
        .send(session)
        .await?;
        Ok(true)
    }
}

/// The tokens of the orders this process has made, with their answers and
/// when they were noted: the challenge of an order of its own is answered
/// from here, whatever else is going on at the storage.
static OWN_TOKENS: LazyLock<Mutex<HashMap<String, (String, u64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn remember_own_token(token: &str, key_authorization: &str) {
    let now = pingap_core::now_sec();
    let mut tokens = OWN_TOKENS.lock();
    // An order is over within minutes, one way or the other.
    tokens.retain(|_, (_, at)| now.saturating_sub(*at) < HTTP_01_TOKEN_MAX_AGE);
    tokens.insert(token.to_string(), (key_authorization.to_string(), now));
}

fn own_token(token: &str) -> Option<String> {
    let tokens = OWN_TOKENS.lock();
    tokens.get(token).map(|(value, _)| value.clone())
}

/// How long the tokens read from the storage are answered from.
///
/// The challenge path is open to everyone on port 80, ahead of every
/// plugin, and each request to it read the storage: the whole
/// configuration file parsed again, or a request to etcd. The storage is
/// now read once for everyone who asks within this time, however many they
/// are, so what a flood of made-up tokens costs is one read a second - and
/// the token of another instance is still found among them, which a cap on
/// the number of lookups could not promise.
const STORED_TOKENS_TTL: Duration = Duration::from_secs(1);

/// How long a read that failed stands for: the storage is not asked again
/// by every request of a flood while it is down, and the requests of one
/// validation, which come moments apart, are not all told of a failure
/// that was over with the next read.
const STORED_TOKENS_FAILURE_TTL: Duration = Duration::from_millis(100);

/// How long an order waits between storing a token and telling the CA to
/// come for it: longer than [`STORED_TOKENS_TTL`], so that whatever another
/// instance read before the token was there is too old to answer from by
/// the time the validation request arrives.
pub(super) const TOKEN_SETTLE_DELAY: Duration = Duration::from_millis(1500);

/// The http-01 tokens the storage held when it was last read.
struct StoredTokens {
    state: tokio::sync::Mutex<StoredTokensState>,
    ttl: Duration,
    failure_ttl: Duration,
}

#[derive(Default)]
struct StoredTokensState {
    tokens: HashMap<String, String>,
    /// When the last read of the storage began.
    loaded_at: Option<Instant>,
    /// What the last read failed with, when it did. `tokens` are then
    /// those of the read before.
    failure: Option<String>,
}

impl StoredTokensState {
    /// Whether a request that arrived at `asked_at` is answered from what
    /// is held: the read is no older than `ttl`, or began after the request
    /// arrived - then it holds whatever the request may be after, however
    /// long it took. A storage that takes seconds to answer is so read
    /// once for all the requests that were waiting, not once for each.
    fn answers(&self, asked_at: Instant, ttl: Duration) -> bool {
        self.loaded_at
            .is_some_and(|at| at >= asked_at || at.elapsed() < ttl)
    }
}

static STORED_TOKENS: LazyLock<StoredTokens> = LazyLock::new(|| {
    StoredTokens::new(STORED_TOKENS_TTL, STORED_TOKENS_FAILURE_TTL)
});

impl StoredTokens {
    fn new(ttl: Duration, failure_ttl: Duration) -> Self {
        Self {
            state: Default::default(),
            ttl,
            failure_ttl,
        }
    }
    /// The key authorization stored for an http-01 `token`, `None` when
    /// there is no such token.
    ///
    /// The lock is held while the storage is read: the requests that arrive
    /// meanwhile wait for that one read instead of starting their own.
    async fn get(
        &self,
        config_manager: &ConfigManager,
        token: &str,
    ) -> std::result::Result<Option<String>, String> {
        let asked_at = Instant::now();
        let mut state = self.state.lock().await;
        let ttl = if state.failure.is_some() {
            self.failure_ttl
        } else {
            self.ttl
        };
        if !state.answers(asked_at, ttl) {
            // When the read began is what counts, what it returns is no
            // newer; and it is noted once the read is over, so that one
            // that was given up half way leaves nothing behind.
            let began = Instant::now();
            match load_http_01_tokens(config_manager).await {
                Ok(tokens) => {
                    state.tokens = tokens;
                    state.failure = None;
                },
                Err(e) => state.failure = Some(e.to_string()),
            }
            state.loaded_at = Some(began);
        }
        match (state.tokens.get(token), &state.failure) {
            // After a failure too: what was read before may hold the token.
            (Some(value), _) => Ok(Some(value.clone())),
            (None, None) => Ok(None),
            // Not "no such token": nobody knows.
            (None, Some(failure)) => Err(failure.clone()),
        }
    }
}

/// The http-01 tokens in the storage, with their key authorizations.
///
/// The request path only picks a name, and the storage holds more than
/// tokens: the ACME account credentials, the includes, whatever was added
/// through the admin. Only an entry stored as a token is answered, going by
/// the remark every token carries. Without that check
/// `/.well-known/acme-challenge/lets_encrypt_account` handed out the
/// account key on port 80.
///
/// Only the storage category is read, as a lookup of one token did: a
/// server or a plugin that does not parse is no reason to fail a
/// validation.
async fn load_http_01_tokens(
    config_manager: &ConfigManager,
) -> std::result::Result<HashMap<String, String>, pingap_config::Error> {
    let config = config_manager.load_category(Category::Storage).await?;
    let mut tokens = HashMap::new();
    for (name, value) in config.storages.iter().flatten() {
        let Ok(conf) = value.clone().try_into::<StorageConf>() else {
            continue;
        };
        if conf.remark.as_deref() == Some(HTTP_01_TOKEN_REMARK) {
            tokens.insert(name.clone(), conf.value);
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::{
        HTTP_01_TOKEN_REMARK, STORED_TOKENS, StoredTokens, StoredTokensState,
        WELL_KNOWN_PATH_PREFIX, clear_stale_http_tokens, handle_lets_encrypt,
        is_http_challenge_path, is_valid_challenge_token, load_http_01_tokens,
        own_token, remember_own_token,
    };
    use crate::lets_encrypt::account::{ACCOUNT_REMARK, account_storage_name};
    use pingap_config::{
        Category, CertificateConf, ConfigManager, StorageConf,
        new_file_config_manager,
    };
    use pingap_core::Ctx;
    use pingora::proxy::Session;
    use pretty_assertions::assert_eq;
    use std::sync::{Arc, LazyLock};
    use std::time::{Duration, Instant};

    /// Regression: whether the challenge path was this proxy's was decided
    /// when the process started. A certificate that a reload added was
    /// ordered into a 404 of the locations, and one that a reload took
    /// away went on hiding the path from them.
    static STORED_TOKENS_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[tokio::test]
    async fn test_challenge_path_goes_by_the_running_configuration() {
        let _guard = STORED_TOKENS_TEST_LOCK.lock().await;
        *STORED_TOKENS.state.lock().await = StoredTokensState::default();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // What the request is answered with: `None` when it is left to
        // the locations.
        async fn ask(
            manager: &Arc<ConfigManager>,
            token: &str,
        ) -> Option<String> {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let request = format!(
                "GET {WELL_KNOWN_PATH_PREFIX}{token} HTTP/1.1\r\nHost: example.com\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            session.read_request().await.unwrap();
            let handled = handle_lets_encrypt(
                manager.clone(),
                &mut session,
                &mut Ctx::default(),
            )
            .await
            .unwrap();
            drop(session);
            let mut buf = vec![];
            client.read_to_end(&mut buf).await.unwrap();
            handled.then(|| String::from_utf8_lossy(&buf).into_owned())
        }
        assert_eq!(
            true,
            is_http_challenge_path("/.well-known/acme-challenge/a")
        );
        assert_eq!(false, is_http_challenge_path("/.well-known/other"));

        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("certificates.toml"),
            "[certificates.static]\ndomains = \"example.com\"\n",
        )
        .unwrap();
        let manager = Arc::new(
            new_file_config_manager(dir.path().to_string_lossy().as_ref())
                .unwrap(),
        );
        let loaded = manager.load_all().await.unwrap();
        manager.set_current_config(loaded.to_pingap_config(true).unwrap());

        // No certificate of ACME: the path is the locations', whatever
        // is asked for.
        assert_eq!(None, ask(&manager, "unknown-token").await);
        assert_eq!(None, ask(&manager, "not%20a%20token").await);

        // A token in the storage is not looked for either: that would be
        // a read of the storage, for a request that is somebody else's.
        let token = StorageConf {
            category: "secret".to_string(),
            value: "the-answer".to_string(),
            remark: Some(HTTP_01_TOKEN_REMARK.to_string()),
            created_at: Some(pingap_core::now_sec()),
            ..Default::default()
        };
        manager
            .update(Category::Storage, "stored-token", &token)
            .await
            .unwrap();
        assert_eq!(None, ask(&manager, "stored-token").await);
        // The token of an order of this process is in memory.
        remember_own_token("own-token-http-test", "own-answer");
        let response = ask(&manager, "own-token-http-test").await.unwrap();
        assert_eq!(true, response.ends_with("own-answer"), "{response}");

        // A certificate that is ordered through the DNS asks for nothing
        // on this path either.
        let mut running = manager.get_current_config().as_ref().clone();
        let acme = CertificateConf {
            domains: Some("example.com".to_string()),
            acme: Some("lets_encrypt".to_string()),
            dns_challenge: Some(true),
            ..Default::default()
        };
        running
            .certificates
            .insert("site".to_string(), acme.clone());
        manager.set_current_config(running.clone());
        assert_eq!(None, ask(&manager, "unknown-token").await);

        // One that is ordered with the http-01 challenge: the path is
        // this proxy's, and what is not a token of its is not found.
        running.certificates.insert(
            "site".to_string(),
            CertificateConf {
                dns_challenge: None,
                ..acme
            },
        );
        manager.set_current_config(running.clone());
        for token in ["unknown-token", "not%20a%20token"] {
            let response = ask(&manager, token).await.unwrap();
            assert_eq!(
                true,
                response.starts_with("HTTP/1.1 404"),
                "{response}"
            );
        }
        // The token of another instance on the same storage.
        let response = ask(&manager, "stored-token").await.unwrap();
        assert_eq!(true, response.starts_with("HTTP/1.1 200"), "{response}");
        assert_eq!(true, response.ends_with("the-answer"), "{response}");

        // Taken away again.
        running.certificates.remove("site");
        manager.set_current_config(running);
        assert_eq!(None, ask(&manager, "unknown-token").await);
    }

    /// The challenge path asked the storage on every request. It is read
    /// once for everyone who asks within a second, a token of another
    /// instance is still found there, and a token of an order of this
    /// process does not need the storage at all.
    #[tokio::test]
    async fn test_stored_tokens_are_read_once_for_everyone() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let store = async |name: &str| {
            manager
                .update(
                    Category::Storage,
                    name,
                    &StorageConf {
                        category: "config".to_string(),
                        value: format!("{name}.thumbprint"),
                        secret: None,
                        remark: Some(HTTP_01_TOKEN_REMARK.to_string()),
                        created_at: None,
                    },
                )
                .await
                .unwrap();
        };
        // What was read is too old to answer from. The test sets that
        // itself, with lifetimes no run of it outlasts, instead of waiting.
        let expire = async |tokens: &StoredTokens| {
            tokens.state.lock().await.loaded_at = None;
        };
        let hour = Duration::from_secs(3600);
        store("first").await;

        let tokens = StoredTokens::new(hour, hour);
        // A token of another instance, among any number of made-up ones.
        for index in 0..1000 {
            let name = format!("made-up-{index}");
            assert_eq!(None, tokens.get(&manager, &name).await.unwrap());
        }
        assert_eq!(
            Some("first.thumbprint".to_string()),
            tokens.get(&manager, "first").await.unwrap()
        );

        // The storage was read for the first of them only: a token added
        // since is not seen until that read is too old.
        store("second").await;
        assert_eq!(None, tokens.get(&manager, "second").await.unwrap());
        expire(&tokens).await;
        assert_eq!(
            Some("second.thumbprint".to_string()),
            tokens.get(&manager, "second").await.unwrap()
        );

        // An entry of another category that does not parse is not in the
        // way: only the storage category is read.
        let upstreams = dir.path().join("upstreams");
        std::fs::create_dir_all(&upstreams).unwrap();
        std::fs::write(upstreams.join("broken.toml"), "not toml [").unwrap();
        store("third").await;
        expire(&tokens).await;
        assert_eq!(
            Some("third.thumbprint".to_string()),
            tokens.get(&manager, "third").await.unwrap()
        );

        // A storage that cannot be read: what was read before is still
        // answered, and for anything else the answer is the failure, not
        // "no such token" - for the requests that did not read as well.
        let storages = dir.path().join("storages");
        std::fs::write(storages.join("broken.toml"), "not toml [").unwrap();
        expire(&tokens).await;
        for _ in 0..3 {
            let failure = tokens.get(&manager, "made-up").await.unwrap_err();
            assert_eq!(true, failure.contains("broken.toml"), "{failure}");
            assert_eq!(
                Some("first.thumbprint".to_string()),
                tokens.get(&manager, "first").await.unwrap()
            );
        }
        // Readable again: the failure is over with the next read.
        std::fs::remove_file(storages.join("broken.toml")).unwrap();
        expire(&tokens).await;
        assert_eq!(None, tokens.get(&manager, "made-up").await.unwrap());

        // A read that failed stands for less long than one that did not.
        let impatient = StoredTokens::new(hour, Duration::ZERO);
        std::fs::write(storages.join("broken.toml"), "not toml [").unwrap();
        assert_eq!(true, impatient.get(&manager, "first").await.is_err());
        std::fs::remove_file(storages.join("broken.toml")).unwrap();
        assert_eq!(
            Some("first.thumbprint".to_string()),
            impatient.get(&manager, "first").await.unwrap()
        );

        // A read that took longer than it is good for: the requests that
        // were waiting for it are answered from it, a later one is not.
        let now = Instant::now();
        let second = Duration::from_secs(1);
        if let (Some(before), Some(began)) =
            (now.checked_sub(second * 3), now.checked_sub(second * 2))
        {
            let slow = StoredTokensState {
                loaded_at: Some(began),
                ..Default::default()
            };
            assert_eq!(true, slow.answers(before, second));
            assert_eq!(false, slow.answers(now, second));
            assert_eq!(true, slow.answers(now, hour));
        }
        assert_eq!(false, StoredTokensState::default().answers(now, hour));

        assert_eq!(None, own_token("token-of-nobody"));
        remember_own_token("token-of-this-process", "token.thumbprint");
        assert_eq!(
            Some("token.thumbprint".to_string()),
            own_token("token-of-this-process")
        );
    }

    #[tokio::test]
    async fn test_clear_stale_http_tokens() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = Arc::new(
            new_file_config_manager(&format!(
                "{}?separation=true",
                dir.path().to_string_lossy()
            ))
            .unwrap(),
        );
        let now = 1_800_000_000_u64;
        let token = |created_at: Option<u64>, remark: &str| StorageConf {
            category: "config".to_string(),
            value: "key-auth".to_string(),
            secret: None,
            remark: Some(remark.to_string()),
            created_at,
        };
        // Older than a day: removable.
        manager
            .update(
                Category::Storage,
                "stale",
                &token(Some(now - 25 * 3600), HTTP_01_TOKEN_REMARK),
            )
            .await
            .unwrap();
        // Fresh: an in-flight validation on any instance may still need it.
        manager
            .update(
                Category::Storage,
                "fresh",
                &token(Some(now - 60), HTTP_01_TOKEN_REMARK),
            )
            .await
            .unwrap();
        // No created_at: written before the field existed - removable.
        manager
            .update(
                Category::Storage,
                "legacy",
                &token(None, HTTP_01_TOKEN_REMARK),
            )
            .await
            .unwrap();
        // A person's storage entry: wrong remark, never touched however old.
        manager
            .update(
                Category::Storage,
                "user-data",
                &token(Some(now - 999 * 3600), "my secret"),
            )
            .await
            .unwrap();
        // The manual DNS task's TXT value: swept by age like a token.
        manager
            .update(
                Category::Storage,
                "manual-txt",
                &token(
                    Some(now - 25 * 3600),
                    crate::dns_manual::MANUAL_DNS_REMARK,
                ),
            )
            .await
            .unwrap();

        let removed = clear_stale_http_tokens(&manager, now).await.unwrap();
        assert_eq!(3, removed);

        let left = manager.load_all().await.unwrap();
        let left = left.storages.unwrap();
        assert!(left.contains_key("fresh"));
        assert!(left.contains_key("user-data"));
        assert!(!left.contains_key("stale"));
        assert!(!left.contains_key("legacy"));
        assert!(!left.contains_key("manual-txt"));

        // Nothing left to do on the next run.
        assert_eq!(0, clear_stale_http_tokens(&manager, now).await.unwrap());
    }

    /// Regression: the challenge endpoint answered with any storage entry
    /// the token happened to name, the ACME account credentials included.
    #[tokio::test]
    async fn test_load_http_01_token_only_serves_tokens() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = new_file_config_manager(&format!(
            "{}?separation=true",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        let entry = |value: &str, remark: Option<&str>| StorageConf {
            category: "config".to_string(),
            value: value.to_string(),
            secret: None,
            remark: remark.map(|remark| remark.to_string()),
            created_at: None,
        };
        for (name, conf) in [
            ("token", entry("key-auth", Some(HTTP_01_TOKEN_REMARK))),
            (
                account_storage_name(true),
                entry("account-key", Some(ACCOUNT_REMARK)),
            ),
            ("include", entry("secret", None)),
            ("user-data", entry("secret", Some("my secret"))),
        ] {
            manager
                .update(Category::Storage, name, &conf)
                .await
                .unwrap();
        }

        let tokens = load_http_01_tokens(&manager).await.unwrap();
        assert_eq!(Some("key-auth"), tokens.get("token").map(|v| v.as_str()));
        assert_eq!(1, tokens.len(), "{tokens:?}");
    }

    #[test]
    fn test_is_valid_challenge_token() {
        // Well-formed base64url tokens are accepted.
        assert_eq!(true, is_valid_challenge_token("abcXYZ0123_-"));

        // Empty, traversal and percent-encoded tokens are rejected.
        assert_eq!(false, is_valid_challenge_token(""));
        assert_eq!(false, is_valid_challenge_token("../certificate/foo"));
        assert_eq!(false, is_valid_challenge_token("..%2Fcertificate"));
        assert_eq!(false, is_valid_challenge_token("a.b"));
        assert_eq!(false, is_valid_challenge_token("a/b"));
    }

    #[test]
    fn test_is_valid_challenge_token_boundary_and_charset_edge_cases() {
        // Minimum non-empty length (1 byte) across every valid base64url class.
        for single in ["a", "z", "A", "Z", "0", "9", "-", "_"] {
            assert_eq!(true, is_valid_challenge_token(single), "{single}");
        }

        // Standard RFC 8555 43-char base64url token and long valid base64url
        // tokens (current validator checks charset + non-emptiness without a
        // length cap).
        let rfc_token = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjAjFlX3A";
        assert_eq!(true, is_valid_challenge_token(rfc_token));
        let long_token = "aZ09-_".repeat(64);
        assert_eq!(true, is_valid_challenge_token(&long_token));

        // ASCII boundary neighbors outside [A-Za-z0-9_-] and non-ASCII/control
        // characters must be rejected.
        for bad in [
            "",
            "=",
            "abc=",
            "abc+def",
            "abc/def",
            "abc def",
            "abc\tdef",
            "abc\ndef",
            "abc\0def",
            "abc?x=1",
            "abc#frag",
            "abc%20def",
            "@",
            "[",
            "`",
            "{",
            ":",
            ",",
            "tok\u{00e9}",
        ] {
            assert_eq!(
                false,
                is_valid_challenge_token(bad),
                "unexpectedly accepted: {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_handle_lets_encrypt_non_challenge_and_storage_error() {
        let _guard = STORED_TOKENS_TEST_LOCK.lock().await;
        *STORED_TOKENS.state.lock().await = StoredTokensState::default();
        use async_trait::async_trait;
        use pingap_config::{ConfigMode, Storage};
        use tokio::io::AsyncWriteExt;

        struct BrokenStorage;
        #[async_trait]
        impl Storage for BrokenStorage {
            async fn fetch(
                &self,
                _key: &str,
            ) -> std::result::Result<String, pingap_config::Error> {
                Err(pingap_config::Error::Invalid {
                    message: "storage offline".to_string(),
                })
            }
            async fn save(
                &self,
                _key: &str,
                _value: &str,
            ) -> std::result::Result<(), pingap_config::Error> {
                Ok(())
            }
            async fn delete(
                &self,
                _key: &str,
            ) -> std::result::Result<(), pingap_config::Error> {
                Ok(())
            }
        }

        let mut cfg = pingap_config::PingapConfig::default();
        cfg.certificates.insert(
            "site".to_string(),
            CertificateConf {
                domains: Some("example.com".to_string()),
                acme: Some("lets_encrypt".to_string()),
                ..Default::default()
            },
        );
        let manager = Arc::new(ConfigManager::new(
            Arc::new(BrokenStorage),
            ConfigMode::Single,
        ));
        manager.set_current_config(cfg);

        // Non-challenge path returns Ok(false).
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        assert_eq!(
            false,
            handle_lets_encrypt(
                manager.clone(),
                &mut session,
                &mut Ctx::default()
            )
            .await
            .unwrap()
        );

        // Challenge path with storage failure returns 500 error.
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(
                format!(
                    "GET {WELL_KNOWN_PATH_PREFIX}err_tok_unique_1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        let err =
            handle_lets_encrypt(manager, &mut session, &mut Ctx::default())
                .await
                .unwrap_err();
        *STORED_TOKENS.state.lock().await = StoredTokensState::default();
        assert_eq!(pingora::ErrorType::HTTPStatus(500), err.etype);
    }
}
