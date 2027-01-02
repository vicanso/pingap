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

use super::{LOG_TARGET, LoadedCertificate};
use async_trait::async_trait;
use dashmap::DashMap;
use pingap_core::BackgroundTask;
use pingap_core::Error as ServiceError;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use tracing::warn;

const VALIDITY_CHECK_INTERVAL: u32 = 24 * 60; // 24 hours in minutes
const CERTIFICATE_EXPIRY_DAYS: u64 = 2;
/// How many issued certificates are kept at a time.
const MAX_CERTIFICATES: usize = 2048;
const SECONDS_PER_DAY: u64 = 24 * 3600;

/// Represents a self-signed certificate with usage tracking
#[derive(Debug)]
pub struct SelfSignedCertificate {
    /// The issued certificate in the TLS backend's own form.
    pub certificate: Arc<LoadedCertificate>,
    /// Indicates whether the certificate is stale (unused for a period)
    stale: AtomicBool,
    /// Tracks the number of times this certificate has been used
    count: AtomicU32,
    /// Unix timestamp indicating when the certificate expires
    not_after: i64,
}

impl SelfSignedCertificate {
    /// Whether the certificate is past its validity at `now` (unix seconds).
    pub fn is_expired(&self, now: i64) -> bool {
        self.not_after <= now
    }
}

/// The issued certificates by name. A concurrent map: this used to be one
/// map replaced whole for every certificate added, so each server name seen
/// for the first time copied all of them - their names included - on the
/// thread doing the handshake.
type SelfSignedCertificateMap =
    DashMap<String, Arc<SelfSignedCertificate>, ahash::RandomState>;
static SELF_SIGNED_CERTIFICATE_MAP: LazyLock<SelfSignedCertificateMap> =
    LazyLock::new(SelfSignedCertificateMap::default);

/// Checks the validity of self-signed certificates and performs cleanup.
///
/// # Arguments
///
/// * `count` - The current iteration count used to determine when to perform validity checks
///
/// # Returns
///
/// * `Ok(true)` if the validity check was performed
/// * `Ok(false)` if the check was skipped (based on count)
/// * `Err(CertificateError)` if the validation process failed
///
/// This function performs the following:
/// 1. Checks if it's time to perform validation based on the count
/// 2. Removes expired certificates
/// 3. Updates usage statistics and stale flags
/// 4. Stores the updated certificate map
async fn do_self_signed_certificate_validity(
    count: u32,
) -> Result<bool, ServiceError> {
    if !count.is_multiple_of(VALIDITY_CHECK_INTERVAL) {
        return Ok(false);
    }
    // What expires before the check after the next is dropped now. The
    // margin used to be taken off the time instead of added to it, which
    // kept a certificate for two days after it had expired.
    let expired = (pingap_core::now_sec()
        + CERTIFICATE_EXPIRY_DAYS * SECONDS_PER_DAY) as i64;

    SELF_SIGNED_CERTIFICATE_MAP.retain(|_, v| {
        if v.not_after < expired {
            return false;
        }
        let count = v.count.load(Ordering::Relaxed);
        let stale = v.stale.load(Ordering::Relaxed);

        if count == 0 {
            // certificate is not used and stale, remove it
            if stale {
                return false;
            }
            v.stale.store(true, Ordering::Relaxed);
        } else {
            v.stale.store(false, Ordering::Relaxed);
            v.count.store(0, Ordering::Relaxed);
        }
        true
    });
    Ok(true)
}

struct SelfSignedCertificateValidityTask {}

#[async_trait]
impl BackgroundTask for SelfSignedCertificateValidityTask {
    async fn execute(&self, count: u32) -> Result<bool, ServiceError> {
        do_self_signed_certificate_validity(count).await?;
        Ok(true)
    }
}

/// Creates a new service task for certificate validity checking.
///
/// # Returns
///
/// A tuple containing:
/// * The service name as a String
/// * The service task future that performs periodic certificate validation
///
/// This service is responsible for maintaining the health of the certificate pool
/// by regularly checking and cleaning up expired or unused certificates.
pub fn new_self_signed_certificate_validity_service() -> Box<dyn BackgroundTask>
{
    Box::new(SelfSignedCertificateValidityTask {})
}

/// Retrieves a self-signed certificate from the global certificate map.
///
/// # Arguments
///
/// * `name` - The name/identifier of the certificate to retrieve
///
/// # Returns
///
/// * `Some(Arc<SelfSignedCertificate>)` if the certificate exists
/// * `None` if no certificate is found with the given name
///
/// This function automatically increments the usage counter of the retrieved certificate.
#[must_use]
pub fn get_self_signed_certificate(
    name: &str,
) -> Option<Arc<SelfSignedCertificate>> {
    SELF_SIGNED_CERTIFICATE_MAP.get(name).map(|v| {
        v.count.fetch_add(1, Ordering::Relaxed);
        v.clone()
    })
}

/// Adds a new self-signed certificate to the global certificate map.
///
/// # Arguments
///
/// * `name` - The name/identifier for the certificate
/// * `certificate` - The issued certificate in the TLS backend's own form
/// * `not_after` - The expiration timestamp of the certificate
///
/// # Returns
///
/// An `Arc<SelfSignedCertificate>` containing the newly added certificate
///
/// This function creates a new certificate entry with initial usage counters
/// and adds it to the global certificate map.
pub fn add_self_signed_certificate(
    name: String,
    certificate: LoadedCertificate,
    not_after: i64,
) -> Arc<SelfSignedCertificate> {
    add_certificate_within(name, certificate, not_after, MAX_CERTIFICATES)
}

/// `add_self_signed_certificate` with the number of certificates to keep.
fn add_certificate_within(
    name: String,
    certificate: LoadedCertificate,
    not_after: i64,
    limit: usize,
) -> Arc<SelfSignedCertificate> {
    let v = Arc::new(SelfSignedCertificate {
        certificate: Arc::new(certificate),
        not_after,
        stale: AtomicBool::new(false),
        count: AtomicU32::new(0),
    });
    // The name comes from the client's handshake, and anyone can send as
    // many different ones as they like. Without a limit each of them stayed
    // in the map for a day or two. Past the limit the certificate is still
    // handed out, it is only not kept. Handshakes that add at the same
    // moment can take the count a few over the limit.
    if SELF_SIGNED_CERTIFICATE_MAP.len() >= limit {
        static LAST_WARNING: AtomicU64 = AtomicU64::new(0);
        let now = pingap_core::now_sec();
        if now.saturating_sub(LAST_WARNING.swap(now, Ordering::Relaxed)) >= 60 {
            warn!(
                target: LOG_TARGET,
                limit,
                "too many self signed certificates, new ones are not cached"
            );
        }
        return v;
    }
    SELF_SIGNED_CERTIFICATE_MAP.insert(name, v.clone());
    v
}

#[cfg(test)]
pub(crate) mod tests {
    use super::SelfSignedCertificate;
    use super::{
        add_self_signed_certificate, do_self_signed_certificate_validity,
        get_self_signed_certificate,
    };
    use crate::LoadedCertificate;

    /// Subject of the issued certificate, read with x509-parser so the
    /// check is the same on every TLS backend.
    fn subject(cert: &SelfSignedCertificate) -> String {
        let der = cert.certificate.leaf_der().unwrap();
        let (_, x509) = x509_parser::parse_x509_certificate(&der).unwrap();
        x509.subject().to_string()
    }
    use pretty_assertions::assert_eq;

    pub(crate) static SELF_SIGNED_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn test_add_self_signed_certificate() {
        let _guard = SELF_SIGNED_TEST_LOCK.lock().await;
        // spellchecker:off
        let pem = r#"-----BEGIN CERTIFICATE-----
MIIENzCCAp+gAwIBAgIRALESVNFwfk4BBxPnZLHdLaMwDQYJKoZIhvcNAQELBQAw
bTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMSEwHwYDVQQLDBh0cmVl
QGFub255bW91cyAoVHJlZVhpZSkxKDAmBgNVBAMMH21rY2VydCB0cmVlQGFub255
bW91cyAoVHJlZVhpZSkwHhcNMjUwMTI4MDczODE4WhcNMjcwNDI4MDczODE4WjBd
MScwJQYDVQQKEx5ta2NlcnQgZGV2ZWxvcG1lbnQgY2VydGlmaWNhdGUxMjAwBgNV
BAsMKXRyZWVAVHJlZVhpZXMtTWFjQm9vay1Qcm8ubG9jYWwgKFRyZWVYaWUpMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv/Wt6HfiFrIOnW3eZx7A+iF7
tywiyqRYX0CoecStk4n0H2s0V2nk6zmPwEvF1Qxd4OjUkwrVtIWCNyC3SXzoG+62
dYMMCRmDZGqiUPaZjKcpObsxIcWIt1lO6mqZaf7hPNPtAb3gO4lLOgy4Ipv7q0Oy
BY2myg7X9xOTzXmI6va8XSdGHsoilpic/mF95BE3D7FINx3j12HAwnMGY5/xPAFp
QTa/3zoE22TCUpZHb1v9X3N2olPCUWRNbgCFWl5vKpfvqLlP19th1jhr2DkUVeWs
RXYaB2ULwkNKkdhO0ka3hZipu6C3qDmfssfkm+lVhUvgUYWElaKDZG88ia26rQID
AQABo2IwYDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYD
VR0jBBgwFoAU210uBCmUnt7NVBOP3t3kjNq6XlEwGAYDVR0RBBEwD4INKi5leGFt
cGxlLmNvbTANBgkqhkiG9w0BAQsFAAOCAYEATOEErFNYpxuxFkO/fDoUvuD9c9n3
UetdrQ3u1E5EeYy+LaCWjEtDLf8t2NYKfuqQGxWgkdQYU6GIF4pbuZeARrReoind
4SRSaA4Zwc8BvmA+UeCgm0uGAY2B3FQ6oUK7sY+wtIr0ob6nGLUtstZVesvA3elG
xVcUM5tmBlm2rjLjvumIsfNK7VdKUY6yV2Z50nXNDkpT+achL1sJVMUIRokUezNB
Pn1UjgblgpjuIA0A+e1XIm0Co/1JtJv8FOfUWGFE0oYJNSqp0sX51ZZ+5flV/3nS
inJvDyFSfTsSNlgEeFb0Ek8XmFpQqFXd8O20owgkcO/XFCkovFzuPdJwQ0hxTAzU
yOFUVc2HLxISKWJmyZ2XCoSrZgHjnOxdqY187J9Xv2T7P59H4JYvSB90iwqKLKTW
GEVKsWU+0lbeWGwpAe46HfSg3xl/zoL62SCNsC0ruoJofprLDF0e6vxJQy9s4Dp6
DiHunXjaGjAc2C1GAdLdkLDokENUTFp9nZJv
-----END CERTIFICATE-----"#;
        let key = r#"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC/9a3od+IWsg6d
bd5nHsD6IXu3LCLKpFhfQKh5xK2TifQfazRXaeTrOY/AS8XVDF3g6NSTCtW0hYI3
ILdJfOgb7rZ1gwwJGYNkaqJQ9pmMpyk5uzEhxYi3WU7qaplp/uE80+0BveA7iUs6
DLgim/urQ7IFjabKDtf3E5PNeYjq9rxdJ0YeyiKWmJz+YX3kETcPsUg3HePXYcDC
cwZjn/E8AWlBNr/fOgTbZMJSlkdvW/1fc3aiU8JRZE1uAIVaXm8ql++ouU/X22HW
OGvYORRV5axFdhoHZQvCQ0qR2E7SRreFmKm7oLeoOZ+yx+Sb6VWFS+BRhYSVooNk
bzyJrbqtAgMBAAECggEBAJIME8KY43UtB52TZ/DBH0Wvj/bvJ5FRtMLT6NqsXvuv
rALzh6EyOi8VXl+JxvyvKgXiX0l4pttv8ICM7aaF1/rYhg2mJNQPiz4tO02qMW0o
CV+ZImp1Ze1Jj5cef5Z7i1bCTsJSenYRoSCLaNU8JCBLovhCq7Fz1bBwPrXIT/mj
aoDF68eWuxefM0EiUh0xqNSF/eglyXOIt6Fz6p3gMvTKwYsSM02CXaui6rNbU5aN
YJ5M6Sem/FqtwIyb48UHMvI26ajVwtMSiNwR2XXV6gxg8xWFpjU+Uh3u1Qxacj2K
aW5jBFiLQegcZetGvL+z65VYV/cKHkYl4PhULep3CmkCgYEA45BpCntOVP/2ThUP
oXTDJnRJ8YfiYgP41zPAfK8daeOCuJRNhGXUr8fI/PiAmLIRbs8hJ8TeZTa8nzSE
0zBJ7CEbjSXbKR6UDCvm85QPGnog7fDpkjk2qcFRbXFZbolerMzHuQfUvFH/t48Q
SScn64aSq/Ymjkz9O0jPJ4xrK7sCgYEA1/JQEkUdbFsOO/mRA+YEtS1C359UD5Au
n413sI/D/C8dbTveQ4lNnd5s/JLZEvBCIX6+mczvm7ZAKLv4k9uYHw6mzdEQbUNR
uf6BNbAeRUxoN90qWzSVqkK9S4vs8x3zWkREqSJeSwW7Kh2DAz8HM4u36gxQhz2V
+eHz0a1Q6LcCgYEAoQOV/y+eDjCJ81edlq0KQ9Q2Waq++IE8+fAJO2+gTUMIRFfS
vWJb6gBfavbd7qzX/uKZ4AzBGzZuoetELDXXqDcIyodFmcOkFzSdFi3lveM6F4HF
kove7J/3YIu6LqcOERBYJMiwsosGd7fHWytUaKbwcrIZN8iryN3MjXwifG8CgYEA
qt0oq/wR1t2JOr0yF+KVUQGaCzSXH6VWrpoR3Rsz2EMzRm37ZHasekA2/fX3WjvO
J5CQoUL9R7iBtXldqygyikhehTVpiPqeHMuaUu+iU/Sr9Z/CVt4ZmdkqzC7P8mF9
Xqvro+P0tem3+Q/WzOe++/MON1s9EHUTSN+Wuw4mmasCgYBqzSZro05J6U+74g5X
1QRl97OzlCgzaIWLHlv9nZzHivIrQxPtK1QStFiJOeQTq5XqdLywkGHWHsgBYQhl
iama6sNZgokeRWVL1QJBaC2q0312AG8xeOZ7oWqfAtfxGpjhvNpgPJfZi8NA7+WE
kknq2XUsBMCyIW1BqgLVEyeNxg==
-----END PRIVATE KEY-----"#;
        // spellchecker:on

        let certificate = LoadedCertificate::from_pem(
            &[pem.as_bytes().to_vec()],
            key.as_bytes(),
        )
        .unwrap();

        let name = nanoid::nanoid!(10);
        add_self_signed_certificate(
            name.clone(),
            certificate,
            (pingap_core::now_sec() + 1000000000) as i64,
        );

        let cert = get_self_signed_certificate(&name).unwrap();
        assert_eq!(
            "O=mkcert development certificate, OU=tree@TreeXies-MacBook-Pro.local (TreeXie)",
            subject(&cert)
        );

        do_self_signed_certificate_validity(0).await.unwrap();

        let cert = get_self_signed_certificate(&name).unwrap();
        assert_eq!(
            "O=mkcert development certificate, OU=tree@TreeXies-MacBook-Pro.local (TreeXie)",
            subject(&cert)
        );

        // Regression: the margin of the check was applied the wrong way
        // round, and a certificate stayed for two days after it expired.
        // One that expires before the next check is dropped now.
        let new_certificate = || {
            LoadedCertificate::from_pem(
                &[pem.as_bytes().to_vec()],
                key.as_bytes(),
            )
            .unwrap()
        };
        let now = pingap_core::now_sec() as i64;
        let expired = nanoid::nanoid!(10);
        let cert = add_self_signed_certificate(
            expired.clone(),
            new_certificate(),
            now - 60,
        );
        assert_eq!(true, cert.is_expired(now));
        let soon = nanoid::nanoid!(10);
        let cert = add_self_signed_certificate(
            soon.clone(),
            new_certificate(),
            now + 3600,
        );
        assert_eq!(false, cert.is_expired(now));
        do_self_signed_certificate_validity(0).await.unwrap();
        assert_eq!(true, get_self_signed_certificate(&expired).is_none());
        assert_eq!(true, get_self_signed_certificate(&soon).is_none());
        assert_eq!(true, get_self_signed_certificate(&name).is_some());

        // Regression: nothing limited how many were kept, and the name is
        // whatever a client puts in its handshake. At the limit the
        // certificate is still issued, it is only not kept.
        let certificate = LoadedCertificate::from_pem(
            &[pem.as_bytes().to_vec()],
            key.as_bytes(),
        )
        .unwrap();
        let over = nanoid::nanoid!(10);
        let cert = super::add_certificate_within(
            over.clone(),
            certificate,
            (pingap_core::now_sec() + 1000000000) as i64,
            0,
        );
        assert_eq!(
            "O=mkcert development certificate, OU=tree@TreeXies-MacBook-Pro.local (TreeXie)",
            subject(&cert)
        );
        assert_eq!(true, get_self_signed_certificate(&over).is_none());
        assert_eq!(true, get_self_signed_certificate(&name).is_some());
    }

    #[tokio::test]
    async fn test_self_signed_validity_interval_and_stale_eviction() {
        let _guard = SELF_SIGNED_TEST_LOCK.lock().await;
        // Non-interval tick skips cleanup cleanly.
        assert_eq!(
            false,
            do_self_signed_certificate_validity(1).await.unwrap()
        );
        let svc = super::new_self_signed_certificate_validity_service();
        assert_eq!(true, svc.execute(1).await.unwrap());

        let key = rcgen::KeyPair::generate().unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["stale.test".to_string()])
                .unwrap();
        let pem = params.self_signed(&key).unwrap().pem().into_bytes();
        let key_pem = key.serialize_pem().into_bytes();
        let future = (pingap_core::now_sec() + 10_000_000) as i64;

        let unused = format!("unused-{}", nanoid::nanoid!(10));
        add_self_signed_certificate(
            unused.clone(),
            LoadedCertificate::from_pem(std::slice::from_ref(&pem), &key_pem)
                .unwrap(),
            future,
        );
        let accessed = format!("used-{}", nanoid::nanoid!(10));
        add_self_signed_certificate(
            accessed.clone(),
            LoadedCertificate::from_pem(&[pem], &key_pem).unwrap(),
            future,
        );

        // First cycle marks unused entries stale; accessing keeps an entry alive.
        let _ = get_self_signed_certificate(&accessed).unwrap();
        assert_eq!(true, do_self_signed_certificate_validity(0).await.unwrap());
        assert_eq!(true, get_self_signed_certificate(&unused).is_some());
        // Wait: restore count=0 for unused before checking two-pass eviction without reading `unused`
        let unused2 = format!("unused2-{}", nanoid::nanoid!(10));
        let cert2 = LoadedCertificate::from_pem(
            &[params.self_signed(&key).unwrap().pem().into_bytes()],
            &key_pem,
        )
        .unwrap();
        add_self_signed_certificate(unused2.clone(), cert2, future);
        assert_eq!(true, do_self_signed_certificate_validity(0).await.unwrap());
        let _ = get_self_signed_certificate(&accessed).unwrap();
        assert_eq!(true, do_self_signed_certificate_validity(0).await.unwrap());
        assert_eq!(true, get_self_signed_certificate(&unused2).is_none());
        assert_eq!(true, get_self_signed_certificate(&accessed).is_some());
    }
}
