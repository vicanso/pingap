// Copyright 2024-2026 Tree xie.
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

//! Local development Root CA management and host/IP validation.
//!
//! Provides an auto-generated, persisted local ECDSA P-256 Root CA for
//! loopback, private RFC 1918 / ULA / CGNAT / link-local IPs and reserved
//! local development DNS suffixes, together with safe public-cert export and
//! per-platform trust installation instructions.

use super::{Error, LoadedCertificate, Result};
use parking_lot::Mutex;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use tracing::warn;

const ERROR_LOCAL_CA: &str = "local_ca";
const ROOT_CA_CERT_FILE: &str = "rootCA.pem";
const ROOT_CA_KEY_FILE: &str = "rootCA-key.pem";
const EXPORTED_CA_FILENAME: &str = "pingap-local-root-ca.pem";
const LOCAL_CA_COMMON_NAME: &str = "Pingap Local Development CA";
const LOCAL_CA_ORG: &str = "Pingap Local Development";
const LOCAL_CA_VALIDITY_DAYS: i64 = 365 * 10;

const LOCAL_DEV_SUFFIXES: [&str; 6] = [
    ".localhost",
    ".test",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
];

static LOCAL_CA_LOCK: Mutex<()> = Mutex::new(());

fn local_ca_error(message: impl Into<String>) -> Error {
    Error::Invalid {
        category: ERROR_LOCAL_CA.to_string(),
        message: message.into(),
    }
}

fn is_local_dev_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || is_cgnat
}

fn is_local_dev_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_dev_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_dev_ipv4(v4);
            }
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        },
    }
}

/// Parses `host` as an IP address literal if it is a bare IPv4/IPv6 address or
/// a bracketed IPv6 literal (`[::1]`), trimming whitespace and an optional
/// trailing dot.
pub(crate) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() {
        return None;
    }
    if let Some(inner) = without_dot
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    without_dot.parse::<IpAddr>().ok()
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Returns whether `host` is a permitted local/private development target.
///
/// Accepts:
/// - Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private (`10.0.0.0/8`,
///   `172.16.0.0/12`, `192.168.0.0/16`), CGNAT/Tailscale (`100.64.0.0/10`),
///   IPv6 unique-local (`fc00::/7`), and link-local (`169.254.0.0/16`,
///   `fe80::/10`) IP literals (including bracketed IPv6 like `[::1]`).
/// - DNS names (with an optional `*.` wildcard prefix and optional trailing
///   dot) whose host part is `localhost` or ends with `.localhost`, `.test`,
///   `.local`, `.internal`, `.home.arpa`, or `.lan`.
///
/// Public IPs and public domains are always rejected.
pub fn is_local_dev_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() {
        return false;
    }
    let lower = without_dot.to_ascii_lowercase();

    if let Some(inner) = lower
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| is_local_dev_ip(IpAddr::V6(ip)));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_local_dev_ip(ip);
    }

    let dns = lower.strip_prefix("*.").unwrap_or(lower.as_str());
    if dns.is_empty() || dns.len() > 253 || dns.starts_with('.') {
        return false;
    }
    if !dns.split('.').all(is_valid_dns_label) {
        return false;
    }

    dns == "localhost"
        || LOCAL_DEV_SUFFIXES
            .iter()
            .any(|suffix| dns.ends_with(suffix))
}

/// Validates a comma-separated list of local development hosts/domains.
///
/// Rejects empty input, empty segments, public domains, and public IPs.
pub fn validate_local_dev_domains(
    domains: &str,
) -> std::result::Result<(), String> {
    let trimmed = domains.trim();
    if trimmed.is_empty() {
        return Err("local_ca domains cannot be empty".to_string());
    }
    for entry in trimmed.split(',') {
        let host = entry.trim();
        if host.is_empty() {
            return Err(
                "local_ca domains cannot contain empty entries".to_string()
            );
        }
        if !is_local_dev_host(host) {
            return Err(format!(
                "host {host:?} is not allowed for local_ca; only local/private IPs and localhost/.localhost/.test/.local/.internal/.home.arpa/.lan domains are permitted"
            ));
        }
    }
    Ok(())
}

fn resolve_local_ca_dir(env_dir: Option<&str>, home: Option<&Path>) -> PathBuf {
    if let Some(dir) = env_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home) = home.filter(|p| !p.as_os_str().is_empty()) {
        return home.join(".pingap").join("local-ca");
    }
    PathBuf::from(".pingap").join("local-ca")
}

/// Returns the default directory used to store the local development Root CA.
///
/// Checks `PINGAP_LOCAL_CA_DIR` first (when non-empty), then
/// `$HOME/.pingap/local-ca`, and falls back to `.pingap/local-ca`.
pub fn default_local_ca_dir() -> PathBuf {
    let env_dir = std::env::var("PINGAP_LOCAL_CA_DIR").ok();
    let home = pingap_util::home_dir();
    resolve_local_ca_dir(env_dir.as_deref(), home.as_deref())
}

fn create_ca_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                local_ca_error(format!(
                    "failed to create local CA directory {}: {e}",
                    dir.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| {
            local_ca_error(format!(
                "failed to create local CA directory {}: {e}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn write_file_with_mode(
    path: &Path,
    content: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(path).map_err(|e| {
        local_ca_error(format!("failed to open {}: {e}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| {
                local_ca_error(format!(
                    "failed to set permissions on {}: {e}",
                    path.display()
                ))
            })?;
    }
    file.write_all(content).map_err(|e| {
        local_ca_error(format!("failed to write {}: {e}", path.display()))
    })?;
    file.sync_all().map_err(|e| {
        local_ca_error(format!("failed to sync {}: {e}", path.display()))
    })?;
    Ok(())
}

fn validate_existing_ca(cert_pem: &str, key_pem: &str) -> bool {
    if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
        return false;
    }
    let Ok(key_pair) = rcgen::KeyPair::from_pem(key_pem) else {
        return false;
    };
    let Ok((_, block)) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
    else {
        return false;
    };
    let Ok(x509) = block.parse_x509() else {
        return false;
    };
    if !matches!(x509.basic_constraints(), Ok(Some(ext)) if ext.value.ca) {
        return false;
    }
    let now = pingap_core::now_sec() as i64;
    if x509.validity().not_after.timestamp() <= now {
        return false;
    }
    if LoadedCertificate::from_pem(
        &[cert_pem.as_bytes().to_vec()],
        key_pem.as_bytes(),
    )
    .is_err()
    {
        return false;
    }
    rcgen::Issuer::from_ca_cert_pem(cert_pem, key_pair).is_ok()
}

fn generate_local_ca() -> Result<(String, String)> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| {
            local_ca_error(format!("failed to generate ECDSA P-256 key: {e}"))
        })?;
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, LOCAL_CA_COMMON_NAME);
    dn.push(rcgen::DnType::OrganizationName, LOCAL_CA_ORG);
    params.distinguished_name = dn;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(LOCAL_CA_VALIDITY_DAYS);

    let cert = params.self_signed(&key_pair).map_err(|e| {
        local_ca_error(format!("failed to self-sign local root CA: {e}"))
    })?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

/// Loads an existing valid local Root CA from `dir`, or generates and persists
/// a new 10-year ECDSA P-256 Root CA (`rootCA.pem` and `rootCA-key.pem`).
pub fn ensure_local_ca(dir: &Path) -> Result<(String, String)> {
    let _guard = LOCAL_CA_LOCK.lock();
    create_ca_dir(dir)?;

    let cert_path = dir.join(ROOT_CA_CERT_FILE);
    let key_path = dir.join(ROOT_CA_KEY_FILE);
    if cert_path.is_file() && key_path.is_file() {
        let cert_pem = std::fs::read_to_string(&cert_path).ok();
        let key_pem = std::fs::read_to_string(&key_path).ok();
        if let (Some(cert_pem), Some(key_pem)) = (cert_pem, key_pem) {
            if validate_existing_ca(&cert_pem, &key_pem) {
                return Ok((cert_pem, key_pem));
            }
            warn!(
                target: super::LOG_TARGET,
                dir = %dir.display(),
                "existing local CA files are invalid or expired, regenerating"
            );
        }
    }

    let (cert_pem, key_pem) = generate_local_ca()?;
    write_file_with_mode(&key_path, key_pem.as_bytes(), 0o600)?;
    write_file_with_mode(&cert_path, cert_pem.as_bytes(), 0o644)?;
    Ok((cert_pem, key_pem))
}

/// Ensures the local CA exists in `dir` and writes ONLY the public Root CA
/// certificate (`rootCA.pem`, never the private key) to `out_path`.
///
/// If `out_path` is an existing directory (or ends with a path separator),
/// writes `<out_path>/pingap-local-root-ca.pem`. Creates parent directories as
/// needed and returns the final written path.
pub fn export_local_ca_cert(dir: &Path, out_path: &Path) -> Result<PathBuf> {
    let (cert_pem, _key_pem) = ensure_local_ca(dir)?;
    let ends_with_sep = out_path.to_string_lossy().ends_with(['/', '\\']);
    let target = if out_path.is_dir() || ends_with_sep {
        out_path.join(EXPORTED_CA_FILENAME)
    } else {
        out_path.to_path_buf()
    };
    if let Some(parent) = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            local_ca_error(format!(
                "failed to create export directory {}: {e}",
                parent.display()
            ))
        })?;
    }
    write_file_with_mode(&target, cert_pem.as_bytes(), 0o644)?;
    Ok(target)
}

/// Returns concise platform-specific instructions for trusting the exported
/// local Root CA certificate at `cert_path`.
pub fn local_ca_trust_instructions(cert_path: &Path) -> String {
    let path = cert_path.display();
    let mut out = String::new();
    let _ = writeln!(out, "Trust the Pingap local Root CA ({path}):");
    let _ = writeln!(out);
    let _ = writeln!(out, "macOS:");
    let _ = writeln!(
        out,
        "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{path}\""
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Linux (Debian / Ubuntu):");
    let _ = writeln!(
        out,
        "  sudo cp \"{path}\" /usr/local/share/ca-certificates/pingap-local-root-ca.crt && sudo update-ca-certificates"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Linux (RHEL / Fedora / CentOS):");
    let _ = writeln!(
        out,
        "  sudo cp \"{path}\" /etc/pki/ca-trust/source/anchors/pingap-local-root-ca.pem && sudo update-ca-trust"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Windows (Administrator PowerShell / cmd):");
    let _ = writeln!(out, "  certutil -addstore -f \"ROOT\" \"{path}\"");
    let _ = writeln!(out);
    let _ = writeln!(out, "iOS:");
    let _ = writeln!(
        out,
        "  Transfer \"{path}\" to the device, install the profile in Settings -> General -> VPN & Device Management, then enable full trust in Settings -> General -> About -> Certificate Trust Settings."
    );
    let _ = writeln!(out);
    let _ = write!(
        out,
        "Android:\n  Transfer \"{path}\" to the device and install it via Settings -> Security -> Encryption & credentials -> Install a certificate -> CA certificate."
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_is_local_dev_host() {
        // Accepted DNS names
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "*.localhost",
            "app.localhost",
            "*.app.localhost",
            "app.test",
            "*.app.test",
            "api.dev.test.",
            "printer.local",
            "*.dev.local",
            "svc.internal",
            "*.cluster.internal",
            "nas.home.arpa",
            "*.lan.home.arpa",
            "router.lan",
            "my-app-1.lan",
        ] {
            assert_eq!(
                true,
                is_local_dev_host(host),
                "expected accept: {host}"
            );
        }

        // Accepted IPs (loopback, RFC1918, CGNAT/Tailscale, ULA, link-local)
        for ip in [
            "127.0.0.1",
            "127.255.0.1",
            "127.0.0.1.",
            "::1",
            "[::1]",
            "  [::1].  ",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "fe80::1",
            "[fe80::1]",
            "fc00::1",
            "fd12:3456:789a::1",
            "[fd12:3456:789a::1]",
        ] {
            assert_eq!(true, is_local_dev_host(ip), "expected accept: {ip}");
        }

        // Rejected public domains, malformed wildcards/labels, public IPs
        for host in [
            "",
            "   ",
            ".",
            "..",
            "*",
            "*.",
            "*..",
            ".localhost",
            ".test",
            "*..test",
            "*.test",
            "*.local",
            "*.home.arpa",
            "foo..test",
            "foo.*.test",
            "foo*bar.test",
            "-bad.test",
            "bad-.test",
            "bad_label.test",
            "example.com",
            "*.example.com",
            "pingap.io",
            "localhost.com",
            "test",
            "local",
            "home.arpa",
            "localhost:8443",
            "8.8.8.8",
            "1.1.1.1",
            "0.0.0.0",
            "::",
            "2001:4860::",
            "2001:4860:4860::8888",
            "[2001:4860::1]",
            "[127.0.0.1]",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.1.1",
        ] {
            assert_eq!(
                false,
                is_local_dev_host(host),
                "expected reject: {host}"
            );
        }
    }

    #[test]
    fn test_validate_local_dev_domains() {
        assert_eq!(
            Ok(()),
            validate_local_dev_domains(
                "localhost, *.app.test, 127.0.0.1, [::1], 192.168.1.10"
            )
        );
        assert_eq!(true, validate_local_dev_domains("").is_err());
        assert_eq!(true, validate_local_dev_domains("   ").is_err());
        assert_eq!(true, validate_local_dev_domains("localhost,").is_err());
        assert_eq!(
            true,
            validate_local_dev_domains("localhost, example.com").is_err()
        );
        assert_eq!(
            true,
            validate_local_dev_domains("127.0.0.1, 8.8.8.8").is_err()
        );
    }

    #[test]
    fn test_resolve_local_ca_dir() {
        assert_eq!(
            PathBuf::from("/custom/ca"),
            resolve_local_ca_dir(
                Some("/custom/ca"),
                Some(Path::new("/home/alice")),
            )
        );
        assert_eq!(
            PathBuf::from("/home/alice/.pingap/local-ca"),
            resolve_local_ca_dir(Some("  "), Some(Path::new("/home/alice")))
        );
        assert_eq!(
            PathBuf::from(".pingap/local-ca"),
            resolve_local_ca_dir(None, None)
        );
    }

    #[test]
    fn test_ensure_local_ca_persistence_and_permissions() {
        let temp = tempfile::tempdir().unwrap();
        let ca_dir = temp.path().join("nested/local-ca");

        let (cert1, key1) = ensure_local_ca(&ca_dir).unwrap();
        assert!(cert1.contains("BEGIN CERTIFICATE"));
        assert!(key1.contains("BEGIN PRIVATE KEY"));

        // Verify x509 fields on generated Root CA
        let (_, block) =
            x509_parser::pem::parse_x509_pem(cert1.as_bytes()).unwrap();
        let x509 = block.parse_x509().unwrap();
        let subject = x509.subject().to_string();
        assert!(
            subject.contains("CN=Pingap Local Development CA"),
            "{subject}"
        );
        assert!(subject.contains("O=Pingap Local Development"), "{subject}");
        assert_eq!(true, x509.basic_constraints().unwrap().unwrap().value.ca);
        let usage = x509.key_usage().unwrap().unwrap().value;
        assert_eq!(true, usage.key_cert_sign());
        assert_eq!(true, usage.crl_sign());
        let validity_secs = x509.validity().not_after.timestamp()
            - x509.validity().not_before.timestamp();
        assert!(
            validity_secs >= 365 * 10 * 86_400,
            "unexpected validity: {validity_secs}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode =
                std::fs::metadata(&ca_dir).unwrap().permissions().mode()
                    & 0o777;
            assert_eq!(0o700, dir_mode);
            let key_mode = std::fs::metadata(ca_dir.join(ROOT_CA_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o600, key_mode);
            let cert_mode = std::fs::metadata(ca_dir.join(ROOT_CA_CERT_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(0o644, cert_mode);
        }

        // Subsequent calls reuse existing CA identically.
        let (cert2, key2) = ensure_local_ca(&ca_dir).unwrap();
        assert_eq!(cert1, cert2);
        assert_eq!(key1, key2);

        // Corrupt files are regenerated cleanly with 0600 key permissions.
        std::fs::write(ca_dir.join(ROOT_CA_CERT_FILE), "corrupt").unwrap();
        let (cert3, key3) = ensure_local_ca(&ca_dir).unwrap();
        assert_ne!(cert1, cert3);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_export_local_ca_cert_excludes_private_key() {
        let ca_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();

        // Export into existing directory chooses default filename.
        let exported_in_dir =
            export_local_ca_cert(ca_dir.path(), out_dir.path()).unwrap();
        assert_eq!(out_dir.path().join(EXPORTED_CA_FILENAME), exported_in_dir);
        let content = std::fs::read_to_string(&exported_in_dir).unwrap();
        assert!(content.contains("BEGIN CERTIFICATE"));
        assert!(!content.contains("PRIVATE KEY"));

        // Export into explicit file path creates missing parents.
        let explicit = out_dir.path().join("sub/dir/custom-ca.pem");
        let exported_file =
            export_local_ca_cert(ca_dir.path(), &explicit).unwrap();
        assert_eq!(explicit, exported_file);
        let content2 = std::fs::read_to_string(&exported_file).unwrap();
        assert_eq!(content, content2);
        assert!(!content2.contains("PRIVATE KEY"));
    }

    #[test]
    fn test_local_ca_trust_instructions() {
        let text = local_ca_trust_instructions(Path::new(
            "/tmp/pingap-local-root-ca.pem",
        ));
        assert!(text.contains("security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain"));
        assert!(text.contains("update-ca-certificates"));
        assert!(text.contains("update-ca-trust"));
        assert!(text.contains("certutil -addstore -f \"ROOT\""));
        assert!(text.contains("iOS"));
        assert!(text.contains("Android"));
        assert!(text.contains("/tmp/pingap-local-root-ca.pem"));
    }
}
