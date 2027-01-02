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

use super::super::Error;
use super::Result;
use pingap_core::{TlsClientCert, TlsHandshakeInfo, TlsHandshakeState};
use std::fmt;
use std::sync::Arc;

pub(crate) fn format_owner_error(
    owner: &str,
    message: impl fmt::Display,
) -> String {
    if owner.starts_with("certificate ") || owner.starts_with("server ") {
        format!("{owner}: {message}")
    } else {
        format!("server {owner}: {message}")
    }
}

pub(crate) fn client_ca_error(
    server: &str,
    message: impl fmt::Display,
) -> Error {
    Error::Invalid {
        category: "tls_client_ca".to_string(),
        message: format_owner_error(server, message),
    }
}

pub(crate) fn client_crl_error(
    server: &str,
    message: impl fmt::Display,
) -> Error {
    Error::Invalid {
        category: "tls_client_crl".to_string(),
        message: format_owner_error(server, message),
    }
}

/// The certificates of `tls_client_ca` as PEM blocks; an error when
/// there is none in it.
pub(crate) fn client_ca_pems(
    server: &str,
    value: &str,
) -> Result<Vec<Vec<u8>>> {
    let pems = pingap_util::convert_pem(value)
        .map_err(|e| client_ca_error(server, e))?;
    if pems.is_empty() {
        return Err(client_ca_error(server, "no certificate found"));
    }
    Ok(pems)
}

/// Parses `tls_client_crl` (inline PEM, file path, or base64-encoded PEM)
/// into individual `X509 CRL` PEM blocks. Rejects empty input or non-CRL PEMs.
pub(crate) fn load_crl_pems(server: &str, value: &str) -> Result<Vec<Vec<u8>>> {
    let pems = pingap_util::convert_pem(value)
        .map_err(|e| client_crl_error(server, e))?;
    if pems.is_empty() {
        return Err(client_crl_error(server, "no CRL found"));
    }
    for pem in &pems {
        let (_, block) = x509_parser::pem::parse_x509_pem(pem)
            .map_err(|e| client_crl_error(server, e))?;
        if block.label != "X509 CRL" {
            return Err(client_crl_error(
                server,
                format!("expected X509 CRL PEM block, got {}", block.label),
            ));
        }
    }
    Ok(pems)
}

#[cfg(feature = "openssl")]
struct TempCrlFile {
    path: std::path::PathBuf,
}

#[cfg(feature = "openssl")]
impl TempCrlFile {
    fn write(pems: &[Vec<u8>]) -> std::io::Result<Self> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("pingap-crl-{pid}-{seq}.pem"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let guard = Self { path };
                    for pem in pems {
                        file.write_all(pem)?;
                        if !pem.ends_with(b"\n") {
                            file.write_all(b"\n")?;
                        }
                    }
                    file.flush()?;
                    return Ok(guard);
                },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                },
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "unable to create temporary CRL file",
        ))
    }
}

#[cfg(feature = "openssl")]
impl Drop for TempCrlFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(feature = "openssl")]
pub(crate) fn add_client_crls_to_store(
    server: &str,
    store: &mut pingora::tls::x509::store::X509StoreBuilder,
    client_crl: &str,
) -> Result<()> {
    use pingora::tls::ssl::SslFiletype;
    use pingora::tls::x509::X509Crl;
    use pingora::tls::x509::store::X509Lookup;
    use pingora::tls::x509::verify::X509VerifyFlags;

    let pems = load_crl_pems(server, client_crl)?;
    for pem in &pems {
        let _ =
            X509Crl::from_pem(pem).map_err(|e| client_crl_error(server, e))?;
    }
    let temp =
        TempCrlFile::write(&pems).map_err(|e| client_crl_error(server, e))?;
    let lookup = store
        .add_lookup(X509Lookup::file())
        .map_err(|e| client_crl_error(server, e))?;
    let count = lookup
        .load_crl_file(&temp.path, SslFiletype::PEM)
        .map_err(|e| client_crl_error(server, e))?;
    if count <= 0 {
        return Err(client_crl_error(server, "no CRL found"));
    }
    store
        .set_flags(X509VerifyFlags::CRL_CHECK)
        .map_err(|e| client_crl_error(server, e))?;
    Ok(())
}

#[cfg(feature = "tls-rustls")]
pub(crate) fn collect_client_crls(
    server: &str,
    client_crl: &str,
) -> Result<Vec<rustls_pki_types::CertificateRevocationListDer<'static>>> {
    use rustls_pki_types::CertificateRevocationListDer;
    use rustls_pki_types::pem::PemObject;

    let mut crls = Vec::new();
    for pem in load_crl_pems(server, client_crl)? {
        for crl in CertificateRevocationListDer::pem_slice_iter(&pem) {
            crls.push(crl.map_err(|e| client_crl_error(server, e))?);
        }
    }
    if crls.is_empty() {
        return Err(client_crl_error(server, "no CRL found"));
    }
    Ok(crls)
}

/// What is kept of the certificate a client showed, for the requests of
/// its connection: who it is for, and what tells it from any other.
///
/// `der` is a certificate the handshake has verified.
pub(super) fn tls_client_cert(
    der: &[u8],
    fingerprint: &[u8],
) -> Option<Arc<TlsClientCert>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(
            String::with_capacity(bytes.len() * 2),
            |mut text, byte| {
                use std::fmt::Write;
                let _ = write!(text, "{byte:02x}");
                text
            },
        )
    };
    // Without the zero that DER puts in front of a number whose first
    // bit is set: the number as `openssl x509 -serial` prints it, which
    // is what a list of serials to refuse is made of.
    let serial = cert.raw_serial();
    let serial = &serial[serial
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(serial.len().saturating_sub(1))..];
    // Stored as an `Arc` of its own, so that a request takes a reference
    // and no copy.
    Some(Arc::new(TlsClientCert {
        subject: subject_text(cert.subject()),
        fingerprint: hex(fingerprint),
        serial: hex(serial),
    }))
}

/// The extension value stored on the connection's [`SslDigest`] once its
/// handshake finishes: the SNI, client certificate, and handshake security state.
pub(super) fn tls_handshake_info(
    server_name: Option<&str>,
    client_cert: Option<Arc<TlsClientCert>>,
    state: TlsHandshakeState,
) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
    let server_name = server_name
        .filter(|name| !name.is_empty())
        .map(Arc::<str>::from);
    if server_name.is_none() && client_cert.is_none() && state.is_empty() {
        return None;
    }
    Some(Arc::new(TlsHandshakeInfo {
        server_name,
        client_cert,
        state,
    }))
}

/// The value of one part of a name, with what could be taken for the end
/// of it escaped the way RFC 4514 escapes it.
///
/// The subject goes into a header and into the access log as one string,
/// and whoever reads it there splits it again. Written as it is, an
/// organization called `x, CN=admin` reads as an organization and a
/// common name, and a line break in a value starts a line of the log that
/// no request made. A CA signs such a name without a second look when it
/// only checks what it is asked to check.
pub(super) fn escape_name_value(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    let last = value.len().saturating_sub(1);
    for (index, c) in value.char_indices() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                text.push('\\');
                text.push(c);
            },
            '#' | ' ' if index == 0 => {
                text.push('\\');
                text.push(c);
            },
            ' ' if index == last => text.push_str("\\ "),
            c if c.is_control() => {
                use std::fmt::Write;
                let mut bytes = [0u8; 4];
                for byte in c.encode_utf8(&mut bytes).bytes() {
                    let _ = write!(text, "\\{byte:02X}");
                }
            },
            c => text.push(c),
        }
    }
    text
}

/// A name as one string: its parts in the order the certificate has
/// them, `O=Example, CN=device-42`, each value escaped.
fn subject_text(name: &x509_parser::x509::X509Name<'_>) -> String {
    use x509_parser::objects::{oid_registry, oid2abbrev};
    name.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|attr| {
                    let key = oid2abbrev(attr.attr_type(), oid_registry())
                        .map(str::to_string)
                        .unwrap_or_else(|_| attr.attr_type().to_id_string());
                    // What is no text is written as its bytes, which is
                    // how RFC 4514 writes it.
                    let value = match attr.as_str() {
                        Ok(value) => escape_name_value(value),
                        Err(_) => attr.attr_value().data.iter().fold(
                            String::from("#"),
                            |mut text, byte| {
                                use std::fmt::Write;
                                let _ = write!(text, "{byte:02x}");
                                text
                            },
                        ),
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(", ")
}
