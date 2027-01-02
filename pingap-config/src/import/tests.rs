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

use super::*;
use crate::{LocationConf, PingapTomlConfig};
use pretty_assertions::assert_eq;
use std::collections::BTreeMap;

#[test]
fn test_convert_nginx_multi_server_and_warnings() {
    let nginx_conf = r#"
    events { worker_connections 1024; }
    http {
        upstream app_pool {
            server 10.0.0.1:8080 weight=3;
            server 10.0.0.2:8080;
            keepalive 64;
        }
        server {
            listen 443 ssl http2;
            server_name api.example.com www.example.com;
            ssl_certificate /etc/ssl/fullchain.pem;
            ssl_certificate_key /etc/ssl/privkey.pem;

            location = /healthz {
                proxy_pass http://app_pool;
                proxy_set_header X-Real-IP $remote_addr;
                add_header X-Env prod;
            }
            location ^~ /static/ {
                try_files $uri =404;
                proxy_pass http://127.0.0.1:9000;
                client_max_body_size 16m;
            }
        }
    }
    "#;

    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    assert_eq!(1, res.servers);
    assert_eq!(2, res.locations);
    assert_eq!(2, res.upstreams);
    assert_eq!(1, res.certificates);
    assert!(res.warnings.iter().any(|w| w.contains("try_files")));
    assert!(res.toml.contains("# TODO:"));

    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    let cfg = parsed.to_pingap_config(false).unwrap();
    assert_eq!(
        vec!["10.0.0.1:8080 3".to_string(), "10.0.0.2:8080".to_string()],
        cfg.upstreams["app_pool"].addrs
    );
    assert_eq!(Some(64), cfg.basic.upstream_keepalive_pool_size);
    let srv = cfg.servers.values().next().unwrap();
    assert_eq!("0.0.0.0:443", srv.addr);
    assert_eq!(Some(true), srv.enabled_h2);
    assert_eq!(Some(true), srv.global_certificates);
}

#[test]
fn test_convert_caddy_site_blocks_and_warnings() {
    let caddy = r#"
    {
        email ops@example.com
    }
    app.example.com, www.example.com {
        encode gzip zstd
        header Strict-Transport-Security "max-age=31536000"
        handle_path /api* {
            reverse_proxy 127.0.0.1:3000 127.0.0.1:3001
        }
        handle /web {
            reverse_proxy http://127.0.0.1:4000
        }
        log
    }
    http://legacy.example.com {
        redir https://{host}{uri} permanent
    }
    "#;

    let res = convert_caddy_to_toml(caddy).unwrap();
    assert_eq!(2, res.servers);
    assert_eq!(3, res.locations);
    assert_eq!(2, res.upstreams);
    assert_eq!(1, res.certificates);
    assert!(res.warnings.iter().any(|w| w.contains("global options")));
    assert!(res.warnings.iter().any(|w| w.contains("log")));

    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    let cfg = parsed.to_pingap_config(false).unwrap();
    assert_eq!(
        Some("lets_encrypt".to_string()),
        cfg.certificates.values().next().unwrap().acme
    );
    assert!(
        cfg.locations
            .values()
            .any(|l| l.rewrite.as_deref() == Some("^/api(.*)$ $1"))
    );
}

#[test]
fn test_convert_nginx_merges_same_addr_vhosts_and_preserves_case_insensitive_regex()
 {
    let nginx_conf = r#"
    http {
        server {
            listen 80;
            server_name alpha.example.com;
            location ~* \.(png|jpg)$ {
                proxy_pass http://127.0.0.1:8001;
            }
        }
        server {
            listen 80;
            server_name beta.example.com;
            location ~* (?i)\.(gif|webp)$ {
                proxy_pass http://127.0.0.1:8002;
            }
            location ~ /ExactCase$ {
                proxy_pass http://127.0.0.1:8002;
            }
        }
    }
    "#;

    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    assert_eq!(1, res.servers);
    assert_eq!(3, res.locations);
    assert_eq!(2, res.upstreams);
    assert!(res.warnings.is_empty(), "{:?}", res.warnings);

    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();

    let srv = cfg.servers.values().next().unwrap();
    assert_eq!("0.0.0.0:80", srv.addr);
    assert_eq!(3, srv.locations.as_ref().unwrap().len());

    let paths: Vec<&str> = cfg
        .locations
        .values()
        .filter_map(|l| l.path.as_deref())
        .collect();
    assert!(paths.contains(&r"~(?i)\.(png|jpg)$"), "{paths:?}");
    assert!(paths.contains(&r"~(?i)\.(gif|webp)$"), "{paths:?}");
    assert!(paths.contains(&"~/ExactCase$"), "{paths:?}");

    let mixed_nginx = r#"
    http {
        server {
            listen 8080;
            server_name plain.example.com;
            location / { proxy_pass http://127.0.0.1:9001; }
        }
        server {
            listen 8080 ssl http2;
            server_name tls.example.com;
            ssl_certificate /tmp/cert.pem;
            ssl_certificate_key /tmp/key.pem;
            location / { proxy_pass http://127.0.0.1:9002; }
        }
    }
    "#;
    let mixed = convert_nginx_to_toml(mixed_nginx).unwrap();
    assert_eq!(1, mixed.servers);
    assert!(
        mixed
            .warnings
            .iter()
            .any(|w| w.contains("colliding TLS and non-TLS")),
        "{:?}",
        mixed.warnings
    );
    let mixed_cfg = toml::from_str::<PingapTomlConfig>(&mixed.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    let mixed_srv = mixed_cfg.servers.values().next().unwrap();
    assert_eq!(Some(true), mixed_srv.global_certificates);
    assert_eq!(Some(true), mixed_srv.enabled_h2);
}

#[test]
fn test_convert_caddy_merges_same_addr_sites_and_validates() {
    let caddy = r#"
    api.example.com {
        reverse_proxy 127.0.0.1:3001
    }
    admin.example.com {
        reverse_proxy 127.0.0.1:3002
    }
    "#;

    let res = convert_caddy_to_toml(caddy).unwrap();
    assert_eq!(1, res.servers);
    assert_eq!(2, res.locations);
    assert_eq!(2, res.upstreams);
    assert_eq!(2, res.certificates);
    assert!(res.warnings.is_empty(), "{:?}", res.warnings);

    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();

    let srv = cfg.servers.values().next().unwrap();
    assert_eq!("0.0.0.0:443", srv.addr);
    assert_eq!(Some(true), srv.global_certificates);
    assert_eq!(Some(true), srv.enabled_h2);
    assert_eq!(2, srv.locations.as_ref().unwrap().len());
}

#[test]
fn test_nginx_and_caddy_syntax_errors_and_rewrites() {
    assert_eq!(
        true,
        convert_nginx_to_toml("server { server_name \"unclosed; }").is_err()
    );
    assert_eq!(
        true,
        convert_nginx_to_toml("http { server { listen 80; }").is_err()
    );
    assert_eq!(true, convert_nginx_to_toml("http { } }").is_err());

    assert_eq!(
        true,
        convert_caddy_to_toml("example.com {\n }\n }").is_err()
    );
    assert_eq!(true, convert_caddy_to_toml("example.com {\n}").is_ok());
    assert_eq!(
        true,
        convert_caddy_to_toml("example.com {\n handle /a {\n}").is_err()
    );

    let nginx_extra = r#"
    server {
        listen 8080;
        gzip on;
        location /old {
            return 301 https://example.com$request_uri;
        }
        location /app {
            rewrite ^/app(.*)$ /$1 break;
            proxy_pass https://127.0.0.1:8443;
        }
    }
    "#;
    let out = convert_nginx_to_toml(nginx_extra).unwrap();
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    let parsed: PingapTomlConfig = toml::from_str(&out.toml).unwrap();
    assert!(
        parsed.unknown_keys().is_empty(),
        "{:?}",
        parsed.unknown_keys()
    );
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();
    assert_eq!(2, cfg.locations.len());
    assert_eq!(2, cfg.plugins.len());
    assert_eq!(true, cfg.locations.values().any(|l| l.rewrite.is_some()));
    let redirect = cfg
        .plugins
        .values()
        .find(|p| {
            p.get("category").and_then(|v| v.as_str()) == Some("redirect")
        })
        .expect("redirect plugin");
    assert_eq!(
        Some(true),
        redirect.get("http_to_https").and_then(|v| v.as_bool())
    );
    assert_eq!(
        Some("example.com"),
        redirect.get("host").and_then(|v| v.as_str())
    );
}

#[test]
fn test_nginx_quoted_regex_backslashes_and_listen_normalization() {
    let nginx_conf = r#"
    server {
        listen *:80;
        listen [::];
        listen localhost;
        server_name re.example.com;

        location ~ '^/api/v\d+\.(json|txt)$' {
            add_header X-Single 'a\'b\\c\n';
            proxy_pass http://127.0.0.1:8001;
        }
        location ~ "^/items/\[0-9\]+\.(png|jpg)$" {
            add_header X-Double "a\"b\\c\nd\te";
            proxy_pass http://127.0.0.1:8002;
        }
    }
    server {
        listen *:8443 ssl;
        listen [::] ssl;
        listen localhost ssl;
        server_name tls.example.com;
        location / {
            proxy_pass http://127.0.0.1:8003;
        }
    }
    "#;

    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();

    let paths: Vec<&str> = cfg
        .locations
        .values()
        .filter_map(|l| l.path.as_deref())
        .collect();
    assert_eq!(
        true,
        paths.contains(&r"~^/api/v\d+\.(json|txt)$"),
        "{paths:?}"
    );
    assert_eq!(
        true,
        paths.contains(&r"~^/items/\[0-9\]+\.(png|jpg)$"),
        "{paths:?}"
    );

    let mut all_headers = Vec::new();
    for p in cfg.plugins.values() {
        if let Some(arr) = p.get("set_headers").and_then(|v| v.as_array()) {
            for v in arr {
                if let Some(s) = v.as_str() {
                    all_headers.push(s.to_string());
                }
            }
        }
    }
    assert_eq!(
        true,
        all_headers.contains(&r"X-Single: a'b\c\n".to_string()),
        "{all_headers:?}"
    );
    assert_eq!(
        true,
        all_headers.contains(&"X-Double: a\"b\\c\nd\te".to_string()),
        "{all_headers:?}"
    );

    let plain_srv = &cfg.servers["re_example_com"];
    assert_eq!("0.0.0.0:80,[::]:80,localhost:80", plain_srv.addr);
    let tls_srv = &cfg.servers["tls_example_com"];
    assert_eq!("0.0.0.0:8443,[::]:443,localhost:443", tls_srv.addr);
}

#[test]
fn test_caddy_https_upstreams_and_unclosed_quote_errors() {
    let caddy = r#"
    api.example.com {
        handle /v1* {
            reverse_proxy https://backend.internal
        }
        handle /v2* {
            reverse_proxy https://custom.internal:8443
        }
    }
    "#;
    let res = convert_caddy_to_toml(caddy).unwrap();
    let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    cfg.validate().unwrap();

    let v1 = cfg
        .upstreams
        .values()
        .find(|u| u.addrs == vec!["backend.internal:443".to_string()])
        .expect("default :443 upstream");
    assert_eq!(Some("backend.internal"), v1.sni.as_deref());

    let v2 = cfg
        .upstreams
        .values()
        .find(|u| u.addrs == vec!["custom.internal:8443".to_string()])
        .expect("explicit :8443 https upstream");
    assert_eq!(Some("custom.internal"), v2.sni.as_deref());

    for bad in [
        "example.com {\n  reverse_proxy \"unclosed\n}",
        "example.com {\n  header X-Foo 'unclosed\n}",
        "example.com {\n  header X-Foo `unclosed\n}",
    ] {
        assert_eq!(true, convert_caddy_to_toml(bad).is_err(), "{bad}");
    }
}

#[test]
fn test_caddy_single_line_multi_scheme_port_and_ipv6_edge_cases() {
    let caddy = r#"
    https://c.test { reverse_proxy 127.0.0.1:8081 }

    http://a.com, https://a.com, http://a.com {
        reverse_proxy 127.0.0.1:8082
    }

    b.com:8080, d.com:8443 {
        reverse_proxy 127.0.0.1:8083
    }

    [::1]:8084, http://[::1]:8085, ::1 {
        reverse_proxy 127.0.0.1:8086
    }
    "#;
    let res = convert_caddy_to_toml(caddy).unwrap();
    let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    cfg.validate().unwrap();

    assert!(cfg.locations.values().any(|l| {
        l.host.as_deref() == Some("c.test")
            && l.upstream
                .as_deref()
                .and_then(|u| cfg.upstreams.get(u))
                .is_some_and(|up| {
                    up.addrs == vec!["127.0.0.1:8081".to_string()]
                })
    }));

    let a_http = cfg
        .servers
        .values()
        .find(|s| s.addr == "0.0.0.0:80")
        .expect("HTTP :80 server for http://a.com");
    assert_eq!(None, a_http.global_certificates);
    assert_eq!(None, a_http.enabled_h2);
    let a_https = cfg
        .servers
        .values()
        .find(|s| s.addr == "0.0.0.0:443")
        .expect("HTTPS :443 server");
    assert_eq!(Some(true), a_https.global_certificates);
    let a_locs: Vec<&LocationConf> = cfg
        .locations
        .values()
        .filter(|l| l.host.as_deref() == Some("a.com"))
        .collect();
    assert_eq!(1, a_locs.len(), "{:?}", cfg.locations);

    assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:8080"));
    assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:8443"));
    assert!(
        cfg.locations
            .values()
            .any(|l| l.host.as_deref() == Some("b.com"))
    );
    assert!(
        cfg.locations
            .values()
            .any(|l| l.host.as_deref() == Some("d.com"))
    );

    let s8084 = cfg
        .servers
        .values()
        .find(|s| s.addr == "0.0.0.0:8084")
        .expect("server :8084");
    assert_eq!(Some(true), s8084.global_certificates);
    let s8085 = cfg
        .servers
        .values()
        .find(|s| s.addr == "0.0.0.0:8085")
        .expect("server :8085");
    assert_eq!(None, s8085.global_certificates);
    assert!(
        cfg.locations
            .values()
            .any(|l| l.host.as_deref() == Some("[::1]"))
    );
    assert!(
        cfg.locations
            .values()
            .any(|l| l.host.as_deref() == Some("::1"))
    );
}

#[test]
fn test_nginx_parameter_only_listen_directives() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    // spellchecker:off
    std::fs::write(
        &cert_path,
        r#"-----BEGIN CERTIFICATE-----
MIIEljCCAv6gAwIBAgIQeYUdeFj3gpzhQes3aGaMZTANBgkqhkiG9w0BAQsFADCB
pTEeMBwGA1UEChMVbWtjZXJ0IGRldmVsb3BtZW50IENBMT0wOwYDVQQLDDR4aWVz
aHV6aG91QHhpZXNodXpob3VzLU1hY0Jvb2stQWlyLmxvY2FsICjosKLmoJHmtLIp
MUQwQgYDVQQDDDtta2NlcnQgeGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29r
LUFpci5sb2NhbCAo6LCi5qCR5rSyKTAeFw0yMzA5MjQxMzA1MjdaFw0yNTEyMjQx
MzA1MjdaMGgxJzAlBgNVBAoTHm1rY2VydCBkZXZlbG9wbWVudCBjZXJ0aWZpY2F0
ZTE9MDsGA1UECww0eGllc2h1emhvdUB4aWVzaHV6aG91cy1NYWNCb29rLUFpci5s
b2NhbCAo6LCi5qCR5rSyKTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
ALuJ8lYEj9uf4iE9hguASq7re87Np+zJc2x/eqr1cR/SgXRStBsjxqI7i3xwMRqX
AuhAnM6ktlGuqidl7D9y6AN/UchqgX8AetslRJTpCcEDfL/q24zy0MqOS0FlYEgh
s4PIjWsSNoglBDeaIdUpN9cM/64IkAAtHndNt2p2vPfjrPeixLjese096SKEnZM/
xBdWF491hx06IyzjtWKqLm9OUmYZB9d/gDGnDsKpqClw8m95opKD4TBHAoE//WvI
m1mZnjNTNR27vVbmnc57d2Lx2Ib2eqJG5zMsP2hPBoqS8CKEwMRFLHAcclNkI67U
kcSEGaWgr15QGHJPN/FtjDsCAwEAAaN+MHwwDgYDVR0PAQH/BAQDAgWgMBMGA1Ud
JQQMMAoGCCsGAQUFBwMBMB8GA1UdIwQYMBaAFJo0y9bYUM/OuenDjsJ1RyHJfL3n
MDQGA1UdEQQtMCuCBm1lLmRldoIJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMA0GCSqGSIb3DQEBCwUAA4IBgQAlQbow3+4UyQx+E+J0RwmHBltU6i+K
soFfza6FWRfAbTyv+4KEWl2mx51IfHhJHYZvsZqPqGWxm5UvBecskegDExFMNFVm
O5QixydQzHHY2krmBwmDZ6Ao88oW/qw4xmMUhzKAZbsqeQyE/uiUdyI4pfDcduLB
rol31g9OFsgwZrZr0d1ZiezeYEhemnSlh9xRZW3veKx9axgFttzCMmWdpGTCvnav
ZVc3rB+KBMjdCwsS37zmrNm9syCjW1O5a1qphwuMpqSnDHBgKWNpbsgqyZM0oyOc
9Bkja+BV5wFO+4zH5WtestcrNMeoQ83a5lI0m42u/bUEJ/T/5BQBSFidNuvS7Ylw
IZpXa00xvlnm1BOHOfRI4Ehlfa5jmfcdnrGkQLGjiyygQtKcc7rOXGK+mSeyxwhs
sIARwslSQd4q0dbYTPKvvUHxTYiCv78vQBAsE15T2GGS80pAFDBW9vOf3upANvOf
EHjKf0Dweb4ppL4ddgeAKU5V0qn76K2fFaE=
-----END CERTIFICATE-----"#,
    )
    .unwrap();
    std::fs::write(
        &key_path,
        r#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7ifJWBI/bn+Ih
PYYLgEqu63vOzafsyXNsf3qq9XEf0oF0UrQbI8aiO4t8cDEalwLoQJzOpLZRrqon
Zew/cugDf1HIaoF/AHrbJUSU6QnBA3y/6tuM8tDKjktBZWBIIbODyI1rEjaIJQQ3
miHVKTfXDP+uCJAALR53Tbdqdrz346z3osS43rHtPekihJ2TP8QXVhePdYcdOiMs
47Viqi5vTlJmGQfXf4Axpw7CqagpcPJveaKSg+EwRwKBP/1ryJtZmZ4zUzUdu71W
5p3Oe3di8diG9nqiRuczLD9oTwaKkvAihMDERSxwHHJTZCOu1JHEhBmloK9eUBhy
TzfxbYw7AgMBAAECggEALjed0FMJfO+XE+gMm9L/FMKV3W5TXwh6eJemDHG2ckg3
fQpQtouHjT2tb3par5ndro0V19tBzzmDV3hH048m3I3JAuI0ja75l/5EO4p+y+Fn
IgjoGIFSsUiGBVTNeJlNm0GWkHeJlt3Af09t3RFuYIIklKgpjNGRu4ccl5ExmslF
WHv7/1dwzeJCi8iOY2gJZz6N7qHD95VkgVyDj/EtLltONAtIGVdorgq70CYmtwSM
9XgXszqOTtSJxle+UBmeQTL4ZkUR0W+h6JSpcTn0P9c3fiNDrHSKFZbbpAhO/wHd
Ab4IK8IksVyg+tem3m5W9QiXn3WbgcvjJTi83Y3syQKBgQD5IsaSbqwEG3ruttQe
yfMeq9NUGVfmj7qkj2JiF4niqXwTpvoaSq/5gM/p7lAtSMzhCKtlekP8VLuwx8ih
n4hJAr8pGfyu/9IUghXsvP2DXsCKyypbhzY/F2m4WNIjtyLmed62Nt1PwWWUlo9Q
igHI6pieT45vJTBICsRyqC/a/wKBgQDAtLXUsCABQDTPHdy/M/dHZA/QQ/xU8NOs
ul5UMJCkSfFNk7b2etQG/iLlMSNup3bY3OPvaCGwwEy/gZ31tTSymgooXQMFxJ7G
1S/DF45yKD6xJEmAUhwz/Hzor1cM95g78UpZFCEVMnEmkBNb9pmrXRLDuWb0vLE6
B6YgiEP6xQKBgBOXuooVjg2co6RWWIQ7WZVV6f65J4KIVyNN62zPcRaUQZ/CB/U9
Xm1+xdsd1Mxa51HjPqdyYBpeB4y1iX+8bhlfz+zJkGeq0riuKk895aoJL5c6txAP
qCJ6EuReh9grNOFvQCaQVgNJsFVpKcgpsk48tNfuZcMz54Ii5qQlue29AoGAA2Sr
Nv2K8rqws1zxQCSoHAe1B5PK46wB7i6x7oWUZnAu4ZDSTfDHvv/GmYaN+yrTuunY
0aRhw3z/XPfpUiRIs0RnHWLV5MobiaDDYIoPpg7zW6cp7CqF+JxfjrFXtRC/C38q
MftawcbLm0Q6MwpallvjMrMXDwQrkrwDvtrnZ4kCgYEA0oSvmSK5ADD0nqYFdaro
K+hM90AVD1xmU7mxy3EDPwzjK1wZTj7u0fvcAtZJztIfL+lmVpkvK8KDLQ9wCWE7
SGToOzVHYX7VazxioA9nhNne9kaixvnIUg3iowAz07J7o6EU8tfYsnHxsvjlIkBU
ai02RHnemmqJaNepfmCdyec=
-----END PRIVATE KEY-----"#,
    )
    .unwrap();
    // spellchecker:on

    let nginx_conf = format!(
        r#"
    http {{
        server {{
            listen default_server;
            server_name p1.example.com;
            location / {{ proxy_pass http://127.0.0.1:7001; }}
        }}
        server {{
            listen reuseport;
            server_name p2.example.com;
            location / {{ proxy_pass http://127.0.0.1:7002; }}
        }}
        server {{
            listen ssl http2;
            server_name s1.example.com;
            ssl_certificate "{cert}";
            ssl_certificate_key "{key}";
            location / {{ proxy_pass http://127.0.0.1:7003; }}
        }}
        server {{
            listen ipv6only=on [::]:8443 ssl;
            server_name s2.example.com;
            ssl_certificate "{cert}";
            ssl_certificate_key "{key}";
            location / {{ proxy_pass http://127.0.0.1:7004; }}
        }}
    }}
    "#,
        cert = cert_path.display(),
        key = key_path.display(),
    );

    let res = convert_nginx_to_toml(&nginx_conf).unwrap();
    let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    cfg.validate().unwrap();

    assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:80"));
    assert!(cfg.servers.values().any(|s| s.addr == "0.0.0.0:443"
        && s.global_certificates == Some(true)
        && s.enabled_h2 == Some(true)));
    assert!(
        cfg.servers
            .values()
            .any(|s| s.addr == "[::]:8443"
                && s.global_certificates == Some(true))
    );
}

#[test]
fn test_nginx_directory_and_include_expansion() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("conf.d")).unwrap();
    std::fs::create_dir_all(root.join("snippets")).unwrap();

    std::fs::write(
        root.join("snippets/proxy.conf"),
        "proxy_set_header X-Real-IP $remote_addr;\nproxy_read_timeout 15s;\n",
    )
    .unwrap();
    std::fs::write(root.join("mime.types"), "types { text/html html; }\n")
        .unwrap();
    std::fs::write(
        root.join("nginx.conf"),
        r#"
        pid /run/nginx.pid;
        worker_processes 4;
        http {
            include mime.types;
            include conf.d/*.conf;
        }
        "#,
    )
    .unwrap();
    std::fs::write(
        root.join("conf.d/app.conf"),
        r#"
        server {
            listen 80;
            server_name app.example.com;
            location / {
                include snippets/proxy.conf;
                proxy_pass http://127.0.0.1:8080;
            }
        }
        "#,
    )
    .unwrap();
    // Backup file that should be ignored if scanning conf.d directly
    std::fs::write(root.join("conf.d/app.conf.bak"), "invalid { syntax")
        .unwrap();

    let res = convert_nginx_path_to_toml(root).unwrap();
    assert!(res.warnings.is_empty(), "{:?}", res.warnings);
    assert_eq!(1, res.servers);
    assert_eq!(1, res.locations);
    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    assert!(
        parsed.unknown_keys().is_empty(),
        "{:?}",
        parsed.unknown_keys()
    );
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();
    assert_eq!(Some(4), cfg.basic.threads);
    assert_eq!(Some("/run/nginx.pid".to_string()), cfg.basic.pid_file);
    let loc = cfg.locations.values().next().unwrap();
    assert_eq!(Some(true), loc.enable_reverse_proxy_headers);
    assert_eq!(Some(std::time::Duration::from_secs(15)), loc.read_timeout);

    // Scanning conf.d/ directly ignores .bak and resolves ../snippets/proxy.conf
    let conf_d_res = convert_nginx_path_to_toml(&root.join("conf.d")).unwrap();
    assert_eq!(1, conf_d_res.servers);
    assert!(conf_d_res.warnings.is_empty(), "{:?}", conf_d_res.warnings);
}

#[test]
fn test_nginx_sites_enabled_extensionless_and_htpasswd() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("sites-enabled")).unwrap();
    // spellchecker:off
    std::fs::write(
        root.join(".htpasswd"),
        "# comment\nalice:$2y$05$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234\nbob:$apr1$xyz$123456\n",
    )
    .unwrap();
    // spellchecker:on
    std::fs::write(
        root.join("sites-enabled/default"),
        r#"
        server {
            listen 80;
            server_name site.example.com;
            location /admin {
                auth_basic "Admin";
                auth_basic_user_file .htpasswd;
                proxy_pass http://127.0.0.1:8088;
            }
        }
        "#,
    )
    .unwrap();

    let res = convert_nginx_path_to_toml(&root.join("sites-enabled")).unwrap();
    assert!(
        res.warnings.iter().any(|w| w.contains("non-bcrypt/argon2")),
        "{:?}",
        res.warnings
    );
    let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    cfg.validate().unwrap();
    let basic_auth = cfg
        .plugins
        .values()
        .find(|p| {
            p.get("category").and_then(|v| v.as_str()) == Some("basic_auth")
        })
        .expect("basic_auth plugin");
    assert_eq!(1, basic_auth["htpasswd"].as_array().unwrap().len());
}

#[test]
fn test_nginx_virtual_files_include_and_cycle_guard() {
    let mut files = BTreeMap::new();
    files.insert(
        "conf.d/site.conf".to_string(),
        "server { listen 80; server_name v.test; include snippets/tls.conf; location / { proxy_pass http://127.0.0.1:7070; } }".to_string(),
    );
    files.insert(
        "snippets/tls.conf".to_string(),
        "include snippets/self.conf; add_header X-From vfs;".to_string(),
    );
    files.insert(
        "snippets/self.conf".to_string(),
        "include snippets/tls.conf;".to_string(),
    );

    let root = "http { include /etc/nginx/conf.d/*.conf; }";
    let res = convert_nginx_with_files_to_toml(root, &files).unwrap();
    assert!(
        res.warnings.iter().any(|w| w.contains("circular include")),
        "{:?}",
        res.warnings
    );
    let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
        .unwrap()
        .to_pingap_config(false)
        .unwrap();
    cfg.validate().unwrap();
    assert_eq!(1, cfg.servers.len());
    assert_eq!(1, cfg.plugins.len());
}

#[test]
fn test_nginx_comprehensive_http_plugins_upstreams_and_inheritance() {
    let nginx_conf = r#"
    user www-data www-data;
    set_real_ip_from 10.0.0.0/8;
    real_ip_header X-Forwarded-For;

    http {
        log_format json_log escape=json '{"status":$status}';
        proxy_cache_path /tmp/pingap_ngx_cache levels=1:2 keys_zone=mycache:10m max_size=1g inactive=1h;
        limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;
        limit_conn_zone $http_x_tenant zone=conn_limit:10m;
        resolver 1.1.1.1 valid=30s ipv6=off;

        upstream backend_pool {
            least_conn;
            server app1.internal:8080 max_fails=3 fail_timeout=30s slow_start=15s;
            server app2.internal:8080 backup;
            keepalive_timeout 45s;
        }

        map $http_upgrade $connection_upgrade {
            default upgrade;
            '' close;
        }

        add_header X-Inherited parent;
        gzip on;
        gzip_comp_level 5;

        server {
            listen 8080 proxy_protocol reuseport;
            server_name .example.com;
            access_log /tmp/access.log json_log;

            location /_auth {
                internal;
                proxy_pass http://127.0.0.1:9001;
            }

            location /api/ {
                auth_request /_auth;
                auth_request_set $user $upstream_http_x_user_id;
                limit_req zone=api_limit burst=5;
                limit_conn conn_limit 20;
                limit_rate 512k;
                limit_rate_after 1m;
                proxy_cache mycache;
                proxy_cache_valid 200 10m;
                proxy_cache_use_stale error timeout http_502;
                proxy_cache_min_uses 2;
                slice 1m;
                proxy_pass http://backend_pool/v2/;
                proxy_next_upstream error timeout http_502 http_503 non_idempotent;
                proxy_next_upstream_tries 2;
                proxy_hide_header X-Powered-By;
                proxy_set_header X-Request-ID $request_id;
                proxy_set_header X-Empty "";
                add_header X-Api ok always;
                sub_filter 'http://' 'https://';
                sub_filter_once off;
                allow 10.0.0.0/8;
                deny all;
            }

            location /static/ {
                alias /var/www/assets/;
                index index.htm;
                autoindex on;
                expires 1h;
                gzip_static on;
            }

            location /spa/ {
                root /var/www/spa;
                try_files $uri $uri/ /index.html;
            }

            location /grpc/ {
                grpc_pass grpcs://grpc.internal:8443;
            }

            location /nginx_status {
                stub_status;
            }

            location = /health {
                default_type application/json;
                return 200 '{"ok":true}';
            }
        }
    }
    "#;

    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    assert!(
        parsed.unknown_keys().is_empty(),
        "{:?}",
        parsed.unknown_keys()
    );
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();

    assert_eq!(
        Some(vec!["10.0.0.0/8".to_string()]),
        cfg.basic.trusted_proxies
    );
    let srv = cfg.servers.values().next().unwrap();
    assert_eq!(Some(true), srv.proxy_protocol);
    assert_eq!(Some(true), srv.reuse_port);
    assert_eq!(Some("/tmp/access.log json".to_string()), srv.access_log);
    // Internal /_auth is NOT exposed as a server location
    assert!(!cfg.locations.keys().any(|k| k.contains("_auth")));

    let pool = &cfg.upstreams["backend_pool"];
    assert_eq!(Some("least_conn".to_string()), pool.algo);
    assert_eq!(Some(true), pool.enable_backend_stats);
    assert_eq!(Some(3), pool.circuit_break_max_consecutive_failures);
    assert_eq!(Some(true), pool.ipv4_only);
    assert_eq!(Some("1.1.1.1".to_string()), pool.dns_server);
    assert!(cfg.upstreams.contains_key("backend_pool_backup"));

    let grpc_up = cfg
        .upstreams
        .values()
        .find(|u| u.alpn.as_deref() == Some("H2"))
        .expect("grpc upstream");
    assert_eq!(Some("grpc.internal"), grpc_up.sni.as_deref());

    let api_loc = cfg
        .locations
        .values()
        .find(|l| l.path.as_deref() == Some("/api/"))
        .expect("/api/ location");
    assert_eq!(
        Some("backend_pool_backup".to_string()),
        api_loc.fallback_upstream
    );
    assert_eq!(Some(true), api_loc.fallback_on_status);
    assert_eq!(Some("^/api/(.*)$ /v2/$1".to_string()), api_loc.rewrite);
    assert_eq!(Some(true), api_loc.retry_non_idempotent);

    let static_loc = cfg
        .locations
        .values()
        .find(|l| l.path.as_deref() == Some("/static/"))
        .expect("/static/ location");
    assert_eq!(
        Some("^/static(?:/(.*))?$ /$1".to_string()),
        static_loc.rewrite
    );

    let plugin_cats: Vec<&str> = cfg
        .plugins
        .values()
        .filter_map(|p| p.get("category").and_then(|v| v.as_str()))
        .collect();
    for expected in [
        "request_id",
        "ip_restriction",
        "forward_auth",
        "limit",
        "bandwidth_limit",
        "cache",
        "compression",
        "request_headers",
        "sub_filter",
        "response_headers",
        "directory",
        "stats",
        "mock",
    ] {
        assert!(
            plugin_cats.contains(&expected),
            "missing plugin category {expected} in {plugin_cats:?}"
        );
    }
}

#[test]
fn test_nginx_stream_tcp_udp_and_sni_passthrough() {
    let nginx_conf = r#"
    stream {
        log_format stream_json escape=json '{"status":$status}';

        upstream pg_primary {
            server 10.0.1.10:5432;
            server 10.0.1.11:5432 backup;
        }
        upstream dns_udp {
            server 10.0.2.10:53;
        }
        upstream web_tls {
            server 10.0.3.10:443;
        }

        map $ssl_preread_server_name $sni_upstream {
            hostnames;
            .api.example.com web_tls;
            db.example.com pg_primary;
            default web_tls;
        }

        server {
            listen 5432 proxy_protocol;
            proxy_pass pg_primary;
            proxy_connect_timeout 3s;
            proxy_timeout 60s;
            proxy_protocol on;
            allow 10.0.0.0/8;
            deny all;
            access_log /tmp/pg.log stream_json;
        }

        server {
            listen 8443;
            ssl_preread on;
            ssl_handshake_timeout 5s;
            proxy_pass $sni_upstream;
        }

        server {
            listen 5353 udp reuseport;
            proxy_pass dns_udp;
            proxy_responses 1;
            proxy_timeout 10s;
        }
    }
    "#;

    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    let parsed: PingapTomlConfig = toml::from_str(&res.toml).unwrap();
    assert!(
        parsed.unknown_keys().is_empty(),
        "{:?}",
        parsed.unknown_keys()
    );
    let cfg = parsed.to_pingap_config(false).unwrap();
    cfg.validate().unwrap();

    assert_eq!(3, cfg.streams.len());
    // proxy_protocol listener defaulted trusted_proxies
    assert!(cfg.basic.trusted_proxies.is_some());
    assert!(res.warnings.iter().any(|w| w.contains("set_real_ip_from")));

    let tcp_pg = cfg
        .streams
        .values()
        .find(|s| s.addr == "0.0.0.0:5432")
        .expect("pg stream");
    assert_eq!(Some("pg_primary".to_string()), tcp_pg.upstream);
    assert_eq!(
        Some("pg_primary_backup".to_string()),
        tcp_pg.fallback_upstream
    );
    assert_eq!(Some(true), tcp_pg.proxy_protocol);
    assert_eq!(Some("v1".to_string()), tcp_pg.send_proxy_protocol);
    assert_eq!(Some(vec!["10.0.0.0/8".to_string()]), tcp_pg.allow_ips);
    assert_eq!(Some("/tmp/pg.log json".to_string()), tcp_pg.access_log);

    let sni_srv = cfg
        .streams
        .values()
        .find(|s| s.addr == "0.0.0.0:8443")
        .expect("sni stream");
    let routes = sni_srv.sni_routes.as_ref().unwrap();
    assert_eq!("web_tls", routes["api.example.com"]);
    assert_eq!("web_tls", routes["*.api.example.com"]);
    assert_eq!("pg_primary", routes["db.example.com"]);

    let udp_dns = cfg
        .streams
        .values()
        .find(|s| s.addr == "0.0.0.0:5353")
        .expect("udp stream");
    assert_eq!(Some("udp".to_string()), udp_dns.protocol);
    assert_eq!(Some(1), udp_dns.udp_responses);
}

#[test]
fn test_nginx_actionable_warnings_for_unsupported_directives() {
    let nginx_conf = r#"
    http {
        server {
            listen 443 quic reuseport;
            server_name legacy.example.com;

            location / {
                fastcgi_pass 127.0.0.1:9000;
            }
            location /dyn {
                proxy_pass http://$upstream_target;
            }
            location /inc {
                include missing_snippet.conf;
                proxy_pass http://127.0.0.1:8080;
            }
        }
    }
    "#;
    let res = convert_nginx_to_toml(nginx_conf).unwrap();
    assert!(res.warnings.iter().any(|w| w.contains("http3/quic")));
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("HTTP/HTTPS/gRPC/TCP/UDP"))
    );
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("dynamic proxy_pass"))
    );
    assert!(
        res.warnings
            .iter()
            .any(|w| w.contains("missing_snippet.conf"))
    );
}
