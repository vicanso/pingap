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

//! Full Nginx-to-Pingap translator supporting `http`, `stream`, `server`,
//! `location`, `upstream`, hierarchical inheritance, plugins, and actionable
//! migration diagnostics.

use super::ImportResult;
use super::format_import_result;
use super::nginx_load::{
    expand_inline_includes, load_nginx_from_files, load_nginx_from_path,
};
use super::nginx_parse::{NginxItem, parse_nginx_ast};
use super::nginx_stream::collect_nginx_stream_block;
use crate::{PingapConfig, Result};
use scoped::{
    NginxLimitConnZone, NginxLimitReqZone, NginxResolverConf,
    collect_http_top_level,
};
use server::collect_nginx_server;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

mod listen_tls;
mod location;
mod plugins;
mod scoped;
mod server;
mod upstream;

pub(super) use listen_tls::{
    NginxTlsSpec, compile_nginx_ip_acl, format_access_log_value,
    parse_log_format_directive, parse_nginx_listen_details,
    parse_ssl_protocols_minmax,
};
pub(super) use upstream::{
    collect_nginx_upstream_with_backup, ensure_proxy_upstream,
};

/// Translates an Nginx configuration string (`nginx.conf` or `conf.d/*.conf`)
/// into a draft Pingap TOML configuration plus conversion warnings.
pub fn convert_nginx_to_toml(input: &str) -> Result<ImportResult> {
    let ast = parse_nginx_ast(input)?;
    let mut warnings = Vec::new();
    let expanded = expand_inline_includes(ast, &mut warnings);
    translate_nginx_ast(expanded, Vec::new(), None, warnings)
}

/// Translates an Nginx root configuration together with an in-memory map of
/// referenced files (`include` targets, `.htpasswd`, etc.).
pub fn convert_nginx_with_files_to_toml(
    input: &str,
    files: &BTreeMap<String, String>,
) -> Result<ImportResult> {
    let loaded = load_nginx_from_files(input, files)?;
    translate_nginx_ast(
        loaded.items,
        Vec::new(),
        Some(&loaded.files),
        loaded.warnings,
    )
}

/// Translates an Nginx configuration file or directory (`nginx.conf`,
/// `conf.d/`, or `sites-enabled/`), recursively resolving `include` globs
/// from disk.
pub fn convert_nginx_path_to_toml(path: &Path) -> Result<ImportResult> {
    let (expanded, base_dirs, warnings) = load_nginx_from_path(path)?;
    translate_nginx_ast(expanded, base_dirs, None, warnings)
}

struct NginxHttpContext {
    log_formats: HashMap<String, bool>,
    cache_zones: HashMap<String, String>,
    limit_req_zones: HashMap<String, NginxLimitReqZone>,
    limit_conn_zones: HashMap<String, NginxLimitConnZone>,
    resolver: Option<NginxResolverConf>,
    backup_upstreams: HashMap<String, String>,
    total_upstream_keepalive: usize,
    base_dirs: Vec<PathBuf>,
    virtual_files: Option<BTreeMap<String, String>>,
}

fn apply_resolver_and_keepalive_postpass(
    ctx: &NginxHttpContext,
    config: &mut PingapConfig,
    warnings: &mut Vec<String>,
) {
    if ctx.total_upstream_keepalive > 0 {
        config.basic.upstream_keepalive_pool_size =
            Some(ctx.total_upstream_keepalive);
    }
    if let Some(res) = &ctx.resolver {
        for up in config.upstreams.values_mut() {
            if up.guess_discovery() == "dns" {
                if up.dns_server.is_none() {
                    up.dns_server.clone_from(&res.dns_server);
                }
                if up.update_frequency.is_none() {
                    up.update_frequency = res.update_frequency;
                }
                if up.ipv4_only.is_none() {
                    up.ipv4_only = res.ipv4_only;
                }
            }
        }
    }
    let needs_trusted = config
        .servers
        .values()
        .any(|s| s.proxy_protocol == Some(true))
        || config
            .streams
            .values()
            .any(|s| s.proxy_protocol == Some(true));
    if needs_trusted
        && config
            .basic
            .trusted_proxies
            .as_ref()
            .is_none_or(Vec::is_empty)
    {
        config.basic.trusted_proxies = Some(vec![
            "127.0.0.1/32".to_string(),
            "::1/128".to_string(),
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ]);
        warnings.push(
            "nginx 'proxy_protocol' listener lacks 'set_real_ip_from': defaulted basic.trusted_proxies to loopback/private CIDRs; update basic.trusted_proxies to your load balancer addresses"
                .to_string(),
        );
    }
}

fn translate_nginx_ast(
    ast: Vec<NginxItem>,
    base_dirs: Vec<PathBuf>,
    virtual_files: Option<&BTreeMap<String, String>>,
    mut warnings: Vec<String>,
) -> Result<ImportResult> {
    let mut top_items = Vec::new();
    let mut stream_blocks = Vec::new();
    for item in ast {
        match item {
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("http") =>
            {
                top_items.extend(body);
            },
            NginxItem::Block(head, body)
                if head.first().map(String::as_str) == Some("stream") =>
            {
                stream_blocks.push(body);
            },
            other => top_items.push(other),
        }
    }

    let mut config = PingapConfig::default();
    let mut ctx = NginxHttpContext {
        log_formats: HashMap::new(),
        cache_zones: HashMap::new(),
        limit_req_zones: HashMap::new(),
        limit_conn_zones: HashMap::new(),
        resolver: None,
        backup_upstreams: HashMap::new(),
        total_upstream_keepalive: 0,
        base_dirs,
        virtual_files: virtual_files.cloned(),
    };

    let (server_blocks, http_settings) =
        collect_http_top_level(top_items, &mut config, &mut ctx, &mut warnings);
    for (idx, body) in server_blocks.iter().enumerate() {
        collect_nginx_server(
            body,
            idx + 1,
            &http_settings,
            &ctx,
            &mut config,
            &mut warnings,
        );
    }
    for body in &stream_blocks {
        collect_nginx_stream_block(
            body,
            &mut config,
            &mut ctx.backup_upstreams,
            &mut warnings,
        );
    }
    apply_resolver_and_keepalive_postpass(&ctx, &mut config, &mut warnings);
    format_import_result(config, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PingapTomlConfig;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_nginx_tls_and_mtls_directives() {
        let nginx_conf = r#"
        http {
            server {
                listen 443 ssl http2;
                server_name secure.example.com;
                ssl_certificate /etc/ssl/fullchain.pem;
                ssl_certificate_key /etc/ssl/privkey.pem;
                ssl_protocols TLSv1.3;
                ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL;
                ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
                ssl_stapling on;
                ssl_client_certificate /etc/ssl/ca.pem;
                ssl_verify_client on;
                ssl_crl /etc/ssl/crl.pem;
                location / { proxy_pass http://127.0.0.1:8001; }
            }
            server {
                listen 8443 ssl;
                server_name opt.example.com;
                ssl_certificate /etc/ssl/opt.pem;
                ssl_certificate_key /etc/ssl/opt.key;
                ssl_protocols TLSv1.2 TLSv1.3;
                ssl_client_certificate /etc/ssl/ca.pem;
                ssl_verify_client optional;
                location / { proxy_pass http://127.0.0.1:8002; }
            }
            server {
                listen 9443 ssl;
                server_name off.example.com;
                ssl_certificate /etc/ssl/off.pem;
                ssl_certificate_key /etc/ssl/off.key;
                ssl_protocols TLSv1 TLSv1.2;
                ssl_client_certificate /etc/ssl/ca.pem;
                ssl_verify_client off;
                location / { proxy_pass http://127.0.0.1:8003; }
            }
        }
        "#;

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();

        let s_req = &cfg.servers["secure_example_com"];
        assert_eq!(Some("tlsv1.3"), s_req.tls_min_version.as_deref());
        assert_eq!(Some("tlsv1.3"), s_req.tls_max_version.as_deref());
        assert_eq!(
            Some("ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL"),
            s_req.tls_cipher_list.as_deref()
        );
        assert_eq!(
            Some("TLS_AES_256_GCM_SHA384"),
            s_req.tls_ciphersuites.as_deref()
        );
        assert_eq!(Some("/etc/ssl/ca.pem"), s_req.tls_client_ca.as_deref());
        assert_eq!(Some("require"), s_req.tls_client_auth.as_deref());
        assert_eq!(Some("/etc/ssl/crl.pem"), s_req.tls_client_crl.as_deref());
        assert_eq!(
            Some(true),
            cfg.certificates["secure_example_com"].ocsp_stapling
        );

        let s_opt = &cfg.servers["opt_example_com"];
        // Default TLSv1.2 + TLSv1.3 leaves min/max unset.
        assert_eq!(None, s_opt.tls_min_version);
        assert_eq!(None, s_opt.tls_max_version);
        assert_eq!(Some("optional"), s_opt.tls_client_auth.as_deref());

        let s_off = &cfg.servers["off_example_com"];
        assert_eq!(Some("tlsv1"), s_off.tls_min_version.as_deref());
        assert_eq!(Some("tlsv1.2"), s_off.tls_max_version.as_deref());
        // ssl_verify_client off suppresses client CA/auth/crl attachment.
        assert_eq!(None, s_off.tls_client_ca);
        assert_eq!(None, s_off.tls_client_auth);
        assert_eq!(None, s_off.tls_client_crl);
    }

    #[test]
    fn test_nginx_upstream_hash_and_proxy_ssl_settings() {
        let nginx_conf = r#"
        http {
            upstream ip_pool {
                ip_hash;
                server 10.0.0.1:8080;
            }
            upstream uri_pool {
                hash $request_uri consistent;
                server 10.0.0.2:8080;
            }
            upstream hdr_pool {
                hash $http_x_key;
                server 10.0.0.3:8080;
            }
            upstream custom_pool {
                hash $ssl_session_id;
                server 10.0.0.4:8080;
            }
            server {
                listen 80;
                location /tls {
                    proxy_pass https://hdr_pool;
                    proxy_ssl_verify on;
                    proxy_ssl_name backend.internal;
                    proxy_ssl_trusted_certificate /etc/ssl/up-ca.pem;
                    proxy_ssl_certificate /etc/ssl/client.pem;
                    proxy_ssl_certificate_key /etc/ssl/client.key;
                }
            }
        }
        "#;

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        assert_eq!(
            true,
            res.warnings.iter().any(|w| w.contains("$ssl_session_id"))
        );
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();

        assert_eq!(Some("hash:ip"), cfg.upstreams["ip_pool"].algo.as_deref());
        assert_eq!(Some("hash:url"), cfg.upstreams["uri_pool"].algo.as_deref());
        assert_eq!(
            Some("hash:header:x-key"),
            cfg.upstreams["hdr_pool"].algo.as_deref()
        );
        assert_eq!(None, cfg.upstreams["custom_pool"].algo);

        let hdr = &cfg.upstreams["hdr_pool"];
        assert_eq!(Some(true), hdr.verify_cert);
        assert_eq!(Some("backend.internal"), hdr.sni.as_deref());
        assert_eq!(Some("/etc/ssl/up-ca.pem"), hdr.ca.as_deref());
        assert_eq!(Some("/etc/ssl/client.pem"), hdr.client_cert.as_deref());
        assert_eq!(Some("/etc/ssl/client.key"), hdr.client_key.as_deref());
    }

    // spellchecker:off
    #[test]
    fn test_nginx_security_if_limit_except_and_valid_referers() {
        let nginx_conf = r#"
        http {
            server {
                listen 80;
                server_name sec.example.com;

                location /protected {
                    if ($http_user_agent ~* "(curl|sqlmap)") {
                        return 403;
                    }
                    if ($request_method !~ ^(GET|POST)$) {
                        return 405;
                    }
                    valid_referers none blocked .trusted.example.com app.example.org;
                    if ($invalid_referer) {
                        return 403;
                    }
                    proxy_pass http://127.0.0.1:8080;
                }

                location /readonly {
                    limit_except GET HEAD {
                        deny all;
                    }
                    proxy_pass http://127.0.0.1:8081;
                }
            }
        }
        "#;
        // spellchecker:on

        let res = convert_nginx_to_toml(nginx_conf).unwrap();
        assert_eq!(
            true,
            res.warnings
                .iter()
                .any(|w| w.contains("valid_referers none")) // spellchecker:disable-line
        );
        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        cfg.validate().unwrap();

        let ua_plugin = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str())
                    == Some("ua_restriction")
            })
            .expect("ua_restriction plugin");
        assert_eq!(
            Some("deny"),
            ua_plugin.get("type").and_then(|v| v.as_str())
        );
        assert_eq!(
            Some("(?i)(curl|sqlmap)"),
            ua_plugin.get("ua_list").and_then(|v| v[0].as_str())
        );

        let method_plugins: Vec<_> = cfg
            .plugins
            .values()
            .filter(|p| {
                p.get("category").and_then(|v| v.as_str()) == Some("uri_block")
            })
            .collect();
        assert_eq!(2, method_plugins.len());
        for mp in &method_plugins {
            assert_eq!(
                Some(405),
                mp.get("status").and_then(|v| v.as_integer())
            );
        }
        assert!(method_plugins.iter().any(|mp| {
            mp.get("methods")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()
                        == vec!["GET", "POST"]
                })
        }));
        assert!(method_plugins.iter().any(|mp| {
            mp.get("methods")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>()
                        == vec!["GET", "HEAD"]
                })
        }));

        let ref_plugin = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str())
                    == Some("referer_restriction")
            })
            .expect("referer_restriction plugin");
        assert_eq!(
            Some("allow"),
            ref_plugin.get("type").and_then(|v| v.as_str())
        );
        let refs: Vec<&str> = ref_plugin["referer_list"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            vec![
                "trusted.example.com",
                "*.trusted.example.com",
                "app.example.org"
            ],
            refs
        );
    }

    #[test]
    fn test_nginx_brotli_gunzip_mirror_error_page_and_nested_locations() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path();
        std::fs::write(root_dir.join("404.html"), "<h1>Not Found</h1>")
            .unwrap();
        let conf_path = root_dir.join("nginx.conf");
        std::fs::write(
            &conf_path,
            format!(
                r#"
        http {{
            server {{
                listen 80;
                server_name edge.example.com;
                root {root};
                error_page 404 /404.html;
                error_page 500 =502 /502.html;
                error_page 503 @fallback;

                location /_mirror {{
                    internal;
                    proxy_pass http://127.0.0.1:9999;
                }}

                location @fallback {{
                    proxy_pass http://127.0.0.1:9009;
                }}

                location /app/ {{
                    brotli on;
                    brotli_comp_level 7;
                    brotli_min_length 512;
                    brotli_types text/plain application/json;
                    gunzip on;
                    mirror /_mirror;
                    proxy_pass http://127.0.0.1:8080;

                    location ~ \.(js|css)$ {{
                        proxy_pass http://127.0.0.1:8081;
                    }}
                }}

                location /static {{
                    brotli_static on;
                    gzip_static on;
                }}

                location = /drop {{
                    return 444;
                }}
            }}
        }}
        "#,
                root = root_dir.display()
            ),
        )
        .unwrap();

        let res = convert_nginx_path_to_toml(&conf_path).unwrap();
        assert_eq!(
            true,
            res.warnings.iter().any(|w| w.contains("@fallback")),
            "{:?}",
            res.warnings
        );
        assert_eq!(
            true,
            res.warnings
                .iter()
                .any(|w| w.contains("nested regex") && w.contains("flattened")),
            "{:?}",
            res.warnings
        );
        assert_eq!(
            true,
            res.warnings.iter().any(|w| w.contains("return 444")),
            "{:?}",
            res.warnings
        );
        assert_eq!(
            true,
            res.warnings.iter().any(|w| w.contains("error_page")),
            "{:?}",
            res.warnings
        );

        let cfg = toml::from_str::<PingapTomlConfig>(&res.toml)
            .unwrap()
            .to_pingap_config(false)
            .unwrap();
        cfg.validate().unwrap();

        let comp = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str())
                    == Some("compression")
            })
            .expect("compression plugin");
        assert_eq!(Some(7), comp.get("br_level").and_then(|v| v.as_integer()));
        assert_eq!(
            Some(true),
            comp.get("decompression").and_then(|v| v.as_bool())
        );
        assert_eq!(
            Some(512),
            comp.get("min_length").and_then(|v| v.as_integer())
        );

        let mirror = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str()) == Some("mirror")
            })
            .expect("mirror plugin");
        assert_eq!(
            Some("http://127.0.0.1:9999"),
            mirror.get("target").and_then(|v| v.as_str())
        );

        let err_plugin = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str()) == Some("error_page")
            })
            .expect("error_page plugin");
        let pages = err_plugin["pages"].as_array().unwrap();
        assert_eq!(1, pages.len());
        assert_eq!(
            true,
            pages[0].as_str().unwrap().starts_with("404:")
                && pages[0].as_str().unwrap().ends_with("404.html")
        );

        let dir_plugin = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str()) == Some("directory")
            })
            .expect("directory plugin");
        let pre: Vec<&str> = dir_plugin["precompressed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(vec!["br", "gzip"], pre);

        let mock_drop = cfg
            .plugins
            .values()
            .find(|p| {
                p.get("category").and_then(|v| v.as_str()) == Some("mock")
            })
            .expect("444 mock plugin");
        assert_eq!(
            Some(403),
            mock_drop.get("status").and_then(|v| v.as_integer())
        );
    }
}
