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

//! Finds what a configuration document has that pingap does not read.
//!
//! A key or a table pingap does not know is left out when the document is
//! read, and nothing said so: `[server.web]` for `[servers.web]` was no
//! server at all, `trusted_proxy` under `[basic]` no trusted proxy, and
//! `client_max_body_sizes` on a location no limit - each of them a config
//! that passed `--test` and did less than it says.

use crate::common::expand_includes;
use crate::{
    BasicConf, CertificateConf, LocationConf, PingapTomlConfig, ServerConf,
    StorageConf, StreamConf, UpstreamConf,
};
use serde::Serialize;
use std::collections::HashMap;
use toml::{Value, map::Map};

/// The sections of a document, with the name each has in HCL and KDL -
/// which is the name it is most often given in TOML by mistake.
const SECTIONS: [(&str, &str); 8] = [
    ("basic", "basic"),
    ("servers", "server"),
    ("streams", "stream"),
    ("locations", "location"),
    ("upstreams", "upstream"),
    ("plugins", "plugin"),
    ("certificates", "certificate"),
    ("storages", "storage"),
];

trait KnownKeys: Serialize {
    fn sample_for_known_keys() -> Self;
}

impl KnownKeys for BasicConf {
    fn sample_for_known_keys() -> Self {
        Self::default()
    }
}

impl KnownKeys for ServerConf {
    fn sample_for_known_keys() -> Self {
        Self {
            addr: "0".to_string(),
            ..Default::default()
        }
    }
}

impl KnownKeys for StreamConf {
    fn sample_for_known_keys() -> Self {
        Self {
            addr: "0".to_string(),
            ..Default::default()
        }
    }
}

impl KnownKeys for LocationConf {
    fn sample_for_known_keys() -> Self {
        Self::default()
    }
}

impl KnownKeys for UpstreamConf {
    fn sample_for_known_keys() -> Self {
        Self {
            addrs: vec!["0".to_string()],
            ..Default::default()
        }
    }
}

impl KnownKeys for CertificateConf {
    fn sample_for_known_keys() -> Self {
        Self::default()
    }
}

impl KnownKeys for StorageConf {
    fn sample_for_known_keys() -> Self {
        Self::default()
    }
}

/// The keys an entry of type `T` has: those of a sample instance with
/// non-empty default-skipped fields populated so every field serializes.
fn known_keys<T: KnownKeys>() -> Vec<String> {
    match serde_json::to_value(T::sample_for_known_keys()) {
        Ok(serde_json::Value::Object(fields)) => {
            fields.keys().cloned().collect()
        },
        _ => vec![],
    }
}

/// Returns the sorted configuration field names for a known config category,
/// or `None` for `plugin` (whose fields vary by plugin category) and unknown
/// categories.
pub fn known_keys_for_category(category: &str) -> Option<Vec<String>> {
    let mut keys = match category.trim().to_ascii_lowercase().as_str() {
        "basic" => known_keys::<BasicConf>(),
        "server" => known_keys::<ServerConf>(),
        "stream" => known_keys::<StreamConf>(),
        "location" => known_keys::<LocationConf>(),
        "upstream" => known_keys::<UpstreamConf>(),
        "certificate" => known_keys::<CertificateConf>(),
        "storage" => known_keys::<StorageConf>(),
        _ => return None,
    };
    keys.sort();
    Some(keys)
}

/// The number of single character edits between two keys, as far as it is
/// below `limit`.
fn edit_distance(a: &str, b: &str, limit: usize) -> Option<usize> {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let cost = previous + usize::from(x != y);
            previous = row[j + 1];
            row[j + 1] = cost.min(previous + 1).min(row[j] + 1);
        }
    }
    Some(row[b.len()]).filter(|distance| *distance <= limit)
}

/// The known key `key` was most likely meant to be: the closest one
/// within two edits, or three for a long key (`trusted_proxy` is three
/// away from `trusted_proxies`).
fn closest<'a>(key: &str, known: &'a [String]) -> Option<&'a str> {
    let limit = if key.len() >= 10 { 3 } else { 2 };
    known
        .iter()
        .filter_map(|item| {
            Some((edit_distance(key, item, limit)?, item.as_str()))
        })
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, item)| item)
}

fn hint(suggestion: Option<&str>) -> String {
    suggestion
        .map_or_else(String::new, |name| format!(", did you mean \"{name}\"?"))
}

fn unknown_table_keys(
    owner: &str,
    table: &Map<String, Value>,
    known: &[String],
    found: &mut Vec<String>,
) {
    if known.is_empty() {
        return;
    }
    for key in table.keys() {
        if known.iter().any(|item| item == key) {
            continue;
        }
        found.push(format!(
            "{owner}: unknown key \"{key}\"{}",
            hint(closest(key, known))
        ));
    }
}

/// The keys of `entry` that `T` does not have.
fn unknown_entry_keys<T: KnownKeys>(
    kind: &str,
    name: &str,
    entry: &Value,
    found: &mut Vec<String>,
) {
    let known = known_keys::<T>();
    let Some(table) = entry.as_table() else {
        return;
    };
    let owner = if name.is_empty() {
        kind.to_string()
    } else {
        format!("{kind}({name})")
    };
    unknown_table_keys(&owner, table, &known, found);
}

fn unknown_plugin_table_list_keys(
    plugin_name: &str,
    field_name: &str,
    value: &Value,
    subfields: &[crate::PluginFieldSpec],
    found: &mut Vec<String>,
) {
    let Some(items) = value.as_array() else {
        return;
    };
    let sub_known: Vec<String> =
        subfields.iter().map(|spec| spec.name.to_string()).collect();
    for (idx, item) in items.iter().enumerate() {
        let Some(sub_table) = item.as_table() else {
            continue;
        };
        let sub_owner = format!("plugin({plugin_name}).{field_name}[{idx}]");
        unknown_table_keys(&sub_owner, sub_table, &sub_known, found);
    }
}

fn unknown_plugin_keys(name: &str, entry: &Value, found: &mut Vec<String>) {
    let Some(table) = entry.as_table() else {
        return;
    };
    let Some(category) = table.get("category").and_then(Value::as_str) else {
        return;
    };
    let Some(schema) = crate::plugin_schema(category) else {
        return;
    };
    let known = schema.known_keys();
    let owner = format!("plugin({name})");
    unknown_table_keys(&owner, table, &known, found);

    for field in schema.fields {
        let Some(subfields) = field.field_type.table_fields() else {
            continue;
        };
        if let Some(val) = table.get(field.name) {
            unknown_plugin_table_list_keys(
                name, field.name, val, subfields, found,
            );
        }
    }
}

impl PingapTomlConfig {
    /// What the document has that pingap does not read: sections under a
    /// name it does not know, and keys an entry of its kind does not have.
    /// Each is a line for the operator, with the name it was probably
    /// meant to be where there is an obvious one.
    ///
    /// The includes of an entry are put in first, so a key that comes
    /// from a storage is checked as part of the entry it ends up in.
    /// Built-in and registered custom plugins are validated against
    /// [`crate::plugin_schema`].
    pub fn unknown_keys(&self) -> Vec<String> {
        let mut found = vec![];
        for key in self.unknown.keys() {
            let section = SECTIONS
                .iter()
                .find(|(_, single)| key == single)
                .map(|(section, _)| *section);
            found.push(format!(
                "unknown section [{key}]{}",
                section.map_or_else(String::new, |name| {
                    format!(", did you mean [{name}]?")
                })
            ));
        }
        if let Some(basic) = &self.basic {
            unknown_entry_keys::<BasicConf>("basic", "", basic, &mut found);
        }
        // A storage that does not read is reported when the config is
        // loaded; here it only means its includes cannot be put in.
        let storages: HashMap<String, StorageConf> = self
            .storages
            .iter()
            .flatten()
            .filter_map(|(name, value)| {
                Some((name.clone(), value.clone().try_into().ok()?))
            })
            .collect();
        fn entries<T: KnownKeys>(
            kind: &str,
            section: Option<&Map<String, Value>>,
            storages: Option<&HashMap<String, StorageConf>>,
            found: &mut Vec<String>,
        ) {
            for (name, value) in section.into_iter().flatten() {
                let mut value = value.clone();
                if let Some(storages) = storages {
                    let _ = expand_includes(storages, kind, name, &mut value);
                }
                unknown_entry_keys::<T>(kind, name, &value, found);
            }
        }
        let with = Some(&storages);
        entries::<ServerConf>(
            "server",
            self.servers.as_ref(),
            with,
            &mut found,
        );
        entries::<StreamConf>(
            "stream",
            self.streams.as_ref(),
            with,
            &mut found,
        );
        entries::<LocationConf>(
            "location",
            self.locations.as_ref(),
            with,
            &mut found,
        );
        entries::<UpstreamConf>(
            "upstream",
            self.upstreams.as_ref(),
            with,
            &mut found,
        );
        entries::<CertificateConf>(
            "certificate",
            self.certificates.as_ref(),
            None,
            &mut found,
        );
        entries::<StorageConf>(
            "storage",
            self.storages.as_ref(),
            None,
            &mut found,
        );
        for (name, value) in self.plugins.iter().flatten() {
            unknown_plugin_keys(name, value, &mut found);
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    /// Regression: all of these loaded without a word.
    #[test]
    fn test_unknown_keys() {
        // The misspellings are the point of this test.
        // spellchecker:off
        let config = PingapTomlConfig::from_toml(
            r#"
[basic]
name = "pingap"
trusted_proxy = ["10.0.0.1"]

[server.web]
addr = "127.0.0.1:80"

[servers.api]
addr = "127.0.0.1:81"
thread = 2

[upstreams.u1]
addrs = ["127.0.0.1:9000"]
includes = ["shared"]

[locations.l1]
upstream = "u1"
client_max_body_sizes = "1kb"

[plugins.any]
category = "mock"
whatever = 1

[plugins.quota]
category = "token_quota"
max = 100
promt_weight = 2.0

[plugins.custom]
category = "third_party_custom_plugin"
custom_setting = true

[certificates.c1]
domain = "a.test"

[storages.shared]
category = "config"
value = 'read_timout = "7s"'

[something]
else = 1
"#,
        )
        .unwrap();
        let mut found = config.unknown_keys();
        found.sort();
        assert_eq!(
            vec![
                r#"basic: unknown key "trusted_proxy", did you mean "trusted_proxies"?"#,
                r#"certificate(c1): unknown key "domain", did you mean "domains"?"#,
                r#"location(l1): unknown key "client_max_body_sizes", did you mean "client_max_body_size"?"#,
                r#"plugin(any): unknown key "whatever""#,
                r#"plugin(quota): unknown key "promt_weight", did you mean "prompt_weight"?"#,
                r#"server(api): unknown key "thread", did you mean "threads"?"#,
                "unknown section [server], did you mean [servers]?",
                "unknown section [something]",
                // from the storage it includes
                r#"upstream(u1): unknown key "read_timout", did you mean "read_timeout"?"#,
            ],
            found
        );
        // spellchecker:on
    }

    /// Every key pingap reads is in the sample of its section, as a
    /// setting or as a comment: a field that is added without its line
    /// there fails here. The samples are where people look for what can be
    /// set, and thirty-odd keys were not in them.
    #[test]
    fn test_sample_configs_document_every_key() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conf");
        let documented = |name: &str| -> std::collections::HashSet<String> {
            std::fs::read_to_string(dir.join(name))
                .unwrap_or_default()
                .lines()
                .filter_map(|line| {
                    let rest = line.strip_prefix("# ").unwrap_or(line);
                    let (key, _) = rest.split_once(" = ")?;
                    Some(key.trim().to_string())
                })
                .collect()
        };
        let mut missing = vec![];
        let mut check = |name: &str, known: Vec<String>| {
            let documented = documented(name);
            // No sample at hand (a packaged crate): nothing to hold it to.
            if documented.is_empty() {
                return;
            }
            for key in known {
                if !documented.contains(&key) {
                    missing.push(format!("{name}: {key}"));
                }
            }
        };
        check("basic.toml", known_keys::<BasicConf>());
        check("servers.toml", known_keys::<ServerConf>());
        check("streams.toml", known_keys::<StreamConf>());
        check("locations.toml", known_keys::<LocationConf>());
        check("upstreams.toml", known_keys::<UpstreamConf>());
        check("certificates.toml", known_keys::<CertificateConf>());
        missing.sort();
        assert_eq!(true, missing.is_empty(), "{missing:#?}");
    }

    /// Every key pingap reads has an item in the form of its page in the
    /// admin, and a field in what the page reads the configuration into:
    /// a field that is added without them fails here. The admin replaces
    /// a whole entry with what its form holds, and what cannot be set
    /// there cannot be seen there either.
    #[test]
    fn test_admin_forms_have_an_item_for_every_key() {
        let web =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/src");
        let read = |name: &str| {
            std::fs::read_to_string(web.join(name)).unwrap_or_default()
        };
        let state = read("states/config.ts");
        // `key:` or `key?:` at the start of a line of an interface
        let in_state = |key: &str| {
            state.lines().any(|line| {
                line.trim_start().strip_prefix(key).is_some_and(|rest| {
                    rest.starts_with(':') || rest.starts_with("?:")
                })
            })
        };
        let mut missing = vec![];
        let mut check = |page: &str, known: Vec<String>| {
            // No admin at hand (a packaged crate): nothing to hold it to.
            if state.is_empty() {
                return;
            }
            let form = read(&format!("pages/{page}.tsx"));
            // The admin is there and the page is not: moved or renamed,
            // and this would hold nothing to anything from then on.
            if form.is_empty() {
                missing.push(format!("{page}.tsx: no such page"));
                return;
            }
            for key in known {
                if !form.contains(&format!("name: \"{key}\"")) {
                    missing.push(format!("{page}.tsx: no item for {key}"));
                }
                if !in_state(&key) {
                    missing.push(format!("states/config.ts: no field {key}"));
                }
            }
        };
        check("Basic", known_keys::<BasicConf>());
        check("Servers", known_keys::<ServerConf>());
        check("Streams", known_keys::<StreamConf>());
        check("Locations", known_keys::<LocationConf>());
        check("Upstreams", known_keys::<UpstreamConf>());
        check("Certificates", known_keys::<CertificateConf>());
        check("Storages", known_keys::<StorageConf>());
        missing.sort();
        missing.dedup();
        assert_eq!(true, missing.is_empty(), "{missing:#?}");
    }

    /// Guardrails for `web/` codified in `DESIGN.md`: pinch-zoom stays open,
    /// no `transition-all`, no unencoded `?name=${...}` / `&name=${...}` /
    /// `server` / `plugin` / `host` / `path` query interpolations, no
    /// `<AlertDialog` or `<Dialog` nested inside `<DropdownMenu`, non-zero
    /// vertical padding on `CardHeader`/`CardContent`, floating overlays use
    /// `bg-card` rather than `bg-background`, and dev stress fixtures never
    /// leak outside `import.meta.env.DEV` in `Root.tsx`.
    #[test]
    fn test_web_admin_design_guardrails() {
        /// Flags `<AlertDialog` or `<Dialog` rendered while inside an open
        /// `<DropdownMenu` root block so Radix menu popups cannot stay mounted
        /// above modals.
        fn check_dropdown_alert_nesting(
            rel: &str,
            content: &str,
            violations: &mut Vec<String>,
        ) {
            if !rel.ends_with(".tsx") {
                return;
            }
            let is_tag_root = |after: &str| {
                after.is_empty()
                    || after
                        .chars()
                        .next()
                        .is_some_and(|ch| ch == '>' || ch.is_ascii_whitespace())
            };
            let mut dropdown_depth = 0usize;
            for (idx, line) in content.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let line_no = idx + 1;
                let mut cursor = line;
                while let Some(pos) = cursor.find('<') {
                    cursor = &cursor[pos + 1..];
                    if let Some(after) = cursor.strip_prefix("DropdownMenu") {
                        if is_tag_root(after) {
                            dropdown_depth += 1;
                        }
                    } else if cursor.starts_with("/DropdownMenu>") {
                        dropdown_depth = dropdown_depth.saturating_sub(1);
                    } else if dropdown_depth > 0 {
                        if cursor.starts_with("AlertDialog") {
                            violations.push(format!(
                                "web/src/{rel}:{line_no}: `<AlertDialog` must not be nested inside `<DropdownMenu>`"
                            ));
                        } else if let Some(after) =
                            cursor.strip_prefix("Dialog")
                            && is_tag_root(after)
                        {
                            violations.push(format!(
                                "web/src/{rel}:{line_no}: `<Dialog` must not be nested inside `<DropdownMenu>`"
                            ));
                        }
                    }
                }
            }
        }

        fn check_unencoded_query_interpolations(
            rel: &str,
            line_no: usize,
            line: &str,
            violations: &mut Vec<String>,
        ) {
            for pattern in [
                "?name=${",
                "&name=${",
                "?server=${",
                "&server=${",
                "?plugin=${",
                "&plugin=${",
                "?host=${",
                "&host=${",
                "?path=${",
                "&path=${",
            ] {
                let mut rest = line;
                while let Some(pos) = rest.find(pattern) {
                    let after = &rest[pos + pattern.len()..];
                    if !after.starts_with("encodeURIComponent(") {
                        violations.push(format!(
                            "web/src/{rel}:{line_no}: unencoded `{pattern}...}}`"
                        ));
                    }
                    rest = after;
                }
            }
        }

        let mut helper_violations = vec![];
        check_dropdown_alert_nesting(
            "Sample.tsx",
            "<DropdownMenu>\n<Dialog open={x}>\n<DialogTitle>t</DialogTitle>\n</Dialog>\n</DropdownMenu>\n<DropdownMenu>\n<DialogTitle>ok</DialogTitle>\n</DropdownMenu>",
            &mut helper_violations,
        );
        assert_eq!(1, helper_violations.len(), "{helper_violations:?}");
        assert_eq!(
            true,
            helper_violations[0].contains("`<Dialog`"),
            "{helper_violations:?}"
        );
        let mut query_violations = vec![];
        check_unencoded_query_interpolations(
            "Sample.tsx",
            1,
            "fetch(`/api?server=${id}&host=${encodeURIComponent(h)}&path=${p}`)",
            &mut query_violations,
        );
        assert_eq!(2, query_violations.len(), "{query_violations:?}");

        let web_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../web");
        let Ok(index_html) =
            std::fs::read_to_string(web_dir.join("index.html"))
        else {
            // Packaged crate without the web workspace: nothing to check.
            return;
        };

        let mut violations = vec![];
        for banned in ["user-scalable=no", "maximum-scale=1"] {
            if index_html.contains(banned) {
                violations.push(format!("web/index.html: banned `{banned}`"));
            }
        }

        fn collect_source_files(
            dir: &std::path::Path,
            out: &mut Vec<std::path::PathBuf>,
        ) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_source_files(&path, out);
                    continue;
                }
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if matches!(ext, "ts" | "tsx" | "css") {
                    out.push(path);
                }
            }
        }

        let src_dir = web_dir.join("src");
        let mut files = vec![];
        collect_source_files(&src_dir, &mut files);
        files.sort();

        for path in files {
            let rel = path
                .strip_prefix(&src_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            check_dropdown_alert_nesting(&rel, &content, &mut violations);

            for (idx, line) in content.lines().enumerate() {
                let line_no = idx + 1;
                if line.contains("transition-all")
                    || line.contains("transition: all")
                {
                    violations.push(format!(
                        "web/src/{rel}:{line_no}: `transition-all` banned by DESIGN.md"
                    ));
                }
                check_unencoded_query_interpolations(
                    &rel,
                    line_no,
                    line,
                    &mut violations,
                );
                if (line.contains("@/dev/") || line.contains("../dev/"))
                    && !rel.starts_with("dev/")
                    && rel != "pages/Root.tsx"
                {
                    violations.push(format!(
                        "web/src/{rel}:{line_no}: dev fixture import outside Root.tsx"
                    ));
                }
            }

            if rel == "components/ui/card.tsx" {
                let header_block = content
                    .split("function CardHeader")
                    .nth(1)
                    .and_then(|s| s.split("function CardTitle").next())
                    .unwrap_or_default();
                if !header_block.contains("pt-") {
                    violations.push(
                        "web/src/components/ui/card.tsx: `CardHeader` must define vertical top padding (`pt-`)"
                            .to_string(),
                    );
                }
                let content_block = content
                    .split("function CardContent")
                    .nth(1)
                    .and_then(|s| s.split("function CardFooter").next())
                    .unwrap_or_default();
                if !content_block.contains("pb-") {
                    violations.push(
                        "web/src/components/ui/card.tsx: `CardContent` must define vertical bottom padding (`pb-`)"
                            .to_string(),
                    );
                }
            }

            if matches!(
                rel.as_str(),
                "components/ui/dialog.tsx"
                    | "components/ui/alert-dialog.tsx"
                    | "components/ui/sheet.tsx"
            ) {
                for (idx, line) in content.lines().enumerate() {
                    if line.contains("bg-background") {
                        violations.push(format!(
                            "web/src/{rel}:{}: floating overlay must use `bg-card`, not `bg-background`",
                            idx + 1
                        ));
                    }
                }
            }

            if rel == "index.css"
                && (!content.contains("button:not(:disabled)")
                    || !content.contains("cursor: pointer;"))
            {
                violations.push(
                    "web/src/index.css: base layer must set `cursor: pointer;` for enabled buttons"
                        .to_string(),
                );
            }

            if matches!(
                rel.as_str(),
                "components/ui/button.tsx"
                    | "components/ui/tabs.tsx"
                    | "components/ui/select.tsx"
                    | "components/ui/switch.tsx"
                    | "components/ui/checkbox.tsx"
                    | "components/ui/radio-group.tsx"
                    | "components/ui/sidebar.tsx"
            ) && !content.contains("cursor-pointer")
            {
                violations.push(format!(
                    "web/src/{rel}: interactive UI primitive must set `cursor-pointer`"
                ));
            }

            if matches!(
                rel.as_str(),
                "components/ui/dropdown-menu.tsx" | "components/ui/command.tsx"
            ) && (!content.contains("cursor-pointer")
                || content.contains("cursor-default"))
            {
                violations.push(format!(
                    "web/src/{rel}: menu/command items must use `cursor-pointer`, not `cursor-default`"
                ));
            }

            if rel == "pages/Root.tsx"
                && content.contains("@/dev/")
                && !content.contains("import.meta.env.DEV")
            {
                violations.push(
                    "web/src/pages/Root.tsx: `@/dev/` must be gated behind `import.meta.env.DEV`"
                        .to_string(),
                );
            }
        }

        assert_eq!(true, violations.is_empty(), "{violations:#?}");
    }

    /// Every key the samples document is one pingap knows: a field that
    /// stops being listed (it is skipped when it serializes, say) would
    /// show here as unknown.
    #[test]
    fn test_sample_configs_have_no_unknown_keys() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conf");
        let mut checked = 0;
        for name in [
            "basic.toml",
            "servers.toml",
            "streams.toml",
            "locations.toml",
            "upstreams.toml",
            "certificates.toml",
            "plugins.toml",
        ] {
            let Ok(text) = std::fs::read_to_string(dir.join(name)) else {
                continue;
            };
            // The samples document their keys as comments: `# key = value`,
            // and now and then the header of an entry too.
            let is_key = |key: &str| {
                !key.is_empty()
                    && key.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'
                    })
            };
            // A key documented twice (two ways to write it) is taken once.
            let mut seen = std::collections::HashSet::new();
            let uncommented: String = text
                .lines()
                .map(|line| {
                    let rest = line.strip_prefix("# ").unwrap_or(line);
                    let is_header = rest.starts_with('[')
                        && rest.ends_with(']')
                        && !rest.contains(' ');
                    if is_header {
                        seen.clear();
                        return format!("{rest}\n");
                    }
                    let key = rest
                        .split_once(" = ")
                        .map(|(key, _)| key)
                        .filter(|key| is_key(key));
                    match key {
                        Some(key) if seen.insert(key.to_string()) => {
                            format!("{rest}\n")
                        },
                        // a second mention of a key, or its value going on
                        _ if line.starts_with('#') => "\n".to_string(),
                        _ => format!("{line}\n"),
                    }
                })
                .collect();
            let config = PingapTomlConfig::from_toml(&uncommented)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(Vec::<String>::new(), config.unknown_keys(), "{name}");
            checked += 1;
        }
        assert_eq!(7, checked, "a sample config is missing");
    }

    #[test]
    fn test_plugin_schemas_cover_admin_ui_fields() {
        let web =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/src");
        let Ok(fields_ts) =
            std::fs::read_to_string(web.join("plugin-fields.ts"))
        else {
            return;
        };
        let Ok(constants_ts) =
            std::fs::read_to_string(web.join("constants.ts"))
        else {
            return;
        };
        let mut enum_to_category = HashMap::new();
        for line in constants_ts.lines() {
            let trimmed = line.trim();
            if let Some((k, rest)) = trimmed.split_once(" = \"")
                && let Some((cat, _)) = rest.split_once('"')
                && k.chars().all(|c| {
                    c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
                })
            {
                enum_to_category.insert(k.to_string(), cat.to_string());
            }
        }
        let mut checked = 0usize;
        let parts: Vec<&str> =
            fields_ts.split("[PluginCategory.").skip(1).collect();
        for part in parts {
            let Some((enum_name, body)) = part.split_once(']') else {
                continue;
            };
            let Some(category) = enum_to_category.get(enum_name) else {
                continue;
            };
            let schema =
                crate::builtin_plugin_schema(category).unwrap_or_else(|| {
                    panic!("missing builtin schema for {category}")
                });
            let known = schema.known_keys();
            let block = body.split("\n  [").next().unwrap_or(body);
            for line in block.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("name: \"")
                    && let Some((field_name, _)) = rest.split_once('"')
                {
                    assert_eq!(
                        true,
                        known.iter().any(|k| k == field_name),
                        "UI field {category}.{field_name} missing from builtin_plugin_schema"
                    );
                }
            }
            if block.contains("dryRunField(") {
                assert_eq!(
                    true,
                    known.iter().any(|k| k == "dry_run"),
                    "UI dryRunField for {category} missing dry_run in schema"
                );
            }
            checked += 1;
        }
        assert_eq!(41, checked, "expected 41 categories in plugin-fields.ts");
    }

    /// The check goes by the fields each kind of entry has. With none to
    /// go by it says nothing, so that a kind that stops listing its fields
    /// would pass every other test here without checking anything.
    #[test]
    fn test_known_keys_are_listed() {
        for (kind, keys, expected) in [
            ("basic", known_keys::<BasicConf>(), "trusted_proxies"),
            ("server", known_keys::<ServerConf>(), "addr"),
            ("stream", known_keys::<StreamConf>(), "addr"),
            ("location", known_keys::<LocationConf>(), "upstream"),
            ("upstream", known_keys::<UpstreamConf>(), "addrs"),
            ("certificate", known_keys::<CertificateConf>(), "tls_key"),
            ("storage", known_keys::<StorageConf>(), "value"),
        ] {
            assert_eq!(
                true,
                keys.iter().any(|key| key == expected),
                "{kind}: {keys:?}"
            );
        }
    }

    #[test]
    fn test_known_keys_for_category() {
        for (kind, expected) in [
            ("basic", "trusted_proxies"),
            ("Server", "addr"),
            ("stream", "sni_routes"),
            ("location", "upstream"),
            ("upstream", "addrs"),
            ("certificate", "tls_key"),
            ("storage", "value"),
        ] {
            let keys = known_keys_for_category(kind)
                .unwrap_or_else(|| panic!("expected keys for {kind}"));
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(sorted, keys, "{kind} keys should be sorted");
            assert_eq!(
                true,
                keys.iter().any(|key| key == expected),
                "{kind}: {keys:?}"
            );
        }
        assert_eq!(None, known_keys_for_category("plugin"));
        assert_eq!(None, known_keys_for_category("unknown"));
    }

    #[test]
    fn test_edit_distance() {
        assert_eq!(Some(0), edit_distance("addrs", "addrs", 2));
        assert_eq!(Some(1), edit_distance("addr", "addrs", 2));
        assert_eq!(
            Some(2),
            edit_distance("trusted_proxy", "trusted_proxie", 2)
        );
        assert_eq!(None, edit_distance("name", "threads", 2));
    }

    #[test]
    fn test_stream_unknown_keys() {
        let config = PingapTomlConfig::from_toml(
            r#"
[stream.bad]
addr = "127.0.0.1:5432"

[streams.good]
addr = "127.0.0.1:5433"
upstream = "u1"
sni_read_timeout = "5s"
idle_time_out = "1m"
"#,
        )
        .unwrap();
        let mut found = config.unknown_keys();
        found.sort();
        assert_eq!(
            vec![
                r#"stream(good): unknown key "idle_time_out", did you mean "idle_timeout"?"#,
                "unknown section [stream], did you mean [streams]?",
            ],
            found
        );
        let keys = known_keys::<StreamConf>();
        for expected in ["addr", "upstream", "sni_routes", "idle_timeout"] {
            assert_eq!(true, keys.iter().any(|k| k == expected));
        }
    }

    #[test]
    fn test_unknown_keys_across_all_categories() {
        // spellchecker:off
        let config = PingapTomlConfig::from_toml(
            r#"
[basic]
nam = "typo"

[servers.s1]
adrs = "0.0.0.0:80"

[locations.l1]
upstrem = "u1"

[upstreams.u1]
addr = ["127.0.0.1:80"]

[certificates.c1]
domians = "a.com"

[storages.st1]
val = "x"
"#,
        )
        .unwrap();
        // spellchecker:on
        let warnings = config.unknown_keys();
        assert_eq!(6, warnings.len(), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("basic:")));
        assert!(warnings.iter().any(|w| w.contains("server(s1):")));
        assert!(warnings.iter().any(|w| w.contains("location(l1):")));
        assert!(warnings.iter().any(|w| w.contains("upstream(u1):")));
        assert!(warnings.iter().any(|w| w.contains("certificate(c1):")));
        assert!(warnings.iter().any(|w| w.contains("storage(st1):")));
    }
}
