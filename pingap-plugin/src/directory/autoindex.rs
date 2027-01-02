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

use bytesize::ByteSize;
use std::fmt::Write as _;
use std::path::Path;
use std::time::UNIX_EPOCH;
use tokio::fs;

// Static HTML template for directory listing view
// Includes basic styling and JavaScript for date formatting
static WEB_HTML: &str = r###"<!doctype html>
<html lang="en">
    <head>
        <meta charset="utf-8" />
        <style>
            * {
                margin: 0;
                padding: 0;
            }
            table {
                width: 100%;
            }
            a {
                color: #333;
            }
            .size {
                width: 180px;
                text-align: left;
            }
            .lastModified {
                width: 280px;
                text-align: right;
            }
            th, td {
                padding: 10px;
            }
            thead {
                background-color: #f0f0f0;
            }
            tr:nth-child(even) {
                background-color: #f0f0f0;
            }
        </style>
        <script type="text/javascript">
        function updateAllLastModified() {
            Array.from(document.getElementsByClassName("lastModified")).forEach((item) => {
                const date = new Date(item.innerHTML);
                if (isFinite(date)) {
                    item.innerHTML = date.toLocaleString();
                }
            });
        }
        document.addEventListener("DOMContentLoaded", (event) => {
          updateAllLastModified();
        });
        </script>
    </head>
    <body>
        <table border="0" cellpadding="0" cellspacing="0">
            <thead>
                <th class="name">File Name</th>
                <th class="size">Size</th>
                <th class="lastModified">Last Modified</th>
            </thead>
            <tbody>
                {{CONTENT}}
            </tbody>
        </table>
    </body>
</html>
"###;

/// Escapes the characters HTML gives meaning to, so a file name cannot
/// put markup into the listing.
pub(super) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Generates the HTML directory listing page for `path`.
///
/// Entries are read asynchronously and sorted by name (a glob used to do
/// this, synchronously, and broke on a directory whose name held a glob
/// character). Dotfiles are skipped unless `hidden`, names are escaped and hrefs
/// percent-encoded, so a file called `<script>` or `a b#c` is listed as
/// text and linked correctly.
pub(super) async fn get_autoindex_html(
    path: &Path,
    hidden: bool,
) -> std::io::Result<String> {
    let mut entries = Vec::new();
    let mut dir = fs::read_dir(path).await?;
    while let Some(entry) = dir.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        // What is not served is not listed.
        if name.is_empty() || (!hidden && name.starts_with('.')) {
            continue;
        }
        // An entry that vanished between the listing and the stat is
        // simply left out.
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        entries.push((name, meta));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut rows = String::with_capacity(entries.len() * 200);
    for (name, meta) in entries {
        let is_file = meta.is_file();
        let (size, last_modified) = if is_file {
            let modified = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or_default();
            let dt = time::OffsetDateTime::from_unix_timestamp(modified)
                .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
            (
                ByteSize(meta.len()).to_string(),
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second()
                ),
            )
        } else {
            (String::new(), String::new())
        };
        let href = format!(
            "./{}{}",
            urlencoding::encode(&name),
            if is_file { "" } else { "/" }
        );
        let _ = write!(
            rows,
            r###"<tr>
                <td class="name"><a href="{href}">{}</a></td>
                <td class="size">{size}</td>
                <td class="lastModified">{last_modified}</td>
            </tr>
"###,
            escape_html(&name)
        );
    }

    Ok(WEB_HTML.replace("{{CONTENT}}", &rows))
}

#[cfg(test)]
mod tests {
    use super::{escape_html, get_autoindex_html};
    use pretty_assertions::assert_eq;

    #[test]
    fn test_escape_html() {
        assert_eq!("a &amp; b", escape_html("a & b"));
        assert_eq!(
            "&lt;script&gt;&quot;x&quot;&#39;",
            escape_html("<script>\"x\"'")
        );
        assert_eq!("plain.txt", escape_html("plain.txt"));
    }

    #[tokio::test]
    async fn test_get_autoindex_html_listing_sorting_and_hidden() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("b c.txt"), "bb").unwrap();
        std::fs::write(root.path().join("<a>.txt"), "a").unwrap();
        std::fs::write(root.path().join(".secret"), "s").unwrap();

        let html_no_hidden =
            get_autoindex_html(root.path(), false).await.unwrap();
        let a_pos = html_no_hidden.find("&lt;a&gt;.txt").unwrap();
        let b_pos = html_no_hidden.find("b c.txt").unwrap();
        assert_eq!(true, a_pos < b_pos);
        assert_eq!(true, html_no_hidden.contains("href=\"./sub/\""));
        assert_eq!(true, html_no_hidden.contains("href=\"./b%20c.txt\""));
        assert_eq!(true, html_no_hidden.contains("href=\"./%3Ca%3E.txt\""));
        assert_eq!(false, html_no_hidden.contains(".secret"));

        let html_hidden = get_autoindex_html(root.path(), true).await.unwrap();
        assert_eq!(true, html_hidden.contains(".secret"));

        let err = get_autoindex_html(&root.path().join("missing"), false).await;
        assert_eq!(true, err.is_err());
    }
}
