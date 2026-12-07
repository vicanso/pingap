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

use pingap::run_with_args;
use pretty_assertions::assert_eq;

#[test]
fn test_run_with_args_with_preinstalled_subscriber() {
    tracing::subscriber::set_global_default(
        tracing::subscriber::NoSubscriber::default(),
    )
    .expect("install pre-existing global subscriber");

    let temp = tempfile::NamedTempFile::with_suffix(".toml")
        .expect("create temp config");
    std::fs::write(
        temp.path(),
        r#"
[upstreams.backend]
addrs = ["127.0.0.1:9999"]

[locations.root]
path = "/"
upstream = "backend"

[servers.web]
addr = "127.0.0.1:0"
locations = ["root"]
"#,
    )
    .expect("write temp config");

    let path = temp.path().to_string_lossy().into_owned();
    let res = run_with_args(["pingap", "-t", "-c", &path]);
    assert_eq!(true, res.is_ok(), "run_with_args failed: {res:?}");
}
