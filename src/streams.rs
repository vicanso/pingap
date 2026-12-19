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

use ahash::AHashMap;
use arc_swap::ArcSwap;
use pingap_config::StreamConf;
use pingap_proxy::{Error, StreamProvider, StreamRuntime};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

type StreamRuntimes = AHashMap<String, Arc<StreamRuntime>>;

struct Provider {
    streams: ArcSwap<StreamRuntimes>,
    configs: ArcSwap<HashMap<String, StreamConf>>,
}

impl Provider {
    fn store(
        &self,
        data: StreamRuntimes,
        configs: HashMap<String, StreamConf>,
    ) {
        self.streams.store(Arc::new(data));
        self.configs.store(Arc::new(configs));
    }
}

impl StreamProvider for Provider {
    fn get(&self, name: &str) -> Option<Arc<StreamRuntime>> {
        self.streams.load().get(name).cloned()
    }
}

static STREAM_PROVIDER: LazyLock<Arc<Provider>> = LazyLock::new(|| {
    Arc::new(Provider {
        streams: ArcSwap::from_pointee(AHashMap::new()),
        configs: ArcSwap::from_pointee(HashMap::new()),
    })
});

pub fn new_stream_provider() -> Arc<dyn StreamProvider> {
    STREAM_PROVIDER.clone()
}

/// Returns whether changing `old_access_log` to `new_access_log` on stream
/// `name` can be hot-reloaded in place without restarting the process.
pub fn can_hot_reload_stream_access_log(
    _name: &str,
    _old_access_log: Option<&String>,
    _new_access_log: Option<&String>,
) -> bool {
    true
}

pub fn try_init_streams(
    configs: &HashMap<String, StreamConf>,
) -> Result<Vec<String>, Error> {
    let current = STREAM_PROVIDER.streams.load();
    let prev_configs = STREAM_PROVIDER.configs.load();
    let mut new_streams = AHashMap::new();
    let mut updated = Vec::new();
    let mut pending_tls = Vec::new();
    let mut pending_loggers = Vec::new();
    for (name, conf) in configs.iter() {
        if prev_configs.get(name) == Some(conf)
            && let Some(existing) = current.get(name.as_str())
        {
            new_streams.insert(name.to_string(), existing.clone());
            continue;
        }
        let runtime = StreamRuntime::try_from_conf(name, conf)?;
        if let Some(prepared) =
            pingap_proxy::prepare_stream_tls_reload(name, conf)?
        {
            pending_tls.push(prepared);
        }
        if let Some(prepared_logger) =
            pingap_proxy::prepare_stream_access_logger_reload(
                name,
                conf.access_log.as_ref(),
            )?
        {
            pending_loggers.push(prepared_logger);
        }
        updated.push(name.clone());
        new_streams.insert(name.to_string(), Arc::new(runtime));
    }
    for tls_update in pending_tls {
        let _ = tls_update.apply();
    }
    for logger_update in pending_loggers {
        logger_update.apply();
    }
    STREAM_PROVIDER.store(new_streams, configs.clone());
    Ok(updated)
}

#[cfg(test)]
pub(crate) static STREAM_PROVIDER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_stream_access_log_sink_reload_gate() {
        let _stream_lock = STREAM_PROVIDER_TEST_LOCK.blocking_lock();

        let stream_name = format!("stream-sink-gate-{}", std::process::id());
        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("a.log");
        let file_b = dir.path().join("b.log");
        let access_a =
            format!("{}?rolling=hourly&skip=^health$ tiny", file_a.display());
        let access_a_new = format!(
            "{}?rolling=hourly&min_latency=10ms json",
            file_a.display()
        );
        let access_b = format!("{}?rolling=hourly tiny", file_b.display());

        assert_eq!(
            true,
            can_hot_reload_stream_access_log(
                &stream_name,
                Some(&access_a),
                Some(&access_a_new),
            )
        );
        assert_eq!(
            true,
            can_hot_reload_stream_access_log(
                &stream_name,
                Some(&access_a_new),
                Some(&"json".to_string()),
            )
        );
        assert_eq!(
            true,
            can_hot_reload_stream_access_log(
                &stream_name,
                Some(&"json".to_string()),
                Some(&access_a_new),
            )
        );
        assert_eq!(
            true,
            can_hot_reload_stream_access_log(
                &stream_name,
                Some(&access_a),
                Some(&access_b),
            )
        );

        let mut sink_configs = HashMap::new();
        sink_configs.insert(
            stream_name.clone(),
            StreamConf {
                addr: "127.0.0.1:0".to_string(),
                upstream: Some("u".to_string()),
                access_log: Some(access_b),
                ..Default::default()
            },
        );
        assert_eq!(true, try_init_streams(&sink_configs).is_ok());

        let mut bad_configs = HashMap::new();
        bad_configs.insert(
            stream_name.clone(),
            StreamConf {
                addr: "127.0.0.1:0".to_string(),
                upstream: Some("u".to_string()),
                access_log: Some(format!(
                    "{}?rolling=hourly&skip=( tiny",
                    file_b.display()
                )),
                ..Default::default()
            },
        );
        assert_eq!(true, try_init_streams(&bad_configs).is_err());

        let _ = try_init_streams(&HashMap::new());
    }
}
