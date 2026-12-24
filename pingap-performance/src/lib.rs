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

mod events;
mod metrics;
mod process;
mod stream_metrics;
mod top_n;
mod traffic;

pub use events::{ConfigReloads, config_reloads, record_config_reload};
pub use metrics::*;
pub use process::*;
#[cfg(feature = "tracing")]
use snafu::Snafu;
pub use stream_metrics::{
    StreamMetricsSnapshot, forget_removed_streams, stream_connection_close,
    stream_connection_open, stream_metrics_snapshot,
};
pub use top_n::{
    MAX_TOP_N_ITEMS, MAX_TOP_N_TRACKED, PersistedTopNBucket, TopTrafficItem,
    TrafficRequestMeta,
};
pub use traffic::{
    EntityTraffic, PersistedEntityBucket, PersistedEntityState,
    PersistedGlobalBucket, StreamTrafficSummary, TRAFFIC_INTERVAL,
    TrafficPersistedState, TrafficSnapshot, TrafficWindow, UpstreamTraffic,
    clear_traffic, export_traffic_persisted_state,
    import_traffic_persisted_state, is_traffic_enabled,
    is_traffic_persist_dirty, mark_traffic_persist_dirty, record_traffic,
    record_traffic_request, record_traffic_request_with_meta,
    set_traffic_enabled, take_traffic_persisted_state_if_dirty,
    traffic_memory_bytes, traffic_snapshot, traffic_snapshot_for,
};
#[cfg(feature = "tracing")]
#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("{source}"))]
    Url { source: url::ParseError },
    #[snafu(display("{message}"))]
    Prometheus { message: String },
}
#[cfg(feature = "tracing")]
pub type Result<T, E = Error> = std::result::Result<T, E>;

pub const LOG_TARGET: &str = "pingap::performance";

#[cfg(feature = "tracing")]
mod prom;
#[cfg(feature = "tracing")]
pub use prom::{
    Prometheus, PrometheusPushHandle, PrometheusPushService, PushMetricsTarget,
    new_prometheus, new_prometheus_push_service, parse_push_metrics_target,
    set_metrics_certificate_provider, set_metrics_location_provider,
    set_metrics_upstream_provider,
};
