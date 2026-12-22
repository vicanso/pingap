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

use crate::backend_stats::BackendStats;
use crate::upstream::{
    SlowStart, Upstream, UpstreamBuildOptions, build_discovery,
    new_circuit_breaker_states, parse_failure_status_codes,
};
use crate::{Error, LOG_TARGET, UpstreamProvider, Upstreams};
use ahash::AHashMap;
use async_trait::async_trait;
use pingap_config::{Hashable, UpstreamConf};
use pingap_core::{NotificationSender, ProxyProtocolVersion};
use pingap_discovery::{
    StaticDiscovery, backend_hash_key, is_static_discovery,
    resolve_static_backends,
};
use pingora::lb::health_check::HealthCheck;
use pingora::lb::selection::{Consistent, RoundRobin};
use pingora::lb::{Backend, LoadBalancer};
use pingora::protocols::l4::socket::SocketAddr as BackendAddr;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tracing::{debug, error};

type Result<T, E = Error> = std::result::Result<T, E>;

/// Subset of upstream configuration that governs whether active health probe
/// traffic or responses against surviving backends can change on rebuild.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HealthProbeSpec {
    health_check: String,
    send_proxy_protocol: Option<ProxyProtocolVersion>,
    client_cert: String,
    client_key: String,
    client_tls_files_hash: Option<u64>,
    tls: bool,
}

impl HealthProbeSpec {
    pub(crate) fn from_conf(conf: &UpstreamConf) -> Self {
        let trim_opt = |v: &Option<String>| {
            v.as_deref().map(str::trim).unwrap_or_default().to_string()
        };
        let tls = !trim_opt(&conf.sni).is_empty();
        Self {
            health_check: trim_opt(&conf.health_check),
            send_proxy_protocol: conf
                .send_proxy_protocol
                .as_deref()
                .and_then(ProxyProtocolVersion::parse),
            client_cert: trim_opt(&conf.client_cert),
            client_key: trim_opt(&conf.client_key),
            client_tls_files_hash: conf.client_tls_files_hash(),
            tls,
        }
    }
}

/// Thin wrapper so one `Arc<dyn HealthCheck>` can be both invoked directly for
/// targeted reload probes and wrapped inside Pingora's health-check stack.
pub(crate) struct SharedHealthCheck(
    pub(crate) Arc<dyn HealthCheck + Send + Sync>,
);

#[async_trait]
impl HealthCheck for SharedHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        self.0.check(target).await
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        self.0.health_status_change(target, healthy).await
    }

    fn backend_summary(&self, target: &Backend) -> String {
        self.0.backend_summary(target)
    }

    fn health_threshold(&self, success: bool) -> usize {
        self.0.health_threshold(success)
    }
}

#[derive(Clone, Debug)]
enum LbWeak {
    RoundRobin(Weak<LoadBalancer<RoundRobin>>),
    Consistent(Weak<LoadBalancer<Consistent>>),
}

/// Weak handle used by [`GatedHealthCheck`] to lift reload gating without
/// retaining a reference cycle with [`Upstream`].
#[derive(Debug)]
pub(crate) struct BackendEnabler {
    lb: OnceLock<LbWeak>,
    static_discovery: Option<StaticDiscovery>,
}

impl BackendEnabler {
    pub(crate) fn new(static_discovery: Option<StaticDiscovery>) -> Self {
        Self {
            lb: OnceLock::new(),
            static_discovery,
        }
    }

    pub(crate) fn attach_round_robin(
        &self,
        lb: &Arc<LoadBalancer<RoundRobin>>,
    ) {
        let _ = self.lb.set(LbWeak::RoundRobin(Arc::downgrade(lb)));
    }

    pub(crate) fn attach_consistent(&self, lb: &Arc<LoadBalancer<Consistent>>) {
        let _ = self.lb.set(LbWeak::Consistent(Arc::downgrade(lb)));
    }

    pub(crate) fn set_enable(&self, backend: &Backend, enabled: bool) {
        if let Some(discovery) = &self.static_discovery {
            discovery.set_enabled(backend, enabled);
        }
        match self.lb.get() {
            Some(LbWeak::RoundRobin(weak)) => {
                if let Some(lb) = weak.upgrade() {
                    lb.backends().set_enable(backend, enabled);
                }
            },
            Some(LbWeak::Consistent(weak)) => {
                if let Some(lb) = weak.upgrade() {
                    lb.backends().set_enable(backend, enabled);
                }
            },
            None => {},
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnverifiedState {
    ProbingInitial,
    AwaitingPasses {
        passes: usize,
        notified_unhealthy: bool,
    },
}

/// Tracks backends currently gated (`enabled = false`) because they either are
/// undergoing initial reload probing or failed initial probing and await
/// `consecutive_success` passes before receiving traffic.
#[derive(Debug, Default)]
pub(crate) struct BackendGate {
    unverified: Mutex<HashMap<BackendAddr, UnverifiedState>>,
}

impl BackendGate {
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<BackendAddr, UnverifiedState>> {
        self.unverified
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub(crate) fn mark_probing_initial(&self, addrs: &[BackendAddr]) {
        let mut map = self.lock();
        for addr in addrs {
            map.insert(addr.clone(), UnverifiedState::ProbingInitial);
        }
    }

    pub(crate) fn set_awaiting_passes(
        &self,
        addr: BackendAddr,
        notified_unhealthy: bool,
    ) {
        self.lock().insert(
            addr,
            UnverifiedState::AwaitingPasses {
                passes: 0,
                notified_unhealthy,
            },
        );
    }

    pub(crate) fn remove(&self, addr: &BackendAddr) -> Option<UnverifiedState> {
        self.lock().remove(addr)
    }

    pub(crate) fn retain_addrs(&self, live: &HashSet<BackendAddr>) {
        self.lock().retain(|addr, _| live.contains(addr));
    }

    pub(crate) fn is_gated(&self, addr: &BackendAddr) -> bool {
        self.lock().contains_key(addr)
    }

    pub(crate) fn state_of(
        &self,
        addr: &BackendAddr,
    ) -> Option<UnverifiedState> {
        self.lock().get(addr).copied()
    }

    fn on_check_success(
        &self,
        addr: &BackendAddr,
        required_passes: usize,
    ) -> Option<bool> {
        let mut map = self.lock();
        let state = map.get_mut(addr)?;
        let UnverifiedState::AwaitingPasses {
            passes,
            notified_unhealthy,
        } = state
        else {
            return None;
        };
        *passes += 1;
        if *passes >= required_passes.max(1) {
            let notified = *notified_unhealthy;
            map.remove(addr);
            return Some(notified);
        }
        None
    }

    fn on_check_failure(&self, addr: &BackendAddr) {
        let mut map = self.lock();
        if let Some(UnverifiedState::AwaitingPasses { passes, .. }) =
            map.get_mut(addr)
        {
            *passes = 0;
        }
    }

    fn on_pingora_marked_unhealthy(&self, addr: &BackendAddr) -> Option<bool> {
        let mut map = self.lock();
        let Some(UnverifiedState::AwaitingPasses {
            notified_unhealthy, ..
        }) = map.get(addr).copied()
        else {
            return None;
        };
        map.remove(addr);
        Some(notified_unhealthy)
    }
}

/// Outermost health check wrapper enforcing [`BackendGate`] transitions on
/// newly added or rebuilt-unready backends without duplicating webhooks.
pub(crate) struct GatedHealthCheck {
    pub(crate) inner: Box<dyn HealthCheck + Send + Sync>,
    pub(crate) gate: Arc<BackendGate>,
    pub(crate) enabler: Arc<BackendEnabler>,
}

#[async_trait]
impl HealthCheck for GatedHealthCheck {
    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        if matches!(
            self.gate.state_of(&target.addr),
            Some(UnverifiedState::ProbingInitial)
        ) {
            return Ok(());
        }
        let result = self.inner.check(target).await;
        match &result {
            Ok(()) => {
                let required = self.inner.health_threshold(true);
                if let Some(notified_unhealthy) =
                    self.gate.on_check_success(&target.addr, required)
                {
                    self.enabler.set_enable(target, true);
                    if notified_unhealthy {
                        self.inner.health_status_change(target, true).await;
                    }
                }
            },
            Err(_) => {
                self.gate.on_check_failure(&target.addr);
            },
        }
        result
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        if !healthy
            && let Some(was_notified) =
                self.gate.on_pingora_marked_unhealthy(&target.addr)
        {
            self.enabler.set_enable(target, true);
            if was_notified {
                return;
            }
        }
        self.inner.health_status_change(target, healthy).await;
    }

    fn backend_summary(&self, target: &Backend) -> String {
        self.inner.backend_summary(target)
    }

    fn health_threshold(&self, success: bool) -> usize {
        self.inner.health_threshold(success)
    }
}

struct EndpointRefreshPlan {
    name: String,
    upstream: Arc<Upstream>,
    key: String,
    addrs: Vec<String>,
    new_backends: BTreeSet<Backend>,
}

struct RebuildChecksPlan {
    name: String,
    upstream: Arc<Upstream>,
    added_to_probe: Vec<Backend>,
    prune_prev_stats: Option<(Arc<BackendStats>, HashSet<String>)>,
    skip_full_check: bool,
}

enum ActivationAction {
    UpdateRemark {
        upstream: Arc<Upstream>,
        key: String,
        addrs: Vec<String>,
    },
    RefreshEndpoints(EndpointRefreshPlan),
    RunRebuildChecks(RebuildChecksPlan),
    RunInitialChecks {
        name: String,
        upstream: Arc<Upstream>,
    },
}

/// Prepared result of [`prepare_upstreams`]: Phase 1 has already validated and
/// resolved every upstream without mutating live instances; Phase 2
/// ([`Self::activate`]) runs targeted probes and swaps in changes.
pub struct PreparedUpstreams {
    upstreams: Upstreams,
    updated_upstreams: Vec<String>,
    actions: Vec<ActivationAction>,
}

impl PreparedUpstreams {
    /// Returns the prepared upstream map prior to running async activation.
    pub fn upstreams(&self) -> &Upstreams {
        &self.upstreams
    }

    /// Returns names of upstreams whose configuration changed or were added.
    pub fn updated_upstreams(&self) -> &[String] {
        &self.updated_upstreams
    }

    /// Executes endpoint refreshes, targeted probes, and initial checks for
    /// modified upstreams concurrently, then returns the ready upstream map and
    /// list of modified upstream names.
    pub async fn activate(self) -> (Upstreams, Vec<String>) {
        let mut checks = tokio::task::JoinSet::new();
        for action in self.actions {
            checks.spawn(run_activation_action(action));
        }
        while let Some(joined) = checks.join_next().await {
            if let Err(err) = joined {
                error!(
                    target: LOG_TARGET,
                    error = %err,
                    "upstream reload activation task did not finish"
                );
            }
        }
        (self.upstreams, self.updated_upstreams)
    }
}

async fn run_activation_action(action: ActivationAction) {
    match action {
        ActivationAction::UpdateRemark {
            upstream,
            key,
            addrs,
        } => {
            let _guard = upstream.update_lock.lock().await;
            upstream.set_configured_addrs(addrs);
            upstream.set_current_key(key);
        },
        ActivationAction::RefreshEndpoints(plan) => {
            activate_endpoint_refresh(plan).await;
        },
        ActivationAction::RunRebuildChecks(plan) => {
            activate_rebuild_checks(plan).await;
        },
        ActivationAction::RunInitialChecks { name, upstream } => {
            if let Err(err) = upstream.run_health_check().await {
                error!(
                    target: LOG_TARGET,
                    error = %err,
                    upstream = name,
                    "update upstream health check fail"
                );
            }
        },
    }
}

/// Validates and resolves all upstreams in Phase 1 without mutating any live
/// [`Upstream`] instance. If any upstream fails validation or static resolution,
/// this returns `Err` cleanly with zero side effects on running traffic.
pub fn prepare_upstreams(
    upstream_configs: &HashMap<String, UpstreamConf>,
    upstream_provider: Arc<dyn UpstreamProvider>,
    sender: Option<Arc<NotificationSender>>,
) -> Result<PreparedUpstreams> {
    let mut upstreams = AHashMap::new();
    let mut updated_upstreams = vec![];
    let mut actions = vec![];

    for (name, conf) in upstream_configs {
        let key = conf.hash_key();
        let policy_key = conf.policy_hash_key();
        let Some(found) = upstream_provider.get(name) else {
            let fresh = Arc::new(Upstream::new(name, conf, sender.clone())?);
            actions.push(ActivationAction::RunInitialChecks {
                name: name.to_string(),
                upstream: fresh.clone(),
            });
            upstreams.insert(name.to_string(), fresh);
            updated_upstreams.push(name.to_string());
            continue;
        };
        if found.current_key() == key {
            upstreams.insert(name.to_string(), found);
            continue;
        }
        if found.policy_key == policy_key
            && found.configured_addrs() == conf.addrs
        {
            actions.push(ActivationAction::UpdateRemark {
                upstream: found.clone(),
                key,
                addrs: conf.addrs.clone(),
            });
            upstreams.insert(name.to_string(), found);
            updated_upstreams.push(name.to_string());
            continue;
        }
        if found.is_static_discovery
            && is_static_discovery(&conf.guess_discovery())
            && found.policy_key == policy_key
        {
            let plan = prepare_endpoint_refresh(name, &found, conf, key)?;
            actions.push(ActivationAction::RefreshEndpoints(plan));
            upstreams.insert(name.to_string(), found);
            updated_upstreams.push(name.to_string());
            continue;
        }
        let (rebuilt, rebuild_action) =
            prepare_upstream_rebuild(name, conf, &found, sender.clone())?;
        actions.push(ActivationAction::RunRebuildChecks(rebuild_action));
        upstreams.insert(name.to_string(), rebuilt);
        updated_upstreams.push(name.to_string());
    }

    Ok(PreparedUpstreams {
        upstreams,
        updated_upstreams,
        actions,
    })
}

fn prepare_endpoint_refresh(
    name: &str,
    upstream: &Arc<Upstream>,
    conf: &UpstreamConf,
    key: String,
) -> Result<EndpointRefreshPlan> {
    if conf.addrs.is_empty() {
        return Err(Error::Common {
            category: "new_upstream".to_string(),
            message: "upstream addrs is empty".to_string(),
        });
    }
    let discovery = build_discovery(conf, None);
    let new_backends =
        resolve_static_backends(&discovery).map_err(|e| Error::Common {
            category: "static_discovery".to_string(),
            message: e.to_string(),
        })?;
    Ok(EndpointRefreshPlan {
        name: name.to_string(),
        upstream: upstream.clone(),
        key,
        addrs: conf.addrs.clone(),
        new_backends,
    })
}

async fn probe_added_backends(
    raw_hc: Option<&Arc<dyn HealthCheck + Send + Sync>>,
    added: &[Backend],
    parallel: bool,
) -> Vec<(Backend, bool)> {
    let Some(hc) = raw_hc else {
        return added.iter().map(|b| (b.clone(), true)).collect();
    };
    if !parallel {
        let mut results = Vec::with_capacity(added.len());
        for backend in added {
            let passed = hc.check(backend).await.is_ok();
            results.push((backend.clone(), passed));
        }
        return results;
    }
    let mut set = tokio::task::JoinSet::new();
    for (idx, backend) in added.iter().enumerate() {
        let hc = Arc::clone(hc);
        let backend = backend.clone();
        set.spawn(async move {
            let passed = hc.check(&backend).await.is_ok();
            (idx, backend, passed)
        });
    }
    let mut ordered = vec![None; added.len()];
    while let Some(res) = set.join_next().await {
        if let Ok((idx, backend, passed)) = res
            && let Some(slot) = ordered.get_mut(idx)
        {
            *slot = Some((backend, passed));
        }
    }
    ordered
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| {
            entry.unwrap_or_else(|| (added[idx].clone(), false))
        })
        .collect()
}

async fn publish_static_backends(
    name: &str,
    upstream: &Upstream,
    discovery: &StaticDiscovery,
    backends: &BTreeSet<Backend>,
    enablement: HashMap<u64, bool>,
) {
    discovery.replace(backends.clone(), enablement);
    if let Err(err) = upstream.update_lb().await {
        error!(
            target: LOG_TARGET,
            error = %err,
            upstream = name,
            "refresh static endpoints fail"
        );
    } else {
        upstream.clear_p2c_cache();
    }
}

fn build_gated_enablement(
    upstream: &Upstream,
    new_backends: &BTreeSet<Backend>,
    extra_disabled: &[BackendAddr],
) -> HashMap<u64, bool> {
    let mut enablement = HashMap::new();
    for backend in new_backends {
        if extra_disabled.contains(&backend.addr)
            || upstream.gate.is_gated(&backend.addr)
        {
            enablement.insert(backend_hash_key(backend), false);
        }
    }
    enablement
}

fn build_post_probe_enablement(
    upstream: &Upstream,
    new_backends: &BTreeSet<Backend>,
    outcomes: &[(Backend, bool)],
) -> HashMap<u64, bool> {
    let mut enablement = build_gated_enablement(upstream, new_backends, &[]);
    for (backend, passed) in outcomes {
        if *passed {
            enablement.remove(&backend_hash_key(backend));
        } else {
            enablement.insert(backend_hash_key(backend), false);
        }
    }
    enablement
}

async fn apply_added_outcomes(
    upstream: &Upstream,
    outcomes: &[(Backend, bool)],
    update_backends: bool,
) {
    for (backend, passed) in outcomes {
        if *passed {
            upstream.gate.remove(&backend.addr);
            if update_backends {
                upstream.set_enable_backend(backend, true);
            }
            if let Some(ss) = &upstream.slow_start {
                ss.note_recovered(&backend.addr);
            }
            continue;
        }
        upstream
            .gate
            .set_awaiting_passes(backend.addr.clone(), true);
        if update_backends {
            upstream.set_enable_backend(backend, false);
        }
        if let Some(ss) = &upstream.slow_start {
            ss.mark_down(&backend.addr);
        }
        if let Some(hc) = &upstream.raw_hc {
            hc.health_status_change(backend, false).await;
        }
    }
}

async fn activate_endpoint_refresh(plan: EndpointRefreshPlan) {
    let up = &plan.upstream;
    let _guard = up.update_lock.lock().await;
    let (Some(prev_backends), Some(static_discovery)) =
        (up.get_backends(), &up.static_discovery)
    else {
        return;
    };
    let prev_set = prev_backends.get_backend();
    let old_by_addr: HashMap<BackendAddr, Backend> = prev_set
        .iter()
        .map(|b| (b.addr.clone(), b.clone()))
        .collect();
    let old_ready = prev_set.iter().filter(|b| prev_backends.ready(b)).count();
    let added: Vec<Backend> = plan
        .new_backends
        .iter()
        .filter(|b| !old_by_addr.contains_key(&b.addr))
        .cloned()
        .collect();
    let surviving_ready = plan
        .new_backends
        .iter()
        .filter(|b| {
            old_by_addr
                .get(&b.addr)
                .is_some_and(|old| prev_backends.ready(old))
        })
        .count();

    if !up.explicit_health_check {
        let enablement = build_gated_enablement(up, &plan.new_backends, &[]);
        publish_static_backends(
            &plan.name,
            up,
            static_discovery,
            &plan.new_backends,
            enablement,
        )
        .await;
        if let Some(ss) = &up.slow_start {
            for backend in &added {
                ss.note_recovered(&backend.addr);
            }
        }
    } else if !added.is_empty()
        && surviving_ready == 0
        && (old_ready > 0 || up.fail_open)
    {
        // Zero-healthy fallback: keep the old active set serving until added
        // backends finish probing to avoid a transient 503 gap.
        let outcomes = probe_added_backends(
            up.raw_hc.as_ref(),
            &added,
            up.parallel_health_check,
        )
        .await;
        apply_added_outcomes(up, &outcomes, false).await;
        let enablement =
            build_post_probe_enablement(up, &plan.new_backends, &outcomes);
        publish_static_backends(
            &plan.name,
            up,
            static_discovery,
            &plan.new_backends,
            enablement,
        )
        .await;
    } else {
        let added_addrs: Vec<BackendAddr> =
            added.iter().map(|b| b.addr.clone()).collect();
        up.gate.mark_probing_initial(&added_addrs);
        let enablement =
            build_gated_enablement(up, &plan.new_backends, &added_addrs);
        publish_static_backends(
            &plan.name,
            up,
            static_discovery,
            &plan.new_backends,
            enablement,
        )
        .await;
        if !added.is_empty() {
            let outcomes = probe_added_backends(
                up.raw_hc.as_ref(),
                &added,
                up.parallel_health_check,
            )
            .await;
            apply_added_outcomes(up, &outcomes, true).await;
        }
    }

    prune_departed_state(up, &plan.new_backends);
    up.set_configured_addrs(plan.addrs);
    up.set_current_key(plan.key);
    debug!(
        target: LOG_TARGET,
        upstream = plan.name,
        added = added.len(),
        surviving_ready,
        "endpoint refresh completed"
    );
}

fn prune_departed_state(up: &Upstream, new_backends: &BTreeSet<Backend>) {
    let live_addrs: HashSet<BackendAddr> =
        new_backends.iter().map(|b| b.addr.clone()).collect();
    let live_strings: HashSet<String> =
        new_backends.iter().map(|b| b.addr.to_string()).collect();
    up.gate.retain_addrs(&live_addrs);
    if let Some(ss) = &up.slow_start {
        ss.retain_addrs(&live_addrs);
    }
    if let Some(cb) = &up.circuit_breaker_states {
        cb.retain_addresses(&live_strings);
    }
    if let Some(stats) = &up.backend_stats {
        stats.retain_addresses(&live_strings);
    }
    if let Some(counts) = &up.least_conn {
        counts.retain_live(&live_addrs);
    }
    up.address_cache.retain_addrs(&live_addrs);
}

struct MigratedBackendStats {
    stats: Option<Arc<BackendStats>>,
    prune_target: Option<(Arc<BackendStats>, HashSet<String>)>,
}

fn migrate_backend_stats(
    conf: &UpstreamConf,
    previous: &Upstream,
    has_circuit_breaker: bool,
    allowed_addrs: &HashSet<String>,
    is_new_static: bool,
) -> Result<MigratedBackendStats> {
    let slow_threshold = conf.backend_slow_threshold.filter(|d| !d.is_zero());
    if !conf
        .enable_backend_stats
        .unwrap_or(has_circuit_breaker || slow_threshold.is_some())
    {
        return Ok(MigratedBackendStats {
            stats: None,
            prune_target: None,
        });
    }
    let interval = conf
        .backend_stats_interval
        .unwrap_or_else(|| Duration::from_secs(60));
    let failure_codes = parse_failure_status_codes(conf)?;
    let Some(prev_stats) = &previous.backend_stats else {
        return Ok(MigratedBackendStats {
            stats: Some(Arc::new(
                BackendStats::new(interval, failure_codes)
                    .with_slow_threshold(slow_threshold),
            )),
            prune_target: None,
        });
    };
    if prev_stats.matches_config(interval, &failure_codes, slow_threshold) {
        let prune =
            is_new_static.then(|| (prev_stats.clone(), allowed_addrs.clone()));
        return Ok(MigratedBackendStats {
            stats: Some(prev_stats.clone()),
            prune_target: prune,
        });
    }
    let new_stats = Arc::new(
        BackendStats::new(interval, failure_codes)
            .with_slow_threshold(slow_threshold),
    );
    new_stats.copy_consecutive_from(prev_stats, allowed_addrs);
    Ok(MigratedBackendStats {
        stats: Some(new_stats),
        prune_target: None,
    })
}

struct StaticRebuildSeed {
    enablement: HashMap<u64, bool>,
    gate: Arc<BackendGate>,
    added_to_probe: Vec<Backend>,
    surviving_ready: Vec<BackendAddr>,
    surviving_unready: Vec<BackendAddr>,
    added_no_hc: Vec<BackendAddr>,
}

fn classify_static_rebuild(
    previous: &Upstream,
    new_backends: &BTreeSet<Backend>,
    explicit_hc: bool,
) -> StaticRebuildSeed {
    let mut seed = StaticRebuildSeed {
        enablement: HashMap::new(),
        gate: Arc::new(BackendGate::default()),
        added_to_probe: vec![],
        surviving_ready: vec![],
        surviving_unready: vec![],
        added_no_hc: vec![],
    };
    let Some(prev_backends) = previous.get_backends() else {
        return seed;
    };
    let prev_by_addr: HashMap<BackendAddr, Backend> = prev_backends
        .get_backend()
        .iter()
        .map(|b| (b.addr.clone(), b.clone()))
        .collect();
    for backend in new_backends {
        match prev_by_addr.get(&backend.addr) {
            Some(old) if prev_backends.ready(old) => {
                seed.surviving_ready.push(backend.addr.clone());
            },
            Some(_) => {
                seed.surviving_unready.push(backend.addr.clone());
                seed.enablement.insert(backend_hash_key(backend), false);
                seed.gate.set_awaiting_passes(backend.addr.clone(), true);
            },
            None if explicit_hc => {
                seed.added_to_probe.push(backend.clone());
                seed.enablement.insert(backend_hash_key(backend), false);
                seed.gate
                    .mark_probing_initial(std::slice::from_ref(&backend.addr));
            },
            None => {
                seed.added_no_hc.push(backend.addr.clone());
            },
        }
    }
    seed
}

fn migrate_slow_start(
    conf: &UpstreamConf,
    previous: &Upstream,
    allowed_backend_addrs: &HashSet<BackendAddr>,
    static_seed: Option<&StaticRebuildSeed>,
) -> Option<Arc<SlowStart>> {
    let duration = conf.slow_start.filter(|d| !d.is_zero())?;
    let ss = if let Some(prev_ss) = &previous.slow_start {
        Arc::new(prev_ss.clone_with_duration(duration, allowed_backend_addrs))
    } else {
        let fresh = Arc::new(SlowStart::new(duration));
        if let Some(seed) = static_seed {
            for addr in &seed.surviving_ready {
                fresh.record_initial_healthy(addr);
            }
        }
        fresh
    };
    if let Some(seed) = static_seed {
        for addr in &seed.surviving_unready {
            ss.mark_down(addr);
        }
        for addr in &seed.added_no_hc {
            ss.note_recovered(addr);
        }
    }
    Some(ss)
}

fn allowed_rebuild_addrs(
    static_backends: Option<&BTreeSet<Backend>>,
    previous: &Upstream,
) -> (HashSet<BackendAddr>, HashSet<String>) {
    let Some(backends) = static_backends else {
        return (
            previous.known_backend_addrs(),
            previous.known_addr_strings(),
        );
    };
    let addrs = backends.iter().map(|b| b.addr.clone()).collect();
    let strings = backends.iter().map(|b| b.addr.to_string()).collect();
    (addrs, strings)
}

fn prepare_upstream_rebuild(
    name: &str,
    conf: &UpstreamConf,
    previous: &Upstream,
    sender: Option<Arc<NotificationSender>>,
) -> Result<(Arc<Upstream>, RebuildChecksPlan)> {
    let is_new_static = is_static_discovery(&conf.guess_discovery());
    let static_backends = if is_new_static {
        if conf.addrs.is_empty() {
            return Err(Error::Common {
                category: "new_upstream".to_string(),
                message: "upstream addrs is empty".to_string(),
            });
        }
        Some(
            resolve_static_backends(&build_discovery(conf, None)).map_err(
                |e| Error::Common {
                    category: "static_discovery".to_string(),
                    message: e.to_string(),
                },
            )?,
        )
    } else {
        None
    };

    let (allowed_backend_addrs, allowed_addr_strings) =
        allowed_rebuild_addrs(static_backends.as_ref(), previous);

    let same_static_probe_spec = previous.is_static_discovery
        && is_new_static
        && previous.health_probe_spec == HealthProbeSpec::from_conf(conf);
    let explicit_hc = conf
        .health_check
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());

    let static_seed = static_backends.as_ref().and_then(|backends| {
        same_static_probe_spec
            .then(|| classify_static_rebuild(previous, backends, explicit_hc))
    });

    let new_cb = new_circuit_breaker_states(conf);
    let migrated_cb = new_cb.inspect(|cb| {
        if let Some(prev_cb) = &previous.circuit_breaker_states {
            cb.migrate_from(prev_cb, &allowed_addr_strings);
        }
    });
    let MigratedBackendStats {
        stats: migrated_stats,
        prune_target: prune_prev_stats,
    } = migrate_backend_stats(
        conf,
        previous,
        migrated_cb.is_some(),
        &allowed_addr_strings,
        is_new_static,
    )?;

    let wants_least_conn = conf
        .algo
        .as_deref()
        .and_then(|algo| algo.split(':').next())
        .is_some_and(|name| name.trim() == "least_conn");
    let migrated_least_conn = wants_least_conn.then(|| {
        previous
            .least_conn
            .as_ref()
            .map(|counts| {
                counts.clone_for_addrs(
                    is_new_static.then_some(&allowed_backend_addrs),
                )
            })
            .unwrap_or_default()
    });
    let migrated_tracer = conf
        .enable_tracer
        .unwrap_or_default()
        .then(|| previous.peer_tracer.clone())
        .flatten();
    let migrated_slow_start = migrate_slow_start(
        conf,
        previous,
        &allowed_backend_addrs,
        static_seed.as_ref(),
    );

    let (initial_enablement, gate_override, added_to_probe, skip_full_check) =
        if let Some(seed) = static_seed {
            (
                Some(seed.enablement),
                Some(seed.gate),
                seed.added_to_probe,
                true,
            )
        } else {
            (None, None, vec![], false)
        };

    let rebuilt = Arc::new(Upstream::new_with_options(
        name,
        conf,
        sender,
        UpstreamBuildOptions {
            seed_initial_warm: false,
            initial_enablement,
            gate_override,
            slow_start_override: migrated_slow_start,
            backend_stats_override: migrated_stats,
            circuit_breaker_override: migrated_cb,
            least_conn_override: migrated_least_conn,
            peer_tracer_override: migrated_tracer,
        },
    )?);

    if skip_full_check {
        rebuilt.first_round.finish_immediately();
    }
    let action = RebuildChecksPlan {
        name: name.to_string(),
        upstream: rebuilt.clone(),
        added_to_probe,
        prune_prev_stats,
        skip_full_check,
    };
    Ok((rebuilt, action))
}

async fn activate_rebuild_checks(plan: RebuildChecksPlan) {
    let up = &plan.upstream;
    if plan.skip_full_check {
        if !plan.added_to_probe.is_empty() {
            let outcomes = probe_added_backends(
                up.raw_hc.as_ref(),
                &plan.added_to_probe,
                up.parallel_health_check,
            )
            .await;
            apply_added_outcomes(up, &outcomes, true).await;
        }
    } else if let Err(err) = up.run_health_check().await {
        error!(
            target: LOG_TARGET,
            error = %err,
            upstream = plan.name,
            "rebuild upstream health check fail"
        );
    }
    if let Some((stats, keep_addrs)) = plan.prune_prev_stats {
        stats.retain_addresses(&keep_addrs);
    }
    debug!(
        target: LOG_TARGET,
        upstream = plan.name,
        skip_full_check = plan.skip_full_check,
        added_probed = plan.added_to_probe.len(),
        "upstream rebuild activation completed"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingap_core::new_internal_error;
    use pretty_assertions::assert_eq;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct StubProvider(HashMap<String, Arc<Upstream>>);

    impl UpstreamProvider for StubProvider {
        fn get(&self, name: &str) -> Option<Arc<Upstream>> {
            self.0.get(name).cloned()
        }

        fn list(&self) -> Vec<(String, Arc<Upstream>)> {
            self.0.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        }
    }

    struct MockHealthCheck {
        threshold: usize,
        healthy: AtomicBool,
        checks: AtomicUsize,
        notifications: Mutex<Vec<(String, bool)>>,
        fail_prefix: Option<&'static str>,
    }

    impl MockHealthCheck {
        fn new(threshold: usize, healthy: bool) -> Self {
            Self {
                threshold,
                healthy: AtomicBool::new(healthy),
                checks: AtomicUsize::new(0),
                notifications: Mutex::new(Vec::new()),
                fail_prefix: None,
            }
        }
    }

    #[async_trait]
    impl HealthCheck for MockHealthCheck {
        async fn check(&self, target: &Backend) -> pingora::Result<()> {
            self.checks.fetch_add(1, Ordering::Relaxed);
            if let Some(prefix) = self.fail_prefix
                && target.addr.to_string().contains(prefix)
            {
                return Err(new_internal_error(500, "mock prefix fail"));
            }
            if self.healthy.load(Ordering::Relaxed) {
                Ok(())
            } else {
                Err(new_internal_error(500, "mock unhealthy"))
            }
        }

        async fn health_status_change(&self, target: &Backend, healthy: bool) {
            self.notifications
                .lock()
                .unwrap()
                .push((target.addr.to_string(), healthy));
        }

        fn backend_summary(&self, target: &Backend) -> String {
            format!("mock:{}", target.addr)
        }

        fn health_threshold(&self, _success: bool) -> usize {
            self.threshold
        }
    }

    #[test]
    fn test_health_probe_spec_from_conf() {
        let conf = UpstreamConf {
            health_check: Some("  http://example.com/health  ".to_string()),
            send_proxy_protocol: Some("v2".to_string()),
            client_cert: Some(" cert-pem ".to_string()),
            client_key: Some(" key-pem ".to_string()),
            sni: Some(" backend.example ".to_string()),
            ..Default::default()
        };
        let spec = HealthProbeSpec::from_conf(&conf);
        assert_eq!("http://example.com/health", spec.health_check);
        assert_eq!(Some(ProxyProtocolVersion::V2), spec.send_proxy_protocol);
        assert_eq!("cert-pem", spec.client_cert);
        assert_eq!("key-pem", spec.client_key);
        assert_eq!(true, spec.tls);

        let plain = HealthProbeSpec::from_conf(&UpstreamConf::default());
        assert_eq!("", plain.health_check);
        assert_eq!(None, plain.send_proxy_protocol);
        assert_eq!(false, plain.tls);
        assert_eq!(None, plain.client_tls_files_hash);

        struct TempFile(std::path::PathBuf);
        impl Drop for TempFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ca_file = TempFile(
            std::env::temp_dir().join(format!("pingap-probe-ca-{unique}.pem")),
        );
        let cert_file = TempFile(
            std::env::temp_dir()
                .join(format!("pingap-probe-cert-{unique}.pem")),
        );
        std::fs::write(&ca_file.0, "ca-v1").unwrap();
        std::fs::write(&cert_file.0, "cert-v1").unwrap();
        let file_conf = UpstreamConf {
            health_check: Some("https://example.com/health".to_string()),
            sni: Some("example.com".to_string()),
            ca: Some(ca_file.0.to_string_lossy().into_owned()),
            client_cert: Some(cert_file.0.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let spec_v1 = HealthProbeSpec::from_conf(&file_conf);
        // CA rotation does not alter active health probe traffic.
        std::fs::write(&ca_file.0, "ca-v2").unwrap();
        assert_eq!(spec_v1, HealthProbeSpec::from_conf(&file_conf));
        // Client cert rotation does alter active mTLS health probe traffic.
        std::fs::write(&cert_file.0, "cert-v2").unwrap();
        assert_ne!(spec_v1, HealthProbeSpec::from_conf(&file_conf));
    }

    #[test]
    fn test_backend_gate_state_machine() {
        let gate = BackendGate::default();
        let addr_a: BackendAddr = "127.0.0.1:8080".parse().unwrap();
        let addr_b: BackendAddr = "127.0.0.1:8081".parse().unwrap();

        gate.mark_probing_initial(std::slice::from_ref(&addr_a));
        assert_eq!(true, gate.is_gated(&addr_a));
        assert_eq!(
            Some(UnverifiedState::ProbingInitial),
            gate.state_of(&addr_a)
        );
        // ProbingInitial ignores check successes until transition.
        assert_eq!(None, gate.on_check_success(&addr_a, 1));

        gate.set_awaiting_passes(addr_a.clone(), true);
        gate.on_check_success(&addr_a, 2);
        assert_eq!(
            Some(UnverifiedState::AwaitingPasses {
                passes: 1,
                notified_unhealthy: true,
            }),
            gate.state_of(&addr_a)
        );
        // Failure resets pass streak back to 0 without lifting the gate.
        gate.on_check_failure(&addr_a);
        assert_eq!(
            Some(UnverifiedState::AwaitingPasses {
                passes: 0,
                notified_unhealthy: true,
            }),
            gate.state_of(&addr_a)
        );
        assert_eq!(None, gate.on_check_success(&addr_a, 2));
        // Second pass reaches required threshold and returns notified flag.
        assert_eq!(Some(true), gate.on_check_success(&addr_a, 2));
        assert_eq!(false, gate.is_gated(&addr_a));

        // Pingora marking unhealthy removes AwaitingPasses and reports notified.
        gate.set_awaiting_passes(addr_a.clone(), true);
        gate.set_awaiting_passes(addr_b.clone(), false);
        gate.retain_addrs(&HashSet::from([addr_a.clone()]));
        assert_eq!(false, gate.is_gated(&addr_b));
        assert_eq!(Some(true), gate.on_pingora_marked_unhealthy(&addr_a));
        assert_eq!(None, gate.on_pingora_marked_unhealthy(&addr_a));
    }

    #[tokio::test]
    async fn test_shared_and_gated_health_check_transitions() {
        let backend = Backend::new("127.0.0.1:9001").unwrap();
        let inner = Arc::new(MockHealthCheck::new(2, true));
        let shared = SharedHealthCheck(inner.clone());
        assert_eq!(true, shared.check(&backend).await.is_ok());
        assert_eq!("mock:127.0.0.1:9001", shared.backend_summary(&backend));
        assert_eq!(2, shared.health_threshold(true));
        shared.health_status_change(&backend, false).await;
        assert_eq!(
            vec![("127.0.0.1:9001".to_string(), false)],
            *inner.notifications.lock().unwrap()
        );
        inner.notifications.lock().unwrap().clear();

        let gate = Arc::new(BackendGate::default());
        let enabler = Arc::new(BackendEnabler::new(None));
        let gated = GatedHealthCheck {
            inner: Box::new(SharedHealthCheck(inner.clone())),
            gate: gate.clone(),
            enabler,
        };

        // While ProbingInitial, inner check is bypassed and returns Ok.
        let before = inner.checks.load(Ordering::Relaxed);
        gate.mark_probing_initial(std::slice::from_ref(&backend.addr));
        assert_eq!(true, gated.check(&backend).await.is_ok());
        assert_eq!(before, inner.checks.load(Ordering::Relaxed));

        // AwaitingPasses with notified_unhealthy=true emits recovery after 2 passes.
        gate.set_awaiting_passes(backend.addr.clone(), true);
        assert_eq!(true, gated.check(&backend).await.is_ok());
        assert_eq!(true, gate.is_gated(&backend.addr));
        inner.healthy.store(false, Ordering::Relaxed);
        assert_eq!(true, gated.check(&backend).await.is_err());
        inner.healthy.store(true, Ordering::Relaxed);
        assert_eq!(true, gated.check(&backend).await.is_ok());
        assert_eq!(true, gate.is_gated(&backend.addr));
        assert_eq!(true, gated.check(&backend).await.is_ok());
        assert_eq!(false, gate.is_gated(&backend.addr));
        assert_eq!(
            vec![("127.0.0.1:9001".to_string(), true)],
            *inner.notifications.lock().unwrap()
        );
        inner.notifications.lock().unwrap().clear();

        // If pingora marks unhealthy while gated & already notified, suppress duplicate.
        gate.set_awaiting_passes(backend.addr.clone(), true);
        gated.health_status_change(&backend, false).await;
        assert_eq!(false, gate.is_gated(&backend.addr));
        assert_eq!(true, inner.notifications.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_probe_added_backends_none_seq_and_parallel() {
        let b1 = Backend::new("127.0.0.1:7001").unwrap();
        let b2 = Backend::new("127.0.0.1:7002").unwrap();
        let b3 = Backend::new("127.0.0.1:7003").unwrap();
        let list = vec![b1.clone(), b2.clone(), b3.clone()];

        let none_res = probe_added_backends(None, &list, false).await;
        assert_eq!(
            vec![(b1.clone(), true), (b2.clone(), true), (b3.clone(), true)],
            none_res
        );

        let hc: Arc<dyn HealthCheck + Send + Sync> =
            Arc::new(MockHealthCheck {
                threshold: 1,
                healthy: AtomicBool::new(true),
                checks: AtomicUsize::new(0),
                notifications: Mutex::new(Vec::new()),
                fail_prefix: Some("7002"),
            });

        let seq = probe_added_backends(Some(&hc), &list, false).await;
        let par = probe_added_backends(Some(&hc), &list, true).await;
        let expected = vec![(b1, true), (b2, false), (b3, true)];
        assert_eq!(expected, seq);
        assert_eq!(expected, par);
    }

    #[tokio::test]
    async fn test_prepare_upstreams_remark_update_reuse_and_empty_addrs_err() {
        let mut conf = UpstreamConf {
            addrs: vec!["127.0.0.1:8080".to_string()],
            remark: Some("initial".to_string()),
            ..Default::default()
        };
        let initial = Arc::new(Upstream::new("svc", &conf, None).unwrap());
        let provider = Arc::new(StubProvider(HashMap::from([(
            "svc".to_string(),
            initial.clone(),
        )])));

        // Unchanged config reuses same Arc and does not mark updated.
        let unchanged = prepare_upstreams(
            &HashMap::from([("svc".to_string(), conf.clone())]),
            provider.clone(),
            None,
        )
        .unwrap();
        assert_eq!(true, unchanged.updated_upstreams().is_empty());
        assert_eq!(
            true,
            Arc::ptr_eq(&initial, unchanged.upstreams().get("svc").unwrap())
        );

        // Remark-only change keeps the same Arc, marks updated, and refreshes key.
        conf.remark = Some("updated-remark".to_string());
        let expected_key = conf.hash_key();
        let prepared = prepare_upstreams(
            &HashMap::from([("svc".to_string(), conf.clone())]),
            provider.clone(),
            None,
        )
        .unwrap();
        assert_eq!(vec!["svc".to_string()], prepared.updated_upstreams());
        let (map, updated) = prepared.activate().await;
        assert_eq!(vec!["svc".to_string()], updated);
        let kept = map.get("svc").unwrap();
        assert_eq!(true, Arc::ptr_eq(&initial, kept));
        assert_eq!(expected_key, kept.current_key());

        // Static endpoint refresh with empty addrs fails cleanly without mutation.
        let bad_conf = UpstreamConf {
            addrs: vec![],
            ..Default::default()
        };
        assert_eq!(
            true,
            prepare_upstreams(
                &HashMap::from([("svc".to_string(), bad_conf)]),
                provider,
                None,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_ca_vs_client_cert_rotation_probe_continuity() {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = TempDirGuard(
            std::env::temp_dir()
                .join(format!("pingap-upstream-reload-{unique}")),
        );
        std::fs::create_dir_all(&dir.0).unwrap();

        let mk_pem = || {
            let ck = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
            ])
            .unwrap();
            (ck.cert.pem(), ck.signing_key.serialize_pem())
        };
        let (ca1_pem, _) = mk_pem();
        let (ca2_pem, _) = mk_pem();
        let (c1_cert, c1_key) = mk_pem();
        let (c2_cert, c2_key) = mk_pem();

        let ca_path = dir.0.join("ca.pem");
        let cert_path = dir.0.join("client.crt");
        let key_path = dir.0.join("client.key");
        std::fs::write(&ca_path, &ca1_pem).unwrap();
        std::fs::write(&cert_path, &c1_cert).unwrap();
        std::fs::write(&key_path, &c1_key).unwrap();

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let probe_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = probe_hits.clone();
        let srv_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits = hits_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::Relaxed);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let conf = UpstreamConf {
            addrs: vec![addr.to_string()],
            sni: Some("localhost".to_string()),
            ca: Some(ca_path.to_string_lossy().into_owned()),
            client_cert: Some(cert_path.to_string_lossy().into_owned()),
            client_key: Some(key_path.to_string_lossy().into_owned()),
            health_check: Some(
                "http://localhost/?connection_timeout=200ms&read_timeout=200ms"
                    .to_string(),
            ),
            ..Default::default()
        };

        let initial = Arc::new(Upstream::new("svc", &conf, None).unwrap());
        initial.run_health_check().await.unwrap();
        assert_eq!(1, probe_hits.load(Ordering::Relaxed));

        // Rotating only `ca.pem` changes `ca_tls_files_hash` while keeping
        // `HealthProbeSpec` identical: fast path sets `skip_full_check == true`
        // so surviving healthy backends remain ready without re-probing.
        std::fs::write(&ca_path, &ca2_pem).unwrap();
        let (_, ca_plan) =
            prepare_upstream_rebuild("svc", &conf, &initial, None).unwrap();
        assert_eq!(true, ca_plan.skip_full_check);

        let provider1: Arc<dyn UpstreamProvider> = Arc::new(StubProvider(
            HashMap::from([("svc".to_string(), initial.clone())]),
        ));
        let prepared_ca = prepare_upstreams(
            &HashMap::from([("svc".to_string(), conf.clone())]),
            provider1,
            None,
        )
        .unwrap();
        assert_eq!(vec!["svc".to_string()], prepared_ca.updated_upstreams());
        let (map_ca, _) = prepared_ca.activate().await;
        let after_ca = map_ca.get("svc").unwrap().clone();
        assert_eq!(false, Arc::ptr_eq(&initial, &after_ca));
        assert_eq!(1, probe_hits.load(Ordering::Relaxed));
        let be = after_ca
            .get_backends()
            .unwrap()
            .get_backend()
            .iter()
            .next()
            .unwrap()
            .clone();
        assert_eq!(true, after_ca.get_backends().unwrap().ready(&be));

        // Rotating `client_cert` / `client_key` changes `HealthProbeSpec`:
        // rebuild takes the full check path (`skip_full_check == false`) and
        // actively probes again.
        std::fs::write(&cert_path, &c2_cert).unwrap();
        std::fs::write(&key_path, &c2_key).unwrap();
        let (_, cert_plan) =
            prepare_upstream_rebuild("svc", &conf, &after_ca, None).unwrap();
        assert_eq!(false, cert_plan.skip_full_check);

        let provider2: Arc<dyn UpstreamProvider> = Arc::new(StubProvider(
            HashMap::from([("svc".to_string(), after_ca)]),
        ));
        let prepared_cert = prepare_upstreams(
            &HashMap::from([("svc".to_string(), conf)]),
            provider2,
            None,
        )
        .unwrap();
        let (map_cert, _) = prepared_cert.activate().await;
        assert_eq!(2, probe_hits.load(Ordering::Relaxed));
        let be2 = map_cert
            .get("svc")
            .unwrap()
            .get_backends()
            .unwrap()
            .get_backend()
            .iter()
            .next()
            .unwrap()
            .clone();
        assert_eq!(
            true,
            map_cert
                .get("svc")
                .unwrap()
                .get_backends()
                .unwrap()
                .ready(&be2)
        );

        srv_task.abort();
    }
}
