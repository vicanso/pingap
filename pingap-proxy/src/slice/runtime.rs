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

use super::subrequest::{
    SLICE_ATTEMPT_HOOK_PLUGINS_KEY, SliceCacheTemplate, SliceResponseMeta,
    SliceSubrequestSpec,
};
use crate::{LOG_TARGET, Server};
use ahash::AHashMap;
use bytes::Bytes;
use http::{Method, StatusCode, header};
use parking_lot::Mutex;
use pingap_cache::HttpCache;
use pingap_core::{
    AddrStr, CacheResourceKeyspace, CacheSliceConfig, Ctx, LocationInstance,
    NamedPlugin, PluginChainFlags, SliceSlot,
};
use pingora::cache::CachePhase;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::http::HttpTask;
use pingora::protocols::http::subrequest::server::SubrequestHandle;
use pingora::proxy::subrequest::{BodyMode, Ctx as SubrequestCtx};
use pingora::proxy::{ProxyHttp, Session};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::debug;

/// Stream abstraction for one opened slice subrequest, hiding Pingora's
/// `SubrequestHandle` and `HttpTask` channels from `Cache Slice` orchestration.
pub(crate) trait SliceSubrequestStream: Sized {
    fn response_header(&self) -> &ResponseHeader;
    fn meta(&self) -> SliceResponseMeta;
    async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>>;
    fn take_proxy_error(&mut self) -> Option<pingora::BError>;
    async fn finish_drained(self);
    fn drain(self);
    async fn abort(self);
}

/// Narrow internal seam decoupling `Cache Slice` orchestration from `&Server`
/// and `&mut Session`.
///
/// Production uses [`ServerSliceRuntime`] (Pingora subrequests + [`HttpCache`] +
/// downstream filters); unit tests plug in `FakeSliceRuntime` for deterministic
/// in-memory verification without sockets or `Server`.
pub(crate) trait SliceRuntime {
    type Sub: SliceSubrequestStream;

    fn req_header(&self) -> &RequestHeader;
    fn slice_size(&self) -> usize;

    async fn open_slice(
        &mut self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> pingora::Result<Self::Sub>;

    async fn evict_slice_slot(&mut self, slot: SliceSlot);
    async fn purge_all_slices(&mut self);

    fn record_upstream_from_meta(
        &self,
        meta: &SliceResponseMeta,
        ctx: &mut Ctx,
    );

    async fn send_downstream_header(
        &mut self,
        ctx: &mut Ctx,
        meta: &SliceResponseMeta,
        header: ResponseHeader,
        end_of_stream: bool,
    ) -> pingora::Result<()>;

    async fn write_downstream_chunk(
        &mut self,
        ctx: &mut Ctx,
        chunk: Bytes,
    ) -> pingora::Result<()>;

    async fn finish_downstream_body(
        &mut self,
        ctx: &mut Ctx,
    ) -> pingora::Result<()>;

    fn disable_keepalive(&mut self);
}

pub(super) struct PingoraSliceStream {
    spec: Arc<SliceSubrequestSpec>,
    header: ResponseHeader,
    handle: SubrequestHandle,
    join: tokio::task::JoinHandle<()>,
    eos: bool,
}

impl SliceSubrequestStream for PingoraSliceStream {
    fn response_header(&self) -> &ResponseHeader {
        &self.header
    }

    fn meta(&self) -> SliceResponseMeta {
        let mut meta = self.spec.outcome.lock().clone();
        meta.slice_index = self.spec.slice_index;
        meta.slice_start = self.spec.slice_start;
        meta
    }

    async fn next_body_chunk(&mut self) -> pingora::Result<Option<Bytes>> {
        if self.eos {
            return Ok(None);
        }
        while let Some(task) = self.handle.rx.recv().await {
            match task {
                HttpTask::Header(..) | HttpTask::Trailer(_) => continue,
                HttpTask::Body(Some(data), eos)
                | HttpTask::UpgradedBody(Some(data), eos) => {
                    self.eos = eos;
                    return Ok(Some(data));
                },
                HttpTask::Body(None, eos)
                | HttpTask::UpgradedBody(None, eos) => {
                    if eos {
                        self.eos = true;
                        return Ok(None);
                    }
                },
                HttpTask::Done => {
                    self.eos = true;
                    return Ok(None);
                },
                HttpTask::Failed(err) => return Err(err),
            }
        }
        self.eos = true;
        Ok(None)
    }

    fn take_proxy_error(&mut self) -> Option<pingora::BError> {
        self.handle.subreq_proxy_error.try_recv().ok()
    }

    async fn finish_drained(mut self) {
        while !self.eos && self.handle.rx.recv().await.is_some() {}
        if let Ok(err) = self.handle.subreq_proxy_error.try_recv() {
            debug!(
                target: LOG_TARGET,
                error = %err,
                "slice subrequest completed with proxy error"
            );
        }
        drop(self.handle.tx);
        let _ = self.join.await;
    }

    fn drain(self) {
        let join = self.join;
        let drain_handle = self.handle.drain_tasks();
        tokio::spawn(async move {
            let _ = drain_handle.await;
            let _ = join.await;
        });
    }

    async fn abort(self) {
        drop(self.handle);
        let mut join = self.join;
        if tokio::time::timeout(Duration::from_secs(1), &mut join)
            .await
            .is_err()
        {
            tokio::spawn(async move {
                let _ = join.await;
            });
        }
    }
}

fn sanitize_subrequest_header(
    main_req: &RequestHeader,
    force_get: bool,
) -> RequestHeader {
    let mut req = main_req.clone();
    if force_get {
        req.set_method(Method::GET);
    }
    req.remove_header(&header::RANGE);
    req.remove_header(&header::IF_RANGE);
    req.remove_header(&header::IF_MATCH);
    req.remove_header(&header::IF_NONE_MATCH);
    req.remove_header(&header::IF_MODIFIED_SINCE);
    req.remove_header(&header::IF_UNMODIFIED_SINCE);
    req.remove_header(&header::ACCEPT_ENCODING);
    req.remove_header(&header::CONTENT_LENGTH);
    req.remove_header(&header::TRANSFER_ENCODING);
    req
}

pub(super) struct SliceRequestTemplate {
    sanitized_req: RequestHeader,
    slice_cfg: CacheSliceConfig,
    cache_template: SliceCacheTemplate,
    keyspace: CacheResourceKeyspace,
    location_name: Arc<str>,
    location_instance: Arc<dyn LocationInstance>,
    upstream_name: Arc<str>,
    max_retries: Option<u8>,
    max_retry_window: Option<Duration>,
    client_ip: Option<AddrStr>,
    remote_addr: Option<AddrStr>,
    remote_port: Option<u16>,
    server_addr: Option<AddrStr>,
    server_port: Option<u16>,
    variables: Option<AHashMap<String, String>>,
    plugins: Option<Arc<[NamedPlugin]>>,
    plugin_flags: PluginChainFlags,
    attempt_hook_plugins: Option<Arc<[NamedPlugin]>>,
    started_at: Instant,
}

fn select_attempt_hook_plugins(
    server: &Server,
    ctx: &Ctx,
) -> Option<Arc<[NamedPlugin]>> {
    let plugins = ctx.plugins.as_ref()?;
    let recorded =
        ctx.get_plugin_value::<Vec<usize>>(SLICE_ATTEMPT_HOOK_PLUGINS_KEY);
    let config = server.config_manager.get_current_config();
    let selected: Vec<NamedPlugin> = plugins
        .iter()
        .enumerate()
        .filter(|(idx, (name, _))| {
            if let Some(conf) = config.plugins.get(name.as_ref()) {
                conf.get("category").and_then(|v| v.as_str())
                    == Some("credential_pool")
            } else {
                recorded.is_some_and(|indices| indices.contains(idx))
            }
        })
        .map(|(_, named)| named.clone())
        .collect();
    (!selected.is_empty()).then(|| Arc::from(selected))
}

impl SliceRequestTemplate {
    pub(super) fn from_main(
        req_header: &RequestHeader,
        ctx: &Ctx,
        attempt_hook_plugins: Option<Arc<[NamedPlugin]>>,
    ) -> Option<Self> {
        let cache = ctx.cache.as_ref()?;
        let slice_cfg = cache.slice.clone()?;
        let location_instance = ctx.upstream.location_instance.clone()?;
        // Slice subrequests always fetch slices with GET so cache keys
        // never get poisoned with empty bodies from a cold HEAD request.
        let sanitized_req = sanitize_subrequest_header(req_header, true);
        let keyspace = CacheResourceKeyspace::from_ctx(ctx, &sanitized_req)?;
        Some(Self {
            sanitized_req,
            slice_cfg,
            cache_template: SliceCacheTemplate::from_cache_info(cache),
            keyspace,
            location_name: ctx.upstream.location.clone(),
            location_instance,
            upstream_name: ctx.upstream.name.clone(),
            max_retries: ctx.upstream.max_retries,
            max_retry_window: ctx.upstream.max_retry_window,
            client_ip: ctx.conn.client_ip.clone(),
            remote_addr: ctx.conn.remote_addr.clone(),
            remote_port: ctx.conn.remote_port,
            server_addr: ctx.conn.server_addr.clone(),
            server_port: ctx.conn.server_port,
            variables: ctx.features.as_ref().and_then(|f| f.variables.clone()),
            plugins: ctx.plugins.clone(),
            plugin_flags: ctx.plugin_flags,
            attempt_hook_plugins,
            started_at: ctx.timing.created_at,
        })
    }

    fn build_spec(
        &self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> Arc<SliceSubrequestSpec> {
        let slice_size = self.slice_cfg.slice_size as u64;
        let slice_start = u64::from(slice_index).saturating_mul(slice_size);
        let slice_end = slice_start.saturating_add(slice_size - 1);
        Arc::new(SliceSubrequestSpec {
            slice_index,
            slice_start,
            slice_end,
            sub_range,
            force_expired,
            req_header: self.sanitized_req.clone(),
            location_name: self.location_name.clone(),
            location_instance: self.location_instance.clone(),
            upstream_name: self.upstream_name.clone(),
            max_retries: self.max_retries,
            max_retry_window: self.max_retry_window,
            client_ip: self.client_ip.clone(),
            remote_addr: self.remote_addr.clone(),
            remote_port: self.remote_port,
            server_addr: self.server_addr.clone(),
            server_port: self.server_port,
            variables: self.variables.clone(),
            plugins: self.plugins.clone(),
            plugin_flags: self.plugin_flags,
            attempt_hook_plugins: self.attempt_hook_plugins.clone(),
            keyspace: self.keyspace.clone(),
            cache_template: self.cache_template.clone(),
            slice_cfg: self.slice_cfg.clone(),
            raw_header: Mutex::new(None),
            outcome: Mutex::new(SliceResponseMeta {
                slice_index,
                slice_start,
                ..Default::default()
            }),
        })
    }
}

async fn recv_initial_header(
    spec: &Arc<SliceSubrequestSpec>,
    handle: &mut SubrequestHandle,
) -> pingora::Result<ResponseHeader> {
    let mut wired_header = None;
    while let Some(task) = handle.rx.recv().await {
        match task {
            HttpTask::Header(hdr, _eos) => {
                if hdr.status.is_informational()
                    && hdr.status != StatusCode::SWITCHING_PROTOCOLS
                {
                    continue;
                }
                wired_header = Some(*hdr);
                break;
            },
            HttpTask::Failed(err) => return Err(err),
            HttpTask::Done => break,
            HttpTask::Body(..)
            | HttpTask::UpgradedBody(..)
            | HttpTask::Trailer(_) => {
                break;
            },
        }
    }
    if wired_header.is_none()
        && let Ok(err) = handle.subreq_proxy_error.try_recv()
    {
        return Err(err);
    }
    if let Some(raw_hdr) = spec.raw_header.lock().clone() {
        return Ok(raw_hdr);
    }
    wired_header.ok_or_else(|| {
        pingora::Error::explain(
            pingora::ErrorType::ReadError,
            "slice subrequest closed before sending response header",
        )
    })
}

fn copy_upstream_meta(
    meta: &SliceResponseMeta,
    ctx: &mut Ctx,
    started_at: Instant,
) {
    if let Some(name) = &meta.upstream_name {
        ctx.upstream.name = name.clone();
    }
    if let Some(addr) = &meta.upstream_address {
        ctx.upstream.address = addr.clone();
    }
    if let Some(status) = meta.upstream_status {
        ctx.upstream.status = Some(status);
    }
    if meta.upstream_address.is_some()
        && !matches!(
            meta.cache_phase,
            Some(CachePhase::Hit | CachePhase::StaleUpdating)
        )
    {
        ctx.timing.upstream_response = Some(
            i32::try_from(started_at.elapsed().as_millis()).unwrap_or(i32::MAX),
        );
    }
}

pub(super) fn apply_slice_cache_headers(
    meta: &SliceResponseMeta,
    resp: &mut ResponseHeader,
    ctx: &mut Ctx,
) {
    if let Some(phase) = meta.cache_phase {
        if let Some(observer) =
            ctx.cache.as_mut().and_then(|c| c.observer.take())
        {
            observer.on_cache_phase(phase);
        }
        crate::cache::apply_cache_headers_from_values(
            phase.as_str(),
            meta.lookup_duration,
            meta.lock_duration,
            resp,
            ctx,
        );
    }
}

pub(super) struct ServerSliceRuntime<'a> {
    pub(super) server: &'a Server,
    pub(super) session: &'a mut Session,
    pub(super) tpl: SliceRequestTemplate,
    pub(super) header_sent: bool,
}

impl<'a> ServerSliceRuntime<'a> {
    pub(super) fn try_new(
        server: &'a Server,
        session: &'a mut Session,
        ctx: &mut Ctx,
    ) -> Option<Self> {
        if ctx.state.internal_subrequest || session.subrequest_spawner.is_none()
        {
            return None;
        }
        if let Some(cache) = ctx.cache.as_mut() {
            cache.settle_key_query(session.req_header());
        }
        let attempt_hook_plugins = select_attempt_hook_plugins(server, ctx);
        let tpl = SliceRequestTemplate::from_main(
            session.req_header(),
            ctx,
            attempt_hook_plugins,
        )?;
        Some(Self {
            server,
            session,
            tpl,
            header_sent: false,
        })
    }
}

impl SliceRuntime for ServerSliceRuntime<'_> {
    type Sub = PingoraSliceStream;

    fn req_header(&self) -> &RequestHeader {
        self.session.req_header()
    }

    fn slice_size(&self) -> usize {
        self.tpl.slice_cfg.slice_size
    }

    async fn open_slice(
        &mut self,
        slice_index: u32,
        sub_range: Option<(usize, usize)>,
        force_expired: bool,
    ) -> pingora::Result<Self::Sub> {
        let spawner =
            self.session.subrequest_spawner.as_ref().ok_or_else(|| {
                pingora::Error::explain(
                    pingora::ErrorType::InternalError,
                    "subrequest spawner unavailable for cache slice",
                )
            })?;
        let spec = self.tpl.build_spec(slice_index, sub_range, force_expired);
        let sub_ctx = SubrequestCtx::builder()
            .body_mode(BodyMode::NoBody)
            .user_ctx(Box::new(Arc::clone(&spec)))
            .build();
        let (prepared, mut handle) =
            spawner.create_subrequest(self.session.as_downstream(), sub_ctx);
        let join = tokio::spawn(prepared.run());
        match recv_initial_header(&spec, &mut handle).await {
            Ok(header) => Ok(PingoraSliceStream {
                spec,
                header,
                handle,
                join,
                eos: false,
            }),
            Err(err) => {
                let drain_handle = handle.drain_tasks();
                tokio::spawn(async move {
                    let _ = drain_handle.await;
                    let _ = join.await;
                });
                Err(err)
            },
        }
    }

    async fn evict_slice_slot(&mut self, slot: SliceSlot) {
        if let Some(http_cache) = self
            .tpl
            .slice_cfg
            .storage
            .as_any()
            .downcast_ref::<HttpCache>()
        {
            let _ =
                http_cache.remove_slice_slot(&self.tpl.keyspace, slot).await;
        }
    }

    async fn purge_all_slices(&mut self) {
        if let Some(http_cache) = self
            .tpl
            .slice_cfg
            .storage
            .as_any()
            .downcast_ref::<HttpCache>()
        {
            let _ = http_cache.purge_slices(&self.tpl.keyspace).await;
        }
    }

    fn record_upstream_from_meta(
        &self,
        meta: &SliceResponseMeta,
        ctx: &mut Ctx,
    ) {
        copy_upstream_meta(meta, ctx, self.tpl.started_at);
    }

    async fn send_downstream_header(
        &mut self,
        ctx: &mut Ctx,
        meta: &SliceResponseMeta,
        mut header: ResponseHeader,
        end_of_stream: bool,
    ) -> pingora::Result<()> {
        copy_upstream_meta(meta, ctx, self.tpl.started_at);
        apply_slice_cache_headers(meta, &mut header, ctx);
        self.server
            .response_filter(self.session, &mut header, ctx)
            .await?;
        self.header_sent = true;
        self.session
            .write_response_header(Box::new(header), end_of_stream)
            .await
            .map_err(|e| e.into_down())?;
        if end_of_stream {
            self.session
                .as_mut()
                .finish_body()
                .await
                .map_err(|e| e.into_down())?;
        }
        Ok(())
    }

    async fn write_downstream_chunk(
        &mut self,
        ctx: &mut Ctx,
        chunk: Bytes,
    ) -> pingora::Result<()> {
        let mut opt = Some(chunk);
        if let Some(delay) = self.server.response_body_filter(
            self.session,
            &mut opt,
            false,
            ctx,
        )? {
            tokio::time::sleep(delay).await;
        }
        if opt.as_ref().is_some_and(|b| !b.is_empty()) {
            self.session
                .write_response_body(opt, false)
                .await
                .map_err(|e| e.into_down())?;
        }
        Ok(())
    }

    async fn finish_downstream_body(
        &mut self,
        ctx: &mut Ctx,
    ) -> pingora::Result<()> {
        let mut end_chunk = None;
        if let Some(delay) = self.server.response_body_filter(
            self.session,
            &mut end_chunk,
            true,
            ctx,
        )? {
            tokio::time::sleep(delay).await;
        }
        self.session
            .write_response_body(end_chunk, true)
            .await
            .map_err(|e| e.into_down())?;
        self.session
            .as_mut()
            .finish_body()
            .await
            .map_err(|e| e.into_down())?;
        Ok(())
    }

    fn disable_keepalive(&mut self) {
        self.session.set_keepalive(None);
    }
}
