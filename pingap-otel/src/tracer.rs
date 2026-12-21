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

use super::provider;
use async_trait::async_trait;
use opentelemetry::{
    Key, KeyValue,
    global::{self, BoxedTracer},
    propagation::{TextMapCompositePropagator, TextMapPropagator},
    trace::TracerProvider,
};
use opentelemetry_otlp::tonic_types::metadata::MetadataMap;
use opentelemetry_otlp::{
    Compression, WithExportConfig, WithHttpConfig, WithTonicConfig,
};
use opentelemetry_sdk::{
    Resource,
    propagation::{BaggagePropagator, TraceContextPropagator},
    trace::{BatchConfigBuilder, RandomIdGenerator, Sampler},
};

use pingap_util::parse_duration;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;
use tracing::{error, info, warn};
use url::Url;

const LOG_TARGET: &str = "pingap::otel";
/// Default configuration values
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_ATTRIBUTES: u32 = 16;
const DEFAULT_MAX_EVENTS: u32 = 16;
const DEFAULT_MAX_QUEUE_SIZE: usize = 2048;
const DEFAULT_SCHEDULED_DELAY: Duration = Duration::from_secs(5);
const DEFAULT_MAX_EXPORT_BATCH_SIZE: usize = 512;
const DEFAULT_MAX_EXPORT_TIMEOUT: Duration = Duration::from_secs(30);

static RESOURCE_ATTRIBUTES: LazyLock<RwLock<Vec<(String, String)>>> =
    LazyLock::new(|| RwLock::new(Vec::new()));

/// Sets the process-wide deployment resource attributes applied to every
/// tracer provider created at startup or on hot reload (`basic.labels`,
/// `service.namespace`, `service.version`).
pub fn set_resource_attributes(attributes: Vec<(String, String)>) {
    let mut guard = RESOURCE_ATTRIBUTES
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = attributes;
}

/// Returns the currently configured process-wide deployment resource attributes.
pub fn current_resource_attributes() -> Vec<(String, String)> {
    RESOURCE_ATTRIBUTES
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn shutdown_provider_sync(
    name: &str,
    retired: &provider::InstanceTracerProvider,
) {
    match retired.shutdown() {
        Ok(()) => info!(
            target: LOG_TARGET,
            name, "opentelemetry shutdown success"
        ),
        Err(error) => error!(
            target: LOG_TARGET,
            name, error, "opentelemetry shutdown fail"
        ),
    }
}

pub(crate) fn spawn_provider_shutdown(
    name: String,
    retired: Arc<provider::InstanceTracerProvider>,
) {
    if let Err(err) = std::thread::Builder::new()
        .name("otel-shutdown".to_string())
        .spawn(move || shutdown_provider_sync(&name, &retired))
    {
        error!(
            target: LOG_TARGET,
            error = %err,
            "failed to spawn opentelemetry shutdown thread"
        );
    }
}

/// Which requests are traced.
#[derive(Debug, Clone, Copy, PartialEq)]
enum SamplerKind {
    AlwaysOn,
    AlwaysOff,
    /// A share of the traces, by their id.
    TraceIdRatio,
    /// As the caller decided, where it sent a trace of its own, and by
    /// the sampler named after it otherwise.
    ParentBasedAlwaysOn,
    ParentBasedAlwaysOff,
    ParentBasedTraceIdRatio,
}

impl SamplerKind {
    fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "always_on" => Self::AlwaysOn,
            "always_off" => Self::AlwaysOff,
            "traceidratio" => Self::TraceIdRatio,
            "parentbased_always_on" => Self::ParentBasedAlwaysOn,
            "parentbased_always_off" => Self::ParentBasedAlwaysOff,
            "parentbased_traceidratio" => Self::ParentBasedTraceIdRatio,
            _ => return None,
        })
    }

    fn sampler(self, ratio: f64) -> Sampler {
        match self {
            Self::AlwaysOn => Sampler::AlwaysOn,
            Self::AlwaysOff => Sampler::AlwaysOff,
            Self::TraceIdRatio => Sampler::TraceIdRatioBased(ratio),
            Self::ParentBasedAlwaysOn => {
                Sampler::ParentBased(Box::new(Sampler::AlwaysOn))
            },
            Self::ParentBasedAlwaysOff => {
                Sampler::ParentBased(Box::new(Sampler::AlwaysOff))
            },
            Self::ParentBasedTraceIdRatio => Sampler::ParentBased(Box::new(
                Sampler::TraceIdRatioBased(ratio),
            )),
        }
    }
}

/// How the spans are sent.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ExportProtocol {
    /// OTLP over gRPC, to port 4317 by convention.
    Grpc,
    /// OTLP over HTTP with a protobuf body, to `/v1/traces` on port 4318
    /// by convention: for a collector behind a proxy that does not pass
    /// gRPC, or a service that only takes this.
    Http,
}

/// `Name:Value` as its two parts, where it is a header.
fn parse_header(value: &str) -> Option<(String, String)> {
    let (name, value) = value.split_once(':')?;
    let name = http::HeaderName::from_bytes(name.trim().as_bytes()).ok()?;
    let value = http::HeaderValue::from_str(value.trim()).ok()?;
    Some((name.to_string(), value.to_str().ok()?.to_string()))
}

/// What of the parameters of an exporter url is wrong, for the ones that
/// are refused when they are: `sampler`, `sample_ratio`, `protocol` and
/// `header`. A sampler that is not known would otherwise be every
/// request traced, where one in a hundred was asked for.
///
/// The parameters that were there before these are read as they always
/// were: one that does not parse leaves its default in place.
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    // What is no url has none of these parameters. It is left to the
    // exporter, which reports what it makes of it when it starts, as it
    // always did: a process that started with such a value still does.
    let Ok(url) = Url::parse(endpoint) else {
        return Ok(());
    };
    let mut sampler = SamplerKind::AlwaysOn;
    let mut ratio = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sampler" => {
                if let Some(kind) = SamplerKind::parse(&value) {
                    sampler = kind;
                }
            },
            "sample_ratio" => ratio = Some(value.to_string()),
            _ => {},
        }
        let valid = match key.as_ref() {
            "sampler" => SamplerKind::parse(&value).is_some(),
            "sample_ratio" => value
                .parse::<f64>()
                .is_ok_and(|ratio| (0.0..=1.0).contains(&ratio)),
            "protocol" => matches!(
                value.to_ascii_lowercase().as_str(),
                "grpc" | "http" | "http/protobuf"
            ),
            // Its value is not put into the message: a token.
            "header" => {
                if parse_header(&value).is_none() {
                    return Err("otlp exporter: header should be Name:Value"
                        .to_string());
                }
                true
            },
            _ => true,
        };
        if !valid {
            return Err(format!("otlp exporter: {key}({value}) is invalid"));
        }
    }
    // A ratio that no sampler goes by: every request would be traced,
    // where a share of them was asked for.
    if let Some(ratio) = ratio
        && !matches!(
            sampler,
            SamplerKind::TraceIdRatio | SamplerKind::ParentBasedTraceIdRatio
        )
    {
        return Err(format!(
            "otlp exporter: sample_ratio({ratio}) needs sampler=traceidratio or parentbased_traceidratio"
        ));
    }
    Ok(())
}

/// `endpoint` without its parameters, which is what may be shown of it:
/// a `header` among them is a credential.
pub fn endpoint_without_query(endpoint: &str) -> &str {
    endpoint.split(['?', '#']).next().unwrap_or_default()
}

/// Configuration for the tracer service
#[derive(Debug, Clone)]
pub struct TracerConfig {
    /// Timeout duration for exporting spans
    timeout: Duration,
    /// Maximum number of attributes allowed per span
    max_attributes: u32,
    /// Maximum number of events allowed per span
    max_events: u32,
    /// Maximum size of the span queue before dropping
    max_queue_size: usize,
    /// Delay between scheduled exports of spans
    scheduled_delay: Duration,
    /// Maximum number of spans to export in a single batch
    max_export_batch_size: usize,
    /// Maximum timeout duration for exporting a batch
    max_export_timeout: Duration,
    /// Enable Jaeger propagation format support
    support_jaeger_propagator: bool,
    /// Enable W3C Baggage propagation format support
    support_baggage_propagator: bool,
    compression: Option<Compression>,
    /// Which requests are traced: all of them, where nothing is said.
    sampler: SamplerKind,
    /// The share a ratio sampler takes, from 0 to 1.
    sample_ratio: f64,
    protocol: ExportProtocol,
    /// Headers of each export: what a collector asks for to take it.
    headers: Vec<(String, String)>,
    /// `max_export_timeout` was given. The batch processor has no such
    /// setting to pass it to: said once, when the service starts.
    max_export_timeout_set: bool,
}

impl Default for TracerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            max_attributes: DEFAULT_MAX_ATTRIBUTES,
            max_events: DEFAULT_MAX_EVENTS,
            max_queue_size: DEFAULT_MAX_QUEUE_SIZE,
            scheduled_delay: DEFAULT_SCHEDULED_DELAY,
            max_export_batch_size: DEFAULT_MAX_EXPORT_BATCH_SIZE,
            max_export_timeout: DEFAULT_MAX_EXPORT_TIMEOUT,
            support_jaeger_propagator: false,
            support_baggage_propagator: false,
            compression: None,
            sampler: SamplerKind::AlwaysOn,
            sample_ratio: 1.0,
            protocol: ExportProtocol::Grpc,
            headers: vec![],
            max_export_timeout_set: false,
        }
    }
}

/// Service for managing OpenTelemetry tracing
///
/// This service handles the configuration and lifecycle of OpenTelemetry tracing,
/// including span export to a collector endpoint.
///
/// # Fields
/// * `name` - The service name used for identifying traces
/// * `endpoint` - The OpenTelemetry collector endpoint URL
/// * `config` - Configuration options for the tracer
#[derive(Debug)]
pub struct TracerService {
    name: String,
    endpoint: String,
    config: TracerConfig,
    /// What every span of this process is from, beyond the name of its
    /// service: the labels of the deployment.
    attributes: Vec<(String, String)>,
}

impl TracerService {
    /// Creates a new TracerService builder
    pub fn builder() -> TracerServiceBuilder {
        TracerServiceBuilder::default()
    }

    /// Creates a new TracerService with default configuration
    pub fn new(name: &str, endpoint: &str) -> Self {
        Self::builder().name(name).endpoint(endpoint).build()
    }

    /// Adds attributes to the resource the spans are reported for, each a
    /// key and a value: `cluster` and `sh-prod`. With several deployments
    /// that report to one collector, they are what tells them apart.
    #[must_use]
    pub fn with_attributes(mut self, attributes: &[(String, String)]) -> Self {
        self.attributes.extend(attributes.iter().cloned());
        self
    }
}

/// Builder for TracerService
#[derive(Default)]
pub struct TracerServiceBuilder {
    name: Option<String>,
    endpoint: Option<String>,
    config: TracerConfig,
}

impl TracerServiceBuilder {
    /// Sets the service name for the tracer
    ///
    /// # Arguments
    /// * `name` - The name of the service
    #[must_use]
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_string());
        self
    }

    /// Sets the endpoint URL for the tracer and parses any configuration from query parameters
    ///
    /// # Arguments
    /// * `endpoint` - The endpoint URL string
    #[must_use]
    pub fn endpoint(mut self, endpoint: &str) -> Self {
        self.endpoint = Some(endpoint.to_string());
        if let Ok(info) = Url::parse(endpoint) {
            self.parse_query_params(&info);
        }
        self
    }

    /// Parses configuration options from URL query parameters
    ///
    /// # Arguments
    /// * `url` - The parsed URL containing query parameters
    fn parse_query_params(&mut self, url: &Url) {
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "timeout" => {
                    if let Ok(v) = parse_duration(&value) {
                        self.config.timeout = v;
                    }
                },
                "max_queue_size" => {
                    if let Ok(v) = value.parse::<usize>() {
                        self.config.max_queue_size = v;
                    }
                },
                "scheduled_delay" => {
                    if let Ok(v) = parse_duration(&value) {
                        self.config.scheduled_delay = v;
                    }
                },
                "max_export_batch_size" => {
                    if let Ok(v) = value.parse::<usize>() {
                        self.config.max_export_batch_size = v;
                    }
                },
                "max_export_timeout" => {
                    self.config.max_export_timeout_set = true;
                    if let Ok(v) = parse_duration(&value) {
                        self.config.max_export_timeout = v;
                    }
                },
                "sampler" => {
                    if let Some(sampler) = SamplerKind::parse(&value) {
                        self.config.sampler = sampler;
                    }
                },
                "sample_ratio" => {
                    if let Ok(ratio) = value.parse::<f64>()
                        && (0.0..=1.0).contains(&ratio)
                    {
                        self.config.sample_ratio = ratio;
                    }
                },
                "protocol" => {
                    self.config.protocol =
                        match value.to_ascii_lowercase().as_str() {
                            "http" | "http/protobuf" => ExportProtocol::Http,
                            _ => ExportProtocol::Grpc,
                        };
                },
                "header" => {
                    if let Some(header) = parse_header(&value) {
                        self.config.headers.push(header);
                    }
                },
                "max_attributes" => {
                    if let Ok(v) = value.parse::<u32>() {
                        self.config.max_attributes = v;
                    }
                },
                "max_events" => {
                    if let Ok(v) = value.parse::<u32>() {
                        self.config.max_events = v;
                    }
                },
                "jaeger" => {
                    self.config.support_jaeger_propagator = true;
                },
                "baggage" => {
                    self.config.support_baggage_propagator = true;
                },
                "compression" => {
                    if value.to_lowercase() == "zstd" {
                        self.config.compression = Some(Compression::Zstd);
                    } else {
                        self.config.compression = Some(Compression::Gzip);
                    }
                },
                _ => {},
            }
        }
    }

    /// Builds and returns a new TracerService with the configured options
    pub fn build(self) -> TracerService {
        TracerService {
            name: self.name.unwrap_or_else(|| "default".to_string()),
            endpoint: self
                .endpoint
                .unwrap_or_else(|| "http://localhost:4317".to_string()),
            config: self.config,
            attributes: vec![],
        }
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn write_hex_lower(bytes: &[u8], out: &mut [u8]) {
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (byte, pair) in bytes.iter().zip(pairs) {
        pair[0] = HEX_LOWER[(byte >> 4) as usize];
        pair[1] = HEX_LOWER[(byte & 0x0f) as usize];
    }
}

#[inline]
fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn decode_hex_16(hex: &str) -> Option<[u8; 16]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = [0u8; 16];
    for (dst, pair) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Stack-encodes a 16-byte [`TraceId`](opentelemetry::trace::TraceId) as 32
/// lowercase ASCII hex bytes without heap allocation.
#[inline]
pub fn trace_id_hex(trace_id: opentelemetry::trace::TraceId) -> [u8; 32] {
    let mut out = [0u8; 32];
    write_hex_lower(&trace_id.to_bytes(), &mut out);
    out
}

/// Stack-encodes an 8-byte [`SpanId`](opentelemetry::trace::SpanId) as 16
/// lowercase ASCII hex bytes without heap allocation.
#[inline]
pub fn span_id_hex(span_id: opentelemetry::trace::SpanId) -> [u8; 16] {
    let mut out = [0u8; 16];
    write_hex_lower(&span_id.to_bytes(), &mut out);
    out
}

/// Stack-allocated trace identifier and flags extracted from a client's
/// incoming W3C `traceparent` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTraceparent {
    /// 16-byte W3C trace identifier.
    pub trace_id: [u8; 16],
    /// 8-bit W3C trace flags.
    pub flags: u8,
}

impl ClientTraceparent {
    /// Parses `version-trace_id-span_id-flags` into stack bytes without heap
    /// allocation, returning `None` if malformed.
    #[inline]
    pub fn parse(header: &str) -> Option<Self> {
        let mut parts = header.trim().split('-');
        let (_version, trace_id_hex, _span_id, flags_hex) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let trace_id = decode_hex_16(trace_id_hex)?;
        let flags = u8::from_str_radix(flags_hex, 16).ok()?;
        Some(Self { trace_id, flags })
    }
}

fn prepare_injection_context(
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<ClientTraceparent>,
) -> Option<opentelemetry::Context> {
    use opentelemetry::trace::{SpanContext, TraceContextExt, TraceFlags};
    if !span_context.is_valid() {
        return None;
    }
    let client_flags = client_traceparent.and_then(|client| {
        (client.trace_id == span_context.trace_id().to_bytes())
            .then_some(client.flags)
    });
    // A span that is not sampled is not exported, and no parent to hang
    // anything from. Where the client has a trace of its own, the
    // upstream is left with the client's `traceparent` as it came: what
    // it records hangs from the client's span. Told the id of the span
    // that was dropped, it recorded spans whose parent was nowhere.
    if client_flags.is_some() && !span_context.is_sampled() {
        return None;
    }
    let span_context = match client_flags {
        Some(flags) => SpanContext::new(
            span_context.trace_id(),
            span_context.span_id(),
            TraceFlags::new(flags),
            true,
            span_context.trace_state().clone(),
        ),
        None => span_context.clone(),
    };
    Some(opentelemetry::Context::new().with_remote_span_context(span_context))
}

fn inject_span_context_with(
    name: Option<&str>,
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<ClientTraceparent>,
    injector: &mut dyn opentelemetry::propagation::Injector,
) {
    let Some(cx) = prepare_injection_context(span_context, client_traceparent)
    else {
        return;
    };
    if let Some(name) = name
        && let Some(provider) = provider::get_provider(name)
    {
        provider.propagator().inject_context(&cx, injector);
        return;
    }
    global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&cx, injector);
    });
}

/// Injects `span_context` using an already-resolved [`TextMapCompositePropagator`]
/// and pre-parsed [`ClientTraceparent`], avoiding any `TRACER_PROVIDER_MAP`
/// lookup or string allocation on the hot path.
#[inline]
pub fn inject_span_context_with_propagator(
    propagator: &TextMapCompositePropagator,
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<ClientTraceparent>,
    injector: &mut dyn opentelemetry::propagation::Injector,
) {
    let Some(cx) = prepare_injection_context(span_context, client_traceparent)
    else {
        return;
    };
    propagator.inject_context(&cx, injector);
}

/// Injects `span_context` using a pre-parsed [`ClientTraceparent`] for the
/// named provider `name`, falling back to the global propagator when absent.
#[inline]
pub fn inject_span_context_with_client_for(
    name: &str,
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<ClientTraceparent>,
    injector: &mut dyn opentelemetry::propagation::Injector,
) {
    inject_span_context_with(
        Some(name),
        span_context,
        client_traceparent,
        injector,
    );
}

/// Extracts the OpenTelemetry context from HTTP `headers` using the propagator
/// registered for the named tracer provider `name`, falling back to the global
/// propagator if no provider is registered under that name.
pub fn extract_header_context(
    name: &str,
    headers: &http::HeaderMap,
) -> opentelemetry::Context {
    if let Some(provider) = provider::get_provider(name) {
        return provider.extract_header_context(headers);
    }
    let extractor = opentelemetry_http::HeaderExtractor(headers);
    global::get_text_map_propagator(|propagator| propagator.extract(&extractor))
}

/// Writes the context of a span through `injector`, in the formats the
/// configured propagators carry for the provider `name`, falling back to the
/// global propagator if no provider is registered under `name`.
pub fn inject_span_context_for(
    name: &str,
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<&str>,
    injector: &mut dyn opentelemetry::propagation::Injector,
) {
    inject_span_context_with(
        Some(name),
        span_context,
        client_traceparent.and_then(ClientTraceparent::parse),
        injector,
    );
}

/// Writes the context of a span through `injector`, in the formats the
/// configured propagators carry: `traceparent` and `tracestate`, and the
/// Jaeger and baggage headers where those were asked for.
///
/// It is what a request to an upstream needs so that the spans the
/// upstream starts are children of the proxy's.
///
/// `client_traceparent` is the `traceparent` the request came with. Where
/// the span continues that trace, the flags of the client are passed on
/// and not the span's own. With the sampler that traces everything, which
/// is the one there is unless another is asked for, every span of the
/// proxy is sampled: told so, an upstream that samples what its parent
/// sampled would record a trace the client had decided not to. A sampler
/// that goes by the parent comes to the flags of the client by itself.
pub fn inject_span_context(
    span_context: &opentelemetry::trace::SpanContext,
    client_traceparent: Option<&str>,
    injector: &mut dyn opentelemetry::propagation::Injector,
) {
    inject_span_context_with(
        None,
        span_context,
        client_traceparent.and_then(ClientTraceparent::parse),
        injector,
    );
}

/// The resource the spans of the service `name` are reported for: its
/// name, what the environment says of it (`OTEL_RESOURCE_ATTRIBUTES`),
/// and `attributes`. Where the environment has a key the attributes
/// have as well, the environment stays: it was the only way to say such
/// a thing before, and who had set `service.version` there would have
/// found it written over.
fn resource_of(name: &str, attributes: &[(String, String)]) -> Resource {
    let named =
        || Resource::builder().with_service_name(get_service_name(name));
    let from_environment = named().build();
    let added = attributes
        .iter()
        .filter(|(key, _)| {
            from_environment.get(&Key::new(key.clone())).is_none()
        })
        .map(|(key, value)| KeyValue::new(key.clone(), value.clone()));
    named().with_attributes(added).build()
}

/// Gets the full service name by adding the 'pingap:' prefix
///
/// # Arguments
/// * `name` - Base service name
#[inline]
fn get_service_name(name: &str) -> String {
    format!("pingap:{name}")
}

/// Looks up the active [`InstanceTracerProvider`](provider::InstanceTracerProvider)
/// for server `name`, carrying both the cached `"http_proxy"` tracer and the
/// instance's propagator for single-lookup request initialization.
#[inline]
pub fn get_tracer_provider(
    name: &str,
) -> Option<Arc<provider::InstanceTracerProvider>> {
    provider::get_provider(name)
}

/// Creates a new BoxedTracer for the given service name
///
/// # Arguments
/// * `name` - The service name to create a tracer for
///
/// # Returns
/// * `Option<BoxedTracer>` - The created tracer if successful, None otherwise
#[inline]
pub fn new_http_proxy_tracer(name: &str) -> Option<BoxedTracer> {
    if let Some(provider) = provider::get_provider(name) {
        return Some(provider.tracer("http_proxy"));
    }
    None
}

impl TracerService {
    /// Where an export over HTTP is posted: the url as it is written,
    /// less its parameters, and `/v1/traces` where it names no path.
    fn http_endpoint(&self) -> String {
        let endpoint = endpoint_without_query(&self.endpoint);
        match Url::parse(endpoint) {
            Ok(url) if url.path().is_empty() || url.path() == "/" => {
                format!("{}/v1/traces", endpoint.trim_end_matches('/'))
            },
            _ => endpoint.to_string(),
        }
    }

    fn new_exporter(
        &self,
    ) -> Result<
        opentelemetry_otlp::SpanExporter,
        opentelemetry_otlp::ExporterBuildError,
    > {
        match self.config.protocol {
            ExportProtocol::Grpc => {
                // Without the parameters, which are for this crate and
                // not for the collector: with them, an endpoint that
                // could not be used was reported with all of them, the
                // token of a `header` included.
                let mut builder = opentelemetry_otlp::SpanExporter::builder()
                    .with_tonic()
                    .with_endpoint(endpoint_without_query(&self.endpoint))
                    .with_timeout(self.config.timeout);
                if let Some(compression) = self.config.compression {
                    builder = builder.with_compression(compression);
                }
                if !self.config.headers.is_empty() {
                    let mut headers = http::HeaderMap::new();
                    for (name, value) in self.config.headers.iter() {
                        if let (Ok(name), Ok(value)) = (
                            http::HeaderName::from_bytes(name.as_bytes()),
                            http::HeaderValue::from_str(value),
                        ) {
                            headers.append(name, value);
                        }
                    }
                    builder = builder
                        .with_metadata(MetadataMap::from_headers(headers));
                }
                builder.build()
            },
            ExportProtocol::Http => {
                let headers: HashMap<String, String> =
                    self.config.headers.iter().cloned().collect();
                opentelemetry_otlp::SpanExporter::builder()
                    .with_http()
                    .with_endpoint(self.http_endpoint())
                    .with_timeout(self.config.timeout)
                    .with_headers(headers)
                    .build()
            },
        }
    }
    fn build_propagator(&self) -> TextMapCompositePropagator {
        let mut propagators: Vec<Box<dyn TextMapPropagator + Send + Sync>> =
            vec![Box::new(TraceContextPropagator::new())];
        if self.config.support_jaeger_propagator {
            // The Jaeger format is deprecated upstream in favor of
            // W3C TraceContext. It stays opt-in for deployments that
            // still send `uber-trace-id`.
            propagators.push(Box::new(crate::jaeger::Propagator::new()));
        }
        if self.config.support_baggage_propagator {
            propagators.push(Box::new(BaggagePropagator::new()));
        }
        TextMapCompositePropagator::new(propagators)
    }
    fn build_sdk_provider(
        &self,
    ) -> Result<
        (
            opentelemetry_sdk::trace::SdkTracerProvider,
            TextMapCompositePropagator,
        ),
        String,
    > {
        validate_endpoint(&self.endpoint)?;
        if self.config.max_export_timeout_set {
            warn!(
                target: LOG_TARGET,
                name = self.name,
                "max_export_timeout is not used, the time an export may take is timeout"
            );
        }
        let exporter = self.new_exporter().map_err(|e| e.to_string())?;
        let batch =
            opentelemetry_sdk::trace::BatchSpanProcessor::builder(exporter)
                .with_batch_config(
                    BatchConfigBuilder::default()
                        .with_max_queue_size(self.config.max_queue_size)
                        .with_scheduled_delay(self.config.scheduled_delay)
                        .with_max_export_batch_size(
                            self.config.max_export_batch_size,
                        )
                        // .with_max_export_timeout(
                        //     self.config.max_export_timeout,
                        // )
                        .build(),
                )
                .build();
        let tracer_provider =
            opentelemetry_sdk::trace::SdkTracerProvider::builder()
                .with_span_processor(batch)
                .with_sampler(
                    self.config.sampler.sampler(self.config.sample_ratio),
                )
                .with_id_generator(RandomIdGenerator::default())
                .with_max_attributes_per_span(self.config.max_attributes)
                .with_max_events_per_span(self.config.max_events)
                .with_resource(resource_of(&self.name, &self.attributes))
                .build();
        Ok((tracer_provider, self.build_propagator()))
    }

    fn activate_provider(
        &self,
        tracer_provider: opentelemetry_sdk::trace::SdkTracerProvider,
        propagator: TextMapCompositePropagator,
        reloaded: bool,
    ) -> (
        Arc<provider::InstanceTracerProvider>,
        Option<Arc<provider::InstanceTracerProvider>>,
    ) {
        global::set_text_map_propagator(self.build_propagator());
        let (entry, prev) = provider::upsert_provider(
            &self.name,
            Some(self.endpoint.as_str()),
            tracer_provider,
            propagator,
        );
        let msg = if reloaded {
            "opentelemetry reload success"
        } else {
            "opentelemetry init success"
        };
        info!(
            target: LOG_TARGET,
            name = self.name,
            // Without its parameters: a header among them is a
            // credential.
            endpoint = endpoint_without_query(&self.endpoint),
            protocol = ?self.config.protocol,
            sampler = ?self.config.sampler,
            sample_ratio = self.config.sample_ratio,
            support_jaeger_propagator = self.config.support_jaeger_propagator,
            support_baggage_propagator = self.config.support_baggage_propagator,
            "{msg}"
        );
        (entry, prev)
    }
}

/// Validates, builds, and atomically swaps (or removes) the live OpenTelemetry
/// tracer provider for server `name`, retiring any previous provider on a
/// dedicated OS thread so hot reloads never block Tokio worker threads.
///
/// Returns `Ok(false)` without rebuilding when the active endpoint matches.
pub fn reload_server_tracer(
    name: &str,
    endpoint: Option<&str>,
) -> Result<bool, String> {
    let endpoint = endpoint.map(str::trim).filter(|value| !value.is_empty());
    if provider::provider_endpoint(name).as_deref() == endpoint {
        return Ok(false);
    }
    let Some(endpoint) = endpoint else {
        return Ok(remove_server_tracer(name));
    };
    let attributes = current_resource_attributes();
    let service =
        TracerService::new(name, endpoint).with_attributes(&attributes);
    let (tracer_provider, propagator) = service.build_sdk_provider()?;
    let (_, prev) =
        service.activate_provider(tracer_provider, propagator, true);
    if let Some(prev) = prev {
        spawn_provider_shutdown(name.to_string(), prev);
    }
    Ok(true)
}

/// Removes the live tracer provider for server `name` and flushes/shuts down
/// its batch exporter on a background OS thread.
pub fn remove_server_tracer(name: &str) -> bool {
    let Some(prev) = provider::remove_provider(name) else {
        return false;
    };
    info!(target: LOG_TARGET, name, "opentelemetry exporter removed");
    spawn_provider_shutdown(name.to_string(), prev);
    true
}

/// Updates the process-wide deployment resource attributes and rebuilds every
/// active server tracer provider so subsequent spans carry the new identity.
///
/// Returns `Ok(vec![])` when `attributes` matches the current resource
/// attributes; otherwise returns the sorted names of the reloaded servers.
pub fn reload_resource_attributes(
    attributes: Vec<(String, String)>,
) -> Result<Vec<String>, String> {
    if attributes == current_resource_attributes() {
        return Ok(Vec::new());
    }
    let mut active = provider::active_endpoints();
    active.sort_by(|a, b| a.0.cmp(&b.0));
    let mut built = Vec::with_capacity(active.len());
    for (name, endpoint) in active {
        let service =
            TracerService::new(&name, &endpoint).with_attributes(&attributes);
        let (tracer_provider, propagator) = service.build_sdk_provider()?;
        built.push((service, tracer_provider, propagator));
    }
    set_resource_attributes(attributes);
    let mut reloaded = Vec::with_capacity(built.len());
    for (service, tracer_provider, propagator) in built {
        let name = service.name.clone();
        let (_, prev) =
            service.activate_provider(tracer_provider, propagator, true);
        if let Some(prev) = prev {
            spawn_provider_shutdown(name.clone(), prev);
        }
        reloaded.push(name);
    }
    Ok(reloaded)
}

/// Synchronously removes and shuts down all currently registered tracer
/// providers. Safe and idempotent to call from both graceful shutdown and fast
/// `SIGINT` exit paths.
pub fn shutdown_all_providers() {
    for (name, entry) in provider::take_all_providers() {
        shutdown_provider_sync(&name, &entry);
    }
}

/// Process-wide OpenTelemetry background service managing initial exporters
/// and flushing any startup or hot-reloaded providers upon shutdown.
#[derive(Debug, Default)]
pub struct OtelService {
    initial_exporters: Vec<(String, String)>,
}

impl OtelService {
    /// Creates an [`OtelService`] seeded with `(server_name, endpoint)` pairs
    /// configured at startup.
    pub fn new(initial_exporters: Vec<(String, String)>) -> Self {
        Self { initial_exporters }
    }
}

#[async_trait]
impl BackgroundService for OtelService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let attributes = current_resource_attributes();
        for (name, endpoint) in &self.initial_exporters {
            let service =
                TracerService::new(name, endpoint).with_attributes(&attributes);
            match service.build_sdk_provider() {
                Ok((tracer_provider, propagator)) => {
                    let (_, prev) = service.activate_provider(
                        tracer_provider,
                        propagator,
                        false,
                    );
                    if let Some(prev) = prev {
                        spawn_provider_shutdown(name.clone(), prev);
                    }
                },
                Err(error) => {
                    error!(
                        target: LOG_TARGET,
                        name, error, "opentelemetry init fail"
                    );
                },
            }
        }
        let _ = shutdown.changed().await;
        shutdown_all_providers();
    }
}

#[async_trait]
impl BackgroundService for TracerService {
    /// Open telemetry background service, it will schedule export data to server.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        match self.build_sdk_provider() {
            Ok((tracer_provider, propagator)) => {
                let (entry, prev) =
                    service_activate(self, tracer_provider, propagator);
                if let Some(prev) = prev {
                    spawn_provider_shutdown(self.name.clone(), prev);
                }

                let _ = shutdown.changed().await;
                if let Some(current) =
                    provider::remove_provider_if_same(&self.name, &entry)
                {
                    shutdown_provider_sync(&self.name, &current);
                }
            },
            Err(error) => {
                error!(
                    target: LOG_TARGET,
                    name = self.name,
                    error,
                    "opentelemetry init fail"
                );
            },
        }
    }
}

fn service_activate(
    service: &TracerService,
    tracer_provider: opentelemetry_sdk::trace::SdkTracerProvider,
    propagator: TextMapCompositePropagator,
) -> (
    Arc<provider::InstanceTracerProvider>,
    Option<Arc<provider::InstanceTracerProvider>>,
) {
    service.activate_provider(tracer_provider, propagator, false)
}

#[cfg(test)]
pub(crate) static OTEL_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// What the url of an exporter says beyond where it is.
    #[tokio::test]
    async fn test_exporter_params() {
        // Nothing said: every request, over gRPC, as it always was.
        let service = TracerService::new("s", "http://collector:4317");
        assert_eq!(SamplerKind::AlwaysOn, service.config.sampler);
        assert_eq!(1.0, service.config.sample_ratio);
        assert_eq!(ExportProtocol::Grpc, service.config.protocol);
        assert!(service.config.headers.is_empty());
        assert!(!service.config.max_export_timeout_set);

        let endpoint = "https://otel.test?protocol=http&sampler=parentbased_traceidratio&sample_ratio=0.1&header=Authorization:Bearer%20t0ken&header=X-Scope-OrgID:%2042&timeout=5s&max_export_timeout=1m";
        assert_eq!(Ok(()), validate_endpoint(endpoint));
        let service = TracerService::new("s", endpoint);
        assert_eq!(
            SamplerKind::ParentBasedTraceIdRatio,
            service.config.sampler
        );
        assert_eq!(0.1, service.config.sample_ratio);
        assert_eq!(ExportProtocol::Http, service.config.protocol);
        assert_eq!(
            vec![
                ("authorization".to_string(), "Bearer t0ken".to_string()),
                ("x-scope-orgid".to_string(), "42".to_string()),
            ],
            service.config.headers
        );
        assert_eq!(Duration::from_secs(5), service.config.timeout);
        assert!(service.config.max_export_timeout_set);
        // A value that does not parse still counts as set, and the
        // duration stays the default. The flag is what the startup
        // warning goes by.
        let ignored = TracerService::new(
            "s",
            "http://c:4317?max_export_timeout=soon&max_attributes=many&max_events=many",
        );
        assert!(ignored.config.max_export_timeout_set);
        assert_eq!(Duration::from_secs(30), ignored.config.max_export_timeout);
        assert_eq!(16, ignored.config.max_attributes);
        assert_eq!(16, ignored.config.max_events);
        // `zstd` either way. Anything else, a typo included, is gzip.
        assert_eq!(
            Some(Compression::Zstd),
            TracerService::new("s", "http://c:4317?compression=ZSTD")
                .config
                .compression
        );
        assert_eq!(
            Some(Compression::Gzip),
            TracerService::new("s", "http://c:4317?compression=gzip")
                .config
                .compression
        );
        assert_eq!(
            Some(Compression::Gzip),
            TracerService::new("s", "http://c:4317?compression=nope")
                .config
                .compression
        );
        // Present, whatever the value: the propagator is on.
        let flags = TracerService::new("s", "http://c:4317?jaeger=&baggage=0");
        assert!(flags.config.support_jaeger_propagator);
        assert!(flags.config.support_baggage_propagator);
        assert_eq!(
            0.0,
            TracerService::new(
                "s",
                "http://c:4317?sampler=traceidratio&sample_ratio=0"
            )
            .config
            .sample_ratio
        );
        assert_eq!(
            1.0,
            TracerService::new(
                "s",
                "http://c:4317?sampler=traceidratio&sample_ratio=1"
            )
            .config
            .sample_ratio
        );
        // Over HTTP the spans go to the path of the traces, and the
        // parameters are not part of where.
        assert_eq!("https://otel.test/v1/traces", service.http_endpoint());
        assert_eq!(
            "http://c:4318/v1/traces",
            TracerService::new("s", "http://c:4318/?protocol=http")
                .http_endpoint()
        );
        assert_eq!(
            "http://c:4318/otlp/v1/traces",
            TracerService::new(
                "s",
                "http://c:4318/otlp/v1/traces?protocol=http"
            )
            .http_endpoint()
        );
        // What is shown of it is without the token.
        assert_eq!("https://otel.test", endpoint_without_query(endpoint));
        // Both ways of sending can be built with what was said.
        assert!(service.new_exporter().is_ok());
        assert!(
            TracerService::new(
                "s",
                "http://collector:4317?header=Authorization:Bearer%20t0ken"
            )
            .new_exporter()
            .is_ok()
        );

        // Each of the samplers by its name.
        for (name, expected) in [
            ("always_on", "AlwaysOn"),
            ("always_off", "AlwaysOff"),
            ("traceidratio", "TraceIdRatioBased(0.25)"),
            ("parentbased_always_on", "ParentBased(AlwaysOn)"),
            ("parentbased_always_off", "ParentBased(AlwaysOff)"),
            (
                "ParentBased_TraceIdRatio",
                "ParentBased(TraceIdRatioBased(0.25))",
            ),
        ] {
            let sampler = SamplerKind::parse(name).expect(name).sampler(0.25);
            assert_eq!(expected, format!("{sampler:?}"), "{name}");
        }
    }

    /// The parameters that are refused when they are wrong: read as if
    /// they were not there, a sampler with a typo would trace everything.
    /// The labels of a deployment are attributes of the resource, next
    /// to the name of the service and without writing over it.
    #[test]
    fn test_resource_of() {
        let attributes = vec![
            ("cluster".to_string(), "sh-prod".to_string()),
            ("service.version".to_string(), "0.16.0".to_string()),
            // The name of the service is not one of them to set.
            ("service.name".to_string(), "other".to_string()),
        ];
        let resource = resource_of("main", &attributes);
        let get = |key: &'static str| {
            resource.get(&Key::new(key)).map(|value| value.to_string())
        };
        assert_eq!(Some("pingap:main".to_string()), get("service.name"));
        assert_eq!(Some("sh-prod".to_string()), get("cluster"));
        assert_eq!(Some("0.16.0".to_string()), get("service.version"));
        assert_eq!(None, get("env"));
        // Without any, the resource is what it was.
        let plain = resource_of("main", &[]);
        assert_eq!(
            Some("pingap:main".to_string()),
            plain.get(&Key::new("service.name")).map(|v| v.to_string())
        );
        assert_eq!(None, plain.get(&Key::new("cluster")));
    }

    #[test]
    fn test_validate_endpoint() {
        for endpoint in [
            "http://c:4317",
            "http://c:4317?sampler=always_off",
            "http://c:4317?sampler=traceidratio&sample_ratio=0",
            "http://c:4317?sample_ratio=1&sampler=parentbased_traceidratio",
            // what is no url is the exporter's to report, as it was
            "collector",
            "10.0.0.5:4317",
            "",
            "http://c:4317?protocol=grpc",
            "http://c:4318?protocol=http%2Fprotobuf",
            // what was there before is read as it was, typos and all
            "http://c:4317?timeout=soon&max_queue_size=many",
        ] {
            assert_eq!(Ok(()), validate_endpoint(endpoint), "{endpoint}");
        }
        for (endpoint, message) in [
            // a ratio that no sampler goes by
            (
                "http://c:4317?sample_ratio=0.1",
                "sample_ratio(0.1) needs sampler=traceidratio",
            ),
            (
                "http://c:4317?sampler=parentbased_always_on&sample_ratio=0.1",
                "sample_ratio(0.1) needs sampler=traceidratio",
            ),
            (
                "http://c:4317?sampler=sometimes",
                "sampler(sometimes) is invalid",
            ),
            (
                "http://c:4317?sampler=traceidratio&sample_ratio=10",
                "sample_ratio(10) is invalid",
            ),
            (
                "http://c:4317?sampler=traceidratio&sample_ratio=few",
                "sample_ratio(few) is invalid",
            ),
            ("http://c:4317?protocol=udp", "protocol(udp) is invalid"),
            (
                "http://c:4317?header=Authorization%20t0ken",
                "header should be Name:Value",
            ),
            (
                "http://c:4317?header=X%20Y:t0ken",
                "header should be Name:Value",
            ),
        ] {
            let error = validate_endpoint(endpoint).unwrap_err();
            assert!(error.contains(message), "{endpoint}: {error}");
            // a token is not part of what is reported
            assert!(!error.contains("t0ken"), "{error}");
        }
    }

    /// What an upstream is told of a span: its trace and its own id, so
    /// that what the upstream does hangs from it.
    #[test]
    fn test_inject_span_context() {
        use opentelemetry::trace::{Span, SpanContext, Tracer, TracerProvider};
        use std::collections::HashMap;

        let _guard = OTEL_TEST_LOCK.blocking_lock();

        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let provider =
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let tracer = provider.tracer("test");
        let span = tracer.start("request");
        let span_context = span.span_context().clone();

        let traceparent = |client: Option<&str>| {
            let mut headers: HashMap<String, String> = HashMap::new();
            super::inject_span_context(&span_context, client, &mut headers);
            headers.get("traceparent").cloned()
        };
        let own = |flags: &str| {
            Some(format!(
                "00-{}-{}-{flags}",
                span_context.trace_id(),
                span_context.span_id()
            ))
        };
        assert_eq!(own("01"), traceparent(None));
        // The trace of a client that chose not to sample it goes on
        // unsampled, under the span of the proxy.
        let unsampled =
            format!("00-{}-b7ad6b7169203331-00", span_context.trace_id());
        assert_eq!(own("00"), traceparent(Some(&unsampled)));
        let sampled =
            format!("00-{}-b7ad6b7169203331-01", span_context.trace_id());
        assert_eq!(own("01"), traceparent(Some(&sampled)));
        // What the client sent is of another trace, or of none: the
        // span's own flags.
        for client in [
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00",
            "not a traceparent",
            "",
        ] {
            assert_eq!(own("01"), traceparent(Some(client)), "{client}");
        }

        // A span that is not sampled - the sampler dropped it - is not
        // exported and no parent for anything. A client with a trace of
        // its own keeps its `traceparent` as it sent it: nothing is
        // written over it. A request that starts its trace here is told
        // on with the decision of the sampler.
        let dropping = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_sampler(opentelemetry_sdk::trace::Sampler::AlwaysOff)
            .build();
        let dropped = dropping.tracer("test").start("request");
        let dropped_context = dropped.span_context().clone();
        assert!(dropped_context.is_valid() && !dropped_context.is_sampled());
        let written = |client: Option<&str>| {
            let mut headers: HashMap<String, String> = HashMap::new();
            super::inject_span_context(&dropped_context, client, &mut headers);
            headers.get("traceparent").cloned()
        };
        for flags in ["01", "00"] {
            let client = format!(
                "00-{}-b7ad6b7169203331-{flags}",
                dropped_context.trace_id()
            );
            assert_eq!(None, written(Some(&client)), "{flags}");
        }
        assert_eq!(
            Some(format!(
                "00-{}-{}-00",
                dropped_context.trace_id(),
                dropped_context.span_id()
            )),
            written(None)
        );

        // No span to speak of: nothing is written.
        let mut headers: HashMap<String, String> = HashMap::new();
        super::inject_span_context(
            &SpanContext::empty_context(),
            None,
            &mut headers,
        );
        assert!(headers.is_empty());
    }

    /// No name and no endpoint are the defaults. A tracer exists only
    /// after a provider of that name has been added.
    #[test]
    fn test_builder_defaults_and_a_missing_tracer() {
        let _guard = OTEL_TEST_LOCK.blocking_lock();
        let service = TracerService::builder().build();
        assert_eq!("default", service.name);
        assert_eq!("http://localhost:4317", service.endpoint);
        assert_eq!(SamplerKind::AlwaysOn, service.config.sampler);
        assert!(new_http_proxy_tracer("no-such-exporter").is_none());

        let name = "proxy-tracer-lock";
        let service = TracerService::new(name, "http://collector:4317");
        provider::add_provider(
            name,
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
            service.build_propagator(),
        );
        assert!(new_http_proxy_tracer(name).is_some());
    }

    #[test]
    fn test_per_provider_propagator_isolation() {
        use opentelemetry::baggage::BaggageExt;
        use opentelemetry::trace::{
            Span, TraceContextExt, Tracer, TracerProvider,
        };
        use std::collections::HashMap;

        let _guard = OTEL_TEST_LOCK.blocking_lock();

        let jaeger_srv = TracerService::new(
            "iso-jaeger",
            "http://collector:4317?jaeger=1&baggage=1",
        );
        let w3c_srv = TracerService::new("iso-w3c", "http://collector:4317");

        // Register Jaeger+Baggage first, then W3C-only second (simulating the
        // second server's `start()` overwriting the global propagator).
        global::set_text_map_propagator(jaeger_srv.build_propagator());
        provider::add_provider(
            "iso-jaeger",
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
            jaeger_srv.build_propagator(),
        );
        global::set_text_map_propagator(w3c_srv.build_propagator());
        provider::add_provider(
            "iso-w3c",
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
            w3c_srv.build_propagator(),
        );

        // Also register in reverse order (W3C first, Jaeger+Baggage second).
        let w3c_first =
            TracerService::new("iso-w3c-first", "http://collector:4317");
        let jaeger_second = TracerService::new(
            "iso-jaeger-second",
            "http://collector:4317?jaeger=1&baggage=1",
        );
        provider::add_provider(
            "iso-w3c-first",
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
            w3c_first.build_propagator(),
        );
        provider::add_provider(
            "iso-jaeger-second",
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
            jaeger_second.build_propagator(),
        );

        let sdk_provider =
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let span = sdk_provider.tracer("test").start("req");
        let span_context = span.span_context().clone();

        // Build incoming headers containing only Jaeger `uber-trace-id` and
        // W3C `baggage` (no `traceparent`).
        let mut jaeger_map: HashMap<String, String> = HashMap::new();
        crate::jaeger::Propagator::new().inject_context(
            &opentelemetry::Context::new()
                .with_remote_span_context(span_context.clone()),
            &mut jaeger_map,
        );
        let uber_trace_id = jaeger_map
            .get("uber-trace-id")
            .expect("uber-trace-id")
            .clone();

        let mut incoming = http::HeaderMap::new();
        incoming.insert(
            "uber-trace-id",
            http::HeaderValue::from_str(&uber_trace_id).unwrap(),
        );
        incoming
            .insert("baggage", http::HeaderValue::from_static("user=alice"));

        for jaeger_name in ["iso-jaeger", "iso-jaeger-second"] {
            let cx = extract_header_context(jaeger_name, &incoming);
            assert!(
                cx.span().span_context().is_valid(),
                "{jaeger_name} should extract uber-trace-id"
            );
            assert_eq!(
                span_context.trace_id(),
                cx.span().span_context().trace_id()
            );
            assert_eq!(
                Some("alice"),
                cx.baggage().get("user").map(|v| v.as_str())
            );

            let mut out: HashMap<String, String> = HashMap::new();
            inject_span_context_for(jaeger_name, &span_context, None, &mut out);
            assert!(
                out.contains_key("traceparent"),
                "{jaeger_name} missing traceparent"
            );
            assert!(
                out.contains_key("uber-trace-id"),
                "{jaeger_name} missing uber-trace-id"
            );
        }

        for w3c_name in ["iso-w3c", "iso-w3c-first"] {
            let cx = extract_header_context(w3c_name, &incoming);
            assert!(
                !cx.span().span_context().is_valid(),
                "{w3c_name} must not extract uber-trace-id"
            );
            assert!(
                cx.baggage().is_empty(),
                "{w3c_name} must not extract baggage"
            );

            let mut out: HashMap<String, String> = HashMap::new();
            inject_span_context_for(w3c_name, &span_context, None, &mut out);
            assert!(
                out.contains_key("traceparent"),
                "{w3c_name} missing traceparent"
            );
            assert!(
                !out.contains_key("uber-trace-id"),
                "{w3c_name} must not inject uber-trace-id"
            );
        }
    }

    #[tokio::test]
    async fn test_reload_server_tracer_lifecycle() {
        use opentelemetry::trace::{Span, Tracer, TracerProvider};

        let _guard = OTEL_TEST_LOCK.lock().await;
        const SERVER: &str = "reload-lifecycle-srv";
        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove_server_tracer(self.0);
            }
        }
        let _cleanup = Cleanup(SERVER);
        let _ = remove_server_tracer(SERVER);
        set_resource_attributes(vec![(
            "cluster".to_string(),
            "otel-hot-reload".to_string(),
        )]);

        assert_eq!(Ok(false), reload_server_tracer(SERVER, None));
        assert!(new_http_proxy_tracer(SERVER).is_none());

        // 1. Enable HTTP exporter with Jaeger + Baggage propagators.
        let ep1 = "http://127.0.0.1:4318?protocol=http&jaeger=1&baggage=1&sampler=always_on";
        assert_eq!(Ok(true), reload_server_tracer(SERVER, Some(ep1)));
        assert!(new_http_proxy_tracer(SERVER).is_some());

        // Unchanged endpoint (even with surrounding whitespace) is a no-op.
        assert_eq!(
            Ok(false),
            reload_server_tracer(SERVER, Some(&format!("  {ep1}  ")))
        );

        let sdk_provider =
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let sample_span = sdk_provider.tracer("test").start("req");
        let sample_cx = sample_span.span_context().clone();
        let mut out_headers: HashMap<String, String> = HashMap::new();
        inject_span_context_for(SERVER, &sample_cx, None, &mut out_headers);
        assert!(out_headers.contains_key("uber-trace-id"));

        // 2. Invalid endpoint fails without disturbing the existing live provider.
        assert!(
            reload_server_tracer(
                SERVER,
                Some("http://127.0.0.1:4317?sampler=bogus")
            )
            .is_err()
        );
        let mut after_err: HashMap<String, String> = HashMap::new();
        inject_span_context_for(SERVER, &sample_cx, None, &mut after_err);
        assert!(after_err.contains_key("uber-trace-id"));

        // 3. Update to gRPC exporter with W3C-only propagator and `always_off` sampler.
        let ep2 = "http://127.0.0.1:4317?protocol=grpc&sampler=always_off";
        assert_eq!(Ok(true), reload_server_tracer(SERVER, Some(ep2)));
        let tracer2 = new_http_proxy_tracer(SERVER).expect("updated tracer");
        let unsampled = tracer2.start("dropped");
        assert!(!unsampled.span_context().is_sampled());
        let mut after_update: HashMap<String, String> = HashMap::new();
        inject_span_context_for(SERVER, &sample_cx, None, &mut after_update);
        assert!(after_update.contains_key("traceparent"));
        assert!(!after_update.contains_key("uber-trace-id"));

        // 4. Disable exporter cleanly removes the provider.
        assert_eq!(Ok(true), reload_server_tracer(SERVER, None));
        assert!(new_http_proxy_tracer(SERVER).is_none());
        assert_eq!(Ok(false), reload_server_tracer(SERVER, Some("   ")));
    }

    #[tokio::test]
    async fn test_otel_service_lifecycle_and_shutdown_idempotent() {
        use opentelemetry::trace::{Span, Tracer, TracerProvider};

        let _guard = OTEL_TEST_LOCK.lock().await;
        const SRV_1: &str = "otel-service-test-1";
        const SRV_2: &str = "otel-service-test-2";

        struct Cleanup(&'static str, &'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove_server_tracer(self.0);
                let _ = remove_server_tracer(self.1);
                set_resource_attributes(Vec::new());
            }
        }
        let _cleanup = Cleanup(SRV_1, SRV_2);
        let _ = remove_server_tracer(SRV_1);
        let _ = remove_server_tracer(SRV_2);

        set_resource_attributes(vec![
            ("service.namespace".to_string(), "edge".to_string()),
            ("service.version".to_string(), "0.17.0".to_string()),
        ]);
        let attrs = current_resource_attributes();
        assert_eq!(2, attrs.len());
        let built_resource = resource_of(SRV_1, &attrs);
        assert_eq!(
            Some("edge".to_string()),
            built_resource
                .get(&Key::new("service.namespace"))
                .map(|v| v.to_string())
        );

        let ep1 = "http://127.0.0.1:4318?protocol=http&jaeger=1&sampler=always_on&timeout=200ms";
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let otel_service =
            OtelService::new(vec![(SRV_1.to_string(), ep1.to_string())]);
        let handle = tokio::spawn(async move {
            otel_service.start(shutdown_rx).await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while provider::provider_endpoint(SRV_1).as_deref() != Some(ep1) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for OtelService startup provider"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(new_http_proxy_tracer(SRV_1).is_some());

        let sample_provider =
            opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let sample_cx = sample_provider
            .tracer("test")
            .start("req")
            .span_context()
            .clone();
        let mut out1: HashMap<String, String> = HashMap::new();
        inject_span_context_for(SRV_1, &sample_cx, None, &mut out1);
        assert!(out1.contains_key("uber-trace-id"));

        // Reload SRV_1 to ep2 (gRPC + W3C + always_off) and add SRV_2.
        let ep2 = "http://127.0.0.1:4317?protocol=grpc&sampler=always_off&timeout=200ms";
        assert_eq!(Ok(true), reload_server_tracer(SRV_1, Some(ep2)));
        assert_eq!(Some(ep2), provider::provider_endpoint(SRV_1).as_deref());
        let tracer_1_reloaded =
            new_http_proxy_tracer(SRV_1).expect("reloaded SRV_1 tracer");
        assert!(
            !tracer_1_reloaded
                .start("dropped")
                .span_context()
                .is_sampled()
        );
        let mut out2: HashMap<String, String> = HashMap::new();
        inject_span_context_for(SRV_1, &sample_cx, None, &mut out2);
        assert!(out2.contains_key("traceparent"));
        assert!(!out2.contains_key("uber-trace-id"));

        let ep3 = "http://127.0.0.1:4318?protocol=http&baggage=1&sampler=always_on&timeout=200ms";
        assert_eq!(Ok(true), reload_server_tracer(SRV_2, Some(ep3)));
        assert!(new_http_proxy_tracer(SRV_2).is_some());
        assert_eq!(Some(ep3), provider::provider_endpoint(SRV_2).as_deref());

        // Signal shutdown: OtelService flushes and removes all active providers.
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();

        assert!(new_http_proxy_tracer(SRV_1).is_none());
        assert!(new_http_proxy_tracer(SRV_2).is_none());
        assert_eq!(None, provider::provider_endpoint(SRV_1));
        assert_eq!(None, provider::provider_endpoint(SRV_2));

        // Second shutdown_all_providers() call is a safe, idempotent no-op.
        shutdown_all_providers();
        assert!(new_http_proxy_tracer(SRV_1).is_none());
        assert!(new_http_proxy_tracer(SRV_2).is_none());
    }

    #[test]
    fn test_validate_endpoint_parse_query_params_and_reload_edges() {
        assert_eq!(
            "http://localhost:4318/v1/traces",
            endpoint_without_query(
                "http://localhost:4318/v1/traces?header=a:b#frag"
            )
        );
        // Non-URL passes validate_endpoint directly to exporter builder.
        assert!(validate_endpoint("not a url").is_ok());
        assert!(validate_endpoint("http://localhost:4318?protocol=http&sampler=traceidratio&sample_ratio=0.25&header=X-Auth:tok").is_ok());

        for bad in [
            "http://localhost:4318?sampler=unknown",
            "http://localhost:4318?sampler=traceidratio&sample_ratio=1.5",
            "http://localhost:4318?sampler=traceidratio&sample_ratio=-0.1",
            "http://localhost:4318?sample_ratio=0.5",
            "http://localhost:4318?protocol=quic",
            "http://localhost:4318?header=bad-header-without-colon",
        ] {
            assert!(validate_endpoint(bad).is_err(), "{bad}");
        }

        let svc = TracerService::new(
            "qp",
            "http://127.0.0.1:4318?protocol=http/protobuf&timeout=3s&max_queue_size=1024&scheduled_delay=2s&max_export_batch_size=128&max_export_timeout=4s&sampler=parentbased_traceidratio&sample_ratio=0.1&header=X-Token:abc&max_attributes=32&max_events=16&jaeger=1&baggage=1&compression=zstd",
        );
        assert_eq!(Duration::from_secs(3), svc.config.timeout);
        assert_eq!(1024, svc.config.max_queue_size);
        assert_eq!(Duration::from_secs(2), svc.config.scheduled_delay);
        assert_eq!(128, svc.config.max_export_batch_size);
        assert_eq!(Duration::from_secs(4), svc.config.max_export_timeout);
        assert!(svc.config.max_export_timeout_set);
        assert_eq!(0.1, svc.config.sample_ratio);
        assert_eq!(ExportProtocol::Http, svc.config.protocol);
        assert_eq!(
            vec![("x-token".to_string(), "abc".to_string())],
            svc.config.headers
        );
        assert_eq!(32, svc.config.max_attributes);
        assert_eq!(16, svc.config.max_events);
        assert!(svc.config.support_jaeger_propagator);
        assert!(svc.config.support_baggage_propagator);
        assert_eq!(Some(Compression::Zstd), svc.config.compression);
        assert_eq!("http://127.0.0.1:4318/v1/traces", svc.http_endpoint());

        let gzip_custom = TracerService::new(
            "qp2",
            "https://collector.example/custom?compression=gzip&protocol=http",
        );
        assert_eq!(Some(Compression::Gzip), gzip_custom.config.compression);
        assert_eq!(
            "https://collector.example/custom",
            gzip_custom.http_endpoint()
        );

        let _guard = OTEL_TEST_LOCK.blocking_lock();
        assert_eq!(Ok(false), reload_server_tracer("absent-srv", None));
        assert!(
            reload_server_tracer(
                "bad-srv",
                Some("http://127.0.0.1:4318?protocol=invalid")
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn test_loopback_otlp_http_span_export() {
        use opentelemetry::trace::{Span, Tracer};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let _guard = OTEL_TEST_LOCK.lock().await;
        const SRV: &str = "loopback-otlp-http";
        let _ = remove_server_tracer(SRV);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let received_srv = received.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(false).unwrap();
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                received_srv
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let endpoint = format!(
            "http://{addr}?protocol=http&scheduled_delay=20ms&timeout=1s&header=X-Otel:secret"
        );
        assert_eq!(Ok(true), reload_server_tracer(SRV, Some(&endpoint)));
        // Unchanged endpoint returns Ok(false).
        assert_eq!(Ok(false), reload_server_tracer(SRV, Some(&endpoint)));

        let tracer = new_http_proxy_tracer(SRV).unwrap();
        let mut span = tracer.start("GET /loopback");
        span.end();

        // Force flush/shutdown via shutdown_all_providers on blocking pool or directly.
        shutdown_all_providers();
        let _ = handle.join();
        let reqs = received.lock().unwrap();
        assert!(!reqs.is_empty(), "expected OTLP HTTP request on loopback");
        let head = reqs[0].to_ascii_lowercase();
        assert!(head.contains("post /v1/traces"), "{head}");
        assert!(head.contains("x-otel: secret"), "{head}");
    }

    #[tokio::test]
    async fn test_reload_resource_attributes_rebuilds_active_providers() {
        use opentelemetry::trace::{Span, Tracer};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let _guard = OTEL_TEST_LOCK.lock().await;
        const SRV: &str = "reload-resource-attrs-srv";

        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove_server_tracer(self.0);
                set_resource_attributes(Vec::new());
            }
        }
        let _cleanup = Cleanup(SRV);
        let _ = remove_server_tracer(SRV);

        set_resource_attributes(vec![(
            "service.namespace".to_string(),
            "edge-initial".to_string(),
        )]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let bodies_srv = bodies.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = stop.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(false).unwrap();
            while !stop_srv.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Relaxed) {
                    break;
                }
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let _ =
                    stream.set_read_timeout(Some(Duration::from_millis(500)));
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n")
                                && n < chunk.len()
                            {
                                break;
                            }
                        },
                    }
                }
                if !buf.is_empty() {
                    bodies_srv.lock().unwrap().push(buf);
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let endpoint = format!(
            "http://{addr}?protocol=http&scheduled_delay=20ms&timeout=1s"
        );
        assert_eq!(Ok(true), reload_server_tracer(SRV, Some(&endpoint)));
        let before = provider::get_provider(SRV).expect("active provider");

        // Same attributes -> no-op, provider instance stays identical.
        let reloaded_noop = reload_resource_attributes(vec![(
            "service.namespace".to_string(),
            "edge-initial".to_string(),
        )])
        .unwrap();
        assert!(reloaded_noop.is_empty());
        let after_noop = provider::get_provider(SRV).expect("active provider");
        assert!(before.same_provider(&after_noop));

        // New attributes -> active provider rebuilt and swapped.
        let new_attrs = vec![
            ("cluster".to_string(), "bj-prod".to_string()),
            ("service.namespace".to_string(), "edge-reloaded".to_string()),
        ];
        let reloaded = reload_resource_attributes(new_attrs.clone()).unwrap();
        assert_eq!(vec![SRV.to_string()], reloaded);
        assert_eq!(new_attrs, current_resource_attributes());
        let after_reload =
            provider::get_provider(SRV).expect("reloaded provider");
        assert!(!before.same_provider(&after_reload));

        // Export a span on the reloaded provider and verify new attributes
        // appear in the exported OTLP payload.
        let tracer = new_http_proxy_tracer(SRV).unwrap();
        let mut span = tracer.start("GET /reloaded-id");
        span.end();
        tokio::task::spawn_blocking(shutdown_all_providers)
            .await
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();

        let captured = bodies.lock().unwrap();
        assert!(
            captured.iter().any(|payload| payload
                .windows(b"edge-reloaded".len())
                .any(|w| w == b"edge-reloaded")
                && payload.windows(b"bj-prod".len()).any(|w| w == b"bj-prod")),
            "expected reloaded identity attributes in OTLP payload, got {} requests",
            captured.len()
        );
    }

    #[test]
    fn test_stack_hex_encoding_and_client_traceparent_matching() {
        use opentelemetry::trace::{SpanId, TraceId};

        let trace_id = TraceId::from_bytes([
            0x0a, 0xf7, 0x65, 0x19, 0x16, 0xcd, 0x43, 0xdd, 0x84, 0x48, 0xeb,
            0x21, 0x1c, 0x80, 0x31, 0x9c,
        ]);
        let span_id = SpanId::from_bytes([
            0xb7, 0xad, 0x6b, 0x71, 0x69, 0x20, 0x33, 0x31,
        ]);
        assert_eq!(trace_id.to_string().as_bytes(), &trace_id_hex(trace_id));
        assert_eq!(span_id.to_string().as_bytes(), &span_id_hex(span_id));

        let zero_trace = TraceId::from_bytes([0; 16]);
        let zero_span = SpanId::from_bytes([0; 8]);
        assert_eq!(
            zero_trace.to_string().as_bytes(),
            &trace_id_hex(zero_trace)
        );
        assert_eq!(zero_span.to_string().as_bytes(), &span_id_hex(zero_span));

        // Upper/lowercase hex in `traceparent` decodes identically to raw bytes.
        let upper = format!(
            "  00-{}-B7AD6B7169203331-0a ",
            trace_id.to_string().to_ascii_uppercase()
        );
        let parsed =
            ClientTraceparent::parse(&upper).expect("valid traceparent");
        assert_eq!(trace_id.to_bytes(), parsed.trace_id);
        assert_eq!(0x0a, parsed.flags);

        assert!(
            ClientTraceparent::parse("00-short-b7ad6b7169203331-01").is_none()
        );
        assert!(
            ClientTraceparent::parse(
                "00-zzzz651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
            )
            .is_none()
        );
        assert!(
            ClientTraceparent::parse(
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-zz"
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn test_cached_tracer_and_sdk_update_name_sampling() {
        use opentelemetry::trace::{Span, SpanKind, Tracer};
        use opentelemetry_sdk::error::OTelSdkResult;
        use opentelemetry_sdk::trace::{
            Sampler, SdkTracerProvider, SpanData, SpanExporter,
        };
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct MemoryExporter(Arc<Mutex<Vec<SpanData>>>);

        impl SpanExporter for MemoryExporter {
            async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
                self.0.lock().unwrap().extend(batch);
                Ok(())
            }
        }

        let _guard = OTEL_TEST_LOCK.lock().await;
        const SRV: &str = "cached-tracer-update-name";
        struct Cleanup(&'static str);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove_server_tracer(self.0);
            }
        }
        let _cleanup = Cleanup(SRV);

        // Reloading replaces the cached `Arc<BoxedTracer>` cleanly while repeated
        // lookups within a generation return the exact same `Arc` pointer.
        assert_eq!(
            Ok(true),
            reload_server_tracer(
                SRV,
                Some("http://127.0.0.1:4317?sampler=always_on")
            )
        );
        let p1 = get_tracer_provider(SRV).expect("p1");
        let p1_again = get_tracer_provider(SRV).expect("p1_again");
        assert!(Arc::ptr_eq(&p1, &p1_again));
        assert!(Arc::ptr_eq(
            p1.http_proxy_tracer(),
            p1_again.http_proxy_tracer()
        ));

        assert_eq!(
            Ok(true),
            reload_server_tracer(
                SRV,
                Some("http://127.0.0.1:4317?sampler=parentbased_always_off")
            )
        );
        let p2 = get_tracer_provider(SRV).expect("p2");
        assert!(!Arc::ptr_eq(p1.http_proxy_tracer(), p2.http_proxy_tracer()));

        // Verify `BoxedSpan::update_name` on a real SDK `SdkTracerProvider`
        // exports the updated name when sampled and drops cleanly when unsampled.
        for (sampler, expected_count) in [
            (Sampler::AlwaysOn, 1usize),
            (Sampler::AlwaysOff, 0usize),
            (Sampler::ParentBased(Box::new(Sampler::AlwaysOff)), 0usize),
        ] {
            let exported = Arc::new(Mutex::new(Vec::new()));
            let sdk = SdkTracerProvider::builder()
                .with_sampler(sampler)
                .with_simple_exporter(MemoryExporter(exported.clone()))
                .build();
            let inst = provider::InstanceTracerProvider::with_sdk_provider(
                sdk,
                TextMapCompositePropagator::new(vec![]),
                None,
            );
            let tracer = inst.http_proxy_tracer();
            let mut span = tracer
                .span_builder("")
                .with_kind(SpanKind::Server)
                .start(tracer.as_ref());
            if span.is_recording() {
                span.update_name("/updated/path");
            }
            span.end();
            let _ = inst.shutdown();
            let spans = exported.lock().unwrap();
            assert_eq!(expected_count, spans.len());
            if expected_count == 1 {
                assert_eq!("/updated/path", spans[0].name.as_ref());
            }
        }
    }
}
