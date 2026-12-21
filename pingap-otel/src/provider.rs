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
use opentelemetry::global::{BoxedTracer, ObjectSafeTracerProvider};
use opentelemetry::propagation::{
    TextMapCompositePropagator, TextMapPropagator,
};
use opentelemetry::{InstrumentationScope, trace};
use opentelemetry_sdk::trace::SdkTracerProvider;
use std::sync::{Arc, LazyLock, Mutex};

/// A wrapper around a TracerProvider that implements the ObjectSafeTracerProvider trait.
/// This allows for dynamic dispatch and storage of different tracer provider implementations.
#[derive(Clone)]
pub struct InstanceTracerProvider {
    provider: Arc<dyn ObjectSafeTracerProvider + Send + Sync>,
    sdk_provider: Option<SdkTracerProvider>,
    endpoint: Option<Arc<str>>,
    propagator: Arc<TextMapCompositePropagator>,
    http_proxy_tracer: Arc<BoxedTracer>,
}

impl InstanceTracerProvider {
    /// Creates a new InstanceTracerProvider by wrapping the provided TracerProvider implementation
    /// and its per-instance composite text map propagator.
    ///
    /// # Type Parameters
    /// * `P` - The concrete TracerProvider type
    /// * `T` - The Tracer type produced by the provider
    /// * `S` - The Span type produced by the tracer
    ///
    /// # Arguments
    /// * `provider` - The TracerProvider implementation to wrap
    /// * `propagator` - The composite propagator configured for this instance
    fn new<P, T, S>(
        provider: P,
        propagator: TextMapCompositePropagator,
        sdk_provider: Option<SdkTracerProvider>,
        endpoint: Option<Arc<str>>,
    ) -> Self
    where
        S: trace::Span + Send + Sync + 'static,
        T: trace::Tracer<Span = S> + Send + Sync + 'static,
        P: trace::TracerProvider<Tracer = T> + Send + Sync + 'static,
    {
        let provider: Arc<dyn ObjectSafeTracerProvider + Send + Sync> =
            Arc::new(provider);
        let http_proxy_tracer =
            Arc::new(BoxedTracer::new(provider.boxed_tracer(
                InstrumentationScope::builder("http_proxy").build(),
            )));
        InstanceTracerProvider {
            provider,
            sdk_provider,
            endpoint,
            propagator: Arc::new(propagator),
            http_proxy_tracer,
        }
    }

    pub(crate) fn with_sdk_provider(
        provider: SdkTracerProvider,
        propagator: TextMapCompositePropagator,
        endpoint: Option<Arc<str>>,
    ) -> Self {
        Self::new(provider.clone(), propagator, Some(provider), endpoint)
    }

    /// Returns the composite propagator configured for this tracer provider instance.
    #[inline]
    pub fn propagator(&self) -> &TextMapCompositePropagator {
        &self.propagator
    }

    /// Returns a shared handle to the composite propagator configured for this
    /// tracer provider instance.
    #[inline]
    pub fn propagator_arc(&self) -> &Arc<TextMapCompositePropagator> {
        &self.propagator
    }

    /// Returns the pre-built `"http_proxy"` tracer cached for this provider.
    #[inline]
    pub fn http_proxy_tracer(&self) -> &Arc<BoxedTracer> {
        &self.http_proxy_tracer
    }

    /// Extracts the OpenTelemetry context from HTTP `headers` using this
    /// provider's composite propagator without looking up the global map.
    #[inline]
    pub fn extract_header_context(
        &self,
        headers: &http::HeaderMap,
    ) -> opentelemetry::Context {
        let extractor = opentelemetry_http::HeaderExtractor(headers);
        self.propagator.extract(&extractor)
    }

    #[inline]
    pub(crate) fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    #[inline]
    pub(crate) fn endpoint_arc(&self) -> Option<Arc<str>> {
        self.endpoint.clone()
    }

    #[inline]
    pub(crate) fn same_provider(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.provider, &other.provider)
    }

    pub(crate) fn shutdown(&self) -> Result<(), String> {
        let Some(sdk) = &self.sdk_provider else {
            return Ok(());
        };
        sdk.shutdown().map_err(|e| e.to_string())
    }
}

impl trace::TracerProvider for InstanceTracerProvider {
    type Tracer = BoxedTracer;

    fn tracer_with_scope(&self, scope: InstrumentationScope) -> Self::Tracer {
        BoxedTracer::new(self.provider.boxed_tracer(scope))
    }
}

/// Global storage for tracer providers, mapping names to provider instances.
/// Uses ArcSwap for lock-free reads and AHashMap for efficient lookups.
type TracerProviders = AHashMap<String, Arc<InstanceTracerProvider>>;

static TRACER_PROVIDER_MAP: LazyLock<ArcSwap<TracerProviders>> =
    LazyLock::new(|| ArcSwap::from_pointee(AHashMap::new()));
static PROVIDER_WRITE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn upsert_provider(
    name: &str,
    endpoint: Option<&str>,
    provider: SdkTracerProvider,
    propagator: TextMapCompositePropagator,
) -> (
    Arc<InstanceTracerProvider>,
    Option<Arc<InstanceTracerProvider>>,
) {
    let entry = Arc::new(InstanceTracerProvider::with_sdk_provider(
        provider,
        propagator,
        endpoint.map(Arc::from),
    ));
    let _guard = PROVIDER_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut providers: TracerProviders =
        TRACER_PROVIDER_MAP.load().as_ref().clone();
    let prev = providers.insert(name.to_string(), entry.clone());
    TRACER_PROVIDER_MAP.store(Arc::new(providers));
    (entry, prev)
}

pub(crate) fn provider_endpoint(name: &str) -> Option<Arc<str>> {
    TRACER_PROVIDER_MAP
        .load()
        .get(name)
        .and_then(|provider| provider.endpoint_arc())
}

pub(crate) fn active_endpoints() -> Vec<(String, Arc<str>)> {
    TRACER_PROVIDER_MAP
        .load()
        .iter()
        .filter_map(|(name, entry)| {
            entry
                .endpoint()
                .map(|endpoint| (name.clone(), Arc::from(endpoint)))
        })
        .collect()
}

pub(crate) fn remove_provider(
    name: &str,
) -> Option<Arc<InstanceTracerProvider>> {
    let _guard = PROVIDER_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut providers: TracerProviders =
        TRACER_PROVIDER_MAP.load().as_ref().clone();
    let prev = providers.remove(name);
    TRACER_PROVIDER_MAP.store(Arc::new(providers));
    prev
}

pub(crate) fn remove_provider_if_same(
    name: &str,
    expected: &InstanceTracerProvider,
) -> Option<Arc<InstanceTracerProvider>> {
    let _guard = PROVIDER_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let current = TRACER_PROVIDER_MAP.load();
    let matches = current
        .get(name)
        .is_some_and(|entry| entry.same_provider(expected));
    if !matches {
        return None;
    }
    let mut providers: TracerProviders = current.as_ref().clone();
    let prev = providers.remove(name);
    TRACER_PROVIDER_MAP.store(Arc::new(providers));
    prev
}

pub(crate) fn take_all_providers() -> Vec<(String, Arc<InstanceTracerProvider>)>
{
    let _guard = PROVIDER_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let previous = TRACER_PROVIDER_MAP.swap(Arc::new(AHashMap::new()));
    previous
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[cfg(test)]
pub(crate) fn add_provider(
    name: &str,
    provider: SdkTracerProvider,
    propagator: TextMapCompositePropagator,
) {
    let (_, prev) = upsert_provider(name, None, provider, propagator);
    if let Some(prev) = prev {
        crate::tracer::spawn_provider_shutdown(name.to_string(), prev);
    }
}

/// Retrieves a tracer provider by name from the global provider map.
///
/// # Arguments
/// * `name` - The identifier of the provider to retrieve
///
/// # Returns
/// * `Option<Arc<InstanceTracerProvider>>` - The provider if found, None otherwise
#[inline]
pub fn get_provider(name: &str) -> Option<Arc<InstanceTracerProvider>> {
    TRACER_PROVIDER_MAP.load().get(name).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: providers that are added at the same moment are all
    /// there afterwards. Each used to store a copy of the map as it had
    /// read it, without the ones that were being added beside it.
    #[test]
    fn test_providers_added_together_are_all_kept() {
        let _guard = crate::tracer::OTEL_TEST_LOCK.blocking_lock();
        let names: Vec<String> =
            (0..16).map(|index| format!("together-{index}")).collect();
        for _ in 0..50 {
            let barrier =
                std::sync::Arc::new(std::sync::Barrier::new(names.len()));
            let threads: Vec<_> = names
                .iter()
                .cloned()
                .map(|name| {
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        let provider = SdkTracerProvider::builder().build();
                        barrier.wait();
                        add_provider(
                            &name,
                            provider,
                            TextMapCompositePropagator::new(vec![]),
                        );
                    })
                })
                .collect();
            for thread in threads {
                thread.join().expect("thread");
            }
            for name in names.iter() {
                assert!(get_provider(name).is_some(), "{name}");
            }
            // Start over: without them, for the next round.
            for name in names.iter() {
                let _ = remove_provider(name);
            }
        }
        assert!(get_provider("together-0").is_none());
    }

    #[test]
    fn test_provider_upsert_replace_remove_if_same_and_shutdown() {
        use opentelemetry::trace::TracerProvider;

        let _guard = crate::tracer::OTEL_TEST_LOCK.blocking_lock();
        let name = "provider-lifecycle-test";
        let _ = remove_provider(name);

        let p1 = SdkTracerProvider::builder().build();
        let p2 = SdkTracerProvider::builder().build();
        let prop1 = TextMapCompositePropagator::new(vec![]);
        let prop2 = TextMapCompositePropagator::new(vec![]);

        let (e1, prev1) =
            upsert_provider(name, Some("http://127.0.0.1:4317"), p1, prop1);
        assert!(prev1.is_none());
        assert_eq!(
            Some("http://127.0.0.1:4317"),
            provider_endpoint(name).as_deref()
        );

        // Same-provider check ignores stale handle after upsert replaces it.
        let (e2, prev2) =
            upsert_provider(name, Some("http://127.0.0.1:4318"), p2, prop2);
        assert!(prev2.is_some());
        assert!(prev2.unwrap().same_provider(&e1));
        assert!(!e2.same_provider(&e1));
        assert!(remove_provider_if_same(name, &e1).is_none());
        let fetched = get_provider(name).expect("active provider");
        assert!(Arc::ptr_eq(
            e2.http_proxy_tracer(),
            fetched.http_proxy_tracer()
        ));
        assert!(Arc::ptr_eq(e2.propagator_arc(), fetched.propagator_arc()));

        let _ = e2.tracer("unit");
        let _ = e2.propagator();
        assert!(remove_provider_if_same(name, &e2).is_some());
        assert!(e2.shutdown().is_ok());
        assert!(get_provider(name).is_none());
        assert!(provider_endpoint(name).is_none());
        assert!(remove_provider("never-inserted").is_none());
    }
}
