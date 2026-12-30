use criterion::{Criterion, criterion_group, criterion_main};
use pingap_core::Ctx;
use pingap_performance::{
    TrafficRequestMeta, TrafficWindow, clear_traffic,
    record_traffic_request_with_meta, traffic_snapshot_for,
};
use std::hint::black_box;

fn sample_ctx() -> Ctx {
    let mut ctx = Ctx::default();
    ctx.state.status = Some(pingora::http::StatusCode::OK);
    ctx.state.proxying = true;
    ctx.state.payload_size = 512;
    ctx.upstream.location = "api".into();
    ctx.upstream.name = "backend".into();
    ctx.upstream.status = Some(pingora::http::StatusCode::OK);
    ctx
}

fn bench_traffic_record_and_fold(c: &mut Criterion) {
    let mut group = c.benchmark_group("traffic telemetry");
    let ctx = sample_ctx();
    let meta = TrafficRequestMeta {
        host: "api.example.com",
        path: "/v1/chat/completions",
        client_ip: "198.51.100.10",
        user_agent: "Mozilla/5.0",
        referer: "https://app.example.com/",
        country: Some("US"),
        sent_bytes: 2048,
    };

    clear_traffic();
    record_traffic_request_with_meta(&ctx, meta.clone(), None);

    group.bench_function("record_traffic_request_with_meta", |b| {
        b.iter(|| {
            record_traffic_request_with_meta(
                black_box(&ctx),
                black_box(meta.clone()),
                None,
            );
        });
    });

    group.bench_function("traffic_snapshot_15m_fold", |b| {
        b.iter(|| {
            record_traffic_request_with_meta(
                black_box(&ctx),
                black_box(meta.clone()),
                None,
            );
            black_box(traffic_snapshot_for(TrafficWindow::FifteenMinutes));
        });
    });

    clear_traffic();
    group.finish();
}

#[cfg(feature = "tracing")]
#[allow(clippy::unwrap_used)]
fn bench_prometheus_counters(c: &mut Criterion) {
    use pingap_performance::new_prometheus;
    use std::time::Duration;

    let mut group = c.benchmark_group("prometheus counters");
    let prom = new_prometheus("bench").unwrap();
    prom.on_location_matched("api");

    group.bench_function("on_request_start", |b| {
        b.iter(|| {
            prom.on_request_start();
        });
    });

    group.bench_function("on_location_matched", |b| {
        b.iter(|| {
            prom.on_location_matched(black_box("api"));
        });
    });

    group.bench_function("observe_upstream_pool_eviction", |b| {
        let idle = Duration::from_millis(5);
        b.iter(|| {
            prom.observe_upstream_pool_eviction(black_box(idle));
        });
    });

    group.bench_function("on_upstream_error", |b| {
        b.iter(|| {
            prom.on_upstream_error(black_box("backend"));
        });
    });

    group.finish();
}

#[cfg(feature = "tracing")]
criterion_group!(
    benches,
    bench_traffic_record_and_fold,
    bench_prometheus_counters
);
#[cfg(not(feature = "tracing"))]
criterion_group!(benches, bench_traffic_record_and_fold);

criterion_main!(benches);
