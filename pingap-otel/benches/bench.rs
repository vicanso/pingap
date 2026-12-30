use criterion::{Criterion, criterion_group, criterion_main};
use pingap_otel::{
    ClientTraceparent, span_id_hex, trace::SpanId, trace::TraceId, trace_id_hex,
};
use std::hint::black_box;

fn bench_traceparent_and_hex(c: &mut Criterion) {
    let mut group = c.benchmark_group("otel traceparent");
    let valid = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let invalid = "00-zzzz651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let trace_id = TraceId::from_bytes([
        0x0a, 0xf7, 0x65, 0x19, 0x16, 0xcd, 0x43, 0xdd, 0x84, 0x48, 0xeb, 0x21,
        0x1c, 0x80, 0x31, 0x9c,
    ]);
    let span_id =
        SpanId::from_bytes([0xb7, 0xad, 0x6b, 0x71, 0x69, 0x20, 0x33, 0x31]);

    group.bench_function("ClientTraceparent::parse_valid", |b| {
        b.iter(|| {
            black_box(ClientTraceparent::parse(black_box(valid)));
        });
    });

    group.bench_function("ClientTraceparent::parse_invalid", |b| {
        b.iter(|| {
            black_box(ClientTraceparent::parse(black_box(invalid)));
        });
    });

    group.bench_function("trace_id_hex", |b| {
        b.iter(|| {
            black_box(trace_id_hex(black_box(trace_id)));
        });
    });

    group.bench_function("span_id_hex", |b| {
        b.iter(|| {
            black_box(span_id_hex(black_box(span_id)));
        });
    });

    group.finish();
}

criterion_group!(benches, bench_traceparent_and_hex);
criterion_main!(benches);
