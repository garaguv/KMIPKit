//! Metrics and spans of every call, through OpenTelemetry: calls per
//! operation, how long they take, why they fail, and the connections of a
//! pool. Run it with the feature that brings them:
//!
//! ```text
//! cargo run --example telemetry --features opentelemetry
//! ```
//!
//! A program installs the OpenTelemetry SDK with the exporter of its
//! backend (OTLP, Prometheus); this one keeps what is measured in memory and
//! prints it, so that it needs nothing else.

mod common;

use std::process::ExitCode;
use std::sync::Arc;

use kmipkit::Error;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::telemetry::Telemetry;
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};

fn main() -> ExitCode {
    // What the program does once, at its start: install the providers.
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(meters.clone());
    let spans = InMemorySpanExporter::default();
    let tracers = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    opentelemetry::global::set_tracer_provider(tracers);

    if let Err(error) = example(&meters) {
        return common::report(&error);
    }

    for resource in metrics.get_finished_metrics().unwrap_or_default() {
        for scope in resource.scope_metrics() {
            for metric in scope.metrics() {
                println!("metric {}", metric.name());
            }
        }
    }
    for span in spans.get_finished_spans().unwrap_or_default() {
        println!("span {} ({:?})", span.name, span.status);
    }
    ExitCode::SUCCESS
}

fn example(meters: &SdkMeterProvider) -> Result<(), Error> {
    // One `Telemetry` for the program: it records the events of the trace
    // of every client of the pool, and reads how many connections are used.
    let telemetry = Arc::new(Telemetry::new());
    let recorder = Arc::clone(&telemetry);
    let pool = common::builder()
        .trace(move |event| recorder.record(event))
        .pool(2)?;
    telemetry.observe_pool("kms", &pool);

    let mut client = pool.acquire()?;
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)?
        .name(common::unique_name("telemetry"))
        .send()?;
    client.get(&created.unique_identifier).send()?;
    // A failure is measured too, with its kind and the server's reason.
    let _ = client.get("no such object").send();
    client.destroy(&created.unique_identifier).send()?;
    // While the pool lives: a dropped one has no connections to report.
    let _ = meters.force_flush();
    Ok(())
}
