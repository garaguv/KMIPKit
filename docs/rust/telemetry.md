# Metrics and traces in Rust

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its [trace](diagnostics.md) an `Event::Call` when a call
ends, and a pool an `Event::PoolWaited` when a call waited for a
connection. A program that has its own metrics reads them:

```rust
use kmipkit::client::Event;

let builder = kmipkit::Client::builder("kms.example.com").trace(|event| {
    if let Event::Call {
        operation,
        duration,
        error,
        reason,
    } = event
    {
        println!("{operation} {duration:?} {error:?} {reason:?}");
    }
});
```

`error` is an `ErrorKind`, `None` when the call succeeded; `reason` is the
server's *Result Reason* as KMIP spells it.

**A call whose future is dropped**, from 1.4.0 on. An asynchronous call that
`tokio::time::timeout` or `select!` gives up, or whose task is aborted, never
returns: its trace is given an `Event::Cancelled` with the `operation` and the
`duration` it had taken, in the place of its `Call`, by whoever drops the
future. Its `sent` (from 1.5.0 on) is `false` if the server certainly received
nothing of it, and `true` if it may have done it. Before 1.4.0 such a call left no event. A future dropped while it
waited for a connection (`pool.acquire()`) had made no call, and has no event: nothing was sent. The
adapter below measures a cancelled call as any other, with `error.type`
`CANCELLED`.

A pool says how many
connections it has lent with `in_use()`, next to `idle()` and `size()`
(the asynchronous pool too).

## OpenTelemetry

The feature `opentelemetry` adds `kmipkit::telemetry::Telemetry`, which
uses the crate `opentelemetry` (the API, 0.33) and the global providers the
program installs, or its own:

```toml
kmipkit = { version = "1.5", features = ["opentelemetry"] }
```

- `Telemetry::new()` makes the instruments, with the global meter and
  tracer providers. `Telemetry::with_providers(&meters, &tracers)`, from
  1.3.0 on, makes them with those the program gives, such as an
  `SdkMeterProvider` and an `SdkTracerProvider`, and leaves the global ones
  alone.
- `record(&event)` is what the trace calls: a `Call` becomes a measure and
  a span, a `Cancelled` too, and a `PoolWaited` a measure; the other events
  are not used.
- The span of a call is made when the call ends, so its parent is the span
  that is current then: with `aio`, in the task that made the call (or that
  dropped its future).
- `observe_pool(name, &pool)` and, with `tokio`, `observe_async_pool`
  report the connections of a pool while it lives, or until
  `stop_observing_pool(&pool)` or `stop_observing_async_pool(&pool)`, from 1.4.0
  on, which leave the other pools observed.

The program installs the SDK with its exporter (OTLP, Prometheus) before it
makes the `Telemetry`. This example keeps what is measured in memory and
prints it:

<!-- example: crates/kmipkit/examples/telemetry.rs -->
```rust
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
```

To log the trace as well, call both from one function:
`.trace(move |event| { recorder.record(event); eprintln!("{event}") })`.
