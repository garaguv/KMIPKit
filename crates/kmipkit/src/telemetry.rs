//! Metrics and spans of every call through the OpenTelemetry API, with the
//! feature `opentelemetry`. From 1.2.0 on.
//!
//! [`Telemetry`] turns the events of a client's trace
//! ([`ClientBuilder::trace`](crate::client::ClientBuilder::trace)) into
//! OpenTelemetry metrics and spans, made with the global providers the
//! program installed (`opentelemetry::global`), or with those it gives to
//! [`Telemetry::with_providers`]. Without a provider they go nowhere and cost
//! almost nothing. The names are in docs/telemetry.md.
//!
//! ```no_run
//! # fn example() -> Result<(), kmipkit::Error> {
//! use kmipkit::telemetry::Telemetry;
//!
//! let telemetry = std::sync::Arc::new(Telemetry::new());
//! let recorder = std::sync::Arc::clone(&telemetry);
//! let pool = kmipkit::Client::builder("kms.example.com")
//!     .trace(move |event| recorder.record(event))
//!     .pool(4)?;
//! telemetry.observe_pool("kms", &pool);
//! # Ok(())
//! # }
//! ```

use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::time::{Duration, SystemTime};

use opentelemetry::global::{self, BoxedTracer, ObjectSafeTracerProvider};
use opentelemetry::metrics::{Histogram, Meter, MeterProvider};
use opentelemetry::trace::{Span, SpanKind, Status, Tracer, TracerProvider};
use opentelemetry::{InstrumentationScope, KeyValue};

use crate::client::Event;

/// The name the library's meter and tracer have.
const SCOPE: &str = "kmipkit";

/// The bounds of the histograms' buckets, in seconds: those OpenTelemetry's
/// conventions give for `rpc.client.call.duration`. The SDK's own are for
/// milliseconds, and would put every call in the first bucket.
const SECONDS: [f64; 18] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0, 30.0, 60.0,
];

/// The *Result Reason* as an attribute of the measure: its name, or `_OTHER`
/// for a number KMIP does not name (`0x80000001`). The server chooses it, and
/// each value of an attribute is one more series that a backend keeps.
fn of_measure(reason: &str) -> String {
    let named = !reason.starts_with("0x");
    if named { reason } else { "_OTHER" }.to_owned()
}

/// What the library's meter and tracer are told apart by.
fn scope() -> InstrumentationScope {
    InstrumentationScope::builder(SCOPE)
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}

/// Makes OpenTelemetry metrics and spans of a client's events; see the
/// [module](self).
pub struct Telemetry {
    meter: Meter,
    tracer: BoxedTracer,
    calls: Histogram<f64>,
    waits: Histogram<f64>,
    pools: Arc<Pools>,
    observing: Once,
}

impl Telemetry {
    /// The instruments, made with the global meter and tracer providers.
    pub fn new() -> Telemetry {
        Telemetry::of(
            global::meter_with_scope(scope()),
            global::tracer_provider().tracer_with_scope(scope()),
        )
    }

    /// The instruments, made with the providers of the program instead of
    /// the global ones. From 1.3.0 on.
    ///
    /// ```no_run
    /// # fn example<M, T>(meters: M, tracers: T)
    /// # where
    /// #     M: opentelemetry::metrics::MeterProvider,
    /// #     T: opentelemetry::global::ObjectSafeTracerProvider,
    /// # {
    /// // An `SdkMeterProvider` and an `SdkTracerProvider`, for example.
    /// let telemetry = kmipkit::telemetry::Telemetry::with_providers(&meters, &tracers);
    /// # }
    /// ```
    pub fn with_providers(
        meters: &dyn MeterProvider,
        tracers: &dyn ObjectSafeTracerProvider,
    ) -> Telemetry {
        Telemetry::of(
            meters.meter_with_scope(scope()),
            BoxedTracer::new(tracers.boxed_tracer(scope())),
        )
    }

    fn of(meter: Meter, tracer: BoxedTracer) -> Telemetry {
        let calls = meter
            .f64_histogram("rpc.client.call.duration")
            .with_unit("s")
            .with_description("How long each KMIP call took, retries included.")
            .with_boundaries(SECONDS.to_vec())
            .build();
        let waits = meter
            .f64_histogram("kmip.client.connection.wait_time")
            .with_unit("s")
            .with_description("How long a call waited for a connection of a full pool.")
            .with_boundaries(SECONDS.to_vec())
            .build();
        Telemetry {
            meter,
            tracer,
            calls,
            waits,
            pools: Arc::default(),
            observing: Once::new(),
        }
    }

    /// Records one event: a call is a measure of `rpc.client.call.duration`
    /// and a span, one whose future was dropped too (`error.type`
    /// `CANCELLED`); a wait for a pool, a measure of
    /// `kmip.client.connection.wait_time`. Other events are not used.
    pub fn record(&self, event: &Event) {
        match event {
            Event::Call {
                operation,
                duration,
                error,
                reason,
            } => self.call(
                operation,
                *duration,
                error.map(crate::ErrorKind::name),
                reason.as_deref(),
            ),
            Event::Cancelled {
                operation,
                duration,
                ..
            } => self.call(operation, *duration, Some("CANCELLED"), None),
            Event::PoolWaited { waited } => self.waits.record(waited.as_secs_f64(), &[]),
            _ => {}
        }
    }

    /// The measure and the span of a call that ended now.
    fn call(&self, operation: &str, duration: Duration, error: Option<&str>, reason: Option<&str>) {
        let mut attributes = vec![
            KeyValue::new("rpc.system.name", "kmip"),
            KeyValue::new("rpc.method", operation.to_owned()),
        ];
        if let Some(error) = error {
            attributes.push(KeyValue::new("error.type", error.to_owned()));
        }
        let mut measured = attributes.clone();
        if let Some(reason) = reason {
            attributes.push(KeyValue::new("kmip.result_reason", reason.to_owned()));
            measured.push(KeyValue::new("kmip.result_reason", of_measure(reason)));
        }
        self.calls.record(duration.as_secs_f64(), &measured);
        let end = SystemTime::now();
        let mut span = self
            .tracer
            .span_builder(format!("KMIP {operation}"))
            .with_kind(SpanKind::Client)
            .with_start_time(end.checked_sub(duration).unwrap_or(end))
            .with_attributes(attributes)
            .start(&self.tracer);
        if let Some(error) = error {
            span.set_status(Status::error(error.to_owned()));
        }
        span.end_with_timestamp(end);
    }

    /// Reports the connections of `pool` while it lives, as
    /// `kmip.client.connection.count` (with
    /// `kmip.client.connection.state` `used` or `idle`) and
    /// `kmip.client.connection.max`, each with `kmip.pool.name` `name`.
    /// The gauges do not keep the pool open. A pool is reported once:
    /// observed again, under its last name. To end before it does:
    /// [`stop_observing_pool`](Telemetry::stop_observing_pool).
    pub fn observe_pool(&self, name: &str, pool: &crate::client::Pool) {
        self.observe(name, pool.address(), pool.usage());
    }

    /// [`observe_pool`](Telemetry::observe_pool) for an asynchronous pool.
    #[cfg(feature = "tokio")]
    pub fn observe_async_pool(&self, name: &str, pool: &crate::aio::Pool) {
        self.observe(name, pool.address(), pool.usage());
    }

    /// Reports `pool` no more, and goes on with the others: what
    /// [`observe_pool`](Telemetry::observe_pool) began. Nothing if it is not
    /// observed. From 1.4.0 on.
    pub fn stop_observing_pool(&self, pool: &crate::client::Pool) {
        self.stop_observing(pool.address());
    }

    /// [`stop_observing_pool`](Telemetry::stop_observing_pool) for an
    /// asynchronous pool.
    #[cfg(feature = "tokio")]
    pub fn stop_observing_async_pool(&self, pool: &crate::aio::Pool) {
        self.stop_observing(pool.address());
    }

    fn stop_observing(&self, address: usize) {
        lock(&self.pools).retain(|(_, other, _)| *other != address);
    }

    fn observe(
        &self,
        name: &str,
        address: usize,
        usage: impl Fn() -> Option<[usize; 3]> + Send + Sync + 'static,
    ) {
        let name = KeyValue::new("kmip.pool.name", name.to_owned());
        {
            let mut pools = lock(&self.pools);
            pools.retain(|(_, other, _)| *other != address);
            pools.push((name, address, Box::new(usage)));
        }
        // Made once: the SDK cannot take a callback back, so there is not
        // one for each pool, and a pool that is gone leaves nothing.
        self.observing.call_once(|| {
            let pools = Arc::clone(&self.pools);
            self.meter
                .i64_observable_up_down_counter("kmip.client.connection.count")
                .with_unit("{connection}")
                .with_description("Connections of a pool, used or idle.")
                .with_callback(move |observer| {
                    each(&pools, |name, [used, idle, _]| {
                        for (state, count) in [("used", used), ("idle", idle)] {
                            let state = KeyValue::new("kmip.client.connection.state", state);
                            observer.observe(count as i64, &[name.clone(), state]);
                        }
                    });
                })
                .build();
            let pools = Arc::clone(&self.pools);
            self.meter
                .i64_observable_up_down_counter("kmip.client.connection.max")
                .with_unit("{connection}")
                .with_description("The most connections a pool opens.")
                .with_callback(move |observer| {
                    each(&pools, |name, [_, _, size]| {
                        observer.observe(size as i64, std::slice::from_ref(name));
                    });
                })
                .build();
        });
    }
}

/// The pools observed: the name of each, its address, which no other has
/// while it is here, and what reads its connections in use, idle, and its
/// size until it is gone.
type Observed = (
    KeyValue,
    usize,
    Box<dyn Fn() -> Option<[usize; 3]> + Send + Sync>,
);
type Pools = Mutex<Vec<Observed>>;

fn lock(pools: &Pools) -> MutexGuard<'_, Vec<Observed>> {
    pools.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads every pool that lives, and forgets the others.
fn each(pools: &Pools, mut read: impl FnMut(&KeyValue, [usize; 3])) {
    lock(pools).retain(|(name, _, usage)| usage().map(|now| read(name, now)).is_some());
}

impl Default for Telemetry {
    fn default() -> Telemetry {
        Telemetry::new()
    }
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Telemetry")
    }
}
