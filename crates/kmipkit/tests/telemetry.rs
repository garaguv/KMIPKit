//! The OpenTelemetry metrics and spans of `kmipkit::telemetry`, read back
//! from the SDK's in-memory exporters.

mod certificates;
mod fake;
mod servers;

use std::sync::Arc;
use std::time::Duration;

use certificates::Certificates;
use kmipkit::client::Event;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::telemetry::Telemetry;
use kmipkit::{Client, ErrorKind, Version};
use opentelemetry::global;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use servers::serve;

/// The attributes of each data point of the histogram `name`, as text.
fn histogram_points(metrics: &[ResourceMetrics], name: &str) -> Vec<String> {
    let mut points = Vec::new();
    for resource in metrics {
        for scope in resource.scope_metrics() {
            for metric in scope.metrics().filter(|metric| metric.name() == name) {
                if let AggregatedMetrics::F64(MetricData::Histogram(histogram)) = metric.data() {
                    for point in histogram.data_points() {
                        let bounds: Vec<f64> = point.bounds().collect();
                        assert_eq!(bounds.len(), 18, "not in seconds: {bounds:?}");
                        assert_eq!((bounds[0], bounds[17]), (0.0001, 60.0));
                        let mut attributes: Vec<String> = point
                            .attributes()
                            .map(|kv| format!("{}={}", kv.key, kv.value))
                            .collect();
                        attributes.sort();
                        points.push(format!("{} x{}", attributes.join(","), point.count()));
                    }
                }
            }
        }
    }
    points.sort();
    points
}

/// The values of the gauge `name`, with their attributes, as text.
fn gauge_values(metrics: &[ResourceMetrics], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for resource in metrics {
        for scope in resource.scope_metrics() {
            for metric in scope.metrics().filter(|metric| metric.name() == name) {
                if let AggregatedMetrics::I64(MetricData::Sum(sum)) = metric.data() {
                    for point in sum.data_points() {
                        let mut attributes: Vec<String> = point
                            .attributes()
                            .map(|kv| format!("{}={}", kv.key, kv.value))
                            .collect();
                        attributes.sort();
                        values.push(format!("{} {}", attributes.join(","), point.value()));
                    }
                }
            }
        }
    }
    values.sort();
    values
}

#[test]
fn every_call_is_a_measure_and_a_span_and_the_pool_is_counted() {
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    global::set_meter_provider(meters.clone());
    let spans = InMemorySpanExporter::default();
    let tracers = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    global::set_tracer_provider(tracers.clone());

    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let telemetry = Arc::new(Telemetry::new());
    let recorder = Arc::clone(&telemetry);
    let pool = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .trace(move |event| recorder.record(event))
        .pool(2)
        .unwrap();
    telemetry.observe_pool("kms", &pool);

    let mut client = pool.acquire().unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    client.get("no such object").send().unwrap_err();

    meters.force_flush().unwrap();
    let finished = metrics.get_finished_metrics().unwrap();
    assert_eq!(
        histogram_points(&finished, "rpc.client.call.duration"),
        [
            "error.type=SERVER,kmip.result_reason=Item Not Found,rpc.method=Get,rpc.system.name=kmip x1",
            "rpc.method=Create,rpc.system.name=kmip x1",
            "rpc.method=Get,rpc.system.name=kmip x1",
        ]
    );
    assert_eq!(
        gauge_values(&finished, "kmip.client.connection.count"),
        [
            "kmip.client.connection.state=idle,kmip.pool.name=kms 0",
            "kmip.client.connection.state=used,kmip.pool.name=kms 1",
        ]
    );
    assert_eq!(
        gauge_values(&finished, "kmip.client.connection.max"),
        ["kmip.pool.name=kms 2"]
    );

    let mut names: Vec<String> = spans
        .get_finished_spans()
        .unwrap()
        .iter()
        .map(|span| format!("{} {:?}", span.name, span.status))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "KMIP Create Unset",
            "KMIP Get Error { description: \"SERVER\" }",
            "KMIP Get Unset",
        ]
    );

    // Observed again: under its last name only.
    telemetry.observe_pool("other", &pool);
    metrics.reset();
    meters.force_flush().unwrap();
    assert_eq!(
        gauge_values(
            &metrics.get_finished_metrics().unwrap(),
            "kmip.client.connection.max"
        ),
        ["kmip.pool.name=other 2"]
    );

    // One is let go, and the other goes on.
    let another = Client::builder("localhost").pool(3).unwrap();
    telemetry.observe_pool("another", &another);
    telemetry.stop_observing_pool(&pool);
    metrics.reset();
    meters.force_flush().unwrap();
    assert_eq!(
        gauge_values(
            &metrics.get_finished_metrics().unwrap(),
            "kmip.client.connection.max"
        ),
        ["kmip.pool.name=another 3"]
    );
    telemetry.stop_observing_pool(&another);
    #[cfg(feature = "tokio")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let asynchronous = runtime
            .block_on(
                Client::builder("localhost")
                    .port(server.port)
                    .tls(certificates.config())
                    .pool_async(4),
            )
            .unwrap();
        telemetry.observe_async_pool("async", &asynchronous);
        telemetry.stop_observing_async_pool(&asynchronous);
        metrics.reset();
        meters.force_flush().unwrap();
        let finished = metrics.get_finished_metrics().unwrap();
        assert!(gauge_values(&finished, "kmip.client.connection.max").is_empty());
    }
    // One that is closed says nothing.
    let closed = Client::builder("localhost").pool(3).unwrap();
    telemetry.observe_pool("closed", &closed);
    closed.close_now();
    metrics.reset();
    meters.force_flush().unwrap();
    let finished = metrics.get_finished_metrics().unwrap();
    assert!(gauge_values(&finished, "kmip.client.connection.max").is_empty());
    telemetry.observe_pool("other", &pool);

    // The gauges do not keep the pool: once it is gone they say nothing.
    drop((client, pool));
    metrics.reset();
    meters.force_flush().unwrap();
    let finished = metrics.get_finished_metrics().unwrap();
    assert!(gauge_values(&finished, "kmip.client.connection.max").is_empty());
}

#[test]
fn the_providers_of_the_program_are_used_instead_of_the_global_ones() {
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    let spans = InMemorySpanExporter::default();
    let tracers = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();

    let telemetry = Telemetry::with_providers(&meters, &tracers);
    telemetry.record(&kmipkit::client::Event::Call {
        operation: "Get".to_owned(),
        duration: std::time::Duration::from_millis(1),
        error: None,
        reason: None,
    });

    // A call whose future was dropped.
    telemetry.record(&kmipkit::client::Event::Cancelled {
        operation: "Create".to_owned(),
        duration: std::time::Duration::from_millis(1),
        sent: true,
    });

    meters.force_flush().unwrap();
    assert_eq!(
        histogram_points(
            &metrics.get_finished_metrics().unwrap(),
            "rpc.client.call.duration"
        ),
        [
            "error.type=CANCELLED,rpc.method=Create,rpc.system.name=kmip x1",
            "rpc.method=Get,rpc.system.name=kmip x1"
        ]
    );
    let spans = spans.get_finished_spans().unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].name, "KMIP Get");
    assert_eq!(spans[0].instrumentation_scope.name(), "kmipkit");
    assert_eq!(spans[1].name, "KMIP Create");
    assert_eq!(
        format!("{:?}", spans[1].status),
        "Error { description: \"CANCELLED\" }"
    );
}

/// A reason that KMIP does not name is a number the server chooses: the span
/// says it, and the measure, whose attributes a backend keeps, does not.
#[test]
fn a_reason_kmip_does_not_name_is_one_value_of_the_measure() {
    let metrics = InMemoryMetricExporter::default();
    let meters = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metrics.clone()).build())
        .build();
    let spans = InMemorySpanExporter::default();
    let tracers = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let telemetry = Telemetry::with_providers(&meters, &tracers);
    for reason in ["0x80000001", "0x80000002", "Item Not Found"] {
        telemetry.record(&Event::Call {
            operation: "Get".into(),
            duration: Duration::from_millis(1),
            error: Some(ErrorKind::Server),
            reason: Some(reason.into()),
        });
    }
    meters.force_flush().unwrap();
    assert_eq!(
        histogram_points(
            &metrics.get_finished_metrics().unwrap(),
            "rpc.client.call.duration"
        ),
        [
            "error.type=SERVER,kmip.result_reason=Item Not Found,rpc.method=Get,rpc.system.name=kmip x1",
            "error.type=SERVER,kmip.result_reason=_OTHER,rpc.method=Get,rpc.system.name=kmip x2",
        ]
    );
    let said: Vec<String> = spans
        .get_finished_spans()
        .unwrap()
        .iter()
        .flat_map(|span| span.attributes.clone())
        .filter(|attribute| attribute.key.as_str() == "kmip.result_reason")
        .map(|attribute| attribute.value.to_string())
        .collect();
    assert_eq!(said, ["0x80000001", "0x80000002", "Item Not Found"]);
}
