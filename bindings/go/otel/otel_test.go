package otel_test

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	kmipotel "github.com/garaguv/KMIPKit/bindings/go/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type fakePool struct{ inUse, idle, size int }

func (p fakePool) InUse() int { return p.inUse }
func (p fakePool) Idle() int  { return p.idle }
func (p fakePool) Size() int  { return p.size }

// The events a client gives (their making is tested with the binding,
// against a server) become measures, spans and gauges.
func TestEventsBecomeMetricsAndSpans(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	spans := tracetest.NewInMemoryExporter()
	tracers := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	telemetry := kmipotel.New(meters, tracers)
	stop := telemetry.ObservePool("kms", fakePool{inUse: 1, idle: 2, size: 4})

	telemetry.Record(kmipkit.Event{Kind: kmipkit.EventRequest})
	telemetry.Record(kmipkit.Event{Kind: kmipkit.EventCall, Operation: "Create", Duration: 3 * time.Millisecond})
	telemetry.Record(kmipkit.Event{Kind: kmipkit.EventCall, Operation: "Get", Duration: time.Millisecond,
		ErrorKind: kmipkit.StatusServer, ResultReason: "Item Not Found"})
	telemetry.Record(kmipkit.Event{Kind: kmipkit.EventPoolWaited, Duration: time.Second})

	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Histogram[float64]:
				for _, p := range d.DataPoints {
					if len(p.Bounds) != 18 || p.Bounds[0] != 0.0001 || p.Bounds[17] != 60 {
						t.Fatalf("%s: the buckets are %v, not in seconds", m.Name, p.Bounds)
					}
					found = append(found, m.Name+" "+p.Attributes.Encoded(attributeEncoder)+" "+itoa(p.Count))
				}
			case metricdata.Sum[int64]:
				for _, p := range d.DataPoints {
					found = append(found, m.Name+" "+p.Attributes.Encoded(attributeEncoder)+" "+itoa(uint64(p.Value)))
				}
			}
		}
	}
	sort.Strings(found)
	want := []string{
		"kmip.client.connection.count kmip.client.connection.state=idle,kmip.pool.name=kms 2",
		"kmip.client.connection.count kmip.client.connection.state=used,kmip.pool.name=kms 1",
		"kmip.client.connection.max kmip.pool.name=kms 4",
		"kmip.client.connection.wait_time  1",
		"rpc.client.call.duration error.type=SERVER,kmip.result_reason=Item Not Found,rpc.method=Get,rpc.system.name=kmip 1",
		"rpc.client.call.duration rpc.method=Create,rpc.system.name=kmip 1",
	}
	if strings.Join(found, "\n") != strings.Join(want, "\n") {
		t.Fatalf("metrics:\n%s", strings.Join(found, "\n"))
	}

	var names []string
	for _, span := range spans.GetSpans() {
		names = append(names, span.Name+" "+span.Status.Code.String())
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "KMIP Create Unset,KMIP Get Error" {
		t.Fatalf("spans: %v", names)
	}

	stop()
	data = metricdata.ResourceMetrics{}
	_ = reader.Collect(context.Background(), &data)
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
				t.Fatalf("%s is still reported after stop", m.Name)
			}
		}
	}
}

var attributeEncoder = attribute.DefaultEncoder()

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }
