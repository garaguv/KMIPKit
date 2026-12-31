package otel_test

import (
	"context"
	"errors"
	"slices"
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
		if scope.Scope.Version != kmipkit.LibraryVersion() {
			t.Errorf("the version of the meter: %q", scope.Scope.Version)
		}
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
		if span.InstrumentationScope.Version != kmipkit.LibraryVersion() {
			t.Errorf("the version of the tracer: %q", span.InstrumentationScope.Version)
		}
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

// A reason that KMIP does not name is a number the server chooses: the span
// says it, and the measure, whose attributes a backend keeps, does not.
func TestAReasonKMIPDoesNotNameIsOneValueOfTheMeasure(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	spans := tracetest.NewInMemoryExporter()
	telemetry := kmipotel.New(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)),
		sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans)))
	reasons := []string{"0x80000001", "0x80000002", "Item Not Found"}
	for _, reason := range reasons {
		telemetry.Record(kmipkit.Event{Kind: kmipkit.EventCall, Operation: "Get", ErrorKind: kmipkit.StatusServer, ResultReason: reason})
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}
	const key = attribute.Key("kmip.result_reason")
	var measured []string
	for _, p := range data.ScopeMetrics[0].Metrics[0].Data.(metricdata.Histogram[float64]).DataPoints {
		reason, _ := p.Attributes.Value(key)
		measured = append(measured, reason.AsString()+" "+itoa(p.Count))
	}
	sort.Strings(measured)
	if got := strings.Join(measured, ", "); got != "Item Not Found 1, _OTHER 2" {
		t.Errorf("the measures: %s", got)
	}
	for n, span := range spans.GetSpans() {
		if !slices.Contains(span.Attributes, key.String(reasons[n])) {
			t.Errorf("the span of %s has %v", reasons[n], span.Attributes)
		}
	}
}

var attributeEncoder = attribute.DefaultEncoder()

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

// maxima are the pools the gauge of their size says, with it.
func maxima(t *testing.T, reader sdkmetric.Reader) string {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "kmip.client.connection.max" {
				continue
			}
			for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
				found = append(found, p.Attributes.Encoded(attributeEncoder)+" "+itoa(uint64(p.Value)))
			}
		}
	}
	sort.Strings(found)
	return strings.Join(found, ", ")
}

func TestAPoolIsReportedOnceWhileItIsOpen(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	telemetry := kmipotel.New(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), nil)
	first, second := &fakePool{size: 1}, &fakePool{size: 2}
	telemetry.ObservePool("a", first)
	telemetry.ObservePool("b", second)
	telemetry.ObservePool("c", first)
	if got := maxima(t, reader); got != "kmip.pool.name=b 2, kmip.pool.name=c 1" {
		t.Fatalf("observed twice, under its last name: %s", got)
	}
	// A closed pool has size 0, and is let go.
	first.size = 0
	_ = maxima(t, reader)
	first.size = 1
	if got := maxima(t, reader); got != "kmip.pool.name=b 2" {
		t.Fatalf("closed: %s", got)
	}
	// One of kmipkit still says its size.
	pool, err := kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1}, 3)
	if err != nil {
		t.Fatal(err)
	}
	telemetry.ObservePool("d", pool)
	if got := maxima(t, reader); got != "kmip.pool.name=b 2, kmip.pool.name=d 3" {
		t.Fatalf("a pool of kmipkit: %s", got)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if got := maxima(t, reader); got != "kmip.pool.name=b 2" {
		t.Fatalf("a closed one of kmipkit: %s", got)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("a nil pool is seen when it is given")
		}
	}()
	telemetry.ObservePool("nil", nil)
}

// inMemory answers as a server in memory would.
type inMemory struct{}

func (inMemory) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(&kmipkit.Handler{}, request)
	return reply, err
}

// The span of a call is under the span of its context, for a client and for
// each request of an asynchronous pool.
func TestTheSpanOfACallIsUnderThatOfItsContext(t *testing.T) {
	spans := tracetest.NewInMemoryExporter()
	tracers := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	telemetry := kmipotel.New(nil, tracers)
	client, err := kmipkit.ClientOver(inMemory{}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	pool, err := kmipkit.AsyncPoolOver(inMemory{}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := errors.Join(client.SetTrace(telemetry.Record), pool.SetTrace(telemetry.Record)); err != nil {
		t.Fatal(err)
	}
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	var want, got []string
	var given []*kmipkit.Pending
	for range 3 {
		ctx, program := tracers.Tracer("program").Start(context.Background(), "task")
		pending, err := pool.WithContext(ctx).Go(query, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		given = append(given, pending)
		if err := client.Send(ctx, query, nil); err != nil {
			t.Fatal(err)
		}
		if err := client.WithContext(ctx).Send(nil, query, nil); err != nil {
			t.Fatal(err)
		}
		id := program.SpanContext().SpanID().String()
		want = append(want, id, id, id)
		program.End()
	}
	for _, pending := range given {
		if err := (<-pending.Done).Err; err != nil {
			t.Fatal(err)
		}
	}
	for _, span := range spans.GetSpans() {
		if span.Name == "KMIP Query" {
			got = append(got, span.Parent.SpanID().String())
		}
	}
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("the parents are %v, not %v", got, want)
	}
}
