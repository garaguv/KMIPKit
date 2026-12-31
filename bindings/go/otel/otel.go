// Package otel turns the events of a KMIPKit client's trace into
// OpenTelemetry metrics and spans (docs/telemetry.md). From 1.2.0 on.
//
//	telemetry := otel.New(nil, nil) // the global providers
//	options.Trace = telemetry.Record
//	pool, _ := kmipkit.NewPool(options, 4)
//	telemetry.ObservePool("kms", pool)
package otel

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Scope is the name of the meter and of the tracer.
const Scope = "kmipkit"

// seconds are the bounds of the histograms' buckets: those OpenTelemetry's
// conventions give for rpc.client.call.duration. The SDK's own are for
// milliseconds, and would put every call in the first bucket.
var seconds = metric.WithExplicitBucketBoundaries(0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1,
	0.25, 0.5, 1, 2.5, 5, 10, 30, 60)

// Pool is what ObservePool reads: *kmipkit.Pool and *kmipkit.AsyncPool.
type Pool interface {
	InUse() int
	Idle() int
	Size() int
}

// closed is whether pool is closed: one of kmipkit says so, and still its size.
func closed(pool Pool) bool {
	is, ok := pool.(interface{ Closed() bool })
	return ok && is.Closed() || pool.Size() == 0
}

// Telemetry makes OpenTelemetry metrics and spans of a client's events.
// Safe from several goroutines.
type Telemetry struct {
	meter  metric.Meter
	tracer trace.Tracer
	calls  metric.Float64Histogram
	waits  metric.Float64Histogram

	mu     sync.Mutex
	pools  map[*observed]struct{}
	gauges sync.Once
}

type observed struct {
	name string
	pool Pool
}

// New makes the instruments with the given providers; nil takes the global
// one (otel.GetMeterProvider, otel.GetTracerProvider). The version of the meter
// and of the tracer is that of the library (kmipkit.LibraryVersion).
func New(meters metric.MeterProvider, tracers trace.TracerProvider) *Telemetry {
	if meters == nil {
		meters = otel.GetMeterProvider()
	}
	if tracers == nil {
		tracers = otel.GetTracerProvider()
	}
	t := &Telemetry{
		meter:  meters.Meter(Scope, metric.WithInstrumentationVersion(kmipkit.LibraryVersion())),
		tracer: tracers.Tracer(Scope, trace.WithInstrumentationVersion(kmipkit.LibraryVersion())),
		pools:  map[*observed]struct{}{},
	}
	// An instrument that cannot be made is a no-op one, which the API gives
	// with the error: the client's calls go on unmeasured.
	t.calls, _ = t.meter.Float64Histogram("rpc.client.call.duration", metric.WithUnit("s"),
		metric.WithDescription("How long each KMIP call took, retries included."), seconds)
	t.waits, _ = t.meter.Float64Histogram("kmip.client.connection.wait_time", metric.WithUnit("s"),
		metric.WithDescription("How long a call waited for a connection of a full pool."), seconds)
	return t
}

// Record is the trace function (Options.Trace = telemetry.Record), or is
// called from one: an EventCall is a measure of rpc.client.call.duration
// and a span, an EventPoolWaited a measure of
// kmip.client.connection.wait_time. Other events are not used. The parent of
// the span is that of the context of the call (Event.Context): the one it was
// given, or that of WithContext of the client or the pool. From 1.4.0 on.
func (t *Telemetry) Record(event kmipkit.Event) {
	ctx := event.Context
	if ctx == nil {
		ctx = context.Background()
	}
	switch event.Kind {
	case kmipkit.EventPoolWaited:
		t.waits.Record(ctx, event.Duration.Seconds())
	case kmipkit.EventCall:
		attributes := []attribute.KeyValue{
			attribute.String("rpc.system.name", "kmip"),
			attribute.String("rpc.method", event.Operation),
		}
		if event.ErrorKind != 0 {
			attributes = append(attributes, attribute.String("error.type", event.ErrorKind.String()))
		}
		measured := attributes
		if reason := event.ResultReason; reason != "" {
			attributes = append(slices.Clone(attributes), attribute.String("kmip.result_reason", reason))
			// A number KMIP does not name (0x80000001) is the server's to choose, and
			// each value of an attribute is one more series that a backend keeps.
			if strings.HasPrefix(reason, "0x") {
				reason = "_OTHER"
			}
			measured = append(measured, attribute.String("kmip.result_reason", reason))
		}
		t.calls.Record(ctx, event.Duration.Seconds(), metric.WithAttributes(measured...))
		end := time.Now()
		_, span := t.tracer.Start(ctx, "KMIP "+event.Operation,
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithTimestamp(end.Add(-event.Duration)),
			trace.WithAttributes(attributes...))
		if event.ErrorKind != 0 {
			span.SetStatus(codes.Error, event.ErrorKind.String())
		}
		span.End(trace.WithTimestamp(end))
	}
}

// ObservePool reports the connections of pool as
// kmip.client.connection.count (used and idle) and
// kmip.client.connection.max, with kmip.pool.name, until stop is called or
// the pool is closed. Until then the pool is held: a program that drops a pool
// without closing it calls stop. A pool is reported once: observed again,
// under its last name.
func (t *Telemetry) ObservePool(name string, pool Pool) (stop func()) {
	pool.Size() // a nil pool panics here, and not in the reader's goroutine
	// Made once: each instrument reads every pool observed.
	t.gauges.Do(t.makeGauges)
	entry := &observed{name: name, pool: pool}
	t.mu.Lock()
	for other := range t.pools {
		if other.pool == pool || closed(other.pool) {
			delete(t.pools, other)
		}
	}
	t.pools[entry] = struct{}{}
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		delete(t.pools, entry)
		t.mu.Unlock()
	}
}

func (t *Telemetry) makeGauges() {
	_, _ = t.meter.Int64ObservableUpDownCounter("kmip.client.connection.count",
		metric.WithUnit("{connection}"),
		metric.WithDescription("Connections of a pool, used or idle."),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			t.each(func(name string, inUse, idle, _ int) {
				o.Observe(int64(inUse), metric.WithAttributes(attribute.String("kmip.pool.name", name),
					attribute.String("kmip.client.connection.state", "used")))
				o.Observe(int64(idle), metric.WithAttributes(attribute.String("kmip.pool.name", name),
					attribute.String("kmip.client.connection.state", "idle")))
			})
			return nil
		}))
	_, _ = t.meter.Int64ObservableUpDownCounter("kmip.client.connection.max",
		metric.WithUnit("{connection}"),
		metric.WithDescription("The most connections a pool opens."),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			t.each(func(name string, _, _, size int) {
				o.Observe(int64(size), metric.WithAttributes(attribute.String("kmip.pool.name", name)))
			})
			return nil
		}))
}

func (t *Telemetry) each(read func(name string, inUse, idle, size int)) {
	t.mu.Lock()
	pools := make([]*observed, 0, len(t.pools))
	for entry := range t.pools {
		pools = append(pools, entry)
	}
	t.mu.Unlock()
	for _, entry := range pools {
		if !closed(entry.pool) {
			read(entry.name, entry.pool.InUse(), entry.pool.Idle(), entry.pool.Size())
		} else {
			t.mu.Lock()
			delete(t.pools, entry)
			t.mu.Unlock()
		}
	}
}
