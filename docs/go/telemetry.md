# Metrics and traces in Go

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function (`Options.Trace`,
[diagnostics](diagnostics.md)) an `Event` of kind `EventCall` when a call
ends, and a pool one of kind `EventPoolWaited` when a call waited for a
connection. An `EventCall` has `Operation` (`Create`, `Get`, `Batch`),
`Duration`, `ErrorKind` (a `Status`, 0 when it succeeded) and
`ResultReason` (the server's *Result Reason*, or empty); an
`EventPoolWaited` has `Duration`. `Pool.InUse` and `AsyncPool.InUse` say
how many connections are lent, next to `Idle` and `Size`.

## OpenTelemetry

The module `github.com/garaguv/KMIPKit/bindings/go/otel` turns those events
into OpenTelemetry metrics and spans with `go.opentelemetry.io/otel`. It is
a module of its own, so the binding does not depend on OpenTelemetry; it
asks for the Go that OpenTelemetry asks for (1.26 today).

```bash
go get github.com/garaguv/KMIPKit/bindings/go/otel
```

<!-- go-example: bindings/go/otel/example_test.go -->
```go
package otel_test

import (
	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	kmipotel "github.com/garaguv/KMIPKit/bindings/go/otel"
)

// The trace of every client of a pool, and the gauges of its connections,
// with the global providers the program installed (otel.SetMeterProvider,
// otel.SetTracerProvider).
func ExampleNew() {
	telemetry := kmipotel.New(nil, nil)
	options := &kmipkit.Options{Host: "kms.example.com", Trace: telemetry.Record}
	pool, err := kmipkit.NewPool(options, 4)
	if err != nil {
		return
	}
	defer pool.Close()
	stop := telemetry.ObservePool("kms", pool)
	defer stop()
}
```

- `otel.New(meterProvider, tracerProvider)` makes the instruments; `nil`
  takes the global provider.
- `Record` is the trace function: `options.Trace = telemetry.Record`. To
  log the trace as well, call it from your own function.
- `ObservePool(name, pool)` reports the connections of a `Pool` or an
  `AsyncPool` until the pool is closed or the function it returns is called.
  It holds the pool until then: do one of the two when you are done with it.
  A pool is reported once: observed again, it has its last name. A `nil` pool
  panics.

The event carries no `context.Context`: a span of a call has no parent.

[`examples/telemetry`](../../bindings/go/examples/telemetry/main.go)
prints the events of a pool without OpenTelemetry.
