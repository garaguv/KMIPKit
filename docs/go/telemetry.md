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
	"context"

	"go.opentelemetry.io/otel"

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

// The span of a call is under the span of its context: the one the call is
// given or, for what takes a client and no context, that of WithContext.
func ExampleTelemetry_Record() {
	options := &kmipkit.Options{Host: "kms.example.com", Trace: kmipotel.New(nil, nil).Record}
	client, err := kmipkit.Connect(options)
	if err != nil {
		return
	}
	defer client.Close()
	ctx, span := otel.Tracer("example").Start(context.Background(), "seal the invoice")
	defer span.End()
	if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID("a-key")}); err != nil {
		return
	}
	envelope, err := kmipkit.NewEnvelope("a-key")
	if err != nil {
		return
	}
	defer envelope.Close()
	_, _ = envelope.Seal(client.WithContext(ctx), []byte("invoice"), nil)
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

### The parent of a span

From 1.4.0 on, `Event.Context` is the `context.Context` of the call the event
is of, and `Record` makes the span of the call under the span of that context:

```go
ctx, span := tracer.Start(ctx, "sign the invoice")
defer span.End()
answer, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: id})
```

- What takes a `ctx` uses it: the operations, `Send`, `SendRaw`, `SendBatch`,
  those of a `Pool` and an `AsyncPool`, and every request of a crypto-agility
  task.
- What takes a client and no `ctx` (an `Envelope`, a `JWSKey`, `Transfer`,
  `BYOKWrap`, `DetectProfile`) and what takes no `ctx` at all (`AsyncPool.Go`,
  the `Sign` of a `SigningKey`) uses that of **`WithContext`**:

  ```go
  sealed, err := envelope.Seal(client.WithContext(ctx), data, nil)
  ```

`WithContext` gives a view: the same client, `Pool`, `AsyncPool` or
`SigningKey`, whose calls have that context. It opens nothing and is cheap:
make one for each task. Several goroutines may each have their own view of one
client, which still does one call at a time. A `ctx` given to a call wins over
that of the view. Closing a view closes what it is a view of, so close one of
them, once.

The context of a view also cancels, as one given to the call does:

- A call whose context has ended is not sent, and fails with the error of the
  context.
- A call of a `Client` or a `Pool` that is under way is not stopped: the time
  limits of the [options](connecting.md) end it. The wait for a connection of
  a `Pool` is.
- A request of an `AsyncPool` that something waits for (`Send`, `Get`...) is
  abandoned when it ends, and measured with `error.type` `CANCELLED`. One made
  with `Go`, `GoRaw` or `GoBatch` is not: `Pending.Cancel` does that.

`Event.Context` is nil if the call had none, and with an `AsyncPool` over a
`kmipkit_c` older than 1.4.0. It is there for a trace of your own as well, to
log the identifier of a request, for one.


[`examples/telemetry`](../../bindings/go/examples/telemetry/main.go)
prints the events of a pool without OpenTelemetry.
