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
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID("a-key"))
	if err != nil {
		return
	}
	defer envelope.Close()
	_, _ = envelope.Seal(client.WithContext(ctx), []byte("invoice"), nil)
}
