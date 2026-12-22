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
