# Go Usage Guide

## Connecting & server profiles

```go
profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
if err != nil {
	return err
}
client, err := kmipkit.Connect(&kmipkit.Options{
	Host:            "kms.example.com",
	Port:            9998,
	CAFile:          "ca.pem",
	CertificateFile: "client.pem",
	KeyFile:         "client.key",
	HTTPS:           true,
	Encoding:        kmipkit.EncodingJSON,
	Profile:         profile,
	Timeout:         15 * time.Second,
})
if err != nil {
	return err
}
defer client.Close()
```

Always call `defer client.Close()` (and `defer pool.Close()`). In Go, a zero-valued timeout field means "use default"; pass `kmipkit.NoWait` for a non-blocking pool wait.

## Pools & concurrency

- **`Pool`**: Blocking, goroutine-safe pool of persistent connections. Also exposes direct operation methods so you don't have to manually acquire/release for single calls.
- **`AsyncPool`**: Drives hundreds of concurrent requests efficiently while honoring `context.Context` cancellation and deadlines.

```go
pool, err := kmipkit.NewAsyncPool(options, 8)
if err != nil {
	return err
}
defer pool.Close()

resp, err := pool.CreateAESKey(ctx, 256, kmipkit.WithName("session-key"))
```

## Batches

```go
batch := client.Batch()
created, err := batch.Add(kmipkit.NewCreateAESKeyRequest(256, kmipkit.WithName("temp")))
if err != nil {
	return err
}
got, err := batch.Add(kmipkit.NewGetRequest(kmipkit.ID{})) // uses ID Placeholder
if err != nil {
	return err
}
results, err := batch.Send(ctx)
if err != nil {
	return err
}
createResp, err := kmipkit.BatchResult[*kmipkit.CreateResponse](results, created)
```

## Errors

Use `errors.As` to inspect `*kmipkit.Error`:

```go
var kerr *kmipkit.Error
if errors.As(err, &kerr) {
	fmt.Printf("origin=%v status=%v message=%s\n", kerr.Origin, kerr.Status, kerr.Message)
	if kerr.Hint != "" {
		fmt.Printf("hint: %s\n", kerr.Hint)
	}
}
```

Context cancellation returns an `*kmipkit.Error` that also satisfies `errors.Is(err, context.Canceled)`.

## Encrypted columns with `database/sql`

The included `sqlfield` package wraps `sql.Scanner` and `driver.Valuer` around KMIPKit envelope encryption for any SQL driver:

```go
import "github.com/garaguv/KMIPKit/bindings/go/sqlfield"

col := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "customers.iban"}

iban := "ES91 2100 0418 4502 0005 1332"
_, err = db.Exec("INSERT INTO customers (id, iban) VALUES ($1, $2)", 42, col.String(&iban))

var loaded string
err = db.QueryRow("SELECT iban FROM customers WHERE id = $1", 42).Scan(col.String(&loaded))
```

You can also include the row ID in `Context` (e.g. `fmt.Sprintf("customers.iban.%d", id)`) to bind ciphertext to its exact row.

## References

- **API reference**: [pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go](https://pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go)
- **OpenTelemetry adapter**: `github.com/garaguv/KMIPKit/bindings/go/otel`
- **Crypto-agility module**: `github.com/garaguv/KMIPKit/bindings/go-agility`
- **Runnable examples**: [`bindings/go/examples/`](../../../bindings/go/examples/README.md)
