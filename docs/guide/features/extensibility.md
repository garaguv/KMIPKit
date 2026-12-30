# Vendor Extensions, Telemetry, Hooks & Server Requests

KMIPKit covers four advanced extensibility mechanisms uniformly across all eight languages.

## Vendor extensions

KMIP reserves tags `0x54xxxx` and enumerations/operations `0x8xxxxxxx` for vendor-specific extensions. Instead of hardcoding magic hex constants, KMIPKit loads vendor tables (such as Cosmian's built-in `cosmian` table) or custom YAML vendor files (`--vendor-file` / `Vendor::from_file`):

- Send custom vendor attributes or fields in any standard KMIP request.
- Read typed vendor fields back from responses.
- Send vendor-specific operations (`0x8xxxxxxx`) or custom header *Message Extensions*.

See [`vendors/README.md`](../../../vendors/README.md) for the YAML vendor definition format.

## OpenTelemetry metrics & traces

KMIPKit integrates cleanly with OpenTelemetry in every language without pulling OpenTelemetry into programs that don't use it:

- **Rust**: Enable feature `opentelemetry` (`kmipkit::telemetry`).
- **Go**: Separate module `github.com/garaguv/KMIPKit/bindings/go/otel`.
- **Java**: Optional OpenTelemetry API integration (auto-wired in Spring Boot with `kmipkit.telemetry: true`).
- **Node.js**: Import `kmipkit/telemetry` (optional peer `@opentelemetry/api`).
- **Python / C# / C++ / C**: Dedicated telemetry adapter hooking into the library's trace events.

Spans are automatically parented under your application's active trace span, recording KMIP operation name, server address, duration, status, and error kind — never key material or payloads.

## Request hooks

Attach a request hook to inspect, reject, or augment every outgoing KMIP request **before** it leaves the client (credentials are stripped from what the hook sees):

```rust
use kmipkit::client::Verdict;
use kmipkit::spec::Operation;

let client = Client::builder("kms.example.com")
    .tls(tls)
    .request_hook(|message| {
        if message.batch_items.iter().any(|i| i.operation == Operation::Destroy) {
            Verdict::Refuse("key destruction is disabled in this service".into())
        } else {
            Verdict::Send
        }
    })
    .connect()?;
```

> [!TIP]
> For algorithm/key-size/compliance policies, don't write request hooks by hand — use [Crypto-Agility Policies](../tools/crypto-agility.md), which plugs straight into `request_hook` from declarative YAML files.

## Answering server-initiated requests (S2C)

A few KMIP operations are sent **from the server to the client**: *Put*, *Notify*, *Query*, *Discover Versions*, and *Set Endpoint Role*.

KMIPKit supports both server-to-client delivery modes:
1. **TLS Listener** (`Listener::bind` + `Handler`): Listen on an mTLS port for incoming server connections (with configurable `handshake_timeout`, `max_handshakes`, `max_handshakes_per_address`, and graceful `listener.close()`).
2. **Reversed connection**: Accept server-initiated requests over an existing client connection after *Set Endpoint Role*.

See each language's `listener` runnable example in `examples/` for complete working code.
