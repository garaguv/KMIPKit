# Settings

Part of the [Rust guide](../rust.md). Every setting of the Rust client,
which type it belongs to, and where it is given. What each setting
decides, its default, and when to change it is the same in every language
and is in [configuration.md](../configuration.md), which names the settings
as Rust does.

| Type | Meaning | Given to |
|---|---|---|
| [`ClientBuilder`](#the-builder) | Everything about a connection to a server: made by `Client::builder(host)`. | `connect`, `connect_async`, `pool`, `pool_async` |
| `transport::tls::TlsConfig` | TLS: whom to trust, who the client is, the server's name, TLS versions and cipher suites, and the three timeouts. | `ClientBuilder::tls`, `TlsTransport::connect` |
| `client::Retry` | When a request, or connecting, is tried again after the connection failed. | `ClientBuilder::retry`, `ClientBuilder::connect_retry` |
| `client::Connection` | Whether the connection stays open between requests. | `ClientBuilder::connection` |
| `ttlv::Limits` | The largest and most deeply nested message read. | `ClientBuilder::limits`, `ListenerConfig::limits` |
| `protocol::credential::Credential` | A KMIP credential sent with every request. | `ClientBuilder::credential`, `Client::add_credential` |
| `profiles::Profile` | A server product at a version, whose settings the library keeps: built in, or loaded from a file ([format](../profiles/format.md)). `client.detect_profile()` says which one a server needs. | `ClientBuilder::profile` |
| `client::Settings` | The settings of [server compatibility](../configuration.md#server-compatibility) as one value. | `.settings(s)` of the builder, of a call, of a batch and of `CallOptions`; `Client::set_settings` |
| `client::CallOptions` | What a request built by hand is sent with besides its fields, and its own settings. | `Client::send_with`, `send_raw`, `validate_request`, `preview_request` |
| `transport::listener::ListenerConfig` | Where servers connect to, and how the answers are written. | `Listener::bind` ([answering the server](server-requests.md#what-the-listener-accepts)) |
| `codec::Naming` | How names and numbers are written and read in JSON and XML, as flags. | `ListenerConfig::naming`, `TlsTransport::with_naming`, `HttpsTransport::with_naming` |

## The builder

Every setting of a connection is set once, on `Client::builder(host)`,
where the client is made. The asynchronous client (`connect_async`,
`pool_async`) takes the same builder, and every setting means the same for
it.

```rust
use std::time::Duration;
use kmipkit::Client;
use kmipkit::client::{Connection, Retry};
use kmipkit::spec::Operation;

let pool = Client::builder("kms.example.com")
    .tls(tls)
    .timeout(Some(Duration::from_secs(10)))
    .connect_timeout(Some(Duration::from_secs(2)))
    .retry(
        Retry::times(4)
            .delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(2))
            .also([Operation::Encrypt]),
    )
    .connection(Connection::Persistent)
    .pool_wait(Some(Duration::from_secs(5)))
    .pool(8)?;
```

A builder is `Clone`, `Send` and `Sync`: it can be kept and connected from
several times ([safety](safety.md#threads)).

## TLS settings and the builder

`TlsConfig::timeout`, `TlsConfig::connect_timeout` and
`TlsConfig::exchange_timeout` are the same three settings as the
builder's, for a transport used on its own
([timeouts](../connections.md#timeouts)). On a builder, what the builder is
told counts over what its `TlsConfig` says, whichever is called first;
what the builder is not told comes from the `TlsConfig`, and what neither
is told is the default.

How to say whom to trust and who the client is, with examples, is in
[connecting](connecting.md).

## Limits

`Limits` is `#[non_exhaustive]`, so that a bound added later is not a
breaking change: start from `Limits::default()` (16 MiB, 64 levels, 262,144
items) and change the fields wanted. A field of 0 is its default, from 1.4.0 on
(before, nothing was read with it). No depth above `Limits::DEEPEST` (128) is
accepted: a larger `max_depth` is taken as 128, so that no message can
overflow the stack of the thread that reads it.

`max_message_items`, from 1.6.0 on, is the most items a message may have,
counting each structure and each field, in TTLV, JSON and XML alike. An item
takes 8 bytes of a message and up to some 180 of memory once it is read, so the
size alone does not bound what reading a message costs. Its default grows with
the size: one for each 64 bytes of `max_message_size`, and never fewer than
262,144.

```rust
use kmipkit::ttlv::Limits;

let mut limits = Limits::default();
limits.max_message_size = 64 * 1024 * 1024;   // a Locate of very many objects
let client = Client::builder("kms.example.com").tls(tls).limits(limits).connect()?;
```

## Per-call and per-batch settings

The settings of how the library behaves with a server can be said at
three levels: the server's profile, the connection, and one call or batch,
each over the one before ([profiles.md](../profiles.md)). A call and a
batch (`client.batch().mask_names(..)`, [batches](batches.md)) have one
method per setting, with the builder's names:

```rust
use kmipkit::client::{CallOptions, MaskNames, Settings};

// This request writes its masks as numbers; the connection's settings stay.
let got = client.get(&id).mask_names(MaskNames::Number).send()?;

// A request built by hand: CallOptions has the same methods.
let request = client.get(&id).into_request();
let options = CallOptions::new().mask_names(MaskNames::Number);
let got = client.send_with(&request, &options)?;

// The same settings as one value, for a program that reads them from its
// configuration; what it leaves as None comes from the next level.
let settings = Settings::default().mask_names(MaskNames::Number);
let got = client.get(&id).settings(settings).send()?;
```

`Settings::or` joins two: what the first says, and the second for what it
does not. `keep_unread_answer(bytes)` is a setting of a call too, for one
request while diagnosing ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)).
0 keeps nothing, whatever the connection says.

## The fields of the request header

The library writes in the *Request Header* what is its own to know: the
version, the credentials, the number of requests. These fields only the
program can say, for a connection (`ClientBuilder::header_fields`), for a call
(`Call::header_fields`, or `CallOptions::header_fields`) or for a batch
(`Batch::header_fields`); the nearest that says one is heard, field by field.
From 1.4.0 on.

| Field | Not said | What it is |
|---|---|---|
| `maximum_response_size` | none is sent | *Maximum Response Size*: the most bytes of TTLV the program can receive. A server that would answer with more refuses instead (`ResultReason::ResponseTooLarge`). It is never taken from `ClientBuilder::limits`, which is what the library reads. 0 is refused. |
| `attestation_capable` | none is sent | *Attestation Capable Indicator*: whether the client is able to produce an attestation if the server asks for one. |
| `attestation_type` | none is sent | *Attestation Type*: the kinds of attestation the client supports. |
| `server_correlation_value` | none is sent | *Server Correlation Value*: the text a server gave for its logs, in a request that goes with an earlier answer of it. |
| `time_stamp` | only in a *Put* and a *Notify*, which must have one | *Time Stamp*: `TimeStamp::Omitted`, `TimeStamp::Now` or `TimeStamp::At(seconds)`. |

```rust
use kmipkit::client::HeaderFields;

// A server that would answer with more than 64 KiB refuses instead.
let object = client
    .get("payroll")
    .header_fields(HeaderFields::new().maximum_response_size(65_536))
    .send()?;
```

## Changing a connected client

`aio::Client` and `aio::Pool` have the same methods; on the pool they hold
for the clients taken from then on
([changing the pool](concurrency.md#changing-the-pool)).

| Method | Changes |
|---|---|
| `client.set_settings(s)` | The settings of the connection from now on, over those it had; a call still comes first. `client.settings()` gives what the connection has, its profile's included. |
| `client.add_credential(c)` | A credential sent with every request from now on. |
| `client.remove_credential(&c)` | Stops sending a credential equal to `c`, added or given to the builder; whether there was one. |
| `client.add_vendor(product)` | Which product the server is, with the same effect as `ClientBuilder::vendor`, JSON and XML names included ([vendors](vendors.md#declaring-the-servers-product)). |
| `client.set_unreadable_attributes(..)` | The same as the builder's `unreadable_attributes`. |
| `client.set_trace(function)`, `client.clear_trace()` (from 1.3.0 on) | Who is told about every exchange from now on, or nobody ([diagnostics](diagnostics.md#tracing-every-exchange)). |
| `client.set_request_hook(function)`, `client.clear_request_hook()` | The function asked about every request from now on, or none, as the builder's `request_hook` ([checking requests](request-hook.md)). |

They apply to the calls that start after them, and to the connections the
client opens again. On a client lent by a pool they last until it goes
back to the pool, which lends it again as its builder says
([safety](safety.md#closing)). The version is not among them: it is agreed
once, when the connection opens.

## Environment variables

None. The library reads no environment variable by itself:
`KMIPKIT_LOG` only when the program calls `kmipkit::logging::env_level()`
([the library's logs](diagnostics.md#the-librarys-logs),
[configuration.md](../configuration.md#tracing-and-diagnostics)); the examples read
`KMIP_HOST` and its like, and OpenSSL reads its own (`SSL_CERT_FILE`,
`SSL_CERT_DIR`) to find the system's authorities.
