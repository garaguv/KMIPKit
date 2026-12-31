# What is safe: threads, closing, lifetimes, secrets

Part of the [Rust guide](../rust.md). What a program may rely on, and what
it may not.

## Threads

| Type | Use from threads |
|---|---|
| `Client` | One connection, one request at a time: every call takes `&mut self`, so the compiler does not let two threads use one at once. It is `Send`: it can be moved to another thread. |
| `client::Pool` | `Send`, `Sync` and `Clone`. Clones are the same pool; give one to each thread. |
| `client::PooledClient` | A `Client` borrowed from a pool (`pool.acquire()?`), for one thread at a time. It goes back to the pool when dropped. |
| `aio::Client`, `aio::Pool`, `aio::PooledClient` | The same, for tasks. The futures of the calls are `Send`, so they can be spawned. |
| Requests, responses, `Error`, `Event` | Plain values: `Send`, and with no borrow of the client. |
| `TlsConfig`, `ClientBuilder` | `Send`, `Sync`, `Clone`. A builder can be kept and connected from several times. |
| `transport::listener::Listener` | `Send` and `Sync`: share it in an `Arc`, so that one thread accepts and another closes it ([stopping](server-requests.md#stopping)). |
| `transport::listener::Connection` | A connection a server opened, for one thread at a time; `Send`, so each can be served on a thread of its own. |

These are checked by the compiler in the fragment below, which is built
with the tests:

```rust
fn is_send<T: Send>() {}
fn is_sync<T: Sync>() {}

is_send::<kmipkit::Client>();
is_send::<kmipkit::client::Pool>();
is_sync::<kmipkit::client::Pool>();
is_send::<kmipkit::client::PooledClient>();
is_send::<kmipkit::aio::Client>();
is_send::<kmipkit::aio::Pool>();
is_sync::<kmipkit::aio::Pool>();
is_send::<kmipkit::Error>();
is_sync::<kmipkit::Error>();
is_send::<kmipkit::client::ClientBuilder>();
is_sync::<kmipkit::client::ClientBuilder>();
is_send::<kmipkit::protocol::operations::GetResponse>();
is_send::<kmipkit::transport::listener::Listener>();
is_sync::<kmipkit::transport::listener::Listener>();
is_send::<kmipkit::transport::listener::Connection>();
```

To use the server from several threads, use a pool, not a `Mutex<Client>`:
a pool opens more than one connection, and a thread that waits for the
server does not hold the others back
([a pool for several threads](concurrency.md#a-pool-for-several-threads)).

The functions given to `.trace(..)` and `.request_hook(..)` must be
`Send + Sync`. They are called on the thread that makes the call, by every
client of a pool, so they can be called from several threads at once.

A thread that panics while it holds a `PooledClient` does not break the
pool: the client goes back as the thread unwinds, and a poisoned lock is
taken all the same (`client/pool.rs`), so the other threads go on.

## Blocking and timeouts

The synchronous client blocks its thread while a request is in flight. Each
read and each write waits at most the timeout (30 seconds by default), so a
call can take longer than one timeout: connecting, writing and reading are
separate waits, and a retry starts again. A server that answers a few
bytes at a time can keep each wait short and the exchange long, which is
why `.exchange_timeout(..)` bounds each exchange, writing and reading, in
both clients: 120 seconds unless set (`None` removes the bound); with `Retry::never()` that bounds the call once it is
connected. The asynchronous client can also have a timeout of your own
around the call (see cancelling, below). The settings are in
[configuration.md](../configuration.md#timeouts).

From asynchronous code, do not call the synchronous client on a runtime
thread: use `kmipkit::aio`, or `spawn_blocking`
([asynchronous code](concurrency.md#asynchronous-code)).

## Lifetimes

- **A call borrows its client** until it is sent or dropped
  (`Call<'_, _>`). Two calls cannot be prepared on one client at the same
  time; prepare, send, then prepare the next. To hold requests without the
  borrow, take them out with `into_request()` and send them later with
  `client.send(&request)` or in a batch.
- **A batch borrows its client** in the same way, from `client.batch()` to
  `send()`.
- **A response borrows nothing.** It owns what the server sent and can
  outlive the client.
- **A `PooledClient` keeps its pool alive.** A pool's connections close when
  the last clone of the pool and the last client borrowed from it are gone.

## Closing

A client has no `close` to call and nothing to forget; dropping it is
closing it. A listener has one, for another thread to stop an `accept`.

| Dropped | What happens |
|---|---|
| `Client` | The connection is closed. The client says so first, as TLS asks (`close_notify`), without waiting for the server's answer. |
| `PooledClient` | The connection is not closed: the client goes back to the pool. What the borrower changed on it (a trace, a credential, a vendor, its settings) does not reach the next borrower. |
| `Pool` (the last clone) | Its idle connections are closed. |
| `aio::Client` | The socket is closed. A drop cannot wait, so the TLS notice is sent only when the client closes a connection itself (one connection per request, or after an error). |
| `Listener` | The port is released. `listener.close()`, from any thread, stops accepting without dropping it: an `accept` that waits returns `transport::Error::ListenerClosed` within about 10 ms, and so does every later one. The connections already accepted are not touched. |
| `listener::Connection` | The connection is closed, with the TLS notice. |
| A response, a request, a `Secret` | Their secret bytes are overwritten with zeros ([below](#secrets)). |

A program that ends without dropping its clients (`std::process::exit`, a
panic that aborts) closes its sockets as any process does; the server sees
the connection end.

## Cancelling an asynchronous call

Dropping the future of a call before it ends (a `select!`, a
`tokio::time::timeout` around it) is allowed. It leaves the exchange half
way: the connection is dropped with the call, so its answer never reaches
another call; the client opens another connection for its next call, and
whether the server performed the abandoned request is not known, as with any
lost connection ([asynchronous code](concurrency.md#asynchronous-code)).
A client made with `aio::Client::over` has no way to open one: its next calls
fail with kind `Connection` (nothing sent), and the program makes a new
client. A pool lends its clients one connection each, so a cancelled call
costs the pool that connection, and the next `acquire` opens another.
For a request that must not be done twice, find out before sending it again
([errors](errors.md#was-anything-sent)).

## What a faulty or malicious server can do

Everything read from the network is bounded and parsed into errors:

- A response larger than 16 MiB or nested deeper than 64 levels is refused
  before memory is set aside for it, and one with more than 262,144 items
  before they are kept (`.limits(..)` changes the three; no depth above 128 is
  accepted, whatever the limits say, so that a message cannot overflow the
  stack that reads it).
- A response that is not valid KMIP is an error
  (`ErrorKind::InvalidResponse`), never skipped over in silence.
- The server's certificate is verified, and its name, unless the program
  turns that off.

The parsers are fuzzed; what that covers and what it does not is in
[security.md](../evaluating/security.md#what-is-read-from-the-network).

The crate has one file with `unsafe` code,
[`src/module.rs`](../../crates/kmipkit/src/module.rs) (from 1.5.0 on), which asks OpenSSL for the state
of its FIPS module, for a nonce made inside it, for a key derivation and to add a revocation list
that you give as text, and reads nothing of a server. From 1.6.0 on it also asks the system whether the
program has more rights than who started it. The lint `unsafe_code = "deny"` refuses it
anywhere else. The rest of OpenSSL, which is C, is reached through the `openssl` crate
([security.md](../evaluating/security.md#unsafe-and-the-boundary-with-other-languages)).

## Secrets

The full account, with what is **not** erased, is
[secrets.md](../secrets.md). What a Rust program should know:

**In memory.** Key material, passwords and the data of cryptographic
operations are `Secret`s: overwritten with zeros when dropped. A copy the
program makes (`to_vec()`, `to_string()`, `clone()` of what is inside) is
the program's to erase.

**In logs.**

| Printing | Shows |
|---|---|
| `{:?}` of a `Secret`, or of a request or response that has one | `<redacted>` in its place. |
| `{:?}` of a `Credential`, a `Ticket`, a `TlsConfig` | No password, key or ticket value. |
| A trace event, `call.preview()`, `codec::describe(..)` | Every byte string and big integer as its size, passwords hidden, and so is a text or a number that KMIP does not say what it is (that of a vendor's attribute, or under a tag that is not KMIP's). Names and identifiers are shown. A text stays on its line: a line break or another control character is written escaped (`\n`), so that a text cannot pass for another item. |
| A line of the library's logs, at any level ([diagnostics](diagnostics.md#the-librarys-logs)) | Messages as a trace shows them; hosts, names and identifiers. |
| `{}` of an `Error`, `error.hint()`, `error.detail()` | What was wrong (a tag, a type, an HTTP header line, OpenSSL's reason) and what the server said (its *Result Message*). Not the values of a request or a response. |
| `{:?}` of an `Error`, of an `UnreadAnswer` | The same, and of an answer kept because it could not be read only its encoding and sizes (`bytes: <redacted>`). |
| `error.unread_answer()`: `bytes()`, `text()` | **Everything** the server sent, as it arrived: only when the call was told to keep it (`keep_unread_answer`, off by default). Erased when the error is dropped. |
| `{:?}` of a `ttlv::Ttlv` | **Everything, bytes included** (in hexadecimal), with the names of tags and enumeration values. A raw tree does not know which of its bytes are a key. |
| `raw_ttlv.bytes()`, `raw_json.text()`, `raw_xml.text()` of a response | **Everything**: the message as it arrived. |

So: log errors, events and typed values freely; never log a raw tree, a
raw message or a kept unread answer. The raw trees of a response (its
`extensions` and `unread_attributes`, and the `fields` of a `PollResponse`),
the payloads of a `RequestMessage` or a `ResponseMessage` (what a request
hook is given), and from 1.6.0 on those of `Attribute::Vendor` and
`Attribute::Other`, of the `vendor_specific` items of a *Server Information* and
of the `extensions` of `CallOptions`, show in the `{:?}` of what holds them with
the size of each byte string and big
integer in its place, and passwords hidden. A tree or a `ttlv::Value` taken out
of any of them (the `attribute_value` of a vendor attribute) shows everything:
print it with `kmipkit::codec::describe`, which hides what may be secret.

**On the wire.** Everything travels inside TLS. A program that turns
verification off (`insecure_skip_verification`) has encryption without
knowing who is at the other end.
