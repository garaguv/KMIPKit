# Threads, pools and asynchronous code

Part of the [Rust guide](../rust.md). How to use a server from several
threads or tasks, and from `async` code. What happens to the connection
itself (reconnecting, retries, what is sent again) is the same in every
language and is in [connections.md](../connections.md); which types are
`Send` and `Sync`, and what cancelling a future does, is in
[safety](safety.md). The programs are
[`pool.rs`](../../crates/kmipkit/examples/pool.rs) and
[`async_pool.rs`](../../crates/kmipkit/examples/async_pool.rs).

| | What it is | Shared by threads or tasks | While a request waits |
|---|---|---|---|
| `Client` | One connection | no: one at a time, every call takes `&mut self`; it can be moved to another thread | the thread is blocked |
| `client::Pool` | Up to *n* connections, lent one at a time | yes: up to *n* at once; clones are the same pool | the thread that sent it is blocked |
| `aio::Client` | One connection, with the feature `tokio` | no: one at a time, as `Client` | the task waits; no thread is blocked |
| `aio::Pool` | Up to *n* connections for tasks | yes: up to *n* at once | the task waits; no thread is blocked |

## One client, one connection

A client is one connection and serves one request at a time. It can be
handed from one thread to another, but two threads cannot use it at once:
the compiler holds this, because every call takes `&mut self` and `Client`
is `Send` ([what is safe](safety.md#threads)). To use the server from
several threads at once, use a [pool](#a-pool-for-several-threads), not a
`Mutex<Client>`.

## A pool for several threads

`ClientBuilder::pool(size)` gives a `Pool`: up to `size` connections, opened
when first needed and lent to whichever thread asks. Clones of a pool share
its connections, and it is `Send + Sync`.

```rust
let pool = Client::builder("kms.example.com").tls(tls).pool(8)?;

// In each thread, or for each request a service handles:
let mut client = pool.acquire()?;      // waits if the eight are in use
client.encrypt(&key, data).send()?;
// The connection goes back to the pool when `client` is dropped.
```

- `acquire` waits for a connection; `try_acquire` returns `None` instead.
  `ClientBuilder::pool_wait` bounds the wait, by default 30 seconds without any coming back: past it, `acquire` fails with
  `Error::PoolTimeout`.
- `pool.send(&request)` and `pool.send_with(&request, &options)` send one request
  without taking a client: the pool takes one for it and has it back at the end.
  For several requests one after another, or for the calls of a client
  (`client.encrypt(...)`), take a client. The pool of [`aio`](#asynchronous-code)
  has both too, to await. From 1.5.0 on.
- A `size` of 0 is refused, here and in `pool_async`.
- `pool.close_now()` closes the pool, for all its clones, and the clients it lent,
  each after the call it is in (from 1.5.0 on). From then on `acquire`, one that
  waits too, and every call of those clients fail with `Error::PoolClosed`, and
  nothing is sent. The connection of a client that is lent is closed when the
  client is dropped. `pool.is_closed()` says it. Dropping every clone closes
  the pool too, but a client that is lent goes on working until it is dropped.
- `pool.close_now()` does not wait for the calls under way. `pool.close_and_wait()`,
  from 1.6.0 on, does, and not for the clients to be dropped. In `aio` it is
  awaited, and the requests of `send` that wait for a connection are sent too.
- What holds for every pool, in every language (the first connection
  agrees the version, a broken connection is opened again, a client is
  held for one unit of work) is in
  [connections.md](../connections.md#a-pool-for-several-threads).

[`crates/kmipkit/examples/pool.rs`](../../crates/kmipkit/examples/pool.rs) is a
complete program.

## Asynchronous code

On tokio, with the feature `tokio`, there is a second client that does not
block a thread while a request is in flight, `kmipkit::aio::Client`
([decision 0015](../decisions/0015-async-is-a-second-client.md)):

```toml
kmipkit = { version = "1", features = ["tokio"] }
```

(`cargo add kmipkit --features tokio` writes it; from Git or a clone the
feature is given the same way: [installation](install.md#the-tokio-feature).)

```rust
use kmipkit::protocol::operations::KeyPurpose;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .connect_async()            // instead of connect()
    .await?;
let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send().await?;
```

It is the same client with `.await` after `send()`. Everything in
[connections.md](../connections.md) holds for it, because it is the same
code: the builder and its options, reconnection, what `Retry` repeats and
what it never does, connections per request, the trace. What differs:

| | Synchronous | Asynchronous |
|---|---|---|
| Connecting | `.connect()` | `.connect_async().await` |
| Pool | `.pool(n)`, `pool.acquire()` | `.pool_async(n)`, `pool.acquire().await`: waiting for a connection does not block a thread |
| Waiting before a retry | sleeps the thread | sleeps the task |
| Timeout (`timeout`, the builder's or `TlsConfig`'s) | of each read and write on the socket | of each step: connecting, the handshake, writing a request, each part of reading its response |
| A transport of your own | `Transport`, `Client::over` | `aio::AsyncTransport`, `aio::Client::over`; `aio::Pool::over` for several tasks |
| Changing it once made | a `Client`; not a `Pool` | an `aio::Client`, and [an `aio::Pool`](#changing-the-pool) |
| The payload unread (`send_raw`) | `client.send_raw(&request, &options)` | `client.send_raw(&request, &options).await`, with the same guarantee ([profiles](../profiles.md#what-a-raw-send-gives)) |
| Answering the server's requests (`serve`, `s2c`) | yes | not yet |

A client serves one request at a time; tasks that talk to the server at once
share an `aio::Pool`. `pool_async` opens the first connection, so a server that
cannot be reached fails there.

### Changing the pool

An `aio::Pool` has the methods of `aio::Client` that change it, for a ticket
that is renewed or a setting that turns out to be needed while tasks use it:

```rust
use kmipkit::client::{MaskNames, Settings};
use kmipkit::protocol::credential::Credential;

fn renew(pool: &kmipkit::aio::Pool, old_ticket: &Credential, new_ticket: Credential) {
    // First the new one, so that no request goes without a ticket.
    pool.add_credential(new_ticket);
    pool.remove_credential(old_ticket);
    pool.set_settings(Settings::new().mask_names(MaskNames::Number));
    pool.set_trace(|event| eprintln!("{event}"));
}
```

`add_vendor`, `clear_trace` (from 1.3.0 on),
`set_request_hook` and `clear_request_hook`
([checking requests](request-hook.md)) are there too, and
`settings` says what the pool has now. `version` (from 1.4.0 on) is the KMIP
version it speaks, without taking a client. They take `&self` and can be called from any
task. A change holds for every client taken after it, over a connection that
was already open or a new one, in every clone of the pool, and for the pool's
`validate_request` and `preview_request`. A client that was already lent
keeps what it had. What is changed on a lent client ends when it goes back.

The old trace function goes on being told what the clients already lent do,
and the old request hook goes on judging their requests: none is sent
unjudged because of the change. Each is dropped when the last of those
clients goes back.

### A pool over a transport of your own

`aio::Pool::over(transport, version)` makes a pool of one connection, the
`AsyncTransport` given; `aio::Pool::negotiate(transport).await` asks the
server for the version. The tasks take turns. The pool cannot open the
transport again: after a failure that leaves it in an unknown state, or a
cancelled call, every later call fails with a connection error, as with
`aio::Client::over` ([custom transports](connecting.md#custom-transports)).

The client, or the pool, ends an exchange that is not answered in the time its
call says (`.timeout(..)`), or in what `AsyncTransport::exchange_timeout` says:
120 seconds unless the transport changes it, and `None` for no limit. The call
fails with kind `Timeout` and the transport is dropped. A transport that passes
the limit of a call on implements `AsyncTransport::limit_next_exchange`, which
is told it before the exchange.

### Cancelling a call

**Cancelling a call drops its connection.** Dropping the future of a call
before it ends (in a `select!`, or with a timeout around it) abandons the
exchange half way. The connection goes with it: it is closed, never handed
to the next call, so a late answer to the abandoned request cannot be read
as the answer to another. (Dropped before its request began to leave, it was
not sent, and the connection may stay.) A client made by the builder opens another
connection for its next call; one made with `aio::Client::over`, or the
pool made with `aio::Pool::over`, cannot, and its next calls fail with a connection error. A client of an
`aio::Pool` goes back to the pool without a connection, and opens one when
next lent. A future that was dropped returns nothing, so the [trace](telemetry.md) says
whether the request had left: it is given an `Event::Cancelled`, whose `sent` (from
1.5.0 on) is `false` if the server received nothing. With no event, the call had not
begun, and nothing was sent either.
Whether the server performed the abandoned request is not
known, as with any lost connection ([safety](safety.md#cancelling-an-asynchronous-call)):
to find out, *Locate* what it made by the name it was given, or read the state of
what it changed, before sending it again.

[`crates/kmipkit/examples/async_pool.rs`](../../crates/kmipkit/examples/async_pool.rs)
is a complete program.

### Other runtimes, or no `tokio` feature

On another runtime, or without the feature, the synchronous client works
from asynchronous code on the runtime's threads for blocking work, with a
`Pool` sized for the requests in flight:

```rust
use kmipkit::protocol::operations::KeyPurpose;

let pool = pool.clone();
let created = tokio::task::spawn_blocking(move || {
    let mut client = pool.acquire()?;
    client.create_aes_key(256, KeyPurpose::Encrypt)?.send()
})
.await
.expect("the task ran")?;
```

Do not call the synchronous client on a runtime thread: it blocks that
thread for as long as the request takes.
