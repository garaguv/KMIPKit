# Connections: reconnecting, retries, pools and threads

What the client does about the connection, so that programs do not have
to: it opens it again when it is lost, sends again what is safe to send
again and nothing else, and shares a few connections among many threads.
It works the same in every language. The settings are named as in Rust,
as in [configuration.md](configuration.md); each language's connecting page
shows them in its own code ([Rust](rust/connecting.md#timeouts-retries-and-reconnection),
[C](c/connecting.md), [Java](java/connecting.md), [C#](csharp/connecting.md), [C++](cpp/connecting.md), [Python](python/connecting.md),
[Go](go/connecting.md), [Node.js](node/connecting.md)). The reasons are in
[decision 0014](decisions/0014-connections-reconnect-retry-pool.md).

| To know | Read |
|---|---|
| Whether a client can be shared between threads | [One client, one connection](#one-client-one-connection), [A pool for several threads](#a-pool-for-several-threads) |
| What happens when the server closes an idle connection | [A lost connection is opened again](#a-lost-connection-is-opened-again) |
| Whether a request can be performed twice by a retry | [What is sent again, and what is not](#what-is-sent-again-and-what-is-not) |
| How long a call can wait | [Timeouts](#timeouts) |
| How to use it from asynchronous code | [From asynchronous code](#from-asynchronous-code) |

## One client, one connection

A client is one connection and serves one request at a time. It can be
handed from one thread to another, but two threads cannot use it at once;
to use the server from several threads at once, use a
[pool](#a-pool-for-several-threads). How each language holds this is in its
concurrency page ([Rust](rust/concurrency.md#one-client-one-connection),
[Java](java/concurrency.md), [C#](csharp/concurrency.md), [C++](cpp/concurrency.md), [Python](python/concurrency.md),
[Go](go/concurrency.md), [Node.js](node/concurrency.md)); in C, the caller keeps the rule.

Everything on this page is a setting of the client, said once where the
client is made and the same for every request:

| Setting | Meaning | Default |
|---|---|---|
| `.connection(Connection::...)` | Whether the connection stays open between requests (`Persistent`) or one is opened and closed for each (`PerRequest`). | `Persistent` |
| `.retry(Retry::...)` | Whether, how many times and how far apart a request is sent again when the connection fails. | once, at once |
| `.pool(size)` | How many connections (and so how many requests at once) the threads of the program share. | no pool: one client |
| `.timeout(...)`, `.connect_timeout(...)`, `.exchange_timeout(...)` | How long to wait for the server: each read and write, opening the connection, and a whole exchange ([timeouts](#timeouts)). | 30 seconds; opening, the same; a whole exchange, 120 seconds |

## Persistent, or one connection per request

By default a client keeps its connection open: one TLS handshake serves
every request. With `.connection(Connection::PerRequest)` it opens a
connection for each message and closes it when the response arrives, so
nothing stays open while the program is idle. That costs a handshake per
request (about 2.4 ms between two machines of one cloud zone, against
120 µs for a request on an open connection:
[performance](performance.md#connections)); it is for servers or networks
that do not keep idle connections, and for programs that talk to the
server rarely. The certificates are read once either way: a client
makes OpenSSL's context on its first connection and keeps it.

Retries work the same either way. A pool of per-request clients keeps
nothing open and still limits how many requests are in flight.
`Client::serve`, which answers the server's own requests, needs a
persistent connection.

## A lost connection is opened again

A server may close a connection that stays idle, and a network may drop
it. A client made by `Client::builder(...).connect()` remembers how it connected, and
opens a new connection, speaking the KMIP version agreed the first time, in
two cases. A client is never left unusable.

- **The server closed the connection while it was idle.** Before it writes a
  request, the client looks, without waiting, at whether the connection was
  closed, or holds bytes nobody asked for (an answer in them could be taken
  for the answer to the request). From 1.6.0 on the look takes a second at most,
  whatever the server sends. If so, it opens another and sends the
  request there, **whatever the request is**: nothing had been sent. It is not
  a repetition, so it does not depend on `retry`.
- **An exchange fails.** The client discards the connection, and the next
  request opens another. Whether the request that failed is sent again is
  [below](#what-is-sent-again-and-what-is-not).

**What the look cannot see**: a server that closes the connection just after
it, while the request is on its way, and a network that dropped the
connection without telling anyone (a firewall that forgets idle
connections). The request then fails during the exchange. One that only reads
is sent again; a *Create* or an *Encrypt* returns the error, because nobody
can tell whether the server did it. Where that happens often, open a connection
per request, or use the client more often than the idle time of the server
or the firewall.

A client made with `Client::over(transport, version)` was given its
transport and cannot open another: it does not look at it before a request,
reconnects nothing and repeats nothing. When an exchange fails in a way that leaves the connection in an
unknown state (a timeout, a broken connection, an answer that could not be
framed), it drops the transport, which closes it, so that a late answer is
never read as the answer to the next request; every call after that fails
with a connection error, without sending anything. Make a new client over
a new transport then. An answer that came back whole keeps the transport,
even one that cannot be read: the error says what is wrong with it, and
the next request goes over the same transport. The same holds for a transport of your own in every
binding (C `kmip_client_over` and `kmip_async_pool_over`, whose `close` is called then; Java and
Python `Client.over` and `AsyncPool.over`; C# `Client.Over` and `AsyncPool.Over`; C++ `Client::over` and `AsyncPool::over`; Go `kmipkit.ClientOver` and
`kmipkit.AsyncPoolOver`; Node.js `Client.over` and `AsyncPool.over`).

## Connecting to a server that is not ready

`retry` covers the requests of a client that is connected. Connecting
itself (`connect()`, and a pool when it opens a connection) tries once by
default: if nothing listens yet, or the TLS handshake fails, the error is
returned at once. A server that has just started may accept TCP
connections before its TLS is ready, and a program started with its
server, or one that connects while the server restarts, says how long to
keep trying with `connect_retry`: for example five more attempts, the
first after half a second and each wait twice the one before (0.5, 1, 2, 4
and 8 seconds).

What is tried again: a failure to open the TCP connection, a failed TLS
handshake, and a connection lost while the version of KMIP is agreed.
What is not: an answer of the server, a setting that cannot be used, a
file that cannot be read. Each attempt is an `Event::Retrying` of the
trace. A handshake refused for a certificate fails the same way every
time, so a long `connect_retry` only delays that error: that is why it is
not on by default. Every binding has it: `kmip_options.connect_retry` in
C, `ClientOptions.connectRetry` in Java, `ClientOptions.ConnectRetry` in C#,
`ClientOptions::connect_retry` in C++, `Options.connect_retry` in Python, `Options.ConnectRetry` in Go, `connectRetry` of the `Options` in Node.js.

## Closing

A client closes its connection when the program lets go of it: in Rust,
when it is dropped; each other language's guide says what its `close` is.

A connection the client closes (a client dropped, a connection per request,
an HTTPS response that says `Connection: close`) is closed as TLS asks:
the client says so first (`close_notify`), without waiting for the server's
answer. A server that closes without saying so is understood
all the same: it is the end of the connection, not an error of its own,
whichever version of OpenSSL the program is built with.

One exception: Rust's asynchronous client, dropped, closes its socket
without the TLS notice, because a drop cannot wait for a write
([Rust: closing](rust/safety.md#closing)). A server sees the connection
end either way.

## What is sent again, and what is not

When the connection fails or times out during an exchange, the request may
or may not have reached the server. Whether the client sends it again
depends on whether doing it twice could differ from doing it once:

| Request | After a lost connection |
|---|---|
| *Get*, *Get Attributes*, *Get Attribute List*, *Locate*, *Check*, *Validate*, *Query*, *Discover Versions* (and a batch of only these) | Sent again, as many times as `Retry` says. |
| Any request, when the failure was in **opening** the connection | Sent again: nothing had been sent. Not after a TLS handshake that was refused, which would be refused again. |
| Any request, when the server had closed the connection **before** it | Sent on a new connection, once, whatever `Retry` says ([above](#a-lost-connection-is-opened-again)). |
| Everything else (*Create*, *Register*, *Activate*, *Destroy*, *Encrypt*, *Sign*...) | **Not sent again.** The call returns the error. |

The last row is deliberate: a *Create* whose answer was lost may have made
a key, and a second one would make another. The cryptographic operations
change no object, but each use counts against the *Usage Limits* of the
key, and one that is part of a stream cannot be repeated. The program knows
what is safe; the library does not guess. After a *Create* whose answer was
lost, for example, a program that gave the key a name finds out with a
*Locate* of that name whether it was made.

Only a failed connection is ever retried, never an answer of the server.

When every attempt fails, the error is that of the last one that may have
reached the server, even if a later one could not connect: "nothing was sent"
(`nothing_was_sent`) is said only of a request that never left. Why the last
one failed is then in the [logs](diagnostics.md).

The `retry` setting sets the policy; the default is one repetition, at
once. The
wait before each repetition doubles each time up to 30 seconds (`backoff`
and `max_delay` change both). A program for which repeating some other
operation is harmless says so (`also`), and the last row no longer
applies to it, but for a request that is part of a stream. Each language's connecting page shows it in code.

## Timeouts

There are three. The first two bound one wait each, not a whole call;
the third bounds a whole exchange:

| Setting | Bounds | Default |
|---|---|---|
| `timeout` | Each read and each write on the connection: writing a request, each part of reading its response (over HTTPS too). The whole TLS handshake, however its bytes are spread. Opening the connection as well, unless `connect_timeout` is set. | 30 seconds; `None` waits forever |
| `connect_timeout` | Opening the TCP connection: each address the host resolves to is given this long. Then `timeout` applies. | The `timeout` |
| `exchange_timeout` | One exchange in all: writing a request and reading its whole response. A server that answers a few bytes at a time keeps each read within `timeout`, and could stretch a call as long as it liked without this. Opening the connection is not part of it. | 120 seconds (four times `timeout`'s default); `None`: no bound beyond `timeout` |

**Which counts.** In Rust all three are settings of `ClientBuilder` and
also of `TlsConfig`, and the builder's count
([Rust settings](rust/settings.md#tls-settings-and-the-builder)). In the
bindings they are one setting each: C `timeout_ms`, `connect_timeout_ms`
and `exchange_timeout_ms` of `kmip_options`, Java `ClientOptions.timeout`,
`connectTimeout` and `exchangeTimeout`, C# `ClientOptions.Timeout`,
`ConnectTimeout` and `ExchangeTimeout`, C++ `ClientOptions::timeout`,
`connect_timeout` and `exchange_timeout`, Python `Options.timeout_ms`,
`connect_timeout_ms` and `exchange_timeout_ms`, Go `Options.Timeout`,
`ConnectTimeout` and `ExchangeTimeout`, Node.js `timeoutMs`, `connectTimeoutMs`
and `exchangeTimeoutMs`. In C and Go, 0 is the
default and a negative value is no bound; in Python, `None`, and in Node.js, a field
left out, is the default and a negative number no bound; in Java and C#, null
(in C++, an empty `std::optional`) is the default and a negative duration no bound.

A request that times out, `exchange_timeout` included, is a connection
failure like any other (kind `Timeout`): the connection is discarded, and
the request is sent again only if [the table above](#what-is-sent-again-and-what-is-not)
says so. A call can therefore take longer than one timeout: opening
the connection, writing and reading are separate waits, and a repetition
starts again. `pool_wait`, how long `pool.acquire()` waits for a free
connection, is another wait, before any of these.

Every setting of the client, its default and when to change it is in
[configuration.md](configuration.md).

## A pool for several threads

A pool (`pool(size)`) holds up to `size` connections, opened when first
needed and lent, one at a time, to whichever thread asks. When every
connection is in use, a request waits for one; `pool_wait` bounds the wait,
by default 30 seconds without any coming back, past which the request fails with the kind `PoolTimeout`.

- The first connection agrees the KMIP version with the server; the others
  speak it without asking.
- A client whose connection fails is not thrown away: it reconnects by
  itself when next used.
- Where the program borrows a client from the pool, hold it for one unit
  of work, not for the life of a thread, or the other threads wait.

Each language's page shows it in code: [Rust](rust/concurrency.md#a-pool-for-several-threads),
[C](c/pools.md#a-pool-for-several-threads), [Java](java/concurrency.md), [C#](csharp/concurrency.md), [C++](cpp/concurrency.md),
[Python](python/concurrency.md), [Go](go/concurrency.md), [Node.js](node/concurrency.md#a-pool-that-lends-clients).

## From asynchronous code

Every language can have many requests in flight without a thread for each.
Everything on this page holds for them, because it is the same code: the
settings, reconnection, what is sent again and what never is, connections
per request, the trace.

| Language | Without blocking a thread | Where |
|---|---|---|
| Rust | A second client, `kmipkit::aio::Client`, and its pool `aio::Pool`, on tokio, behind the feature `tokio` ([decision 0015](decisions/0015-async-is-a-second-client.md)) | [Rust concurrency](rust/concurrency.md#asynchronous-code) |
| C | `kmip_async_pool`: a request returns at once, and a function of the program is called with the response | [C pools](c/pools.md) |
| Java | `AsyncPool`, whose methods return a `CompletableFuture` | [Java concurrency](java/concurrency.md) |
| C# | `AsyncPool`, whose methods return a `Task<T>` | [C# concurrency](csharp/concurrency.md) |
| C++ | `AsyncPool`, whose methods return a `std::future` | [C++ concurrency](cpp/concurrency.md) |
| Python | `AsyncPool`, whose methods are coroutines for `asyncio` | [Python concurrency](python/concurrency.md) |
| Go | `AsyncPool`, whose requests wait on a channel, in Go, without an OS thread each | [Go concurrency](go/concurrency.md) |
| Node.js | Every call: it gives a promise, and waits on a thread of the addon. `AsyncPool` has many in flight without a thread each. | [Node.js: pools and the event loop](node/concurrency.md) |

The asynchronous pools of C, Java, C#, C++, Python, Go and Node.js are the Rust
asynchronous pool, behind the C ABI: one thread of the library drives
their connections. Each can be changed while it is used (its credentials,
vendors, settings, trace and request hook) and can run over a transport of the program
([decision 0041](decisions/0041-the-asynchronous-pool-changes-and-takes-a-transport.md)).
Cancelling a request under way, with what each language has for it, closes
its connection, as [in Rust](rust/concurrency.md#cancelling-a-call): the
server may have done it, or be doing it, and nothing of it is undone. One that
was still waiting for a connection, or whose request hook was being asked, is
not sent; nor are the requests that retiring an object had not sent yet. A
connection with nothing under way stays open. A blocking client has no way
to: its timeouts bound it. How it is written, and on which thread a program's
functions run, is in each language's page.

## Tests

For contributors: `crates/kmipkit/tests/connection.rs` runs all of this over real TLS on the
loopback interface, against a server that closes its connections, before and
after a request, and
`crates/kmipkit/tests/aio.rs` does the same with the asynchronous client.
