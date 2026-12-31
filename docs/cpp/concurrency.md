# Threads, pools and futures

Part of the [C++ guide](../cpp.md). Complete examples:
[`pool.cpp`](../../bindings/cpp/examples/pool.cpp) and
[`async_pool.cpp`](../../bindings/cpp/examples/async_pool.cpp).

A single `kmipkit::Client` owns one network connection and serializes calls
through an internal mutex. For concurrent throughput across multiple threads,
use `Pool` or `AsyncPool`.

## Thread-safe blocking `Pool`

`kmipkit::Pool` manages a bounded pool of `Client` connections. Any thread can
borrow a `Client` with `pool.acquire()` (or non-blocking `pool.try_acquire()`). The
borrowed `Client` automatically returns its connection to the pool when
destroyed or closed:

```cpp
using namespace kmipkit;

auto pool = Pool::open(opts, /*size=*/8);

{
    auto client = pool.acquire();
    auto rng = client.rng_retrieve(RNGRetrieveRequest{.data_length = 32});
} // connection returned to pool here
```

Inspect capacity and idle connections with `pool.size()` and `pool.idle()`,
how many are lent with `pool.in_use()` (from 1.2.0 on) and whether the pool is
open with `pool.is_open()` (from 1.3.0 on),
and close the pool early with `pool.close()`: it waits for the calls in
progress, and closes the clients still borrowed; `size` is as before, and `idle`
and `in_use` are 0 from then on. `pool.close_now()`, from 1.6.0 on, does not wait: the calls in
progress end as they would, and what the pool has is freed then, on a thread of its
own; every other call of the pool and of its clients throws `ClosedError`.
`pool_wait` is how long
`acquire()` waits for a free connection; with zero, and with `try_acquire()`, it does
not wait.

`pool.send(request)` and `pool.send(request, call)` (from 1.5.0 on) send one
request without taking a client: the pool takes one for it and has it back at
the end. For several requests one after another, or for the shortcuts
(`client.encrypt(...)`), take a client.

`pool.validate_request(request)` and `pool.preview_request(request)` (from
1.4.0 on) check and show a request without a client of the pool: they need no
connection, and send nothing. The request is checked for the KMIP version the
first connection agreed on; before there is one, for the newest of
`options.versions`
([diagnostics](../diagnostics.md#checking-and-previewing-a-request)).

What is set on a borrowed client (`set_trace`, `set_request_hook`,
`add_credential`...) lasts until it is returned: the next one gets the pool's.

## Without blocking: the asynchronous pool

`kmipkit::AsyncPool` is backed by the asynchronous Tokio runtime inside
`kmipkit_c` and exposes every KMIP
operation and all the fluent shortcuts returning `std::future<Response>`:

```cpp
using namespace kmipkit;

auto async_pool = AsyncPool::open(opts, /*size=*/8);

auto f1 = async_pool.rng_retrieve(RNGRetrieveRequest{.data_length = 32});
auto f2 = async_pool.rng_retrieve(RNGRetrieveRequest{.data_length = 32});

auto r1 = f1.get();
auto r2 = f2.get();
```

`AsyncPool` also supports `send(req, call_opts, stop_token)`,
`send_raw(req, call_opts, stop_token)`, `batch()` + `send_async(stop_token)`,
`detect_profile(stop_token)`, `retire(id, reason, state, stop_token)`, and
`acquire(stop_token)` for [one connection to keep](#keeping-one-connection).
`send_then(req, call_opts, stop_token, on_ok, on_err)`, `send_raw_then`, of the same
arguments, and `batch.send_async_then(stop_token, on_ok, on_err)` (from 1.4.0 on) call a
function instead, for a program that goes on when the answer comes and has no
thread to wait for a future. One of the two is called, once, on the pool's
thread, or before the call returns if nothing was sent; neither may throw.
`in_flight()` is how many requests and batches sent with it have not finished.

`kmipkit::has_async()` is false, and `AsyncPool::open` throws `LibraryError`, only if
`kmipkit::cpp` was compiled with `KMIP_NO_ASYNC` defined, as it must be for a
`kmipkit_c` [built without the pool](../c/building.md#without-the-asynchronous-pool-or-the-probe).

A [request hook](request-hook.md) and a trace of an `AsyncPool` run on the
library's own thread: they must be quick and must not block, nor wait for a
future of the pool. `validate_request` and `preview_request` ask the hook on the
thread that calls them. Those of a `Client` or a `Pool` run on the thread that makes
the call.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`pool.acquire()` gives a future of an `AsyncClient`. Destroy it or `close()` it to
give the connection back. From 1.5.0 on.

```cpp
std::vector<kmipkit::spec::Operation> over_one_connection(kmipkit::AsyncPool& pool) {
    kmipkit::AsyncClient client = pool.acquire().get();
    kmipkit::QueryRequest query{};
    query.query_functions = {kmipkit::spec::QueryFunction::QueryOperations};
    auto first = client.query(query);
    auto second = client.query(query);
    (void)first.get();
    return second.get().operations;
}
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `acquire` waits for one, as long as `ClientOptions::pool_wait` says.
- **A `stop_token` that is stopped** ends the waiting and never loses a
  connection: if the client was already on its way, the future has it. If you
  have dropped the future, the client goes back by itself.
- **What you change on it is its own** (a credential, the settings, the trace,
  the request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the
  next one opens another, as in a pool. What the server kept of the first is
  gone.
- **Closing it does not wait**, and may be done from a function of the library:
  its requests in flight end first. Closing the pool closes the clients it lent.
  `acquire_then` is `acquire` for a program that waits for no future.

### Changing the asynchronous pool

What the options said can be changed while the pool is used, with the functions
of a connected client: `add_credential`, `remove_credential`, `add_vendor`,
`set_settings`, `settings`, `set_trace` and
`set_request_hook`. To renew a ticket, for one:

```cpp
void renew_ticket(
    kmipkit::AsyncPool& pool, const kmipkit::Item& old, const kmipkit::Item& renewed) {
    // First the new one, so that no request goes without a ticket.
    pool.add_credential(renewed);
    pool.remove_credential(old);
}
```

- They send nothing and do not wait, whatever is in flight. Any thread may call
  them, the library's own (a trace, a request hook) included.
- A change holds for the requests that take a connection after it, whoever sends
  them. A request already on a connection keeps what it had.
- The old trace may still be called by the requests sent before `set_trace`
  returned, until each is answered. Then it is let go, with what it captures. So
  it is with the old request hook: no request is sent unjudged because of the
  change.
- `{}` takes the trace or the request hook away.
- Once `close()` has begun, they throw `ClosedError`, as on a closed pool.

### Opening and closing it without waiting

From 1.6.0 on.

`AsyncPool::open_async(options, size, stop)` gives a `std::future` of the pool,
which is opened on a thread of its own. A `std::stop_token` ends the opening,
with a `CancelledError`; `AsyncPool::open` takes one too.

`pool.close()` waits for every request given, and so does the destructor.
`pool.close_now()` does not, nor the destructor after it. The requests under way
end as they would; those that wait for a connection fail with a
`ConfigurationError` and are not sent; those sent later fail with a
`ClosedError`. It may be called from anywhere, a function that the pool calls
included.

### The asynchronous pool over a transport of your own

`AsyncPool::over(transport, version)` is
[`Client::over`](connecting.md#a-transport-of-your-own) for an `AsyncPool`. The
transport is a `kmipkit::AsyncTransport`: `exchange` starts sending the message
and returns, and the answer is given to its `AsyncReply`.

```cpp
class Tunnel : public kmipkit::AsyncTransport {
public:
    using Done = std::function<void(std::span<const std::uint8_t>)>;
    using Send = std::function<void(kmipkit::Secret message, Done done)>;

    explicit Tunnel(Send send) : send_(std::move(send)) {}

    void exchange(std::span<const std::uint8_t> request, kmipkit::AsyncReply reply) override {
        // The bytes live only during this call: the copy is a Secret, which erases them.
        send_(kmipkit::Secret(request), [reply](auto response) { reply.set(response); });
    }

private:
    Send send_;
};

auto pool = kmipkit::AsyncPool::over(std::make_unique<Tunnel>(
    [](kmipkit::Secret message, Tunnel::Done done) {
        done(kmipkit::respond(kmipkit::Handler{}, message.span()).response);
    }));
```

- The pool has one connection: `exchange` is called for one request at a time,
  on the library's thread, and must not block. The answer may be given at once
  or later, from any thread.
- Without a `version` the pool asks the server which to speak before `over`
  returns, so the answer must not need the thread that called it. With one, it
  asks nothing.
- What `exchange` throws, or `reply.fail(why)`, fails the request with a
  `ConnectionError` that says it. So does an empty answer, and a reply whose
  copies are all destroyed without one. Only the first answer counts.
- `reply.fail_unsent(why)`, or throwing an error of the kind
  `ErrorKind::Configuration`, says that nothing was sent: the request fails with
  a `ConfigurationError`, its `nothing_was_sent()` is true, and the transport
  stays for the next one.
- An exchange that is not answered in the time that `exchange_timeout()` of the transport (from 1.6.0 on; 0: 120 seconds; negative: no limit)
  says, or in the `exchange_timeout` of its `CallOptions`, fails with a `TimeoutError`. An answer that comes later,
  even after the pool was closed, is dropped. With no limit (a negative one), an
  answer that never comes holds up `pool.close()` for ever. A transport that
  passes the limit of a call on overrides `limit_next_exchange(timeout)`, which
  is called before `exchange`.
- `close` is called once: when an exchange fails, runs out of time or is cancelled, before its
  future is ready, or else when the pool is closed. The pool cannot open the
  transport again: after a failed exchange every request fails with a
  `ConnectionError`, without sending anything. Make a new pool over a new one.
- It is made without options: what it needs is set after
  ([changing the pool](#changing-the-asynchronous-pool)).

### Cancellation

Pass a C++20 `std::stop_token` (from `std::stop_source`) to any `AsyncPool`
operation, or to the `send` of a [shortcut](shortcuts.md). When it is stopped
the future throws a `CancelledError`, unless its answer arrived first:

```cpp
std::stop_source stop;
auto fut = async_pool.send(req, kmipkit::CallOptions{}, stop.get_token());
stop.request_stop();
```

- One that was waiting for a connection is not sent, and `nothing_was_sent()` of
  the error says so. The connection of one already sent is closed, and the next
  request opens another. A connection with nothing under way stays open.
  **The server may have done it all the same**: nothing is
  undone there. To find
  out, *Locate* what it made by the name it was given, or read the state of what
  it changed, before you send it again
  ([was anything sent](errors.md#was-anything-sent)).
- In the `send` of a shortcut of a
  `Client` or of a client of a `Pool`, which nothing interrupts, the token is
  looked at once, before sending. Bound those with an exchange timeout.
