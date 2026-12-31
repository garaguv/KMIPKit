# What is safe: threads, callbacks, closing, secrets

Part of the [C guide](../c-abi.md). What a program may rely on, and what
it may not. The compiler checks none of this in C: these are the rules of
the header, and the tests of the library keep them
([how it is tested](../c-abi.md#how-it-is-tested)).

## Threads

| Object | Use from threads |
|---|---|
| `kmip_client` | One connection, one request at a time: **one thread at a time**. It may be used by one thread and later by another; it must not be used by two at once. The library does not lock it. |
| `kmip_pool` | Shared. Any thread may call `kmip_pool_acquire`, `kmip_pool_try_acquire`, `kmip_pool_size`, `kmip_pool_idle` and `kmip_pool_in_use` at any time. A client it lends is a `kmip_client`: for one thread at a time. |
| `kmip_pool_turn` | One thread at a time, `kmip_pool_turn_take` and `kmip_pool_turn_free` too, and neither of the two inside its own `told`. |
| `kmip_async_pool` | Shared. Any thread may give it requests, and [change it](pools.md#changing-the-pool). |
| `kmip_async_reply` | Given back once, from any thread. |
| `kmip_listener` | Shared: several threads may wait in `kmip_listener_accept`. |
| `kmip_incoming` | One thread at a time, which need not be the one that accepted it. |
| `kmip_connection` | One thread at a time, but any thread may call `kmip_connection_close`, `kmip_connection_peer` and `kmip_connection_peer_certificate`, also while another is in `kmip_connection_serve` (the last two from 1.3.0 on). |
| `kmip_envelope` | Shared, each thread with its own client, once its settings are made: they must not change while another thread uses it. Any thread may call `kmip_envelope_clear_data_keys`. |
| `kmip_blind_index`, `kmip_jws_key`, `kmip_signing_key` | Shared: they do not change. Each thread signs with its own client. |
| The two clients of `kmip_transfer` | One thread at a time, as any client: no other thread uses them until it returns. |
| `kmip_batch`, `kmip_batch_results` | One thread at a time. A batch uses its client: while one thread uses the batch, no other uses that client. |
| `kmip_attributes`, `kmip_item` | One thread at a time while they are being changed. They are plain data with no lock: several threads may read one that nobody changes. |
| A response, a `kmip_error`, a `kmip_buffer` | Plain data that depends on nothing else: it can be handed to another thread, and freed there. |
| The functions without an object (`kmip_value_name`, `kmip_item_text`, `kmip_vendor_tag`...) | From any thread. |

To use the server from several threads, use a pool, not one client and a
mutex: a pool opens more than one connection, and a thread that waits for
the server does not hold the others back ([pools](pools.md)).

A program that loads the library while it runs (`dlopen`, `LoadLibrary`) may unload it once it has
freed every object of it, although threads that called it go on: they end well. From 1.6.0 on, the
library then stays in memory until the program ends.

There is nothing to initialise before the first call and nothing to clean
up after the last: OpenSSL initialises itself, and each asynchronous pool
starts and stops a thread of its own. Two parts of a program that both use
the library share two things: the logs (`kmip_log_set`) and the server
profiles loaded (`kmip_profile_load_file`).

The library does not change what the program does with signals. A server
that goes away while a request is in flight is `KMIP_STATUS_CONNECTION`,
not a `SIGPIPE` (checked on Linux).

## Callbacks, and how long they must live

Nine kinds of function of the program are called by the library. For each
of them: the function, and the `user` pointer given with it, must stay
valid for as long as the table says; what the function is
called with is lent, and lives only during the call
([what is lent](memory.md#what-is-lent)).

| Function | Given to | Called on | Must stay valid until |
|---|---|---|---|
| A trace (`kmip_trace_function`) | `kmip_options.trace`, `kmip_client_set_trace`, `kmip_async_pool_set_trace` | The thread that makes the request; with a pool, any of its threads, perhaps several at once; with an asynchronous pool, the pool's thread. | The client or the pool is freed. For a client of a pool changed with `kmip_client_set_trace`: until `kmip_client_free` returns. For one replaced with `kmip_async_pool_set_trace`: until every request sent before that has completed ([changing the pool](pools.md#changing-the-pool)). |
| A request hook (`kmip_request_hook`) | `kmip_options.request_hook`, `kmip_client_set_request_hook`, `kmip_async_pool_set_request_hook` | The thread that makes the request, before anything is sent; with a pool, any of its threads, perhaps several at once; with an asynchronous pool, the pool's thread, and the one that calls `kmip_async_request_validate` or `kmip_async_request_preview`. | As a trace; one replaced on an asynchronous pool, also until those two calls in progress have returned. |
| A completion (`kmip_completion`, `kmip_batch_completion`) | `kmip_async_send`, `kmip_async_batch_send` and the functions like them | The thread of the asynchronous pool, once per request. | It has been called, or the call that was given it failed. |
| A transport (`kmip_transport`: `exchange`, `close`) | `kmip_client_over` | The thread that uses the client. | `close` has been called: it is the last call. |
| An asynchronous transport (`kmip_async_transport`: `exchange`, `close`) | `kmip_async_pool_over` | The thread of the asynchronous pool; `close` also on the thread that frees or makes the pool. | `close` has been called: it is the last call. |
| A handler (`kmip_handler`: `on_put`, `on_notify`, `on_query`, `on_message`, `on_message_extensions`) | `kmip_connection_serve`, `kmip_respond`, `kmip_respond_with`, `kmip_respond_within`, `kmip_client_serve` | The thread that is inside that function. | That function returns. The structure itself is read only during the call. |
| A log function (`kmip_log_function`) | `kmip_log_set` | Any thread, perhaps several at once. | A later `kmip_log_set`, called from outside the function, returns: it waits for the calls in progress ([the library's logs](diagnostics.md#the-librarys-logs)). |
| The progress of a probe (`kmip_probe_progress`) | `kmip_probe_options.progress` | The thread that called `kmip_probe_run`, before each request of the measuring. | `kmip_probe_run` returns ([the probe](probe.md)). |
| The functions of a stream (`kmip_read_function`, `kmip_write_function`) | `kmip_envelope_seal_stream`, `kmip_envelope_open_stream` | The thread that is inside that function. | That function returns ([streams](envelope.md#streams)). |

What every one of them must respect:

- **Do not free the object that is calling.** A completion function must
  not call `kmip_async_pool_free`, nor may a trace function, a request hook
  or a transport of that pool; a trace function must not free its client.
- **Do not use the client that is calling.** A trace function, a request
  hook or a transport is called in the middle of a request of that client.
- **Do not unwind through the library.** A C++ exception or a `longjmp`
  that leaves a callback crosses frames of Rust: that is undefined. Catch
  inside the callback.
- **Return soon from a completion function**, and from the `exchange` of an
  asynchronous transport. The asynchronous pool has
  one thread: while a function runs on it, no other answer is delivered.
  Giving the pool another request from inside a completion is allowed,
  and is how one request follows another
  ([pools](pools.md#without-waiting-the-asynchronous-pool)).

## Blocking and timeouts

Every function that talks to a server blocks its thread until the answer
arrives or the wait ends: `kmip_connect`, every `kmip_<operation>`,
`kmip_send`, `kmip_batch_send`, `kmip_pool_acquire` when the pool is busy.
Each read and each write waits at most `timeout_ms` (30 seconds unless
told otherwise), so a call can take longer than one timeout: connecting,
writing and reading are separate waits, and a retry starts again.
`exchange_timeout_ms` bounds one whole exchange, writing the request and
reading all of its response: 120 seconds by default; negative, no bound
beyond `timeout_ms` for each read and write. To bound a whole call, keep it, use a
`kmip_retry` of zero attempts, and set `connect_timeout_ms` too: opening
again a connection that was lost happens before the exchange, outside
`exchange_timeout_ms` ([timeouts](options.md#timeouts)).

One function waits without limit: `kmip_async_pool_free` (until every request
given has been answered). `kmip_pool_acquire` fails once 30 seconds pass without any
connection coming back (`pool_wait_ms`; negative: it waits forever).
`kmip_listener_accept` waits 5 minutes by default (`accept_timeout_ms`;
negative is forever, and `KMIP_NO_WAIT` not at all), and `kmip_listener_close` or `kmip_listener_free`
from another thread interrupts it within a few milliseconds
([stopping](server-requests.md#what-the-listener-accepts)).
`kmip_connection_serve` waits `timeout_ms` for each message and
`message_timeout_ms` for the whole of one, and so does
`kmip_connection_receive`; `kmip_connection_close` from another thread, or
from a function of the handler, ends it.

A request in flight of a `kmip_async_pool` can be cancelled
([how](pools.md#cancelling-a-request)); one of a `kmip_client`, lent by a
`kmip_pool` or not, cannot.

## Closing

| Freed | What happens |
|---|---|
| A `kmip_client` from `kmip_connect` | The connection is closed. |
| A `kmip_client` from a pool | It goes back to the pool, with what was changed on it undone. The connection stays open. |
| A `kmip_client` from `kmip_client_over` | The transport's `close` is called. |
| A `kmip_async_pool` from `kmip_async_pool_over` | As any `kmip_async_pool`; the transport's `close` is called, unless it was. |
| `kmip_pool` | Its connections are closed, and the clients it lent: each is still to be freed, before or after. |
| `kmip_async_pool` | It waits until every request has been answered and its function has returned, then closes the connections and stops its thread. |
| `kmip_listener` | It stops listening. A thread inside `kmip_listener_accept` with it is interrupted (`KMIP_STATUS_LISTENER_CLOSED`), and the free waits for that call to return; no thread may start one after the free. A connection it accepted is separate, and lives on. |
| `kmip_connection` | The connection is closed. |
| `kmip_batch` | Nothing is sent. A batch is sent through its client, so the client is freed after the last use of the batch. |
| A response, a `kmip_buffer` | The bytes are overwritten with zeros, then freed ([below](#secrets)). |

The order that is always right is the reverse of the order things were
made in. A program that ends without freeing anything closes its sockets
as any process does; the server sees the connection end.

## What a faulty or malicious server can do

Everything read from the network is bounded, and what is wrong with it
becomes a status:

- A response larger than `max_message_size` (16 MiB) or nested deeper
  than `max_depth` (64 levels) is refused before memory is set aside for
  it, and one with more items than `max_message_items` (262,144) before they are
  kept. No depth above 128 is accepted, whatever `max_depth` says, so that a
  message cannot overflow the stack that reads it. A thread that calls the
  library should have 320 KB of stack free
  ([what each call uses](../evaluating/stack.md)); on Windows the functions
  commit them.
- A response that is not valid KMIP is `KMIP_STATUS_INVALID_RESPONSE`,
  never skipped over in silence.
- The server's certificate is verified, and its name, unless the program
  sets `insecure_skip_verification`.

The parsers are the Rust library's, and are fuzzed
([what is read from the network](../evaluating/security.md#what-is-read-from-the-network)).

## What a program can make the library do

The library checks what it can of what it is given: a null pointer where
one is required, a structure whose `size` is not set, text that is not
UTF-8 and a number that names nothing are `KMIP_STATUS_INVALID_ARGUMENT`,
not a crash. A function that sends checks all of them, the places for
its answer too, before anything is sent: such a refusal never leaves a
request half done on the server.

A panic inside the library (a defect) never reaches the program: every
function of the header runs inside a guard that catches it, and returns
what that function returns when it has nothing to work on.

| The function returns | After a panic |
|---|---|
| `kmip_status` | `KMIP_STATUS_INTERNAL`, with an error object (if `error` is not null) whose message says that the library panicked. |
| A pointer (a handle, a text, an item) | Null. |
| A number, a `bool`, a `kmip_bytes` | 0, `false`, no bytes. |
| Nothing (a `_free`, `kmip_reply_set`...) | It returns. What it had not done yet is not done: a `_free` leaves the rest of its object unfreed, never freed twice. |
| A request given to the asynchronous pool | Its completion function is called with `KMIP_STATUS_INTERNAL`. |

The panic's own message goes to standard error, as Rust prints it. The
object the function was working on may be left half changed: free it and
make it again.

It cannot check the rest, and this is where a C program can break it:

- A pointer that is not null and does not point to what the function
  expects, or a `len` or `count` larger than what is there.
- An object used after it was freed, or freed twice.
- A handle or a request structure used by two threads at once.
- A `response` argument that is not the response structure of that
  operation. `kmip_send` and the functions like it take `void *`, and
  trust the operation number; the functions named after the operation
  are checked by the compiler.

[Memory](memory.md#the-mistakes-and-what-finds-them) says which tools
find these.

## Secrets

The full account, with what is not erased, is
[secrets.md](../secrets.md). What a C program should know:

**In memory.** The library overwrites with zeros what it allocated for
key material, passwords and the data of cryptographic operations, when
the response or the `kmip_buffer` that holds them is freed, and from 1.6.0
on the text that `kmip_string_free` frees. What the program holds itself (the
buffers it filled a request from, a copy of a field) is the program's to
erase; the library copies what it is given and erases its own copy.

**In text.** A trace event, `kmip_request_preview` and
`kmip_item_describe` show every Byte String and Big Integer as its size,
and hide passwords. Names and identifiers are shown. A text stays on its
line: a line break or another control character is written escaped
(`\n`), so that a text cannot pass for another item.

**Complete, on purpose.** `raw_ttlv`, `raw_json` and `raw_xml` of a
response, and what `kmip_item_encode` writes, have everything in them. So
do `kmip_error_unread_answer` and `kmip_error_unread_answer_text`, when the
program asked for an answer that cannot be read to be kept
(`keep_unread_answer`, off by default): they are erased when the error is
freed, and never in `kmip_error_message`, the hint, the detail, a trace or
the library's logs, which show messages as a trace does
([diagnostics](diagnostics.md#the-librarys-logs)).
