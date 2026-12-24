# For binding authors

Part of the [C guide](../c-abi.md). What a person who writes a binding of
KMIPKit for another language needs to know of the ABI, beyond what a C
programmer does. Six bindings are built this way in this repository, and
are the models to read: Java over the Foreign Function & Memory API
([java.md](../java.md), `bindings/java`), C# over `[LibraryImport]` P/Invoke
([csharp.md](../csharp.md), `bindings/csharp`), C++ over the header itself
([cpp.md](../cpp.md), `bindings/cpp`), Python over `ctypes`
([python.md](../python.md), `bindings/python`), Go over cgo
([go.md](../go.md), `bindings/go`) and Node.js over an addon in C, through
Node-API ([node.md](../node.md), `bindings/node`). Why they are shaped as they are is in
[decision 0020](../decisions/0020-the-bindings.md).

The rule they share: **a binding is on the C ABI and nothing else.** It
does not read the Rust crate or reimplement any of it. What the ABI cannot
do is added to the ABI, for every language.

## The library

| | |
|---|---|
| File | `libkmipkit_c.so` (Linux), `libkmipkit_c.dylib` (macOS), `kmipkit_c.dll` (Windows); installed, `libkmipkit_c.so.1` (macOS `libkmipkit_c.1.dylib`) is the name a program asks the loader for, the number being the ABI ([building](building.md)). |
| ABI | `kmip_abi_version()` returns the number of the binary interface of the library, `KMIP_ABI_VERSION` in the header (`1`). A binding records the number it was generated for and refuses a library of another when it loads it, as the six bindings do ([the ABI](../releases.md#the-abi-of-the-c-library)). |
| Symbols | Plain C names, `kmip_*`, exported without decoration. [`abi.txt`](../../crates/kmipkit-ffi/abi.txt) lists every one (its `function` lines; its `function-type` lines are the eight function-pointer types of the header); the `kmip_async_*` ones are exported only by a build with the asynchronous pool, and the `kmip_probe_*` ones by a build with [the probe](probe.md). |
| Initialisation | None: no init or shutdown function, nothing that must be called first, nothing to call at exit. Two parts of a process share only the logs (`kmip_log_set`) and the server profiles it loads (`kmip_profile_load_file`). |
| Calling convention | The platform's C convention. Every function returns or takes only fixed-width integers, `bool`, `size_t`, pointers and the structures of the header. |
| Without the asynchronous pool or the probe | A library built with `--no-default-features` lacks every `kmip_async_*` and `kmip_probe_*` symbol. A binding that loads functions by name can look for `kmip_async_pool_new` and `kmip_probe_run` to know which build it has, as the Python binding does. |
| Panics | Never cross: each function catches a panic. One that returns a status returns `KMIP_STATUS_INTERNAL`; one that returns a value returns an empty one (null, 0, `false`); one that returns nothing returns ([safety](safety.md#what-a-program-can-make-the-library-do)). |

The bindings find the library in their own way: a path in an
environment variable (`KMIPKIT_LIBRARY` for Python and C#; a system property or a
variable for Java), a copy carried inside the package, then the system's
loader; Go links it with pkg-config, and C++ with CMake, at build time. A binding should let its
user say where the library is: there is no standard place, because
nothing is packaged for a system, and the archive of a release can be
unpacked anywhere.

## One function behind each family

The functions named after an operation (`kmip_create`, `kmip_get`) are
`static inline` in `kmipkit_operations.h`: they are **not symbols of the
library**, and a binding cannot call them. Each is one line that calls a
generic function with the number of the operation:

| Family | The exported function | The operation is |
|---|---|---|
| `kmip_<operation>` | `kmip_send(client, operation, &request, &response, &error)` | `KMIP_OPERATION_*`, a `uint32_t` |
| The same with a `kmip_call` | `kmip_send_with(client, operation, &request, &call, &response, &error)` | |
| `kmip_batch_add_<operation>` | `kmip_batch_add(batch, operation, &request, &receipt, &error)` | |
| `kmip_batch_get_<operation>` | `kmip_batch_get(results, receipt, operation, &response, &error)` | |
| `kmip_async_<operation>` | `kmip_async_send(pool, operation, &request, completion, user, &error)` | |
| The same with a `kmip_call` | `kmip_async_send_with(pool, operation, &request, &call, completion, user, &error)` | |
| The payload unread, without waiting | `kmip_async_send_raw(pool, operation, &request, &call, completion, user, &error)` | The completion's `response` is a `const kmip_item *`. |

```c
/* What kmip_get(client, &request, &response, &error) is. */
kmip_get_request request = KMIP_GET_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_get_response response = KMIP_GET_RESPONSE_INIT;
kmip_status status = kmip_send(client, KMIP_OPERATION_GET, &request, &response, &error);
kmip_response_free(&response);
```

The request and the response are `void *`: the library trusts the
operation number to say which structures they are. A binding that gives
the response structure of another operation corrupts memory; the
generated code of the bindings pairs them by construction.

`kmip_request_validate`, `kmip_request_preview`, `kmip_send_raw` and
`kmip_async_send_raw` take the same operation number and request, and
`kmip_response_free` takes any response: every response structure starts
with `size` and then `owner`, which is what it frees. A binding allocates
a response with `size` set to the `sizeof` of its layout, as the `_INIT`
macro does; the library writes only the fields that fit in it.

## Structure layout

Everything a binding marshals is in the three headers, and they keep to a
small part of C that a program can read: `typedef struct name { fields }
name;`, function types `typedef void (*name)(...)`, `#define` numbers, and
the declarations of the functions. The generators of the Java, C#, Python and Node.js
bindings parse them (`java.rs`, `csharp.rs`, `python_c.rs` and `node.rs` of
`crates/xtask/src`);
the C++ binding and Go's cgo read them with the compiler. **Read the layout from the headers, never
from the Rust source**: the headers are what the C compiler sees, and CI
checks they are what the Rust source generates.

| In the header | What it is |
|---|---|
| `uint32_t` of an enumeration (`object_type`) | A value of KMIP's, a `KMIP_<ENUMERATION>_*` constant. Not a C `enum`: its size is fixed, and a value the header has no name for can arrive. |
| `bool` | C's `_Bool`: one byte on every supported platform. |
| `kmip_bytes` | `{ const uint8_t *data; size_t len; }`. `data` null is absent; non-null with `len` 0 is empty. |
| `kmip_id`, `kmip_data` | A text or a number, with a `kind` that says which ([identifiers](messages.md#identifiers-kmip_id), [data](messages.md#data-kmip_data)). |
| `kmip_u32_list`, `kmip_text_list`... | `{ items; size_t count; }` ([lists](messages.md#lists)). |
| An optional number | A pointer to one; null is absent. |
| `size` (first field) | Of every structure passed by pointer but `kmip_sealed_info`, which the library makes and which has none, as the values inside a structure have none (`kmip_bytes`, `kmip_id`, `kmip_data`, the lists). So: every request and response, `kmip_buffer`, `kmip_options`, `kmip_listener_options`, `kmip_call`, `kmip_naming`, `kmip_settings`, `kmip_retry`, `kmip_vendor` (each element of a list), `kmip_cryptographic_parameters`, `kmip_cosmian_certificate_attributes`, `kmip_transport`, `kmip_async_transport`, `kmip_handler`, `kmip_transfer_options`, `kmip_probe_options`, `kmip_profile_identity`, and the lent `kmip_event`, `kmip_profile_entry`, `kmip_transferred_object`, `kmip_probe_finding`, `kmip_probe_observation`, `kmip_probe_object` and `kmip_probe_lost`. The binding sets it, in what it gives the library, to the size of the structure as its own layout has it, as the `_INIT` macro does in C; in what the library lends, the library has set it. |
| `owner` (second field, after `size`) | Of every response: what its other fields point into, freed by `kmip_response_free`. |

**What `size` buys.** The library reads only `size` bytes of a structure
that has it and takes the rest as zero, which means "not given", and
writes only the fields of a response or a buffer that fit in `size`. So a
binding generated against an older header keeps working with a newer
library, as long as only fields at the end were added. A `size` of 0, or
one too small for what the library must write, is
`KMIP_STATUS_INVALID_ARGUMENT`: a binding that forgets to set it fails at
once rather than corrupting memory. The values held inside a structure
(`kmip_bytes`, `kmip_id`, `kmip_data`, the lists) have no `size`: a field
added to one of them is a change of the ABI, and `KMIP_ABI_VERSION`
changes with it. So a binding checks the ABI
when it loads the library, and works with the release of the headers it
was generated against or a newer one of the same ABI
([releases](../releases.md#the-abi-of-the-c-library),
[stability](stability.md#what-is-not-protected-today)).

## Memory across the boundary

The rules are the C programmer's ([memory](memory.md)); what changes for a
binding is where the values live.

- **Copy out of C.** The bindings read a response into values of
  their language and free it at once with `kmip_response_free`; an item,
  the results of a batch and an error the same. Native memory then lives
  for one call, and nothing the collector does can leave a pointer into
  freed memory. Only what is a connection (a client, a pool, a listener)
  stays a handle.
- **What the binding gives is read during the call.** Strings and arrays
  marshalled for a request can be released when the function returns.
  The exceptions are the items given to `kmip_item_add`,
  `kmip_attributes_add_item` and `kmip_attributes_add_raw`, and the key block
  given to `kmip_item_symmetric_key`, `kmip_item_private_key`,
  `kmip_item_public_key` and `kmip_item_secret_data`. These functions take
  ownership even when they fail: the binding must not free them again.
- **Text** is UTF-8 with a zero byte at its end, both ways, except what
  `kmip_item_get_text` gives, which is a `kmip_bytes` without one. A zero byte
  inside a text of a server is given as U+FFFD. An identifier with one is not
  given, since it would name another object: the call fails with
  `KMIP_STATUS_INVALID_RESPONSE`, and `kmip_item_copy_text` and
  `kmip_item_copy_linked_object` give null.
- **Secrets.** The library overwrites with zeros what it allocated for keys,
  data and passwords when it is freed. The native buffers a binding fills
  for a request, and the copies it makes into its own strings and byte
  arrays, are the binding's to erase; what a language cannot erase (an
  immutable string) is the binding's to say in its guide
  ([secrets.md](../secrets.md)).

## Functions the library calls

Nine kinds of function of the program are called from inside the library.
Each has a `user` pointer (`context` for the logs and the streams), given back as its first
argument, which is how a binding finds its own object again.

| Function type | Called on | Lives until |
|---|---|---|
| `kmip_trace_function` | The thread that makes the request. With a pool, any thread that uses it, perhaps several at once; with an asynchronous pool, the pool's thread. | The client or the pool is freed. One replaced with `kmip_async_pool_set_trace`: every request sent before that call returned has completed. A binding that does not count them keeps it until the pool is freed. |
| `kmip_request_hook` | As a trace; for an asynchronous pool, also the thread inside `kmip_async_request_validate` or `kmip_async_request_preview`. | As a trace. One replaced with `kmip_async_pool_set_request_hook`: also until those two calls in progress have returned. |
| `kmip_completion`, `kmip_batch_completion` | The asynchronous pool's thread, named `kmipkit-async`: one per pool, started by the library. Once per request accepted. | It has been called. |
| `exchange` and `close` of `kmip_transport` | The thread that uses the client. | `close` has been called. |
| `exchange` and `close` of `kmip_async_transport` | The asynchronous pool's thread; `close` also on the thread inside `kmip_async_pool_free` or `kmip_async_pool_over`. | `close` has been called. The `kmip_async_reply` is the binding's until it gives it back, exactly once, from any thread, even after the pool was freed ([pools](pools.md#a-transport-of-your-own)). |
| `on_put`, `on_notify`, `on_query`, `on_message` of `kmip_handler` | The thread inside `kmip_connection_serve`, `kmip_client_serve` or `kmip_respond`. | That call returns. |
| `kmip_log_function` | Any thread, perhaps several at once. | A later `kmip_log_set`, called from outside the function, returns ([the library's logs](diagnostics.md#the-librarys-logs)). |
| `kmip_probe_progress` | The thread that called `kmip_probe_run`. | `kmip_probe_run` returns. |
| `kmip_read_function`, `kmip_write_function` | The thread inside `kmip_envelope_seal_stream` or `kmip_envelope_open_stream`. They return 0, or another number to fail the call. | That call returns. |

What that asks of a binding:

- **A thread the language did not start.** The completions of an
  asynchronous pool arrive on `kmipkit-async`, which is neither the
  language's nor the program's. The language must accept a call from such
  a thread: an upcall stub in Java, an `[UnmanagedCallersOnly]` method in
  C#, a plain function in C++, a `CFUNCTYPE` in Python (which takes
  the interpreter lock), an exported function in Go. In Node.js, a function of
  the addon, which passes it to the thread of JavaScript through a thread-safe
  function of Node-API.
- **Keep the function and its `user` alive.** A function pointer made for
  a closure, and the object `user` names, must not be collected while the
  library may call them. Java makes its stubs in a global arena; the
  methods C# gives are static, and `user` is a number, the key of a table;
  C++ keeps the object on the heap until the last call; Go gives
  C a `cgo.Handle`, a small integer, instead of a Go pointer; Python keeps
  the `CFUNCTYPE` object of each function referenced for as long as C may
  call it; the addon of Node.js gives C a small structure with a number, the key
  of a table in JavaScript, and frees it when C calls it no more.
- **Nothing may unwind into the library.** An exception, a panic or a
  `longjmp` that leaves a callback crosses frames of Rust, which is
  undefined behaviour. Catch everything inside the callback and carry it
  to the caller's side.
- **Return soon from a completion.** The pool's one thread delivers every
  answer: hand the response to the language's own machinery
  (`CompletableFuture`, `Task`, `std::future`, an `asyncio` future, a channel, a promise) and return.
- **What a callback is called with is lent.** Copy what is kept before
  returning ([what is lent](memory.md#what-is-lent)).

The rules a C program follows are the same ([callbacks and how long they
must live](safety.md#callbacks-and-how-long-they-must-live)).

## Mapping statuses to errors

A status is a number that does not change meaning: 1 to 15 are the kinds
of error of every language, 100 and 101 the ABI's own
([every status](errors.md#every-status)). A binding maps them to its
language's errors and keeps the number, the message, the hint, whether
nothing was sent, and the server's *Result Reason*, all of which the
`kmip_error_*` functions give.

The library writes its messages and hints with the names of the C ABI
(`kmip_options.timeout_ms`, `KMIP_UNREADABLE_ATTRIBUTES_KEEP`). A binding
replaces them with its own names: the bindings do it with a table
from C names to theirs that their generators write
(`c-names.txt` in Java and C#, read by `CNames.java` and `CNames.cs`,
`src/generated/c_names.cpp` in C++, `_names.py` in Python, `hints_gen.go`
in Go, `src/names.ts` in Node.js), so the hints
stay right when the ABI changes.

## What is generated, and what is written by hand

| Generated from the headers and `spec/` | Written by hand |
|---|---|
| The request and response of every operation, the tags, enumerations, masks and vendors' constants, the layout of every C structure, the table of names for the hints. | Loading the library; clients and pools that close in the language's way; errors; the asynchronous pool in the language's idiom; copying values in and out; the shortcuts of the Rust client ([shortcuts.md](../shortcuts.md)). |

`cargo xtask java`, `csharp`, `cpp`, `python`, `go` and `node` write the
generated part; each has `--check`, which CI runs, so an operation added
to the library reaches a binding by running one command, and cannot be
forgotten. A new binding is best made the same way: a generator in
`crates/xtask` that reads the headers, and a small runtime.

The shortcuts ([decision 0028](../decisions/0028-shortcuts-in-every-binding.md))
are the same set in every binding, written in its idiom over the requests
it already has. A binding builds its own request objects, so it does not
call the C functions that fill a C request (`kmip_create_request_set_*`);
it uses `kmip_item_object_type` for the object type of *Register* and
`kmip_item_attribute_reference` for an *Attribute Reference*, so that
those are decided once, by the library.

## Testing a binding

- **The test server.** `crates/kmipkit-test-server` is the fake server of
  the Rust tests as a program
  ([no KMIP server at hand](../c-abi.md#without-a-kmip-server)). It
  prints its ports, and on each line of its standard input says how many
  objects it holds, so a test can check that it left none.
- **The battery.** Each binding has the verification of a server in
  `verifications/<language>`, with the same checks as the Rust one: its
  report against a server must have the same numbers as the Rust report
  against the same server ([`verifications/c`](../../verifications/c/README.md)
  is the one in C).
- **The documentation.** A binding checks the code of its guide:
  `GuideTest` and `ExamplesTest` in Java and C#, the test `guide` of C++,
  `docs_test.go` in Go, the docs test of Python, `docs.test.ts` in Node.js
  ([testing.md](../testing.md#the-examples-of-the-documentation)).
- **Everything Rust can do.** A binding is complete or it is not done:
  every operation, setting, pool, batch, trace, vendor extension, the
  listener and the asynchronous pool.
