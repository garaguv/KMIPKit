# Diagnostics

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/diagnostics.cpp`](../../bindings/cpp/examples/diagnostics.cpp).
See also [diagnostics across languages](../diagnostics.md).

## Checking and previewing a request

Validate or inspect the encoded KMIP payload of any request before transmitting
it over the network:

```cpp
auto call = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name("preview-test");
call.validate(); // throws InvalidRequestError / InvalidArgumentError if invalid
std::cout << call.preview() << '\n';

// Or directly on any request struct:
kmipkit::CreateRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
client.validate_request(req);
std::cout << client.preview_request(req) << '\n';
```

Both show what the [request hook](request-hook.md) makes of the request, if the
client has one; a refusal throws `RefusedError`.

## The library's logs

Install a structured log sink process-wide via `kmipkit::set_logger` or the
RAII guard `kmipkit::ScopedLogger`:

```cpp
kmipkit::ScopedLogger logger(
    kmipkit::LogLevel::Debug,
    [](const kmipkit::LogRecord& rec) {
        std::cerr << '[' << rec.target << "] " << rec.message << '\n';
    });
```

The levels are `Error`, `Warn`, `Info`, `Debug` and `Trace`. Without touching
the program, the environment variable `KMIPKIT_LOG=debug` turns the logs on,
to the standard error or to the file `KMIPKIT_LOG_FILE` names
([what each level adds](../diagnostics.md#the-librarys-logs)).
From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

Without a function, `set_logger(LogLevel::Debug)` writes to the standard error.
`set_logger(LogLevel::Off)` turns the logs off, and `log_level()` says the
level in force. A `LogRecord` has `level`, `target` and `message`. The function
may be called from several threads at once. `AsyncPool::close` throws
`LibraryError` in it: the line may be on the thread of the pool, for which it
waits. Assigning a new `ScopedLogger` to another leaves the new one in force.

Log messages never include key material, passwords, or plaintext data. One line
has the program's own words: the `what()` of an exception that a function of a
[`Handler`](server-requests.md#configuring-a-handler) threw, with the target
`kmipkit`. Without a function it goes to the standard error, also when
`KMIPKIT_LOG_FILE` names a file for the library's lines. A handler that fails
inside the function of the logs writes no line of its own.

## Tracing exchanges

Attach a `TraceCallback` on `ClientOptions::trace` (or `client.set_trace(...)`, or
`set_trace` of an `AsyncPool`, [while requests run](concurrency.md#changing-the-asynchronous-pool))
to be told of every request, response, retry, reconnection and failure:

```cpp
opts.trace = [](const kmipkit::TraceEvent& event) {
    // The whole event in one line, with no secret in it: what a log wants.
    std::cerr << event.text << '\n';
    if (event.kind == kmipkit::EventKind::Response) {
        std::cerr << "the server took " << event.elapsed.count() << " us\n";
    }
};
```

| Field of `TraceEvent` | What it has | In which `EventKind` |
|---|---|---|
| `kind` | `Request`, `Response`, `Reconnecting`, `Retrying`, `Failed`, and from 1.2.0 on `Call` and `PoolWaited` ([metrics and traces](telemetry.md)). | All |
| `text` | The whole event as text, secrets hidden. | All |
| `message` | The message sent or received, as text, secrets hidden. So is a vendor's text or number, which KMIP does not say what it is, and the text is cut at 1 MiB (from 1.6.0 on). | `Request`, `Response` |
| `elapsed` | How long the server took. | `Response` |
| `host`, `port` | Where the client connects again. | `Reconnecting` |
| `attempt`, `attempts` | Which attempt this is, and how many there may be. | `Retrying` |
| `error` | The error, as text. | `Retrying`, `Failed` |
| `hint` | What may fix it, or empty. | `Failed` |
| `operation` | The operation of the call, as KMIP names it; `Batch` for a batch. From 1.2.0 on. | `Call` |
| `duration` | How long the whole call took, or how long it waited for a connection. From 1.2.0 on. | `Call`, `PoolWaited` |
| `error_kind` | The kind of error the call failed with; `ErrorKind::Ok` if it succeeded. From 1.2.0 on. | `Call` |
| `result_reason` | The server's *Result Reason* as KMIP names it, or empty. From 1.2.0 on. | `Call` |
| `nothing_was_sent` | Of a call that was cancelled, whether it is certain that nothing of it was sent. False in every other event, where it says nothing. From 1.6.0 on. | `Call` |

A probe has no trace: `Probe::run` refuses one.

## Keeping unreadable responses

Set `opts.keep_unread_answer = 65536` (up to `UnreadAnswer::kMaxBytes`, 1 MiB)
so that if a server replies with malformed or unexpected TTLV/JSON/XML, the
thrown `kmipkit::Error` carries the exact bytes in `err.unread_answer()`. The
`UnreadAnswer` has `bytes()` (the start of the answer, as many as were asked
for), `length()` (how long the whole answer was), `truncated()`, `encoding()`
and `text()` (the bytes for a person: JSON and XML as they are, TTLV in
hexadecimal).

It is off by default, and only for diagnosing: the answer can hold keys,
passwords and plaintext, and nothing hides them in `bytes()` or `text()`. Do not
write them to a log. The message, the hint and `what()` of the error, the trace
and the library's logs never have them. `erase()` overwrites both, as the
destructor does ([secrets](../secrets.md)).

## Whether the FIPS module is in use

From 1.5.0 on, `kmipkit::fips_state()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module.

```cpp
const kmipkit::FipsState state = kmipkit::fips_state();
std::cout << "FIPS module in use: " << (state.in_use ? "yes" : "no") << ", " << state.openssl_version << '\n';
if (state.provider_loaded) {
    std::cout << state.provider_name.value_or("?") << ' '
              << state.provider_version.value_or("?") << '\n'; // OpenSSL FIPS Provider 3.5.9
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
