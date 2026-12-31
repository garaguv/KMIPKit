# Errors

Part of the [C++ guide](../cpp.md). See also [error kinds](../diagnostics.md#error-kinds).

Every failure in `kmipkit::cpp` throws a `kmipkit::Error`, which derives from
`std::runtime_error`, of one of two families:

- `ServerError`: the server answered, and it was not a success. Under it are
  `PendingError` and `NotPerformedError`.
- `LibraryError`: every other, with no KMIP answer to act on. Under it is every
  other class below, one for each `ErrorKind`.

A `catch` of a class goes before that of its family.

| Exception class | When thrown |
|---|---|
| `ServerError` | The KMIP server responded with a non-Success `Result Status`. The family of the next two. |
| `PendingError` | The server accepted an asynchronous request (`Result Status = Pending`). Exposes `correlation_value()`. |
| `NotPerformedError` | A batch item was not performed because an earlier item failed. |
| `ConfigurationError` | Invalid client, TLS, or profile configuration before connecting. |
| `ConnectionError` | TCP connection failed or dropped unexpectedly. |
| `TimeoutError` | Connect or exchange timed out. |
| `CancelledError` | The `std::stop_token` of the call was stopped ([cancellation](concurrency.md#cancellation)). Its `kind()` is `ErrorKind::Cancelled`. `nothing_was_sent()` says if it was not sent. From 1.4.0 on. |
| `TlsError` | TLS handshake or certificate verification failed. From `Listener::accept`: of one server that connected; the listener is still usable, accept again. |
| `HttpError` | HTTPS transport returned an HTTP-level error. |
| `InvalidRequestError` | Request failed validation or is unsupported in the negotiated KMIP version (`is_not_in_version()`). |
| `InvalidResponseError` | Response could not be decoded (`unread_answer()` holds raw bytes when `keep_unread_answer` is set). |
| `PoolTimeoutError` | `Pool::acquire()` timed out waiting for a free connection. |
| `NoCommonVersionError` | Client and server share no compatible KMIP version. |
| `ListenerClosedError` | `Listener::accept()` or `Listener::incoming()` returned because `close()` was called. |
| `RefusedError` | The request hook (`ClientOptions::request_hook`) refused the request, or gave back one that changes what the program wrote: that request was not sent, and its reason is in the message ([checking requests](request-hook.md)). |
| `IntegrityError` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong (`ErrorKind::Integrity`, from 1.1.0 on). |
| `PlanChangedError` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Nothing was touched: make another plan (`ErrorKind::PlanChanged`). |
| `InvalidArgumentError` | A mistake of the program: a value that cannot be, or an object misused. Nothing was sent. |
| `ClosedError` | An `InvalidArgumentError`: an object used after its `close()`, or a batch after it was sent. From 1.4.0 on. |
| `InternalError` | Unexpected internal error. |
| `LibraryError` | The family of all but the first three. As a class of its own, an error of the binding: another ABI version, an object that was moved from, or a function that the `kmipkit_c` of the program does not have ([stability](stability.md#c-abi-compatibility)). |

## Catching and inspecting errors

```cpp
try {
    auto res = client.get(key).send();
} catch (const kmipkit::PendingError& err) {
    // Poll later using err.correlation_value()
} catch (const kmipkit::ServerError& err) {
    std::cerr << "Server refused: " << err.message() << '\n';
    if (!err.hint().empty()) {
        std::cerr << "Hint: " << err.hint() << '\n';
    }
} catch (const kmipkit::LibraryError& err) {
    std::cerr << "KMIP error: " << err.message() << '\n';
    if (!err.hint().empty()) {
        std::cerr << "Hint: " << err.hint() << '\n';
    }
}
```

## Accessors on `kmipkit::Error`

- `message()`: what happened. It starts with `KMIPKit: ` or, if the server sent it, `KMIP server: `; the words of a server are never changed.
- `what()`: the message, and after it the hint, if there is one: `the message (hint: the hint)`.
- `kind()`: `kmipkit::ErrorKind` enum (identical numbering across all KMIPKit bindings).
- `origin()` / `from_server()` / `from_library()`: whether the server or the local library produced the error.
- `hint()`: actionable suggestion translated to C++ names (`ClientOptions::ca_file`, `Profile::find`, ...).
- `detail()`: what OpenSSL or the system said, or where in the answer the problem is; empty if there is nothing to add.
- `result_status()`, `result_reason()`, `result_message()`: KMIP server response fields. `result_message()` is as the server wrote it, control characters included: to print or log, use `message()`, which escapes them.
- `correlation_value()`: asynchronous correlation token on `PendingError`.
- `nothing_was_sent()`, `is_connection_failure()`, `is_not_in_version()`: retry and version predicates. Of a `ConfigurationError` of a key, an envelope, a cloud or a transfer, the first is true only if it came before any request (from 2.0.0 on; false before); and of any error it is false once a call that sends several (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one (from 1.6.0 on).
- `closed_here()`: whether the `Connection` of a listener ended because this program closed it, and was not lost ([stopping](server-requests.md#stopping)). From 1.5.0 on.
- `values()`: what the error knows as values, an `ErrorValues`, so that a
  program does not look for them in the text: `requested_identifier` and
  `answered_identifier` (an answer about another object; they are whole, and
  the message has the first 128 characters of each),
  `unreadable_attributes` (the tags of the attributes not read),
  `server_versions` (those the server offered when none is in common, as
  `"1.4"`), `waited` (for a pool whose connections were all in use; in whole
  milliseconds, what is less than one is left out), `item_name` with
  `kmip_version`, or with `product` and `product_version` (what that version of
  KMIP or of a vendor's product lacks), `product_versions` (those a profile
  knows, when it is asked for another), `tag`, `parent_tag`, `expected_tag`,
  `expected_type` and `found_type` (the item of a message that is not as KMIP
  defines it, the structure it is in, and what was expected), `missing` and
  `unexpected` (whether that structure lacks the item, or has it and should not,
  or more times than KMIP allows), `ttlv_problem` (a `TtlvProblem`; a number
  without a name is one of a newer kmipkit_c), `ttlv_offset` and `ttlv_value`
  (what is wrong with the TTLV, at which byte, and the number it is about),
  `item_path` (where a JSON or XML document is wrong), `problem` (what is wrong
  with a value, a document or a profile, without where), `step` (what a call of several requests was doing when it stopped; `interrupted`, `during`, `may_repeat`, `done` and `left` say what it had done and what it left in the server, from 2.0.0 on), and `profile_file`, `profile_line`,
  `profile_column` and `profile_key` (where a profile is wrong). `setting` is
  the setting of TLS that cannot be used, by [a word that is the same in every
  language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is
  not of the failure is empty or 0. `std::nullopt` if the failure has none of
  them.
- `unread_answer()`: the start of an answer that could not be read, if `keep_unread_answer` asked for it; `std::nullopt` otherwise. It can hold secrets: not for a log ([diagnostics](diagnostics.md#keeping-unreadable-responses)).
- `unread_encoding()`: the encoding that answer arrived in, kept or not; `std::nullopt` for any other error. From 1.6.0 on.
- `problems()`: all that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. A vector of `LoadProblem`.
- `sent()`: a `Sent`, how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. `std::nullopt` if the server did not refuse it, or if the library did not write it. From 1.6.0 on.

## Was anything sent?

After a failed *Create* or *Destroy*, what matters is whether the server may have
done it:

```cpp
kmipkit::Id create_once(
    kmipkit::Client& client, const kmipkit::CreateRequest& request, const std::string& name) {
    try {
        return client.create(request).unique_identifier;
    } catch (const kmipkit::Error& error) {
        if (!error.nothing_was_sent() && error.is_connection_failure()) {
            // The connection failed or timed out half way. Was it made? The name tells.
            const auto found = client.locate().name(name).send().unique_identifiers;
            if (!found.empty()) {
                return found.front();
            }
        }
        throw;
    }
}
```

If `nothing_was_sent()` is true, asking again cannot make a second key. The library
already repeats what is safe to repeat
([what is sent again](../connections.md#what-is-sent-again-and-what-is-not)).

## What the server said

Decide by `result_reason()`, not by the text of the message, which differs between
servers:

```cpp
std::optional<kmipkit::GetResponse> find(kmipkit::Client& client, const std::string& id) {
    try {
        return client.get(id).send();
    } catch (const kmipkit::ServerError& error) {
        if (error.result_reason() == kmipkit::spec::ResultReason::ItemNotFound) {
            return std::nullopt;
        }
        throw;
    }
}
```

## From an `AsyncPool`

The error of a request is thrown by the `get()` of its future, not by the call that
made it. So is the `ClosedError` of a request to a closed pool, and the
`CancelledError` of a stopped `std::stop_token`.

## What is not an error

- A signature or a MAC that is not valid: the call succeeds, and
  `validity_indicator` is not `ValidityIndicator::Valid`
  ([cryptography](cryptography.md#sign-and-verify)).
- A *Locate* that finds nothing: `unique_identifiers` is empty.
- A request of a batch that failed: `send()` succeeds, and `results.get(receipt)`
  throws the error of that request ([batches](batches.md#sending-a-batch)).
- What a trace function throws: it goes to the logger as `a trace failed; the
  call goes on`, with its `what()`, and the request goes on.
