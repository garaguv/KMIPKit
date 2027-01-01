# Exceptions

Every failure is a `KmipError`, and one of two sorts: a `KmipServerError`
(the server answered, and refused) or a `KmipLibraryError` (there is no
answer of the server to act on). Under them is a subclass per kind.
A mistake of the program itself (a value of the wrong type, a client used
after it was closed) is the usual Python exception instead: `TypeError`,
`ValueError`, `RuntimeError`, raised before anything crosses into the
native library.

| To know | Read |
|---|---|
| Whether the server refused, or something failed before its answer | [The server's or the library's](#the-servers-or-the-librarys) |
| What each exception means, and whether the request reached the server | [The exceptions](#the-exceptions) |
| What an exception carries | [What a `KmipError` says](#what-a-kmiperror-says) |
| Whether the server may have done it | [Was anything sent?](#was-anything-sent) |
| Whose names a hint uses | [Hints, and the names in them](#hints-and-the-names-in-them) |
| How to see an answer that could not be read | [An answer that cannot be read](#an-answer-that-cannot-be-read) |
| What the program's own mistakes raise | [The program's mistakes](#the-programs-mistakes) |
| What fails without an exception | [What is not an exception](#what-is-not-an-exception) |
| How it reads in a traceback and in a log | [In a traceback and in a log](#in-a-traceback-and-in-a-log) |
| What to catch | [What to catch](#what-to-catch) |

## The server's or the library's

A call that works returns its value. One that does not raises one of two
sorts of exception, and the first question is which:

<!-- python-example: bindings/python/tests/guide.py#origin -->
```python
try:
    found = client.get("no-such-key")
    print("found", found.unique_identifier)  # the server said yes
except KmipServerError as refused:
    # The server answered, and refused: its reason says why.
    print("refused:", refused.message)
except KmipLibraryError as error:
    # No KMIP answer to act on: the kind says what failed.
    print("failed:", error.kind.name, error.message)
```

<!-- python-output: guide#origin -->
```text
refused: KMIP server: Get refused (Item Not Found): "no object no-such-key"
```

- **`KmipServerError`**: the server answered in KMIP, and its answer is
  not a success. It refused or failed (`ServerError`: `result_reason` says
  why), it is doing it later (`Pending`), or it skipped it in a batch
  (`NotPerformed`). The message starts with `KMIP server: ` and names the
  operation, the reason and the server's own words.
- **`KmipLibraryError`**: there is no KMIP answer to act on. A setting, the
  network, TLS, a timeout, an answer that is not valid KMIP, the pool, the
  library's own refusal of a request. The message starts with `KMIPKit: `.

Both are a `KmipError`, and each exception of the [table
below](#the-exceptions) is one of the two, so a program catches at the
level it needs: `KmipError` for everything, the two sorts, or
`TimeoutFailure` alone. `error.origin` says the same as a value, an
`Origin` (`Origin.SERVER`, `Origin.LIBRARY`), for a program that holds an
error instead of catching it (`results.error(receipt)` of a batch). Which
kind comes from where is the same in every language
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).

## The exceptions

The server's are `ServerError`, `Pending` and `NotPerformed`; the others
are the library's.
The `kind` of each is a `Status`, the same number in every language and the
numbered `ErrorKind` of the Rust library ([diagnostics.md](../diagnostics.md)).
"Reached the server" decides whether a request can safely be sent again.

| Exception | `kind` | Means | Reached the server? |
|---|---|---|---|
| `ConfigurationError` | `Status.CONFIGURATION` | A setting cannot be used: a file that is not there, a certificate or key that cannot be read, a cipher list OpenSSL refuses, a host that is not a name or an address alone (`kms.example.com:5696`). | No, but for a key that does not sign, a signature that cannot be checked here, or an [envelope](envelope.md) or a [transfer](transfer.md) that fails after its first request. Of a key, an envelope, a cloud or a transfer, `nothing_was_sent` is true only if it came before any request (from 2.0.0 on; false before). |
| `ConnectionFailure` | `Status.CONNECTION` | The server cannot be reached (name not found, connection refused), or the connection broke. | `nothing_was_sent` says |
| `TimeoutFailure` | `Status.TIMEOUT` | The server did not answer in time (`timeout`, `connect_timeout`, `exchange_timeout`). From `Listener.accept`: no server connected in `accept_timeout` (5 minutes by default); the listener is still usable, accept again. | Maybe (nothing, from `accept`, or if it was the connection or its TLS handshake that took too long: `nothing_was_sent`) |
| `TlsError` | `Status.TLS` | The TLS handshake failed: the server's certificate is not trusted, or not for that name. From `Listener.accept`: of one server that connected; the listener is still usable, accept again. (Under TLS 1.3 a server refuses the client's certificate after the handshake, so that one is a `ConnectionFailure`: [troubleshooting](troubleshooting.md#the-server-wants-a-client-certificate).) | No |
| `InvalidRequest` | `Status.INVALID_REQUEST` | The request is not valid KMIP in the version in use (`is_not_in_version`), cannot be written in the connection's XML (a control character in a text: nothing was sent, and TTLV holds every request), is too large to encode, or uses what the declared product does not have. | No |
| `InvalidResponse` | `Status.INVALID_RESPONSE` | The answer is not a KMIP response the library can read: larger or more deeply nested than `max_message_size` or `max_depth`, an attribute not as KMIP defines it (`unreadable_attributes`), not TTLV, or a JSON or XML answer that arrived whole but is not KMIP in that encoding (a name KMIP does not define, a document that is not JSON or XML), or a response about another object than the one its request named ([`identifier_check`](settings.md#a-response-about-another-object)). Not a transport failure: the exchange worked. With `keep_unread_answer`, `unread_answer` has the start of the answer ([below](#an-answer-that-cannot-be-read)). | Yes: the server may have done what was asked |
| `ServerError` | `Status.SERVER` | The server refused or failed: `result_reason` says why, `result_message` in its words. | Yes |
| `Pending` | `Status.PENDING` | Not a failure: the server will do it later; *Poll* with `correlation_value` ([batches](batches.md#asynchronous-operations)). | Yes |
| `NotPerformed` | `Status.NOT_PERFORMED` | In a batch: not done, because an earlier request failed. | Yes, and not done |
| `PoolTimeout` | `Status.POOL_TIMEOUT` | Every connection of the pool was in use for `pool_wait`. | No |
| `NoCommonVersion` | `Status.NO_COMMON_VERSION` | The server speaks none of the KMIP versions asked for. | Only *Discover Versions* |
| `HttpError` | `Status.HTTP` | The HTTPS server answered without a KMIP message: a status other than 200, or what is not HTTP. | Maybe |
| `ListenerClosed` | `Status.LISTENER_CLOSED` | `Listener.accept` or `Listener.incoming` on a listener that was closed (`Listener.close`), before or while it waited. Not a failure: the end of accepting. | No |
| `Refused` | `Status.REFUSED` | The request hook (`Options.request_hook`) refused the request, or gave back one that changes what the program wrote; its reason is in the message ([checking requests](request-hook.md)). | No, but for a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `nothing_was_sent` says (from 1.6.0 on). |
| `Integrity` | `Status.INTEGRITY` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing |
| `PlanChanged` | `Status.PLAN_CHANGED` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read |
| `InvalidArgument` | `Status.INVALID_ARGUMENT` | The program gave something the native library cannot use: a field the operation requires left out (`client.create(0, ...)`), a number that names no constant (`item.encode(7)`, `Settings(text_reading=7)`), a profile or product the library does not have, or a version not written `major.minor.patch` (`Profile.find`), a profile file that cannot be read or is refused, or that lacks the version asked for (`Profile.from_file`, `Profile.load`, `Profile.validate`), the key bytes of an object that has none as bytes (`Item.key_bytes`). The message names what and, where it can, what to use instead. The package checks the type and range of each value before it crosses (a `TypeError` or `ValueError` then); this is what only the library can check. | No |
| `InternalError` | `Status.INTERNAL` | A defect of the native library: it panicked. To report, with the trace. Or the system gave the library no thread, for an `AsyncPool` or for the probe: the message says so. | Maybe after a panic; no if there was no thread (`nothing_was_sent`) |
| none | `Status.CANCELLED` | The request was cancelled. The coroutine gets `asyncio.CancelledError`, whose `__cause__`, from 1.5.0 on, is the `KmipError` with it; if the answer of a `wait_for` or a `purge` had come, it is a `CancelledWithAnswer`, which has it (from 2.0.0 on) ([cancelling](concurrency.md#cancelling)); `TimeoutFailure` is only for a time that ran out. From 1.4.0 on. | |

`Status.OK` is success and is never raised.

## What a `KmipError` says

<!-- python-example: bindings/python/tests/guide.py#server-error -->
```python
try:
    client.get("no-such-key")
except ServerError as refused:
    print(refused)  # the message, and the hint on its own line
    print(refused.kind.name, refused.result_reason == ResultReason.ITEM_NOT_FOUND)
    print(refused.result_message)  # the server's own words
    print("sent:", not refused.nothing_was_sent)
```

<!-- python-output: guide#server-error -->
```text
KMIP server: Get refused (Item Not Found): "no object no-such-key"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
SERVER True
no object no-such-key
sent: True
```

| Attribute | |
|---|---|
| `kind` | The `Status`. |
| `origin` | Where it comes from: `Origin.SERVER` or `Origin.LIBRARY` ([above](#the-servers-or-the-librarys)). |
| `message` | What happened, in English. It starts with `KMIP server: ` or `KMIPKit: `. |
| `hint` | What may fix it, or `None`. |
| `detail` | The technical detail, apart from the message: what OpenSSL or the operating system said, where in the server's answer the problem is. `None` if there is nothing to add. Never a secret. |
| `result_status`, `result_reason`, `result_message` | The server's *Result Status*, *Result Reason* (`ResultReason`) and *Result Message*: `0`, `0` and `None` if the error is not the server's. |
| `correlation_value` | For `Pending`, the *Asynchronous Correlation Value*; `b""` otherwise. |
| `nothing_was_sent` | Whether it is certain that the server received nothing, so that the request can be sent again safely. False once a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). |
| `is_connection_failure` | Whether the connection is what failed. |
| `is_not_in_version` | Whether the request uses what the KMIP version of the connection does not have. |
| `closed_here` | Whether the `Connection` of a listener ended because this program closed it, and was not lost ([stopping](server-requests.md#more-than-one-server-and-stopping)). From 1.5.0 on. |
| `values` | What the error knows as values, an `ErrorValues`, so that a program does not look for them in the text: `requested_identifier` and `answered_identifier` (an answer about another object; they are whole, and the message has the first 128 characters of each), `unreadable_attributes` (the tags of the attributes not read), `server_versions` (those the server offered when none is in common, as `"1.4"`), `waited` (for a pool whose connections were all in use; in seconds, to the millisecond), `item_name` with `kmip_version`, or with `product` and `product_version` (what that version of KMIP or of a vendor's product lacks), `product_versions` (those a profile knows, when it is asked for another), `tag`, `parent_tag`, `expected_tag`, `expected_type` and `found_type` (the item of a message that is not as KMIP defines it, the structure it is in, and what was expected), `missing` and `unexpected` (whether that structure lacks the item, or has it and should not, or more times than KMIP allows), `ttlv_problem` (a `TtlvProblem`), `ttlv_offset` and `ttlv_value` (what is wrong with the TTLV, at which byte, and the number it is about), `item_path` (where a JSON or XML document is wrong), `problem` (what is wrong with a value, a document or a profile, without where), `step` (what a call of several requests was doing when it stopped; `interrupted`, `during`, `may_repeat`, `done` (each a `Done`) and `left` (a `Left`) say what it had done and what it left in the server, from 2.0.0 on), and `profile_file`, `profile_line`, `profile_column` and `profile_key` (where a profile is wrong). `setting` is the setting of TLS that cannot be used, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is not of the failure is `None`, empty or 0. `None` if the failure has none of them. |
| `problems` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. A tuple of `LoadProblem`. |
| `sent` | A `Sent`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. `None` if the server did not refuse it, or if the library did not write it. From 1.6.0 on. |
| `unread_answer` | For an `InvalidResponse` whose answer arrived whole but could not be read, its start as an [`UnreadAnswer`](#an-answer-that-cannot-be-read), if the client was told to keep it (`keep_unread_answer`); `None` otherwise. It can hold secrets. |
| `unread_encoding` | The encoding (`Encoding`) that answer arrived in, kept or not; `None` for any other error. From 1.6.0 on. |

- `str(error)` is the message, and the hint on a second line. `error.args`
  is `(message,)`. The texts are for people and can change between
  versions: decide by the class, `kind` and `result_reason`.
- `detail` is not in `str(error)`: a program that logs an error for whoever
  diagnoses it writes it too:

<!-- python-example: bindings/python/tests/guide.py#detail -->
```python
try:
    Client(Options(host="localhost", port=1))
except KmipLibraryError as error:
    print(error.message)
    print("detail:", error.detail)
```

<!-- python-output: guide#detail -->
```text
KMIPKit: could not connect to localhost:1 (connection refused)
detail: localhost:1: Connection refused (os error 111)
```

- When the server refused (`ServerError`), decide by `result_reason`, a
  value of `ResultReason`: `result_message` is the server's own text and
  differs between servers. `value_name(Tag.RESULT_REASON, reason)` names a
  reason.
- An error can be pickled, with all its attributes: it survives
  `multiprocessing` and `concurrent.futures.ProcessPoolExecutor`.
- `KmipError(message, kind=..., ...)` can be raised by a program too (a
  test double of a client, say); every attribute is a keyword. Without a
  `kind`, it is the one of the class: `TimeoutFailure("...")` is of
  `Status.TIMEOUT`, `KmipServerError("...")` of `Status.SERVER`,
  `KmipError("...")` of `Status.INVALID_ARGUMENT`. One that contradicts its
  class, a server's error with a kind of the library's or the reverse, is a
  `ValueError`.

## Was anything sent?

The question that matters after a failed *Create* or *Destroy* is whether
the server may have done it. `nothing_was_sent` is true only when it is
certain that nothing reached the server; `is_connection_failure` says the
connection failed or timed out on the way:

```python
from kmipkit import KmipError
from kmipkit.constants import KeyPurpose


def create_once(name: str) -> str:
    try:
        return str(client.create_aes_key(256, KeyPurpose.ENCRYPT, name=name).unique_identifier)
    except KmipError as error:
        if error.nothing_was_sent:
            raise  # the request never left: asking again cannot make a second key
        if error.is_connection_failure:
            # The connection failed or timed out half way. Was it made? The name tells.
            found = client.locate(name=name).unique_identifiers or ()
            if found:
                return str(found[0])
        raise
```

The library already sends again what is safe to send again
([connections.md](../connections.md#what-is-sent-again-and-what-is-not)):
an exception that reaches the program is for a request it did not, or could
not, send again.

## Hints, and the names in them

`error.hint` is advice for the person who writes or runs the program: a setting to
check, a method to use. It is not part of `message`, so that the message
stays what happened; `str(error)` prints it on a line of its own, and the
examples print it next to the message. It is `None` when there is nothing
to add. Its text is for people and may change between versions: do not
match on it.

A hint of a refusal fits the connection it came on: a form of JSON or XML
(`mask_names = MaskNames.NUMBER` in `Options` or `Call`) only on a
connection in JSON or XML whose request was written that way, and the
server's profile only on a connection that has none. A request refused as
malformed (*Invalid Message*, *Invalid Field*, or no reason) on a
connection in JSON or XML without a profile, when nothing more precise is
known, has a hint that says servers differ in the forms they read. Every
hint that names the profiles also names `Client.detect_profile`, which asks
the server which product it is and names its profile, built in or loaded
([detecting a server's profile](connecting.md#detecting-a-servers-profile)).

The library writes its messages and hints once, for every language, and
the package rewrites the names in them into Python's: the names of the C
interface (`kmip_locate`, `kmip_options.timeout_ms`) become what Python
calls the same thing (`Client.locate`, `Options.timeout`), the
attributes of an error (`kmip_error_unread_answer`) become those of
`KmipError` (`KmipError.unread_answer`), and a group of constants (`not
one of KMIP_ENCODING_*`) its enumeration (`not one of Encoding.*`). What
the server wrote is never changed. `kmipkit.errors.in_python(text)` does
the same to any text of the library; one of more than 4096 characters, which
none of the library's own is, stays as it is. `tests/test_hints.py` reads every hint
the library has and checks that it names only what the package has: no
name of C or Rust, no setting `Options` or `Call` does not have. A name
left as the C interface has it (`kmip_...`) would be a gap to report, not
a different error.

## An answer that cannot be read

With `keep_unread_answer` on the connection, a call or a batch
([settings](settings.md#keeping-an-answer-that-cannot-be-read)), an
`InvalidResponse` for an answer that arrived whole and is not TTLV that can
be read, or not KMIP in JSON or XML, keeps its start in `unread_answer`, an
`UnreadAnswer`, a frozen dataclass:

| Attribute | |
|---|---|
| `encoding` | The `Encoding` the answer arrived in. |
| `data` | The start that was kept, exactly as received, as `bytes`. |
| `length` | The length of the whole answer, in bytes. |
| `is_truncated` | Whether only the start was kept: `len(data) < length`. |
| `text` | The answer for a person: JSON and XML as they are (bytes that are not UTF-8 as U+FFFD), TTLV in upper-case hexadecimal (`42007B01...`), and, if only the start was kept, a last line `[truncated: 64 of 93 bytes kept]`. |
| `UnreadAnswer.MAX` | The most an error keeps: 1048576 bytes (1 MiB). |

`repr` and `str` of an `UnreadAnswer` give only the encoding and the sizes,
`UnreadAnswer(encoding=JSON, length=93, kept=64, data=<redacted>)`. The
answer can hold secrets (a key, a password), so it is in nothing else of
the error: not `message`, `hint`, `str(error)`, `repr(error)`, nor the
trace. `data` and `text` are the program's `bytes` and `str`, which Python
cannot erase ([secrets](safety.md#what-is-erased)); a pickled error carries
them too. What it prints, and how to use it:
[diagnostics](diagnostics.md#an-answer-that-cannot-be-read).

## The program's mistakes

What the package refuses before anything crosses into the native library
([values](safety.md#values)); `Recorder` is [the transport that sends nothing](requests.md#without-a-server):

<!-- python-example: bindings/python/tests/guide.py#values -->
```python
client = Client.over(Recorder(), Version.V2_1)
mistakes: list[Callable[[], object]] = [
    lambda: Client(Options(host="kms.example.com", port=70000)),
    lambda: Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 2**40),
    lambda: Item.boolean(Tag.SENSITIVE, "no"),  # type: ignore[arg-type]
    lambda: Item.bytes(Tag.KEY_MATERIAL, 32),  # type: ignore[arg-type]
    lambda: Attributes().add_text(Tag.OBJECT_GROUP, "a\0b"),
    lambda: client.get(unique_identifier=7),  # type: ignore[arg-type]
]
for mistake in mistakes:
    try:
        mistake()
    except (TypeError, ValueError) as error:
        print(f"{type(error).__name__}: {error}")
client.close()
```

<!-- python-output: guide#values -->
```text
ValueError: Options.port must be from 0 to 65535, not 70000
ValueError: an Integer must be from -2147483648 to 2147483647, not 1099511627776
TypeError: a Boolean is True or False, not str
TypeError: a Byte String is bytes, bytearray or memoryview, not int
ValueError: a Text String cannot hold a zero byte
TypeError: GetRequest.unique_identifier is a str or an Id, not int
```

And a client used after it was closed:

<!-- python-example: bindings/python/tests/guide.py#closed -->
```python
client = Client(options)
client.close()
client.close()  # closing again does nothing
try:
    client.discover_versions()
except ClosedError as closed:
    print(f"ClosedError: {closed}")
```

<!-- python-output: guide#closed -->
```text
ClosedError: the client is closed
```

| Exception | Raised when |
|---|---|
| `ClosedError` | An object used after `close()`. A `ValueError` too, which is all it was before 1.4.0. |
| `TypeError` | An argument a shortcut needs left out, or a value of the wrong type: a `str` where bytes go, a number where a `bool` goes, a `bool` where a number goes (`True` is not taken as `1`), an `Item()` built directly. |
| `ValueError` | A value out of range for its field or argument (a tag, an encoding, a version, `Batch.error_continuation`: what C would cut to 32 bits), a zero byte in a text. |
| `RuntimeError` | An object used from a function it is calling (a trace, a transport, a handler); an `AsyncPool` closed from its own thread or from a handler of the logs, or with `close()` on the event loop that runs its transport; a library built without its asynchronous pool, or [`kmipkit.probe`](probe.md) with one built without the probe; `load_library` after the library was loaded. |
| `NotImplementedError` | `AsyncPool` or `Probe` with a `kmipkit_c` built without them ([building](../c/building.md#without-the-asynchronous-pool-or-the-probe)). The library of a wheel has both. |
| `OSError` | The native library cannot be loaded, is not the one the package was generated for, or has another ABI ([troubleshooting](troubleshooting.md#the-library-is-not-found)). |

These are not a `KmipError` and have no `nothing_was_sent`: nothing was sent.

## What is not an exception

- A signature or MAC that does not verify: the call returns, with
  `validity_indicator` equal to `ValidityIndicator.INVALID`
  ([cryptography](cryptography.md#sign-and-verify)).
- *Locate* that finds nothing: `unique_identifiers` is `None` or empty.
- A request of a batch that failed: `batch.send()` returns, and
  `results.get(receipt)` raises that request's exception
  (`results.error(receipt)` gives it without raising:
  [batches](batches.md#each-request-has-its-own-outcome)).
- An exception raised by a trace function: it is logged on `kmipkit`, Python
  reports it through `sys.unraisablehook`, and the request goes on
  ([diagnostics](diagnostics.md#tracing-every-exchange)).

## In a traceback and in a log

An error nobody catches ends the program with its type, `str` and hint:

<!-- python-output: guide#traceback -->
```text
kmipkit.errors.ServerError: KMIP server: Get refused (Item Not Found): "no object no-such-key"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

Nothing in a `KmipError` holds key material: the library's messages name
tags and identifiers, never values, and the server's *Result Message* is
what the server chose to write. The one exception is `unread_answer`, which
is `None` unless the program asked for it with `keep_unread_answer`, and
which no `str`, `repr` or traceback shows. The arguments of the call that failed are
not in the exception, and a traceback shows only names and source lines,
not the values of locals (unless the program logs them with a formatter
that does: see [secrets](safety.md#in-tracebacks-and-logs)).

The package logs to the logger `kmipkit` of `logging`. One thing always: a
handler of a server's request that raises something other than `Refusal`,
at `ERROR`, with its traceback ([answering the server](server-requests.md#what-a-handler-does)).
And what the library does, each failure included, when its logs are turned
on ([the library's logs](diagnostics.md#the-librarys-logs)).

## What to catch

```python
from kmipkit import KmipLibraryError, KmipServerError, TimeoutFailure
from kmipkit.constants import ResultReason


def find_key(identifier: str) -> bytes | None:
    try:
        return client.get(identifier).object.key_bytes(client.version)
    except KmipServerError as refused:  # the server answered
        if refused.result_reason == ResultReason.ITEM_NOT_FOUND:
            return None
        raise
    except TimeoutFailure:
        # The server may have answered after all; a Get can be asked again.
        raise
    except KmipLibraryError as error:  # there is no answer to act on
        if error.nothing_was_sent:
            ...  # safe to send again
        raise
```

The library already sends again what only reads, once, after a lost
connection ([connecting](connecting.md#timeouts-retries-and-reconnection)).
