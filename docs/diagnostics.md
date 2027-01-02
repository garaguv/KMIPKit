# Diagnostics: finding out why something does not work

Nine tools, from the cheapest to the most detailed. They are the same in
every language; each language's diagnostics page shows them in its code
([Rust](rust/diagnostics.md), [C](c/diagnostics.md), [Java](java/diagnostics.md), [C#](csharp/diagnostics.md), [C++](cpp/diagnostics.md), [Python](python/diagnostics.md),
[Go](go/diagnostics.md), [Node.js](node/diagnostics.md)), and each language has a `diagnostics` example
that uses them.

| To find out | Use |
|---|---|
| Whether the server refused, or there was no answer to act on | [Where an error comes from](#where-an-error-comes-from) |
| What sort of failure it is, and what a program should do | [Error kinds](#error-kinds) |
| What may fix it | [Hints](#hints) |
| Whether a request is valid, and what would be sent, without a server | [Checking and previewing a request](#checking-and-previewing-a-request) |
| What was sent and what came back | [A trace](#tracing-every-exchange) |
| The exact bytes the server sent | [The raw message](#the-raw-message) |
| What the server sent, when it cannot be read at all | [An answer that cannot be read](#an-answer-that-cannot-be-read) |
| What the library itself did, for every client, without changing the program | [The library's logs](#the-librarys-logs) |
| How many calls, how long, which fail, how busy the pools are, in a metrics backend | [Metrics and traces](telemetry.md) |

The errors met first when starting, with what each looks like and its cure,
are in each language's troubleshooting page
([Rust](rust/troubleshooting.md), [C](c/troubleshooting.md), [Java](java/troubleshooting.md), [C#](csharp/troubleshooting.md), [C++](cpp/troubleshooting.md), [Python](python/troubleshooting.md),
[Go](go/troubleshooting.md), [Node.js](node/troubleshooting.md)).

## Where an error comes from

Every error comes from one of two places, and every message starts by
saying which:

- **The server**: it answered in KMIP, and its answer is not a success.
  The message starts with `KMIP server: `, names the operation and the
  *Result Reason*, and quotes the server's own words:
  `KMIP server: Get refused (Item Not Found): "no object with id 42"`.
  Three kinds: `Server`, `Pending` and `NotPerformed`.
- **The library**: there is no KMIP answer to act on. The message starts
  with `KMIPKit: `. Every other kind: a setting, the network, TLS, a
  timeout, an answer that is not valid KMIP, the pool, the library's own
  refusal of a request; and, across C, a mistake of the program and a
  defect of the library. A timeout is still a `Timeout`: the kind says
  what failed, the origin only where.

| Language | Asking it | Telling them apart |
|---|---|---|
| Rust | `error.origin()`, `error.is_server()`, `error.is_library()` | `match error.origin() { Origin::Server => ..., _ => ... }` |
| C | `kmip_error_origin(error)`, `kmip_status_origin(status)` | `KMIP_ORIGIN_SERVER`, `KMIP_ORIGIN_LIBRARY` |
| Java | `e.origin()` | `catch (KmipServerException e)` and `catch (KmipLibraryException e)`, both `KmipException` |
| C# | `e.Origin` | `catch (KmipServerException e)` and `catch (KmipLibraryException e)`, both `KmipException` |
| C++ | `e.origin()` | `if (e.origin() == ErrorOrigin::Server)`, on a `kmipkit::Error` |
| Python | `error.origin` | `except KmipServerError` and `except KmipLibraryError`, both `KmipError` |
| Go | `e.Origin()` | `errors.Is(err, kmipkit.ErrServer)`, `errors.Is(err, kmipkit.ErrLibrary)` |
| Node.js | `error.origin` | `error instanceof KmipServerError` and `error instanceof KmipLibraryError`, both `KmipError` |

Which kind has which origin is part of the interface, as the numbers are
([decision 0032](decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md),
which says why each borderline kind is where it is).

### The message and the detail

The message is for a person: what failed, in words that need no source
code. The technical part, what OpenSSL or the operating system or a
parser said, is apart, in the error's **detail** (Rust `detail()`, C
`kmip_error_detail`, Java `detail()`, C# `Detail`, C++ `detail()`, Python `detail`, Go `Detail()`, Node.js `detail`):

```text
message: KMIPKit: could not connect to kms.example.com:5696 (connection refused)
detail:  kms.example.com:5696: Connection refused (os error 111)
```

Neither carries a secret. The words of both can change from one version
to the next; the kind, the origin and the server's *Result Reason* are
what a program decides by, and the two prefixes are kept.

The library's own words are ASCII, in a message, a hint, a detail, a trace
and a line of its logs, so that any console shows them; `cargo xtask check`
holds it. What the server, the system or the program said is there in
UTF-8, and cannot pass for the library's: a control character in it (a line
feed above all) and U+2028 and U+2029 are written as an escape (`\n`,
`\u{1b}`), so a message, a hint, a detail and a line of the logs are one
line each, whatever the server sends. Only the field that holds the server's
*Result Message* alone (`result_message`) gives it untouched.

## Error kinds

Every error says which of sixteen kinds it is (in Rust `Error::kind()`;
each language's errors page names its own): what a program decides by
before, or instead of, looking inside the error.

| Number | Kind | What happened | Was anything sent? | What to do |
|---|---|---|---|---|
| 1 | `Configuration` | A setting cannot be used: an unreadable certificate, a refused cipher list. | No. | Fix the setting; trying again changes nothing. |
| 2 | `Connection` | The connection could not be opened, or was lost; or it is one a listener accepted and this program closed it from another thread. | Perhaps. | The server or the network may be down: try later. If the request changes something, find out whether it was done before sending it again. |
| 3 | `Timeout` | The server did not answer in the time allowed. For a listener: no server connected within the accept timeout (5 minutes by default). For a connection it accepted: a message did not pass whole in the message timeout (120 seconds by default, or its timeout if that is longer), or the other end was silent past the timeout. | Perhaps; for a listener, no. | As for `Connection`. If it is the first request ever, check the port and the transport. A listener accepts again: its timeout is not a failure. |
| 4 | `Tls` | The TLS handshake failed. | No. | Check the certificates and the name of the server. |
| 5 | `InvalidRequest` | The request is not one KMIP allows in the connection's version, is too large, cannot be written in the connection's XML (a control character in a text), or uses what the declared product lacks. | No. | Change the request: it is a mistake of the program, or a server older than it was written for. |
| 6 | `InvalidResponse` | What the server answered is not a valid KMIP response: not TTLV, JSON or XML that arrived whole but is not KMIP, attributes not as KMIP defines them, a response about another object than the request named. | Yes: the server may have done it. | Not TTLV: check that the port is the server's KMIP port and the encoding is the one it speaks; a trace cannot show bytes that are not a message. Not KMIP: look at the message with a trace. A server that is not strict may need one of [these settings](configuration.md#server-compatibility) or its [profile](profiles.md); a raw send shows the payload as it arrived ([below](#the-raw-message)). |
| 7 | `Server` | The server refused or failed: the error has its *Result Reason* and message. | Yes. | Read the reason: it says whether the request, the object's state or the user's rights are at fault. If the message says a version (`refused (Invalid Message) in KMIP 1.4`, from 1.6.1 on), the server refused in one that this library does not speak: it has not the version of the request, or could not read it. |
| 8 | `Pending` | The server is doing it asynchronously: ask later (*Poll*). | Yes. | Not a failure. Keep the value in the error and poll. |
| 9 | `NotPerformed` | A request of a batch the server skipped because an earlier one failed. | Yes, and not done. | Deal with the request that failed; this one can be sent again. |
| 10 | `PoolTimeout` | Every connection of the pool was in use for too long. | No. | A larger pool, a longer wait, or clients given back sooner. |
| 11 | `NoCommonVersion` | The server speaks none of the client's KMIP versions. | Only *Discover Versions*. | The server is KMIP 1.x, or the client was limited to versions it lacks. From 1.6.1 on it is this error too when such a server refuses the question itself, with *Invalid Message* or *Unsupported Protocol Version* in its own version, which is then the one offered; before, it was `InvalidResponse`. |
| 12 | `Http` | The HTTPS request was not answered with a KMIP message: a status other than 200. | Perhaps. | Check the path and the port; a proxy or a gateway may have answered instead of the server. |
| 13 | `ListenerClosed` | A listener (a program that receives what a server sends) was closed, perhaps from another thread while `accept` waited. | No. | Stop accepting; bind a new listener to accept again. |
| 14 | `Refused` | The program's [request hook](request-hook.md) refused the request before it was sent, or gave back one that changes what the program wrote. | No. | Read the hook's reason in the message: it is the program's own rule (a policy of `kmipkit-agility`, for one) that says no. |
| 15 | `Integrity` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, or it is not sealed data. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing. | Open it with the context it was sealed with and an envelope that accepts its key; if both are right, the data was changed: do not use it. |
| 16 | `PlanChanged` | What a plan says is not so any more: the object of a [purge](shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. | Only requests that read. | Look at what is different, and make another plan. |

"Perhaps" is the case that needs care: the request may have reached the
server and been performed. The library never sends such a request again by
itself unless it only reads
([what is sent again](connections.md#what-is-sent-again-and-what-is-not)).
Every language asks it of an error in one call (in Rust
`error.nothing_was_sent()`, which also knows a connection that never opened).

**The numbers are part of the interface.** A kind keeps its number in every
version of the library and in every language that uses it through C; a new
kind gets the next number; zero is never an error
([decision 0018](decisions/0018-errors-have-a-kind-with-a-number.md)).
A test in `client/kind.rs` is the list that must not change.

## Hints

An error says what happened. Its hint says, when the library can tell,
what may fix it: a setting to check, an option to turn on, a question to ask
the server. The hint names settings and methods as the program's language
spells them; each language's diagnostics page shows one. A server whose
certificate is not trusted gives this message, in every language:

```text
KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
```

What is in parentheses is why, in OpenSSL's words. The error's
[detail](#the-message-and-the-detail) has the whole of what OpenSSL said,
each of its errors as its own `ERR_error_string` writes it (its code, its part, its
function, its reason), followed by what the error carries besides (`:SSL
alert number 116`) and, after a handshake, why the other end's certificate
was not accepted (`: self-signed certificate in certificate chain`). The
file and line of OpenSSL's source each error was raised at are left out:
they say nothing to whoever reads the error. The library writes both
texts once, for every language.

A hint is advice for the person who writes or runs the program: it is
not part of the error's message, and there is none when the error says
all there is to say. Hints
exist for connection and TLS failures, HTTP and encoding failures, a JSON
or XML answer that cannot be read and TTLV that is not valid (what may
cause it, the profile of a server that writes names of its own, the
setting that keeps the answer in the error, and the raw send over TTLV to
see what the server answered: [below](#an-answer-that-cannot-be-read)), the server's
refusals whose *Result
Reason* suggests something, a refusal that sounds like a server that does
not read masks or enumeration values by name (`MaskNames::Number`,
`EnumerationNames::Hexadecimal`, and the profiles that set them), a
response with attributes that are not as KMIP defines them
(`Error::UnreadableAttributes`, which names them, and
`UnreadableAttributes::Keep`), a request in JSON or XML refused as
malformed on a connection without a profile (servers differ in the forms
they read), and a listener's accept timeout ("accept again") or closing
("stop accepting"). Every hint that names the profiles also says how to
ask the server which one it needs, `client.detect_profile()`
([profiles](profiles.md#detecting-the-profile-of-a-server)).

## Checking and previewing a request

Validating a request makes, without sending anything, every check that needs no
server: the request can be written in the KMIP version of the connection
(each field, attribute and enumeration value exists in it), it uses nothing
of a vendor that the declared product does not have, and it fits in a
message. Sending makes the same checks, so validating is never required:
it is for tests, and for knowing before the server that matters is at hand.

It does **not** know what a particular server supports or requires, and it
does not check the rules of each operation that the specification states in
prose (which fields go together). Those are the server's to enforce.

Previewing a request returns the whole message as text, credentials
included, without its secrets, written in the forms the call's settings
say ([profiles.md](profiles.md)).

Every language has both, for a request built by hand as well as for a
shortcut (in C, `kmip_request_validate` and `kmip_request_preview`). An
asynchronous pool has them too, in every language, in the version the pool
speaks: they need no connection, and neither open one nor wait for one. The
pool for threads has them in the same way (in C
`kmip_pool_request_validate` and `kmip_pool_request_preview`; from 1.4.0 on
outside Rust), in the version its first connection agreed on; before there is
one, in the newest it may ask for. That of Go takes one of its connections for
the check and sends nothing on it.

## Tracing every exchange

A trace is a function of the program, given to the client, that is told
each thing as it happens: a request, a response (with the time it took), a
reconnection, a retry, and a failure (with the error and its hint). Each
event has a text form, below. The function decides where the events go.
A trace is the program's, for one client; the library's own lines, for
all of it, are [its logs](#the-librarys-logs).

```text
kmip: request
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Get
    RequestPayload
      UniqueIdentifier: b30eb4ba-be84-41fd-8005-151e6b9d34e2

kmip: response after 1.016643ms
ResponseMessage
  ...
          KeyValue
            KeyMaterial: (32 bytes, hidden)
```

### What a trace never shows

The text is made by `codec::describe`, which **hides every Byte String and
Big Integer** (it shows their size), everything a *Credential Value* holds
but who it is for (the *Username* and the identifiers of a device), and a
text or a number that stands where a secret goes (*Password*, *Ticket Value*,
*OTP Seed*, *Key Material*, *Data*...). A tree cannot tell a key from a certificate, so it hides them all: keys,
plaintext, ciphertext, IVs, signatures, digests. It hides too, from 1.6.0 on,
every text and number that KMIP does not say what it is: the value of a vendor's
attribute (its name is shown), and what is under a tag that is not KMIP's. Tags,
enumeration values, numbers, dates, names and identifiers are shown.

Declaring the product of a [vendor](vendors.md), one of the library or one that a program
loads from [its file](../vendors/README.md), gives names and shows nothing more: its tags and
the values of its enumerations are written by name, and a text or a number under one of its
tags is still `(hidden)`, since its file does not say whether it is a secret.

Each item is on a line of its own: a line break, a tab or another control
character in a text is written escaped (`\n`, `\t`, `\u{1b}`), and so a
backslash is `\\`, so that a value the server sent cannot start a line
that looks like another item in a log.

The text is cut at 1 MiB, from 1.6.0 on: its last line is then `... (cut at 1 MiB,
1234 items not shown whole)`. A message of a few megabytes can be a hundred of
text. The whole message is in [the raw one](#the-raw-message).

So a trace is safe to write to a log as far as key material goes. Names and
identifiers are in it; if those are sensitive for you, filter the events.

## The raw message

Every response keeps the message it was read from, byte for byte (in Rust
`raw_ttlv`, `raw_json` or `raw_xml`, whichever the connection uses). This
one does have the secrets, and is erased from memory when the response is
dropped ([secrets.md](secrets.md)).

For a response the library refuses to read once it has its tree (a field
KMIP does not define there, an attribute not as KMIP defines it), the trace
shows it (it is traced before it is interpreted), and a tree can be
written in the standard XML form with everything in it (in Rust
`kmipkit::codec::xml::encode`). A message that does not even give a tree, TTLV that is
not valid (`Error::Decode`) or JSON or XML that is not KMIP in that encoding
(`Error::DecodeText`: a name KMIP does not define, an answer in another KMIP
version), has no `Response` event: the trace has only the `Failed` one, and
the error says where in the message and what was found. A raw send in the
same encoding fails the same way. To see such an answer, keep it in the
error ([below](#an-answer-that-cannot-be-read)); over TTLV, which has no
names, the same request may also be read, and a raw send shows what the
server answered. A raw send (in Rust `Client::send_raw`, and
`aio::Client::send_raw` without blocking) sends a request and gives the
payload of its response as a tree, unread, with every attribute where the
server put it ([profiles](profiles.md#what-a-raw-send-gives), which names
it in every language; the asynchronous pools have it as well).

## An answer that cannot be read

An answer that arrived whole and cannot be read (TTLV that is not valid,
`Error::Decode`; JSON or XML that is not KMIP, `Error::DecodeText`) is
shown by none of the tools above. The setting `keep_unread_answer` keeps
its start in the error, which gives it to the program that asks (in Rust
`Error::unread_answer`). A program that prints the error and then that
answer, against a server that answers with a tag KMIP does not have
(`kmipkit-test-server --unreadable`, [testing.md](testing.md#the-fake-server)),
prints:

```text
error: KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
the server answered:
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}
```

- **Off by default, in every language**, and no profile turns it on. One
  call can ask for it alone, a batch too, and a call can turn it off over
  the connection: with 0, and in C and Go with a negative number, as 0 there
  leaves it as the connection says
  ([configuration.md](configuration.md#tracing-and-diagnostics)).
- **Capped**: at most the limit given, and never more than 1 MiB. A longer
  answer is kept truncated, says so, and gives the whole answer's length;
  its text ends with `[truncated: 4096 of 10000 bytes kept]`.
- **Exact**: its bytes are what arrived; its text is them for a person,
  TTLV in hexadecimal.
- **Secret**: the answer is the server's message with every key, password
  and plaintext in it. It is never in the error's message or debug form
  (which give its sizes only), its hint, or the trace: only the accessor
  gives it, and the library's copy is erased from memory with the error
  ([secrets.md](secrets.md)). Do not write it to a log that others read.
- It covers what arrived and could not be decoded. An answer that gives a
  tree but is not a valid response (`Error::InvalidResponse`) is in the
  trace and in a raw send already; what a transport refuses before the
  answer is whole (`transport::Error::Framing`, an HTTP status other than
  200) is not kept.

In Rust it is the setting `keep_unread_answer` and `Error::unread_answer`
([Rust diagnostics](rust/diagnostics.md#an-answer-that-cannot-be-read)); in
C, `keep_unread_answer` of `kmip_options` and `kmip_call`, and
`kmip_error_unread_answer` and its like
([C errors](c/errors.md#an-answer-that-cannot-be-read)); each binding has
it on its exception or error (its errors page).

## The library's logs

The library can say what it does, as lines for a person. They are **off
by default**, and cost nothing then: a line that is off is never
formatted.

| Level | What it adds |
|---|---|
| `error` | Each call that failed: where it comes from, its kind, its message and its hint. |
| `warn` | What the library tolerated or adjusted: a request sent again, a connection opened again, an answer it read past what KMIP defines (`UnreadableAttributes::Keep`, an unreadable answer to *Discover Versions* taken as a refusal), an answer in another KMIP version. |
| `info` | Connections opened and closed (to where, over what, in which KMIP version, with which profile), pools made and closed, profiles loaded and detected, listeners started and stopped, and the key of a [blind index](blind-index.md#of-one-column-or-of-any) that is of no column. |
| `debug` | Each request and response in short (the operations, the size, how long the server took), the settings in force, the technical detail of each failure, a connection lent by a pool. |
| `trace` | Each message as text, as a trace shows it, without its secrets; the steps of TLS (the handshake, its version and cipher), of HTTPS and of the encodings. |

Every line has a **target**, the part of the library that wrote it:
`kmipkit::client`, `kmipkit::transport`, `kmipkit::pool`,
`kmipkit::profiles`, `kmipkit::listener` and `kmipkit::ffi` (the C
library itself). Every line starts with **`conn=N call=M`**, the
connection and the call it is about (`-` where there is none), so that
the lines of one request can be told from the others on a pool:

```text
INFO  kmipkit::client: conn=1 call=- connected to kms.example.com:5696 over TLS in TTLV, KMIP 2.1
DEBUG kmipkit::client: conn=1 call=3 request: Get in KMIP 2.1 (224 bytes of TTLV)
DEBUG kmipkit::client: conn=1 call=3 response after 226.454us: Get: Operation Failed (Item Not Found) (176 bytes of TTLV)
ERROR kmipkit::client: conn=1 call=3 call failed (server error, SERVER): KMIP server: Get refused (Item Not Found): "no object with id 42"; hint: no object has that identifier for this client: ...
```

(The C library, every language through it, and the programs below write a
time in UTC before each line that goes to the standard error or a file:
`2026-12-10T21:21:54.361Z ERROR kmipkit::client: conn=1 call=3 ...`.)

**One line is one line**, but for the messages at `trace`, which are written
as a trace writes them. In an `error` line, what follows the first
`; hint: ` is the library's hint: those characters in the server's words are
escaped (`; hint\u{3a} `). Each language writes the hint with its own names,
and nothing else of the line. From 1.6.0 on a line has 8,192 characters of the
message of an error at most, and says how many there are: the error has it whole.

**Turning them on.** From the program, or without touching it:

| Language | From the program | Without changing it |
|---|---|---|
| Rust | Any logger of the `log` facade: `env_logger`, `tracing` with `tracing-log`... (`RUST_LOG=kmipkit=debug` with `env_logger`). The crate never installs one. | Its logger's own (`RUST_LOG`). `kmipkit::logging::env_level()` reads `KMIPKIT_LOG` for a program that wants to honour it too. |
| C | `kmip_log_set(KMIP_LOG_DEBUG, function, context)`; a null function writes to the standard error. | `KMIPKIT_LOG=debug`, and `KMIPKIT_LOG_FILE=<path>` for a file. |
| Java | `Kmip.enableLogging(System.Logger.Level.DEBUG)`: to the `System.Logger` named `io.github.kmipkit`. | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. Or `-Dkmipkit.log=debug`, for one JVM: it wins over both variables and always writes to the standard error. |
| C# | `Kmip.EnableLogging(LogLevel.Debug, (level, target, message) => ...)`; without a function, to `System.Diagnostics.Trace`. | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| C++ | `kmipkit::set_logger(LogLevel::Debug, function)`, or a `ScopedLogger`, which turns them off when it ends; without a function, to the standard error. | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| Python | `kmipkit.enable_logging(logging.DEBUG)`: to the logger `kmipkit` and its children (`kmipkit.client`...). | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| Go | `kmipkit.EnableLogging(slog.LevelDebug, logger)`: to a `*slog.Logger`. | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| Node.js | `enableLogging('debug', ({ level, target, text }) => ...)`; without a function, to the standard error. | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| The programs [`kmipkit-probe`](probe.md) and [`kmipkit-verify`](../verifications/runners/rust/README.md) | | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`. |
| [Crypto-agility](agility.md) (from 1.6.0 on) | Rust: the same logger. C: `kmip_agility_log_set`, as `kmip_log_set`, which does not reach it: a program calls both. The other languages: the call above, whose lines are then those of both. The target is `kmipkit::agility` (in Java `io.github.kmipkit.agility`, in C# `KmipKit.agility`, in Python `kmipkit.agility`). | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`, read when its library is first used. |
| The [PKCS#11 module](pkcs11.md) | | `KMIPKIT_LOG=debug`; `KMIPKIT_LOG_FILE`, read when a program first calls it. |

`KMIPKIT_LOG` takes `off`, `error`, `warn`, `info`, `debug` or `trace`,
in any case. The native library reads it, and `KMIPKIT_LOG_FILE`, once,
when it is first used (asking its version does not count; the two programs,
when they start), and writes to the standard error or appends to the file,
which it creates readable by its owner only. A value that is not a level
leaves the logs off and says so in one line on the standard error (in
Java's property, it leaves them as the variable says).
**A program with more rights than who started it reads neither variable**, from 1.6.0 on:
one that is setuid or setgid or whose file has capabilities. That person wrote its
environment, and would choose a file that it writes. Such a program turns its logs on by itself.
**What the program sets wins** over the environment, and if it is the first
thing the program does, the environment is not read at all: its file is not
opened, and no line is written but where the program said.

**Turning them off or changing them.** When the call returns, no line is
being written any more for what was set before: a line in flight goes to the
logger it was for, and its call is waited for. So the call is not made
holding a lock the logger needs. A logger may itself turn the logs off or
change them while it is given a line, also when several threads do it at
once: the change is made, and the lines other threads are writing are not
waited for. The library holds no lock of its own while it calls a function
of the program: a logger, a trace, a transport, a handler, the progress of
a probe. At the end of the process the logs of Java, C# and Python end before
the language does, and cannot be turned on again; C and Go need nothing. In
Node.js, once the thread that turned them on ends (the program's, or a
worker's), their lines go nowhere. A
C++ program turns its logger off (or lets its `ScopedLogger` end) before what
its function uses is destroyed.

**What a line never carries**: keys, passwords, plaintext, ciphertext, or
any other Byte String or Big Integer; the messages are written as a trace
writes them ([above](#what-a-trace-never-shows)). A test in each language
runs a key's whole life at `trace` and looks for each secret, as text,
hexadecimal and base64. A line does carry host names, ports, the
identifiers and names of objects and the server's messages: the logs are
for developing and diagnosing. A program in production leaves them off,
or at `error`.

**Logs and a trace.** A trace is set by the program on one client and is
told each exchange as an event it can read field by field; it is how a
program measures or records what it does. The logs are the library's, for
every client and pool at once, as lines for a person, and can be turned
on by whoever runs the program. They do not replace each other.

## For contributors

When you add an error or meet a failure whose cause took time to find, add
its hint in `Error::hint` (`client/mod.rs`) and a line to
`errors_say_what_may_fix_them` (`tests/client_calls.rs`).

The numbers of the kinds are held by a test in `client/kind.rs`; a new kind
is added at the end, there and in the table above.
