# Errors in Rust

Part of the [Rust guide](../rust.md). Every call returns
`Result<_, kmipkit::Error>`. This page is how a Rust program reads that
error. The sixteen kinds, what causes each and what to do about it are the
same in every language and live in
[diagnostics.md](../diagnostics.md#error-kinds); hints, previews
and traces in Rust are in [diagnostics](diagnostics.md).

## The server's or the library's

An error comes from one of two places, and the first question is which:

```rust
use kmipkit::Origin;

match client.get(&id).send() {
    Ok(got) => println!("{:?}", got.object_type),
    Err(error) => match error.origin() {
        // The server answered, and refused: its Result Reason says why.
        Origin::Server => eprintln!("{error}"),
        // No KMIP answer to act on: the kind says what failed.
        _ => eprintln!("{error} ({:?})", error.kind()),
    },
}
```

- **`Origin::Server`**: the server answered in KMIP, and its answer is not
  a success. It refused or failed (`ErrorKind::Server`), it is doing it
  later (`Pending`), or it skipped it in a batch (`NotPerformed`). The
  message starts with `KMIP server: ` and names the operation, the reason
  and the server's own words.
- **`Origin::Library`**: there is no KMIP answer to act on. Every other
  kind: a setting, the network, TLS, a timeout, an answer that is not valid
  KMIP, the pool, the library's own refusal of a request. The message
  starts with `KMIPKit: `.

`error.is_server()` and `error.is_library()` ask one of the two, and
`ErrorKind::origin()` says it of a kind. `Origin` is `#[non_exhaustive]`,
so a `match` needs a `_` arm. Which kind comes from where is the same in
every language
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).

`error.detail()` has what is technical, apart from the message: what
OpenSSL or the operating system said, where in the server's answer the
problem is. It is `None` when there is nothing to add, and never has a
secret. `{:?}` of the error is for the programmer of the library; a log
for whoever diagnoses has the message, the hint and the detail.

## Three questions, three methods

```rust
use kmipkit::ErrorKind;

if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");               // what happened (Display)
    if let Some(hint) = error.hint() {         // what may fix it, when the library can tell
        eprintln!("hint: {hint}");
    }
    match error.kind() {                       // what to do about it
        ErrorKind::Connection | ErrorKind::Timeout => { /* the server may be down: try later */ }
        ErrorKind::Server => { /* the server said no: read why */ }
        _ => {}
    }
}
```

`ErrorKind` is the stable part: sixteen kinds, each with a number that never
changes (`kind.code()`), the same in every language. Decide by the kind
first; look inside the error only for what the kind does not say.

## Was anything sent?

The question that matters after a failed *Create* or *Destroy* is whether
the server may have done it:

```rust
match client.create_aes_key(256).name("backups").send() {
    Ok(created) => println!("{}", created.unique_identifier),
    // The request never left: asking again cannot make a second key.
    Err(error) if error.nothing_was_sent() => return Err(error.into()),
    // The connection failed or timed out half way. Was it made? The name tells.
    Err(error) if error.is_connection_failure() => {
        let found = client.locate().name("backups").send()?;
        println!("{} keys have that name", found.unique_identifiers.len());
    }
    Err(error) => return Err(error.into()),
}
```

`error.nothing_was_sent()` is what the kind says
(`error.kind().nothing_was_sent()`: `Configuration`, `Tls`,
`InvalidRequest`, `PoolTimeout`, `ListenerClosed`, `Refused`), and also true of a
connection that never opened: nothing listened at the address, the host name
has no address, or connecting or the TLS handshake took too long. Those are of
the kind `Connection` or `Timeout`, like a connection lost half way, which may
have carried the request. It is true too of every call of a client made with
`Client::over` after an earlier failure closed its connection. It is never true
of `Error::Interrupted`, whatever its kind: the requests before the one that failed
may have been sent. Nor of an error of input and output of a transport of the program: its
`io::ErrorKind` does not say when it came (from 1.6.0 on; before, it was true of a
connection refused and of what is not found).

Of a call that sends several requests the kind does not say it, and the error does, from
1.6.0 on. The library counts the requests that may have left, and

- a request that never left, of a call that had sent others before it (`retire`, `rewrap`,
  `transfer`), is an `Error::LaterRequest`, and it is false;
- an `Error::Key`, an `Error::Envelope` or an `Error::Transfer` may have come after a request, as for a
  signature that cannot be checked here, and does not say when it came: it is false, also when the
  call ended before it sent anything, as for a hash that the key does not take.

The `kind()` of an `Error::LaterRequest` is that of the error inside, which `cause()` gives: a `match` on the
variant looks at `error.cause()`.

The library already repeats what is safe to repeat
([connections.md](../connections.md#what-is-sent-again-and-what-is-not)):
an error that reaches the program is one it did not, or could not, retry.

## What the server said

When the server understood the request and refused it, the error is
`Error::Server` with the three things KMIP returns, and a fourth of the
library's: `sent`, how the request was written (the encoding, the settings
of the call and the connection, the server's profile), which `error.hint()`
reads to say whether a setting of JSON and XML or the profile may be what
is missing ([hints](#hints)):

```rust
use kmipkit::Error;
use kmipkit::protocol::Enumerated;
use kmipkit::spec::ResultReason;

match client.get(&id).send() {
    Err(Error::Server { reason: Some(Enumerated::Known(ResultReason::ItemNotFound)), .. }) => {
        println!("no such object");
    }
    Err(Error::Server { status, reason, message, .. }) => {
        // status: the Result Status (Operation Failed, Operation Undone).
        // reason: the Result Reason, if the server gave one.
        // message: the server's own words, for people.
        println!("{status}: {reason:?}: {message:?}");
    }
    other => { other?; }
}
```

A *Result Reason* is `Enumerated<ResultReason>`: `Known(..)` for the ones
KMIP defines, `Unknown(number)` for a vendor's. KMIP has more than one
reason for some failures (an object that is not there can be *Item Not
Found* or *Object Not Found*), so match the reasons the server you use
really sends; a [trace](diagnostics.md#tracing-every-exchange)
shows them.

## Error variants

`Error` is `#[non_exhaustive]`: a `match` needs a `_` arm, and a variant
can be added without breaking programs.

| `Error::` | Kind | It means |
|---|---|---|
| `Transport(transport::Error::Setting { setting, reason })` | `Configuration` | A setting of TLS cannot be used: a file that cannot be read, a certificate or key that is not PEM, a cipher list OpenSSL refuses. `setting` says which, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong). From 1.5.0 on. |
| `Transport(transport::Error::Configuration(_))` | `Configuration` | Another setting cannot be used: a host that is not a name or an address alone (`kms.example.com:5696`). |
| `Transport(transport::Error::Io(_))` | `Connection`, or `Timeout` when the `io::Error` is `TimedOut` or `WouldBlock` | The connection could not be opened, was lost, or the server did not answer in time. `is_connection_failure()` is true for these, also inside `Byok`, and for no other. |
| `Transport(transport::Error::Handshake(_))` | `Tls` | The TLS handshake failed: a certificate one end did not accept, or no shared version or cipher suite. From `Listener::accept`: of one server that connected; the listener is still usable, accept again. |
| `Transport(transport::Error::Framing(_))` | `InvalidResponse` | What arrived does not start like a KMIP message on this port (TTLV spoken to an HTTPS port), or is larger than the limit. |
| `Transport(transport::Error::Encoding(_))` | `InvalidRequest` | The request cannot be written in the connection's JSON or XML: XML cannot hold control characters but tab, line feed and carriage return. Nothing was sent; TTLV holds every request. |
| `Transport(transport::Error::Http(_))` | `Http` | The HTTPS request was answered with a status other than 200, or with something that is not HTTP. |
| `Transport(transport::Error::ListenerClosed)` | `ListenerClosed` | A listener was closed (`Listener::close`), perhaps while `accept` waited in another thread. Nothing was sent: stop accepting ([answering the server](server-requests.md#stopping)). |
| `Refused(String)` | `Refused` | The request hook ([`ClientBuilder::request_hook`](request-hook.md)) refused the request, with this reason, or gave back one that changes what the program wrote. Nothing was sent. |
| `Integrity(String)` | `Integrity` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is another, or it is not sealed data. From 1.1.0 on. |
| `PlanChanged(String)` | `PlanChanged` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Nothing was touched: make another plan. |
| `Envelope(String)` | `Configuration` | An envelope cannot do what was asked: a setting out of its bounds, a KMS key it does not accept, a file or a stream it cannot read or write. From 1.1.0 on. |
| `Key(String)` | `Configuration` | The key read to [sign tokens](jwt.md) cannot do it: it is not a public key, JOSE has no algorithm for it, or it is too short. Also of a [`SigningKey`](platform-keys.md), and when it is asked for a hash or a padding it does not have; and of a key that [a cloud](byok.md) does not import. `nothing_was_sent()` is false of it, whether the KMS was asked or not (from 1.6.0 on). From 1.3.0 on. |
| `Interrupted(of)` | That of `of.error` | A call of several requests stopped after one of them did something, or may have: wrapping a key [for a cloud](byok.md), [waiting](batches.md#asynchronous-operations) for a deferred answer, a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), or `key_or_create` of [crypto-agility](agility.md#keys-by-name-rotation-and-the-inventory). `of.during` is the request that failed, `of.done` what was done to your objects and `of.left` what the call made and is in the server, each with whether it is sure; `of.may_repeat`, whether to make the call again does nothing twice; `of.correlation_value`, what to wait for again. `cause()` gives `of.error`. From 2.0.0 on; before, `Byok`. |
| `Transfer(String)` | `Configuration` | [Moving the objects of a server to another](transfer.md) cannot begin: the name of the source, the journal or the wrapping key cannot be used, or the target makes no objects. From 1.3.0 on. |
| `LaterRequest(error)` | That of `error` | A request that was refused before it was sent, of a call that had sent others: `retire`, `rewrap`, `transfer`, and those of [crypto-agility](agility.md) on keys and certificates. `error` is what an only request would give, and `cause()` gives it. From 1.6.0 on. |
| `InvalidRequest(protocol::Error)` | `InvalidRequest` | The request cannot be written in the connection's KMIP version. `protocol::Error::NotInVersion` says what the version lacks. |
| `Encode(_)` | `InvalidRequest` | The request is too large or too deeply nested to encode. |
| `NotInProduct { what, product, version }` | `InvalidRequest` | The request uses something of a vendor that the declared version of its product does not have ([vendors.md](../vendors.md#the-version-of-the-product)). |
| `InvalidResponse(protocol::Error)` | `InvalidResponse` | The response is not valid KMIP in the connection's version. |
| `UnreadableAttributes { attributes, error }` | `InvalidResponse` | The response would be valid without these attributes, which are not as KMIP defines them. `UnreadableAttributes::Keep` reads it without them. |
| `Decode { error, answer }` | `InvalidResponse` | The response is not valid TTLV. `answer` is its start as it arrived, if the call was told to keep it ([below](#an-answer-that-cannot-be-read)). |
| `DecodeText { encoding, error, answer }` | `InvalidResponse` | The response arrived whole, in JSON or XML, and is not KMIP in that encoding: a value by a name KMIP does not define, a document that is not JSON or XML. `error.path` says where (`ResponseMessage/BatchItem/...`); `answer` as for `Decode`. |
| `UnexpectedResponse(_)` | `InvalidResponse` | Valid KMIP, but not an answer to the request. |
| `IdentifierMismatch { requested, answered }` | `InvalidResponse` | The response is about another object than the one the request named: KMIP says it names the request's. The server may have done the request to either; check that object. The message has the first 128 characters of each identifier; the fields have them whole. `.identifier_check(IdentifierCheck::Off)` stops the comparison ([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). |
| `Server { status, reason, message, sent }` | `Server` | The server refused or failed. `sent` (`Option<Box<client::Sent>>`) is how a client of this library wrote the request: `None` for an error made otherwise. |
| `Pending(correlation_value)` | `Pending` | The server will perform the request later: not a failure ([batches](batches.md#asynchronous-operations)). |
| `NotPerformed` | `NotPerformed` | A request of a batch the server skipped after an earlier one failed. |
| `PoolTimeout { waited }` | `PoolTimeout` | Every connection of the pool was in use for as long as `pool_wait` allows. |
| `PoolClosed` | `Configuration` | The pool, or the one that lent the client, was closed with `Pool::close`. From 1.5.0 on. |
| `NoCommonVersion { server }` | `NoCommonVersion` | The server offers none of the KMIP versions the client may speak. `server` is what it offers. |

The text in `Configuration`, `Setting`, `Handshake` and `Encoding` is one line with
everything there is to say: what failed and, after `: error:`, its technical
detail, which for a handshake is what OpenSSL said
(`...: error:0A000086:SSL routines:...`). A client's error gives the two
apart, the first in its message and the second in `detail()`. The words are
for a person and can change.

`transport::Error` is `#[non_exhaustive]` too: a `match` on it needs a `_`
arm. A listener's accept timeout is `transport::Error::Io` (kind `Timeout`),
told apart from a read that timed out by `listener::is_accept_timeout`: it
is not a failure, and a loop that serves accepts again.

A transport used on its own (`Transport::exchange`) reports a JSON or XML message it cannot read as
`transport::Error::DecodeText` (with the start of the answer, up to
`UnreadAnswer::MAX`, in its `answer`); a client turns that into
`Error::DecodeText`, keeping of the answer only what its setting says, so a response that cannot be read is never a
`Transport` error. A request the server sends to `Client::serve` that cannot
be read keeps the transport's error, `Transport(transport::Error::DecodeText
{ .. })`, of kind `InvalidResponse`.

Finding or loading a profile has an error of its own, `profiles::Error`
(`#[non_exhaustive]`), not a `client::Error`: nothing is sent.

| `profiles::Error::` | It means |
|---|---|
| `UnknownProduct { product }` | `profiles::find` knows no profile of that product, built in or loaded. |
| `InvalidVersion { product, version }` | The version is not `major.minor.patch`. |
| `UnknownVersion { product, version, known }` | The profile was not prepared for that version; `known` are the versions it was. A newer server may have fixed what the profile works around, or broken something else: the message suggests the nearest older version, to ask for explicitly. |
| `Load(LoadError)` | A profile file or text was refused, or could not be read (`load_file`, `load_str`, `Profile::from_file`; feature `profile-files`). `LoadError` has the file, and, for what is wrong in its text, the line, the column and the key ([loading a profile](../profiles.md#loading-a-profile-at-run-time)). |

### An answer that cannot be read

`Decode` and `DecodeText` say what is wrong and where, and nothing else
shows the answer: a trace is made of messages that were read, and a raw
send fails the same way in the same encoding. A connection or a call told
to keep it (`keep_unread_answer(bytes)`, off by default,
[configuration](../configuration.md#tracing-and-diagnostics)) puts its start in the
error, and `error.unread_answer()` gives it (what is kept and why it is
off by default: [diagnostics](diagnostics.md#an-answer-that-cannot-be-read)).
`error.unread_encoding()` says the encoding it arrived in, kept or not (from 1.6.0 on):

```rust
match client.get(&id).keep_unread_answer(4096).send() {
    Ok(got) => println!("{:?}", got.object_type),
    Err(error) => {
        eprintln!("{error}");
        if let Some(answer) = error.unread_answer() {
            // For the person diagnosing: it can hold keys and passwords.
            eprintln!("{} of {} bytes:\n{}", answer.bytes().len(), answer.length(), answer.text().as_str());
        }
    }
}
```

| `UnreadAnswer` | Gives |
|---|---|
| `bytes()` | The start of the answer, exactly as it arrived. |
| `length()` | The length of the whole answer. |
| `is_truncated()` | Whether only its start was kept (the answer was longer than the limit). |
| `encoding()` | The encoding it arrived in. |
| `text()` | A `Secret<String>` for a person: JSON and XML as they are, TTLV in hexadecimal, and a last line `[truncated: 12 of 93 bytes kept]` if only the start was kept. |

**It can hold secrets** (keys, passwords, plaintext), as the server sent
them: neither `{}` nor `{:?}` of the error shows it (`{:?}` gives its
sizes and `bytes: <redacted>`), nor the hint or the trace. It is erased
from memory when the error is dropped ([secrets](../secrets.md)).
`UnreadAnswer::MAX`, 1 MiB, is the most kept whatever the limit.
`tests/https.rs` and `tests/client.rs` check it, for JSON, XML and TTLV.

`Error` implements `std::error::Error`; `source()` is the error below it
(the `transport::Error`, and under that the `std::io::Error`). It is `Send`,
`Sync` and `'static`, so it goes into `Box<dyn Error + Send + Sync>` and
into the error types built on that.

## Hints

`error.hint()` is advice for the person who writes or runs the program: a setting
to check, an option to turn on. It is not part of `Display`, so that the
message of an error stays what happened; print it next to the error, as the
examples do (`report` in
[`examples/common/mod.rs`](../../crates/kmipkit/examples/common/mod.rs)).
It is `None` when there is nothing to add. Its text is for people and may
change between versions: do not match on it.

A hint of a refusal fits the connection it came on: the error carries how
the request was written (`sent`). When the server could not read a value,
the hint names a setting of JSON and XML only on a connection in JSON or
XML whose request was written that way (`.mask_names(MaskNames::Number)`,
`.enumeration_names(EnumerationNames::Hexadecimal)`), and the server's
profile only on a connection that has none. Over TTLV, a value of an
enumeration the server does not know (*Unknown Enumeration*) is just that:
the hint says to check the values given. When the server sends something
KMIP does not define (`UnreadableAttributes`, `InvalidResponse`, an answer
in JSON or XML that cannot be read), the hint names the setting that reads
past it and the profiles: a profile sets everything a known server needs
([profiles](../profiles.md)).

Some refusals have a hint of their own, whatever the encoding: *Wrong Key
Lifecycle State* says what each state allows and names
`client.revoke()` and `client.retire()`; *Permission Denied* names both
causes, the client's identity and the object's state (Eviden KMS 5.30.0, formerly Cosmian KMS,
denies a *Get* of a Deactivated key, and gives it with `client.export()`);
Eviden KMS's refusal of a *Certify* subject names
`cosmian::CertificateAttributes`, and the profile if the connection has
none ([troubleshooting](troubleshooting.md#the-server-refuses)). A mask
refused by name is recognised whether it has one bit (`Encrypt`) or
several (`Encrypt|Decrypt`).

A request refused as malformed (*Invalid Message*, *Invalid Field*, or no
reason) on a connection in JSON or XML without a profile, when nothing
more precise is known, has a hint that says servers differ in the forms
they read and to ask the server which profile it needs:
`client.detect_profile()`, which names the product and its profile
([profiles](../profiles.md#detecting-the-profile-of-a-server)). Every hint
that names the profiles says the same, and names the profiles loaded at
run time with those built in (`profiles::find("Acme KMS", "2.4.1")` for a
loaded one).

```rust
match client.create_aes_key(256).send() {
    Err(error) if error.kind() == kmipkit::ErrorKind::Server => {
        eprintln!("error: {error}");
        if let Some(hint) = error.hint() {
            eprintln!("hint: {hint}");
        }
        // What the server is, and the profile there is for it, if any.
        let detected = client.detect_profile()?;
        eprintln!("{detected}");
    }
    other => {
        other?;
    }
}
```

## What is not an error

- A signature or MAC that does not verify: the call succeeds with
  `validity_indicator` set to `Invalid`
  ([cryptography](cryptography.md#sign-and-verify)).
- *Locate* that finds nothing: an empty `unique_identifiers`.
- A request of a batch that failed: `batch.send()` succeeds, and
  `results.get(..)` returns that request's error.
