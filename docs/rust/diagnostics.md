# Diagnostics

Part of the [Rust guide](../rust.md). How to find out why something does
not work, in the order that usually finds it soonest: the kind of the
error and its hint, the request checked and seen before sending it, a
trace of every exchange, the library's own logs, the message as it
arrived, and an answer that could not be read. What each tool shows, and what it never shows, is the
same in every language and is in [diagnostics.md](../diagnostics.md); the
first failures people meet, with their messages, are in
[troubleshooting](troubleshooting.md).
[`crates/kmipkit/examples/diagnostics.rs`](../../crates/kmipkit/examples/diagnostics.rs)
uses every tool on this page.

## Error kinds

`Error::kind()` says which of sixteen kinds a failure is
([the table](../diagnostics.md#error-kinds)): what a program
decides by before, or instead of, looking inside the error.

```rust
use kmipkit::protocol::operations::KeyPurpose;

use kmipkit::ErrorKind;

match client.create_aes_key(256, KeyPurpose::Encrypt)?.send() {
    Ok(created) => println!("{}", created.unique_identifier),
    // Nothing reached the server: asking again cannot make a second key.
    Err(error) if error.nothing_was_sent() => return Err(error.into()),
    Err(error) if error.kind() == ErrorKind::Timeout => { /* was it made? Locate. */ }
    Err(error) => return Err(error.into()),
}
```

Every variant of `Error`, and the three questions a program asks of one,
are in [errors](errors.md).

## Hints

`Error` says what happened. `Error::hint()` says, when the library can tell,
what may fix it: a setting to check, an option to turn on, a question to ask
the server. It is not part of `Display`, and it is `None` when the error
says all there is to say.

```rust
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(hint) = error.hint() {
        eprintln!("hint: {hint}");
    }
}
```

```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `TlsConfig`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `identity_files` the certificate the server expects from this client.
```

Which failures have a hint is in
[diagnostics.md](../diagnostics.md#hints).

## Checking and previewing a request

```rust
use kmipkit::protocol::operations::KeyPurpose;

let call = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups");
call.validate()?;                 // can it be sent on this connection?
println!("{}", call.preview()?);  // the message, as it would travel
call.send()?;
```

`validate` makes every check `send` makes and sends nothing; `preview`
returns the whole message as text, credentials included, without its
secrets ([what they check](../diagnostics.md#checking-and-previewing-a-request)).

For a request built by hand, the one given to `Client::send` or
`Client::send_with`, the same two are `Client::validate_request` and
`Client::preview_request`, which take the same `CallOptions` as
`send_with` (the preview is written in the forms they say:
[profiles.md](../profiles.md)). A `Pool` and an `aio::Pool` have the same
two, `validate_request` and `preview_request`, in the version the pool
speaks: they need no connection, and neither open one nor wait for one.

## Tracing every exchange

```rust
let client = Client::builder("kms.example.com")
    .trace(|event| eprintln!("{event}"))
    .connect()?;
```

The function is given an `Event` as each thing happens: `Request`,
`Response` (with the time it took), `Reconnecting`, `Retrying`, `Failed`
(with the error and its hint) and, from 1.2.0 on, `Call` (a call ended) and
`PoolWaited` ([metrics and traces](telemetry.md)); from 1.4.0 on, `Cancelled`
(the future of an asynchronous call was dropped before the call ended).
`to_string()` gives the event as text; a
program that logs the exchanges its own way calls its macro there. A trace
is the program's, for one client; the library's own lines, for every
client, are [its logs](#the-librarys-logs). `client.set_trace(function)` sets it on a
client already connected, and `set_trace` of an `aio::Pool` on the pool;
`clear_trace()`, from 1.3.0 on, stops it on either. A function that panics is
logged at `error`, `a trace failed; the call goes on`; in a program built with
`panic = "abort"` the panic ends the program.

The function must be `Send + Sync`: it is called on the thread that makes
the call, by every client of a pool, so it can be called from several
threads at once ([safety](safety.md#threads)). What a trace looks like, and
what it never shows, is in
[diagnostics.md](../diagnostics.md#tracing-every-exchange).

## The library's logs

The library can say what it does: connections opened and closed, pools,
profiles, listeners, each request and response in short, each message
without its secrets. It writes to the
[`log`](https://docs.rs/log) facade, so the lines go to whatever logger the
program installs; without one they go nowhere, and a line that is off is
never formatted. The crate never installs a logger.

With [`env_logger`](https://docs.rs/env_logger), which reads `RUST_LOG`:

```rust,ignore
fn main() {
    env_logger::init();
    // ...
}
```

```sh
RUST_LOG=kmipkit=debug cargo run            # everything of the library, to the standard error
RUST_LOG=kmipkit::transport=trace cargo run # one part of it
```

With `tracing`, `tracing-subscriber` collects the lines of `log` too (its
feature `tracing-log`, on by default).

```text
[2026-12-10T21:30:12Z INFO  kmipkit::client] conn=1 call=- connected to kms.example.com:5696 over TLS in TTLV, KMIP 2.1
[2026-12-10T21:30:12Z DEBUG kmipkit::client] conn=1 call=3 request: Get in KMIP 2.1 (224 bytes of TTLV)
```

`KMIPKIT_LOG`, which turns the logs on in a program of any other language,
is read by the C library, not by the crate: a Rust program already has its
logger's way. One that wants to honour it too asks
`kmipkit::logging::env_level()` for the level and sets its logger with it,
as [`examples/diagnostics.rs`](../../crates/kmipkit/examples/diagnostics.rs)
does. `kmipkit::logging` also has the name of each target
(`logging::CLIENT`, `TRANSPORT`, `POOL`, `PROFILES`, `LISTENER`, `FFI`).
From 1.6.0 on, `env_level()` is `None` in a program with more rights than who started it
(setuid, setgid, or a file with capabilities).

What each level adds, what `conn=N call=M` at the start of every line
means, and what a line never carries are the same in every language
([the library's logs](../diagnostics.md#the-librarys-logs)).
`tests/logs.rs` runs a key's whole life at `trace` and looks for its
secrets in the lines.

## The raw message

Every response keeps the message it was read from, byte for byte, in
`raw_ttlv`, `raw_json` or `raw_xml` (whichever the connection uses):
`raw_ttlv.bytes()`, `raw_json.text()`, `raw_xml.text()`. This one does have
the secrets, and is erased from memory when the response is dropped
([secrets.md](../secrets.md)).

`kmipkit::codec::xml::encode` of a tree gives the standard XML form with
everything in it. `Client::send_raw` (and `aio::Client::send_raw`, without
blocking) sends a request and gives the payload of its response as a tree,
unread, with every attribute where the server put it
([requests](requests.md#payloads-the-library-does-not-read-send_raw)). Which of
these shows what, for each way an answer can fail, is in
[diagnostics.md](../diagnostics.md#the-raw-message).

## An answer that cannot be read

The setting `keep_unread_answer` keeps the start of an answer that arrived
whole and cannot be read (TTLV that is not valid, `Error::Decode`; JSON or
XML that is not KMIP, `Error::DecodeText`) in the error, and
`Error::unread_answer` gives it:

```rust
use kmipkit::transport::Encoding;

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    .encoding(Encoding::Json)
    .keep_unread_answer(4096)    // while diagnosing; off by default
    .connect()?;
if let Err(error) = client.get(&id).send() {
    eprintln!("error: {error}");
    if let Some(answer) = error.unread_answer() {
        eprintln!("the server answered:\n{}", answer.text().as_str());
    }
}
```

What a server that answers with a tag KMIP does not have
(`kmipkit-test-server --unreadable`, [testing.md](../testing.md#the-fake-server))
makes it print:

```text
error: KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
the server answered:
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}
```

One call can ask for it alone (`client.get(&id).keep_unread_answer(4096)`),
a batch too, and a call can turn it off over the connection with 0. The
answer is an `UnreadAnswer`: at most the limit given, and never more than
`UnreadAnswer::MAX`, 1 MiB. A longer answer is kept truncated:
`is_truncated()` says so, `length()` is the whole answer's, and `text()`
ends with `[truncated: 4096 of 10000 bytes kept]`. `bytes()` is what
arrived; `text()` is it for a person, TTLV in hexadecimal, as a
`Secret<String>`. It is never in the error's `Display` or `Debug`, which
give its sizes only, and it is erased from memory with the error. Why it
is off by default, and what it does not cover, is in
[diagnostics.md](../diagnostics.md#an-answer-that-cannot-be-read).

## Which OpenSSL

`kmipkit::openssl_version()` (from 1.1.0 on) is the OpenSSL the program
runs with, as OpenSSL names itself (`"OpenSSL 3.5.5 27 Jan 2026"`): the
system's, or the one built in when the program turns on OpenSSL's feature
`vendored` ([platforms](../platforms.md#openssl-installed-apart-or-inside)).
Whether an advisory of OpenSSL concerns the program is a question of this
version.

## Whether the FIPS module is in use

From 1.5.0 on, `kmipkit::fips_state()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module.

```rust
let state = kmipkit::fips_state();
println!("FIPS module in use: {}, {}", state.in_use, state.openssl_version);
if let (Some(name), Some(version)) = (&state.provider_name, &state.provider_version) {
    println!("{name} {version}"); // OpenSSL FIPS Provider 3.5.9
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
