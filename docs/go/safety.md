# What is safe: closing, callbacks, C code, secrets

Part of the [Go guide](../go.md). What a reviewer asks of a cgo dependency:
what the C side holds and when it is freed, what runs where, what happens
when C fails, and where secrets end up.

## C code in a Go program

The client is the Rust library behind its C ABI; the package is a thin
layer of cgo over it. So:

- **Every call that reaches the server runs in C**, on the calling
  goroutine's OS thread, for as long as it waits
  ([what blocks in C](concurrency.md#what-blocks-in-c)).
- **No Go pointer is kept by C.** Requests are copied into C memory for
  the length of a call (an arena the binding frees, and overwrites with
  zeros, before the call returns: in C, through a volatile pointer, so
  that no compiler leaves the zeros out); responses are copied into Go memory and
  the C copy freed. The Go values given to the library to call back (a
  trace, a transport, a handler, a pending request) are passed as
  `runtime/cgo.Handle` numbers, never as pointers. The binding follows
  cgo's pointer rules, which Go checks at run time by default
  (`GODEBUG=cgocheck=1`); the tests run so.
- **The library has its own threads** only in an `AsyncPool` (one tokio
  runtime per pool). A `Client`, a `Pool` and a `Listener` start none.
- **A crash in C ends the process.** A panic of the Rust library is caught
  at the C boundary: a function that returns a status gives a
  `StatusInternal` error, one that returns a value gives an empty one (nil,
  0, `false`), and one that returns nothing just returns
  ([the C table](../c/safety.md#what-a-program-can-make-the-library-do)).
  A fault that is
  not a panic (a segmentation fault in C, in OpenSSL) is a signal Go
  cannot recover from: the runtime prints the signal and a trace of the
  goroutines, and the program exits. `recover` does not catch it. None has
  been seen in the tests; what to send if one happens is in
  [troubleshooting](troubleshooting.md#what-to-send-in-a-report).
- **The library must be of the package's binary interface.** The package
  is compiled against the C headers of one ABI (`kmipkit.ABI`); when the
  program starts, a shared library of another ABI stops it with a panic
  that names the file and both numbers
  ([troubleshooting](troubleshooting.md#the-library-has-another-abi)),
  since it would misread the structures the package gives it. A library
  that claims the package's ABI and lays out a structure otherwise (one
  built apart from a modified source) is not detected.

`kmipkit.LibraryVersion()` is the version of the native library the
program was linked with, and `kmipkit.ABIVersion()` its ABI, for a
start-up check or a log line.

## Closing

| Type | Holds in C | `Close` |
|---|---|---|
| `*Client` | a connection | Closes it (TLS close, then the socket). A client of a `Pool` goes back to the pool instead. |
| `*Pool` | connections, opened as needed | Closes the pool and the clients it lent, each after the call it is in. |
| `*AsyncClient` | one connection of an `AsyncPool` | Gives it back once its requests in flight end, without waiting for them. |
| `*AsyncPool` | connections and a thread | Closes the clients it lent, waits for every request in flight to be answered, then closes the connections and stops the thread. |
| `*Listener` | a listening socket | Interrupts an `Accept` or `Incoming` in progress (it fails with `StatusListenerClosed` within a few milliseconds), waits for it to return, and stops listening ([stopping](server-requests.md#stopping)). |
| `*Incoming` | a connection a server opened, before its TLS handshake | Closes the connection, if its handshake was not made. |
| `*Connection` | a connection a server opened | Ends a `Serve` in progress (it fails with `StatusConnection`), waits for it to return, and closes the connection ([stopping](server-requests.md#stopping)). |
| `*Envelope` | the settings, and the data keys it reuses or caches | Waits for the calls running, erases those keys and frees the envelope. |
| `*BlindIndex` | the key of the fingerprints of a column | Waits for the calls running, erases the key and frees the index. |

Each is closed with `defer x.Close()` where it is made. `Close` returns an
`error` to satisfy `io.Closer`; it is `nil`, unless a `Client`, an
`Envelope` or an `AsyncPool` is closed from inside one of [its own
functions](#functions-the-library-calls), or an `AsyncPool` from a handler
of the [library's logs](diagnostics.md#the-librarys-logs): the error is then
of kind `StatusInvalidArgument`, and nothing is closed. A function of a handler
can close its `Connection`, which ends when the function returns. Closing twice does
nothing, and `Closed()`, from 1.3.0 on, says whether it is closed (a
`BlindIndex` has no such method); using an object after `Close` fails with `StatusInvalidArgument`
(`the client is closed`, `the pool is closed`, `the asynchronous pool is
closed`...), except `Accept` or `Incoming` on a closed listener, which fails
with `StatusListenerClosed`, the end of accepting. The `Closed()` of an
`Incoming`, from 1.4.0 on, is true also once its handshake was made.

**A value that is never closed** is closed when the garbage collector
finds it unreachable (`runtime.AddCleanup`, the reason Go 1.24 is the
oldest supported), **unless a function it calls uses it**: a trace, a request
hook or a transport that captures its own `Client`, `Pool` or `AsyncPool`
keeps it reachable for ever, with its connections and its thread, so such an
object must be closed. That is a safety net, not a plan: the collector may run
much later, or not before the program ends, and until then the connection
stays open on the server, and a client of a pool is a connection the pool
cannot lend. The tests check that the net works, and that what the C side
holds for handlers does not grow during a long `Serve`.

**A copy of one of these structs** (`other := *client`, which `go vet`
reports) is the same object: closing either closes both, once. Pass
pointers.

Nothing else needs closing: requests, responses, items, attributes and
batches are Go memory. A `JWSKey` and a `SigningKey` hold a public key in C:
they have no `Close`, and the garbage collector frees it.

## Functions the library calls

The library calls these functions of the program, on the goroutine (or, for an
`AsyncPool`'s trace and request hook, the thread) described in
[goroutines](concurrency.md#which-goroutine-runs-your-functions):

| Function | A panic in it | It must not |
|---|---|---|
| `Options.Trace`, `client.SetTrace` | is recovered and logged (`a trace failed; the call goes on`): the request goes on. | use the client it is the trace of: each of its methods, `Close` too, is an error of kind `StatusInvalidArgument` there (in another goroutine that the trace waits for, it would wait for ever). Nor wait in `Acquire` for a connection of the pool of its client: it may be the one in use. |
| The trace of an `AsyncPool` | is recovered and logged (`a trace failed; the call goes on`): the request goes on. | wait for a request of the pool, whose answer needs its thread, or close the pool (`Close` returns an error). It may [change the pool](concurrency.md#changing-the-asynchronous-pool). |
| `Options.RequestHook`, `client.SetRequestHook` | refuses the request, with `the request hook panicked: ` and the value ([checking requests](request-hook.md)). | use the client or pool it is the hook of, in the same way. |
| The request hook of an `AsyncPool` | refuses the request, in the same way. | use the pool: `ValidateRequest` and `PreviewRequest` ask the hook too, and a change of the pool from there would wait for itself. `Close` returns an error. |
| `Transport.Exchange` | fails the request, with `the transport panicked: ` and the value. | use the client it is the transport of (an error, as in a trace), or wait for a request of the `AsyncPool` it is the transport of, or close that pool (`Close` returns an error). |
| `Close` of the transport of a `Client` | is recovered and dropped. | (It may use the client and close it: it is called once the call that ended the transport no longer holds it.) |
| `Close` of the transport of an `AsyncPool` | is recovered and dropped. | wait for long, or close the pool (`Close` returns an error). |
| A `Handler`'s `OnMessage` | goes to the `slog` log, with its stack: the requests of the message are then handled as always. | use the `Connection` or `Client` that is serving: an error, as in a trace. |
| A `Handler`'s `OnPut`, `OnNotify`, `OnQuery` | refuses the request with *General Failure* and the fixed message `the client failed to handle the request`; the value and the stack go to the `slog` log ([what a handler's function does](server-requests.md#what-a-handlers-function-does)). | use the `Connection` or `Client` that is serving, except to [close the connection](server-requests.md#stopping). |
| The `io.Reader` and the `io.Writer` of `SealStream` and `OpenStream` | ends the call, which panics with the same value. | use the client of the call, close the envelope or change its settings: an error, as in a trace (up to 1.3.0, the last two waited for ever). |
| `ProbeOptions.Progress` | is recovered and dropped: the run goes on. | take long: the run waits for it. It may [end the context](probe.md#stopping-it). |
| The `slog.Handler` of the [library's logs](diagnostics.md#the-librarys-logs) | is recovered and dropped, and the line with it. | close an `AsyncPool` (`Close` returns an error). |

While one of them runs, the call that called it waits, and with it the
client's turn; a function that takes long makes every goroutine that uses
that client wait. A trace should hand the event to a channel or a logger
and return.

The values these functions receive are Go memory and remain valid after
they return: an `Event`, the request message (a `[]byte` the binding
erases once `Exchange` returns or panics, so copy what is to be kept), a
`*PutRequest`.

## What a faulty or malicious server can do

Everything read from the network is read by the Rust library, not by Go,
and is bounded and parsed into errors:

- A response larger than 16 MiB or nested deeper than 64 levels is refused
  before memory is set aside for it, and one with more than 262,144 items
  before they are kept (`Options.MaxMessageSize`, `Options.MaxDepth` and
  `Options.MaxMessageItems` change the three; no depth above 128 is accepted,
  so that a message cannot overflow the stack that reads it).
- A response that is not valid KMIP is an error of the kind
  `StatusInvalidResponse`, never skipped over in silence.
- A server that answers a few bytes at a time keeps each read within
  `Options.Timeout`, but cannot stretch an exchange beyond
  `Options.ExchangeTimeout` (120 seconds by default)
  ([timeouts](settings.md#which-timeout-applies-where)).
- The server's certificate is verified, and its name, unless the program
  turns that off.

The parsers are fuzzed; what that covers and what it does not is in
[security.md](../evaluating/security.md#what-is-read-from-the-network).
Nothing received is decoded into Go values by reflection or by name, and
nothing is loaded or run: a response becomes the structs of the package,
`*Item`s, numbers, texts and byte slices.

## Secrets

The full account for the library, with what is **not** erased, is
[secrets.md](../secrets.md). Go adds its own part: the garbage collector
frees memory without overwriting it, and a `string` cannot be overwritten
at all.

**Two types mark what may be secret:**

- **`kmipkit.Secret`** is a `[]byte` (a key, a decrypted plaintext,
  random bytes, a raw message, a private key in PEM). It prints as
  `<redacted>` whatever the verb (`%v`, `%s`, `%x`, `%d`, `%#v`), encodes
  in `encoding/json` and as text as `"<redacted>"`, and `Wipe` overwrites
  it with zeros. It is read, sliced and given as any `[]byte`;
  `[]byte(secret)` is the plain slice, which prints. (Its methods `String`,
  `GoString`, `Format`, `MarshalJSON` and `MarshalText` are what make it
  so.)
- **`kmipkit.SecretText`** is a `string` (a password) that prints and
  encodes the same way, through the same five methods. `string(text)` is
  the text. It cannot be erased.

**In memory.**

| Where | What happens to a secret there |
|---|---|
| The library's own memory | Erased (overwritten with zeros) when freed, as [secrets.md](../secrets.md#what-is-erased-and-when) lists. |
| C memory the binding uses to pass a request or read a response | Lives for one call. Every byte of it is overwritten with zeros when the call ends, then freed. |
| A `[]byte` the program gave (`DataBytes(b)`, `Bytes(tag, b)`, `Options.KeyPEM`) | The program's: the binding copies it into C and keeps nothing. |
| A response nobody asked for (`Send` with a nil response, `Batch.Add` with one) | Not copied into Go; of a batch, `results.Raw` still has the message, and `results.Payload` what an operation of a vendor gave, or could not be read: `results.Wipe` erases both. |
| A `Secret` in a response (`Data`, `ObjectKeyBytes(...)`, `RawTTLV`...) | A fresh slice on the Go heap. `Wipe` on the response erases every secret it holds, its raw message included; `Wipe` on the slice erases that one. |
| An `*Item` (the object of a *Get*, a credential built by hand) | Its `Bytes` are a plain slice: `item.Wipe()` overwrites them, and those of every item inside. |
| A `string` (`SecretText`, a password in an item, an identifier) | Cannot be erased in Go. |
| `Options`, `ListenerOptions` | Keep the PEM, the archive and the password they were given for as long as they are reachable. |
| The answer an error kept (`failure.UnreadAnswer()`, only with `KeepUnreadAnswer`) | A Go copy made with the error; the library's own is erased when it frees the error, before the call returns. `answer.Wipe()` erases the bytes and the text the `*UnreadAnswer` holds; a string `Text()` returned cannot be erased. |

So a key the program reads with *Get* is on the Go heap until it is wiped
or collected, and a core dump of the process contains it until then. That
is true of any Go program that holds a key. The way not to have it there
is not to take it out: [use the key on the server](cryptography.md).

**In logs.**

| Printing | Shows |
|---|---|
| `fmt` of a request or a response (`%v`, `%+v`) | Every `Secret` field as `<redacted>`, every `*Item` as its description, the attributes as theirs. Plain `[]byte` fields, which KMIP does not count as secret (an IV, a signature, additional authenticated data), print as numbers: `IVCounterNonce:[1 2]`. A text of the server prints as it came: in a log that is written by lines, give it to `slog` or print it with `%q`, which keep it on its line. |
| `fmt` and `json.Marshal` of an `*Item` | Its description (`Item.String`, `GoString`, `Format`, `MarshalJSON`), for every verb: every Byte String and Big Integer as its size, `KeyMaterial: (32 bytes, hidden)`; a *Password* as `Password: (hidden)`. A text stays on its line: a line break or another control character is written escaped (`\n`). |
| `fmt` of `Options`, `ListenerOptions` | `KeyPEM`, `PKCS12`, `PKCS12Password`, `KeyPassphrase`, `Password` as `<redacted>`, also of the `Options` inside a `ProbeOptions`; from 1.6.0 on, the `HTTPSPath` without its query, which may hold a token. The user name, the host and the paths of files are shown. `json.Marshal` of an `Options` fails (its `Trace` is a function). |
| `fmt` of a `Batch`, `BatchResults`, `Pending` | The operations and how many failed; nothing they hold. Each has `String`, `GoString` and `Format` for every verb, and `BatchResults` a `MarshalJSON` that writes the same. |
| A trace `Event`, `client.PreviewRequest(...)` | Every byte string and big integer as its size, passwords hidden. So is a vendor's text or number, which KMIP does not say what it is: from 1.6.0 on. Names and identifiers are shown. |
| `err.Error()`, `Hint`, `Detail()` | What was wrong and what the server said (its *Result Message*). Not the values of a request or a response. |
| `fmt` and `json.Marshal` of an `*Error`, of an `*UnreadAnswer` | The error's fields; the answer it kept, never: an `UnreadAnswer` prints, with every verb, as its encoding and sizes (`UnreadAnswer{encoding: JSON, length: 93, kept: 9, bytes: <redacted>}`). |
| The library's logs, at any level ([diagnostics](diagnostics.md#the-librarys-logs)) | No key, password or data: a message as a trace shows it. Hosts, names and identifiers are shown: keep their file as the program's other logs. |
| `failure.UnreadAnswer().Bytes()` turned into `[]byte`, `.Text()` | **Everything** the error kept of an answer that could not be read: turned on by `KeepUnreadAnswer`, for diagnosing only. |
| `[]byte(response.RawTTLV)`, `results.Raw(...)` turned into `[]byte` | **Everything**: the message as it arrived. |
| `kmipkit.Encode(item, ...)` | **Everything**: that is what encoding is. |
| `[]byte(secret)`, `string(text)` | **Everything.** |

So: log errors, events, requests, responses and items freely; never log
a conversion of a `Secret` or an encoded item. The examples of the package
(`go doc kmipkit.Secret`, `ExampleSecret`) show what printing gives, and a
test of the binding goes over every request and response type by
reflection and fails if `fmt` shows the bytes of a `Secret` it was given.

A tree cannot tell a key from a certificate, so the sizes replace all
bytes in an item's description: ciphertexts, IVs, signatures and
certificates too.

**On the wire.** Everything travels inside TLS. A program that turns
verification off (`InsecureSkipVerification: true`) has encryption without
knowing who is at the other end.
