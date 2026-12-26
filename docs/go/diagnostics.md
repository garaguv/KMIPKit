# Diagnostics

Part of the [Go guide](../go.md). How to find out why something does not
work: the tools of [diagnostics.md](../diagnostics.md), which are the
same in every language, as Go spells them. The program that uses them all
is [`examples/diagnostics`](../../bindings/go/examples/diagnostics/main.go).

| To find out | In Go |
|---|---|
| Whether the server refused, or there was no answer to act on | `errors.Is(err, kmipkit.ErrServer)`, `errors.Is(err, kmipkit.ErrLibrary)`: [errors](errors.md#the-servers-or-the-librarys) |
| What sort of failure it is, and what to do | `failure.Kind`: [errors](errors.md#every-kind) |
| What may fix it | `failure.Hint`: [below](#hints) |
| What OpenSSL or the system said | `failure.Detail()`: [errors](errors.md#three-questions-three-fields) |
| Whether a request is valid, and what would be sent, without a server | `client.ValidateRequest(request, nil)`, `client.PreviewRequest(request, nil)`: [below](#checking-and-previewing-a-request) |
| What was sent and what came back | `Options.Trace`: [below](#tracing-every-exchange) |
| What the library did: connections, pools, profiles, each request in short | `KMIPKIT_LOG=debug`, or `kmipkit.EnableLogging`: [below](#the-librarys-logs) |
| The exact bytes the server sent | `response.RawTTLV`: [below](#the-raw-message) |
| An answer that cannot be read | `Options.KeepUnreadAnswer`, then `failure.UnreadAnswer()`: [below](#an-answer-that-cannot-be-read) |

The failures met first, with what each looks like, are in
[troubleshooting](troubleshooting.md).

## Hints

```go
func printFailure(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.Hint != "" {
		fmt.Fprintln(os.Stderr, "hint:", failure.Hint)
	}
}
```

The hint is advice for the person who writes or runs the program, `""` when there
is nothing to add. The library writes it once for every language; the
binding puts Go's names in it (`Client.Locate`, `Options.CAFile`) in place
of the C ABI's. It is not part of `Error()`, and its words may change
between versions: print it, do not match on it
([errors](errors.md#hints-and-the-names-in-them)).

## Checking and previewing a request

```go
func checkThenCreate(ctx context.Context, client *kmipkit.Client) (*kmipkit.CreateResponse, error) {
	create := &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName("backups", kmipkit.NameTypeUninterpretedTextString),
	}
	// The error sending would return before anything left, if any.
	if err := client.ValidateRequest(create, nil); err != nil {
		return nil, err
	}
	// The message, as it would travel.
	preview, err := client.PreviewRequest(create, nil)
	if err != nil {
		return nil, err
	}
	fmt.Println(preview)
	return client.Create(ctx, create)
}
```

The preview `examples/diagnostics` printed against the test server:

```text
RequestMessage
  RequestHeader
    ProtocolVersion
      ProtocolVersionMajor: 2
      ProtocolVersionMinor: 1
    BatchCount: 1
  BatchItem
    Operation: Create
    RequestPayload
      ObjectType: SymmetricKey
      Attributes
        CryptographicAlgorithm: AES
        CryptographicLength: 256
        Name
          NameValue: kmipkit-example-diagnostics-52516
          NameType: UninterpretedTextString
        CryptographicUsageMask: Encrypt
```

Neither sends anything, but both need a connected client: what is valid
depends on the KMIP version the connection agreed on. `ValidateRequest`
returns the error that sending would return before anything left: the kind
`StatusInvalidRequest` for what the version does not have (with
`NotInVersion`), or for what the declared product lacks;
`StatusInvalidArgument` for a field the operation requires that was not
given. On a KMIP 2.1 connection, a *Get* by name (KMIP 3.0's `NameID`)
gives:

```text
KMIPKit: the request cannot be sent: a Name Reference does not exist in KMIP 2.1
```

What it checks, and what it does not (what a particular server supports),
is in
[diagnostics.md](../diagnostics.md#checking-and-previewing-a-request).

Both take `*CallOptions` as a second argument (`nil` for none), and a
`Pool` and an `AsyncPool` have both too: a `Pool`'s take one of its
connections for the check and send nothing on it; an `AsyncPool`'s need
no connection and send nothing. The preview is the whole message as text,
credentials included, without its secrets
([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

## Tracing every exchange

```go
func traced(options kmipkit.Options) (*kmipkit.Client, error) {
	logger := slog.Default()
	options.Trace = func(event kmipkit.Event) {
		logger.Debug(event.Text, "kind", event.Kind)
	}
	return kmipkit.Connect(&options)
}
```

The function is given an `Event` each time something happens.
`event.Text` is what to log: its first line says what happened, and the
message sent or received follows on the next lines. From
`examples/diagnostics`, which writes every `Text` to standard error:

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
      UniqueIdentifier: there is no such object

kmip: response after 239.678us
ResponseMessage
  ...
    ResultStatus: OperationFailed
    ResultReason: ItemNotFound
    ResultMessage: no object there is no such object

kmip: failed: KMIP server: Get refused (Item Not Found): "no object there is no such object"
kmip: hint: no object has that identifier for this client: `Client.Locate` finds objects by name or other attributes.

kmip: call Get took 301.257us: SERVER (Item Not Found)
```

and the response to a *Get* that worked, with the key replaced by its size:

```text
      SymmetricKey
        KeyBlock
          KeyFormatType: Raw
          KeyValue
            KeyMaterial: (32 bytes, hidden)
          CryptographicAlgorithm: AES
          CryptographicLength: 256
```

| `event.Kind` | When | Also in the `Event` |
|---|---|---|
| `EventRequest` | A request message is sent. | `Message`: the message alone. |
| `EventResponse` | A response message arrived. | `Message`; `Elapsed`, how long the server took. |
| `EventReconnecting` | The connection is opened again. | `Host`, `Port`. |
| `EventRetrying` | A request is sent again ([what is](../connections.md#what-is-sent-again-and-what-is-not)), or connecting is tried again (`ConnectRetry`). | `Attempt`, `Attempts`, `Error`. |
| `EventFailed` | A request failed. | `Error`, `Hint`. |
| `EventCall` | A call ended, once, retries included ([metrics and traces](telemetry.md)). From 1.2.0 on. | `Operation`, `Duration`, `ErrorKind`, `ResultReason`. |
| `EventPoolWaited` | A call waited for a connection of a pool that had every one in use. From 1.2.0 on. | `Duration`. |

An event of a newer native library that this package does not know has a
`Kind` of its own number; its `Text` still says what.

- **No logging package.** A trace writes nothing anywhere by itself: send
  `event.Text` to `log/slog`, `log`, zap or zerolog from the function. The
  library's own lines, for all its clients, are
  [its logs](#the-librarys-logs).
- **Where it runs.** On the goroutine that called the client, inside the
  call. The clients of a `Pool` each call it, perhaps at the same time. The
  trace of an `AsyncPool` runs on the pool's thread, which every answer of
  the pool waits for: keep it quick
  ([which goroutine](concurrency.md#which-goroutine-runs-your-functions)).
- **What it may do.** It cannot use the client it traces: an error of kind
  `StatusInvalidArgument` (the trace of an
  `AsyncPool` may change the pool, not wait for it or close it); a panic in it is
  recovered and the request goes on. The default `log/slog` logger gets it at
  `Error`: `a trace failed; the call goes on`, with the panic and its stack
  ([safety](safety.md#functions-the-library-calls)).
- **Changing it.** `client.SetTrace(function)` replaces it on a client that
  is connected, and `client.SetTrace(nil)` removes it. On a client lent by
  a `Pool` that lasts until the client is given back. `SetTrace` of an
  `AsyncPool` does it for the requests sent from then on; those sent before
  may still call the old function until they are answered.
- **Secrets.** Every Byte String and Big Integer is shown as its size, and
  passwords are hidden. Identifiers, names and the server's messages are
  shown ([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

`examples/diagnostics` always traces, to standard error; the other
examples trace when `KMIP_TRACE` is set to anything
(`examples/internal/common`).

## The library's logs

The library can say what it does: connections opened and closed, pools,
profiles, listeners, each request and response in short, each message
without its secrets. The logs are off by default, and cost nothing then.

**Without touching the program**, `KMIPKIT_LOG` turns them on, to the
standard error, or to the file `KMIPKIT_LOG_FILE` names (appended to, and
readable by its owner only):

```bash
KMIPKIT_LOG=debug ./my-program
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log ./my-program
```

**From the program**, `kmipkit.EnableLogging` gives each line to a
`*slog.Logger`, or to `slog.Default()` if it is given `nil`:

```go
func logsOn() {
	handler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})
	kmipkit.EnableLogging(slog.LevelDebug, slog.New(handler))
}
```

```text
time=2026-12-10T21:30:12.115Z level=INFO msg="conn=1 call=- connected to kms.example.com:5696 over TLS in TTLV, KMIP 2.1" target=kmipkit::client
time=2026-12-10T21:30:12.117Z level=DEBUG msg="conn=1 call=3 request: Get in KMIP 2.1 (224 bytes of TTLV)" target=kmipkit::client
```

| `KMIPKIT_LOG` | `EnableLogging` | What it adds |
|---|---|---|
| `error` | `slog.LevelError` | Each call that failed: its message, where it comes from, its kind and its hint. |
| `warn` | `slog.LevelWarn` | What the library tolerated or adjusted: a request sent again, a connection opened again, an answer it read past. |
| `info` | `slog.LevelInfo` | Connections opened and closed, pools, profiles, listeners. |
| `debug` | `slog.LevelDebug` | Each request and response in short, the settings in force, the technical detail of each failure. |
| `trace` | `kmipkit.LevelTrace` (-8) | Each message as text without its secrets, and the steps of TLS and of the transport. |

- **Two levels.** The one given to `EnableLogging` is what the library
  writes; the handler of the logger has one of its own, which the line must
  pass too. That of `slog.Default()` is `slog.LevelInfo` unless the program
  sets another (`slog.SetLogLoggerLevel(slog.LevelDebug)`).
- `kmipkit.DisableLogging()` turns the logs off: when it returns, no line
  is being given to a logger, and the lines that were in flight went to the
  one they were for, never to `slog.Default()` if that is not it.
  `kmipkit.LoggingLevel()` is the level in force, and whether they are on.
- What the program sets wins over the environment. A value of
  `KMIPKIT_LOG` that is not a level leaves the logs off, and one line on
  the standard error says so. The environment is read once, when the
  native library is first used: not at all if `EnableLogging` comes first.
- Each line has the part of the library that wrote it in the attribute
  `target` (`kmipkit::client`, `kmipkit::transport`, `kmipkit::pool`,
  `kmipkit::profiles`, `kmipkit::listener`, `kmipkit::ffi`), and starts
  with `conn=N call=M`: the connection and the call it is about, so that
  the lines of one request can be told from those of another in a pool.
- A line never carries a secret: keys, passwords, plaintext and ciphertext
  are left out, as in a trace. It does carry host names, names and
  identifiers of objects: the logs are for developing and diagnosing, and
  a program in production leaves them off or at `error`.
- The handler is called inside the call the line is about, from any
  goroutine or thread, so it must not use the package. Only
  `EnableLogging` and `DisableLogging` may be called there (not from another
  goroutine it waits for); the lines of other goroutines are then not waited
  for. Anywhere else they wait for them, so do not call them holding a lock
  the handler needs. A panic in the handler is recovered and dropped.
  `AsyncPool.Close` returns an error there: the line may be on the thread of
  the pool, for which it waits.
- Nothing has to be turned off before the program ends.

A trace is the program's, for one client, as events it can read field by
field; the logs are the library's, for every client, as lines for a
person. The same in every language:
[the library's logs](../diagnostics.md#the-librarys-logs).

## The raw message

```go
func rawSize(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (int, error) {
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: key})
	if err != nil {
		return 0, err
	}
	defer got.Wipe() // the raw message holds the key: erase it with the rest
	// RawTTLV, RawJSON or RawXML: the one of the connection's encoding.
	return len(got.RawTTLV), nil
}
```

Every response, and `BatchResults` (`results.Raw(encoding)`), keeps the
message it was read from, byte for byte, in the one of the three that is
the connection's encoding; the other two are `nil`. Unlike the trace, it
has everything in it, the key of a *Get* included. It is a `Secret`, so it
prints as `<redacted>`; `Wipe` erases it ([secrets](safety.md#secrets)).
Do not log `[]byte(got.RawTTLV)`.

To read such a message, `kmipkit.Decode(kmipkit.EncodingTTLV, raw)` turns
it into an `*Item`, and printing that gives the same text as the trace,
secrets hidden. For a response the library refuses to read, the trace has
already shown it: a message is traced before it is interpreted, as long as
it is KMIP in its encoding. JSON or XML that is not KMIP (`the server's
answer is not KMIP in JSON: ...`) gives no response event: the error says
where and what was found, and over TTLV the same request may be read
([diagnostics](../diagnostics.md#the-raw-message)). `client.SendRaw` (and `AsyncPool.SendRaw`,
`AsyncPool.GoRaw`) returns the payload unread, every attribute in it
([requests](requests.md#payloads-the-library-does-not-read)).

## An answer that cannot be read

The [shared page](../diagnostics.md#an-answer-that-cannot-be-read) says what is kept, what is not, and why it is off by default.

An answer that is not valid TTLV, or JSON or XML that is not KMIP, has no
response event and no raw message: the library never read it. To see it,
keep its start in the error, on the connection while diagnosing, or on
the one call that fails:

```go
func diagnose(options kmipkit.Options) (*kmipkit.Client, error) {
	// While diagnosing only: what the server sent can hold secrets.
	options.KeepUnreadAnswer = 4096
	return kmipkit.Connect(&options)
}

func printUnread(err error) {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.UnreadAnswer() == nil {
		return
	}
	answer := failure.UnreadAnswer()
	defer answer.Wipe()
	// Text: JSON and XML as they are, TTLV in hexadecimal; the last line
	// says if only the start was kept.
	fmt.Fprintf(os.Stderr, "the server answered (%v, %d bytes):\n%s\n",
		answer.Encoding(), answer.Length(), answer.Text())
}
```

Against a server that answers JSON with a tag KMIP does not have, and
`KeepUnreadAnswer: 40`, it prints:

```text
the server answered (JSON, 93 bytes):
{"tag":"ResponseMessage","value":[{"tag"
[truncated: 40 of 93 bytes kept]
```

The answer is kept only for that kind of failure (`StatusInvalidResponse`
of an answer that arrived whole), up to `KeepUnreadAnswer` bytes and at
most `kmipkit.UnreadAnswerMax` (1 MiB); a call can keep more, or nothing
(`-1`), over what the connection says
([settings](settings.md#an-answer-that-cannot-be-read)). It is not in the
message, the hint, the trace or anything `fmt` prints: what
`UnreadAnswer()` gives is the program's, and can be the key of a *Get*
([errors](errors.md#an-answer-that-cannot-be-read)).

## Without a server

These need no connection at all:

```go
func withoutAServer() {
	fmt.Println(kmipkit.LibraryVersion())          // the native library linked: 1.3.0
	fmt.Println(kmipkit.TagCryptographicLength)     // Cryptographic Length
	fmt.Println(kmipkit.StatePreActive)             // Pre-Active
	name, _ := kmipkit.ValueName(kmipkit.TagState, 2) // the same from numbers: Active
	fmt.Println(name)
	fmt.Println(kmipkit.TagUniqueIdentifier.InVersion(kmipkit.Version20)) // true
}
```

`kmipkit.LibraryVersion()` is the first thing to print in a start-up log
line or a bug report: it says which native library the program was linked
with, and `kmipkit.ABIVersion()` its binary interface (`1`) ([troubleshooting](troubleshooting.md#what-to-send-in-a-report)).
`kmipkit.LibraryPath()` (from 1.3.0 on) is the file it was loaded from, `""`
when it is linked into the program.
`kmipkit.OpenSSLVersion()` (from 1.1.0 on) returns which OpenSSL that library
runs with, to know whether an advisory of OpenSSL concerns the program
([OpenSSL](../releases.md#openssl-in-the-prebuilt-libraries)), and an error:
a library older than 1.1.0, or linked statically, does not say it.

## Whether the FIPS module is in use

From 1.5.0 on, `kmipkit.FIPSState()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module. It returns a
`FIPSDetails`, or an error with a library older than 1.5.0.

```go
package main

import (
	"fmt"
	"log"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func main() {
	state, err := kmipkit.FIPSState()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("FIPS module in use:", state.InUse, state.OpenSSLVersion)
	if state.ProviderLoaded {
		fmt.Println(state.ProviderName, state.ProviderVersion) // OpenSSL FIPS Provider 3.5.9
	}
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
