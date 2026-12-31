# Errors

Part of the [Go guide](../go.md). Every failure of the library or of the
server is a `*kmipkit.Error`, returned as an `error`; the package never
panics on a failure of the server or the network. The exceptions are said
[below](#errors-that-are-not-kmipkiterror).

## The server's or the library's

An error comes from one of two places, and the first question is which:

```go
func fetch(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	_, err := client.Get(ctx, kmipkit.NewGetRequest(key))
	switch {
	case errors.Is(err, kmipkit.ErrServer):
		// The server answered, and refused: its ResultReason says why.
	case errors.Is(err, kmipkit.ErrLibrary):
		// No KMIP answer to act on: the Kind says what failed.
	}
	return err // nil if the server said yes
}
```

- **`kmipkit.ErrServer`**: the server answered in KMIP, and its answer is
  not a success. It refused or failed (`StatusServer`), it is doing it
  later (`StatusPending`), or it skipped it in a batch
  (`StatusNotPerformed`). The message starts with `KMIP server: ` and names
  the operation, the reason and the server's own words.
- **`kmipkit.ErrLibrary`**: there is no KMIP answer to act on. Every other
  kind: a setting, the network, TLS, a timeout, an answer that is not valid
  KMIP, the pool, the library's own refusal of a request, a mistake of the
  program. The message starts with `KMIPKit: `.

`failure.Origin()` says the same as a value, `OriginServer` or
`OriginLibrary`, and `Status.Origin()` for a kind alone. Which kind comes
from where is the same in every language
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).
An error of the context is neither
([below](#errors-that-are-not-kmipkiterror)).

## Three questions, three fields

```go
func explain(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	_, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: key})
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		return err // nil, or the context's error
	}
	fmt.Fprintln(os.Stderr, "error:", failure) // what happened
	if failure.Hint != "" {                    // what may fix it, when the library can tell
		fmt.Fprintln(os.Stderr, "hint:", failure.Hint)
	}
	switch failure.Kind { // what to do about it
	case kmipkit.StatusConnection, kmipkit.StatusTimeout:
		fmt.Fprintln(os.Stderr, "the server may be down: try later")
	case kmipkit.StatusServer:
		fmt.Fprintln(os.Stderr, "the server said no:", failure.ResultReason)
	}
	return err
}
```

`errors.Is(err, kmipkit.StatusTimeout)` asks for one kind without taking
the error apart: a `Status` is itself an `error` for that purpose, and
`*Error` has an `Is` method that compares kinds. It works through
`fmt.Errorf("...: %w", err)` as `errors.Is` always does.

`Status` is the stable part: each kind has a number that never changes,
the same in every language
([error kinds](../diagnostics.md#error-kinds)). Decide by the
kind first; look at the rest only for what the kind does not say.

| Field of `Error` | Gives |
|---|---|
| `Kind` | The `Status`. |
| `Message` | What happened, as text for a person. It starts with `KMIP server: ` or `KMIPKit: `, where it comes from. The library writes it for every language; the binding puts the Go names in it (`Client.Locate`, `Options.Timeout`, a field of a request such as `ObjectType`, `Encoding*` for any `Encoding`). What the server wrote is never changed. |
| `Hint` | What may fix it, or `""`, with the Go names too. |
| `ResultStatus` | What the server said, for `StatusServer`: its *Result Status*; 0 otherwise. |
| `ResultReason` | Its *Result Reason* (`kmipkit.ResultReasonItemNotFound`...), which prints as its name; 0 otherwise. |
| `ResultMessage` | Its *Result Message*; `""` otherwise. |
| `CorrelationValue` | For `StatusPending`, what to give to *Poll*; `nil` otherwise. |
| `NothingWasSent` | Whether it is certain the server received nothing. False once a call that sends several requests (`Retire`, `Rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). |
| `ConnectionFailure` | Whether the connection is what failed. |
| `NotInVersion` | Whether the request uses what the connection's KMIP version lacks. |
| `ClosedHere` | Whether the `Connection` of a listener ended because this program closed it, and was not lost ([stopping](server-requests.md#stopping)). From 1.5.0 on. |
| `Values` | What the error knows as values, an `ErrorValues`, so that a program does not look for them in the text: `RequestedIdentifier` and `AnsweredIdentifier` (an answer about another object; they are whole, and the message has the first 128 characters of each), `UnreadableAttributes` (the tags of the attributes not read), `ServerVersions` (those the server offered when none is in common, as `"1.4"`), `Waited` (for a pool whose connections were all in use; in whole milliseconds: 0 if it was less than one, and negative for any other failure), `ItemName` with `KMIPVersion`, or with `Product` and `ProductVersion` (what that version of KMIP or of a vendor's product lacks), `ProductVersions` (those a profile knows, when it is asked for another), `Tag`, `ParentTag`, `ExpectedTag`, `ExpectedType` and `FoundType` (the item of a message that is not as KMIP defines it, the structure it is in, and what was expected), `Missing` and `Unexpected` (whether that structure lacks the item, or has it and should not, or more times than KMIP allows), `TTLVProblem` (a `TTLVProblem`), `TTLVOffset` and `TTLVValue` (what is wrong with the TTLV, at which byte, and the number it is about), `ItemPath` (where a JSON or XML document is wrong), `Problem` (what is wrong with a value, a document or a profile, without where), `Step` (what a call of several requests was doing when it stopped; `Interrupted`, `During`, `MayRepeat`, `Done` and `Left` say what it had done and what it left in the server, from 2.0.0 on), and `ProfileFile`, `ProfileLine`, `ProfileColumn` and `ProfileKey` (where a profile is wrong). `Setting` is the setting of TLS that cannot be used, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is not of the failure is empty or 0 (`TTLVOffset` is then -1). Nil if the failure has none of them. |
| `Problems` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. A slice of `LoadProblem`. |
| `Sent` | A `*Sent`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. `nil` if the server did not refuse it, or if the library did not write it. From 1.6.0 on. |

| `Values.TTLVProblem` | What is wrong with the TTLV |
|---|---|
| `TTLVProblemTruncated` | The bytes end in the middle of an item. |
| `TTLVProblemTrailingBytes` | Bytes remain after the message. |
| `TTLVProblemTooLarge` | The message is larger than MaxMessageSize, or an item to send than 4 GiB. |
| `TTLVProblemTooDeep` | Structures are nested deeper than MaxDepth. |
| `TTLVProblemInvalidTag` | The tag is in a range KMIP leaves unused. |
| `TTLVProblemUnknownItemType` | The type is not one of KMIP. |
| `TTLVProblemInvalidLength` | The type of the item cannot have that length. |
| `TTLVProblemInvalidBoolean` | A boolean is neither 0 nor 1. |
| `TTLVProblemInvalidUTF8` | A text is not UTF-8. |
| `TTLVProblemStructureOverrun` | What a structure contains does not end where it does. |
| `TTLVProblemNotAStructure` | The message does not start with a structure. |
| `TTLVProblemTooManyItems` | The message has more items than MaxMessageItems. From 1.6.0 on. |

and what is asked with a method:

| Method of `*Error` | Gives |
|---|---|
| `Origin()` | `OriginServer` or `OriginLibrary` ([above](#the-servers-or-the-librarys)). |
| `Detail()` | The technical detail, apart from the message: what OpenSSL or the operating system said, where in the server's answer the problem is; `""` if there is nothing to add. Never a secret. |
| `UnreadAnswer()` | The start of an answer that could not be read, when `KeepUnreadAnswer` asked for it; `nil` otherwise ([below](#an-answer-that-cannot-be-read)). |
| `UnreadEncoding()` | The encoding that answer arrived in, kept or not; `false` for any other error. From 1.6.0 on. |

`err.Error()` is the message, the same text Rust's `Display`, Java's
`getMessage()`, C#'s `Message` and the `message` of Python and Node.js give
(C++'s `what()` adds the hint after it): it starts with where the error
comes from, so a log line that has only the error says it. The kind is not
in it: a program that logs it writes `failure.Kind` too.

<!-- go-error: not-found-object -->
```text
error: KMIP server: Get refused (Item Not Found): "no object nothing"
hint: no object has that identifier for this client: `Client.Locate` finds objects by name or other attributes.
```

## Was anything sent?

The question that matters after a failed *Create* or *Destroy* is whether
the server may have done it:

```go
func createOnce(ctx context.Context, client *kmipkit.Client, request *kmipkit.CreateRequest, name string) (kmipkit.ID, error) {
	created, err := client.Create(ctx, request)
	if err == nil {
		return created.UniqueIdentifier, nil
	}
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.NothingWasSent {
		return kmipkit.ID{}, err // the request never left: asking again cannot make a second key
	}
	if failure.ConnectionFailure {
		// The connection failed or timed out half way. Was it made? The name tells.
		found, lookErr := client.Locate(ctx, &kmipkit.LocateRequest{
			Attributes: kmipkit.NewAttributes().AddName(name, kmipkit.NameTypeUninterpretedTextString),
		})
		if lookErr == nil && len(found.UniqueIdentifiers) > 0 {
			return found.UniqueIdentifiers[0], nil
		}
	}
	return kmipkit.ID{}, err
}
```

The library already repeats what is safe to repeat
([connections.md](../connections.md#what-is-sent-again-and-what-is-not)):
an error that reaches the program is for a request it did not, or could
not, retry. A context that ended before the call is also "nothing sent",
and its `*Error` says so (`StatusCancelled`, with
[`NothingWasSent`](concurrency.md#whether-it-had-been-sent)).

## What the server said

When the server understood the request and refused it, the kind is
`StatusServer` and the error has the three things KMIP returns:

```go
func findKey(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (kmipkit.Secret, error) {
	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: key})
	var failure *kmipkit.Error
	if errors.As(err, &failure) && failure.Kind == kmipkit.StatusServer &&
		failure.ResultReason == kmipkit.ResultReasonItemNotFound {
		return nil, nil // no such key
	}
	if err != nil {
		return nil, err
	}
	defer got.Wipe()
	return kmipkit.ObjectKeyBytes(got.Object, client.Version())
}
```

`ResultMessage` is the server's own text and differs between servers:
decide by the reason. An operation the server does not have reads:

<!-- go-error: not-supported -->
```text
error: KMIP server: Check refused (Operation Not Supported): "Check is not supported"
hint: the server does not offer what the request asks. `Client.Query` with `QueryFunctionQueryOperations` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

## An answer that cannot be read

An answer that arrived whole and is not valid TTLV, or is JSON or XML that
is not KMIP, fails with `StatusInvalidResponse`: the message says what was found, and `Detail()`
where in the answer. To see the answer itself, ask the
connection (`Options.KeepUnreadAnswer`), one call (`CallOptions`) or a
batch to keep its start ([settings](settings.md#an-answer-that-cannot-be-read)):

```go
func whatTheServerSent(ctx context.Context, client *kmipkit.Client, request kmipkit.Request) error {
	// Only while diagnosing: the answer can hold secrets.
	err := client.SendWith(ctx, request, nil, &kmipkit.CallOptions{KeepUnreadAnswer: 4096})
	var failure *kmipkit.Error
	if errors.As(err, &failure) {
		if answer := failure.UnreadAnswer(); answer != nil {
			defer answer.Wipe()
			fmt.Fprintf(os.Stderr, "%d bytes of %v:\n%s\n", answer.Length(), answer.Encoding(), answer.Text())
		}
	}
	return err
}
```

| Method of `*UnreadAnswer` | Gives |
|---|---|
| `Encoding()` | The encoding it arrived in: `EncodingTTLV`, `EncodingJSON` or `EncodingXML`. |
| `Bytes()` | The start that was kept, exactly as it arrived: a `Secret`. |
| `Length()` | The length of the whole answer. |
| `Truncated()` | Whether only its start was kept: `len(Bytes())` is less than `Length()`. |
| `Text()` | The answer for a person: JSON and XML as they are (a byte that is not UTF-8 as U+FFFD), TTLV in upper-case hexadecimal (`42007B01...`), and, when truncated, a last line `[truncated: 9 of 93 bytes kept]`. |
| `Wipe()` | Overwrites the bytes and the text it holds with zeros. |

It can hold secrets: the key of a *Get*, a password. `fmt` prints an
`UnreadAnswer`, with every verb, and `encoding/json` encodes it, as its
encoding and sizes only:
`UnreadAnswer{encoding: JSON, length: 93, kept: 9, bytes: <redacted>}`.
It is not a field of `Error`, so printing the error does not show it
either. `Bytes()` and `Text()` are the only ways to it; what they return
is the program's to keep out of logs
([secrets](safety.md#secrets)).

## Every kind

| `Status` | Number | `String()` | It means | Sent? |
|---|---|---|---|---|
| `StatusOK` | 0 | `OK` | Not a failure: no `*Error` has it. | |
| `StatusConfiguration` | 1 | `CONFIGURATION` | A setting cannot be used: a file that cannot be read, a certificate or key that is not PEM, a cipher list OpenSSL refuses, a host that is not a name or an address alone (`kms.example.com:5696`). A key that cannot be used as asked: sealed data under a KMS key the [envelope](envelope.md) does not accept, a key that [tokens](jwt.md#errors), [`crypto/tls`](platform-keys.md), [a cloud](byok.md) or [a transfer](transfer.md) cannot use. | No, but for a key that does not sign, a signature that cannot be checked here, or an [envelope](envelope.md) or a [transfer](transfer.md) that fails after its first request. Of a key, an envelope, a cloud or a transfer, `NothingWasSent` is true only if it came before any request (from 2.0.0 on; false before). |
| `StatusConnection` | 2 | `CONNECTION` | The connection could not be opened, or was lost while in use; for a client or an asynchronous pool over a transport of the program's own (`ClientOver`, `AsyncPoolOver`), every call after an exchange that failed. | Perhaps. |
| `StatusTimeout` | 3 | `TIMEOUT` | The server did not answer in the time allowed (`Options.Timeout` for each read and write, `Options.ExchangeTimeout` for a whole exchange). From `listener.Accept()`: no server connected in the `AcceptTimeout` (5 minutes by default); the listener is still usable, accept again. | Perhaps (nothing, from `Accept`, or if it was the connection or its TLS handshake that took too long: `NothingWasSent`). |
| `StatusTLS` | 4 | `TLS` | The TLS handshake failed: a certificate one end did not accept, or no shared version or cipher suite. From `listener.Accept()`: of one server that connected; the listener is still usable, accept again. | No. |
| `StatusInvalidRequest` | 5 | `INVALID_REQUEST` | The request cannot be written in the connection's KMIP version or in its XML (a control character in a text), is too large, or uses what the declared product lacks. | No. |
| `StatusInvalidResponse` | 6 | `INVALID_RESPONSE` | What arrived is not a valid KMIP response to the request: invalid TTLV, JSON or XML that is not KMIP in that encoding, or an attribute that is not as KMIP defines it ([troubleshooting](troubleshooting.md#the-server-answers-something-the-library-does-not-read)), or a response about another object than the one the request named ([troubleshooting](troubleshooting.md#the-response-is-about-another-object); `IdentifierCheck: kmipkit.IdentifierCheckOff` stops the comparison, [settings](settings.md#a-response-about-another-object)). Also a signature that the public key does not verify (`JWSKey`, `SigningKey`), and a key that was not wrapped as `BYOKWrap` asked. | Yes. |
| `StatusServer` | 7 | `SERVER` | The server refused or failed. | Yes. |
| `StatusPending` | 8 | `PENDING` | The server will perform the request later: not a failure ([batches](batches.md#asynchronous-operations)). | Yes. |
| `StatusNotPerformed` | 9 | `NOT_PERFORMED` | A request of a batch the server skipped after an earlier one failed. | Yes, and not done. |
| `StatusPoolTimeout` | 10 | `POOL_TIMEOUT` | Every connection of the pool was in use for as long as `Options.PoolWait` allows. | No. |
| `StatusNoCommonVersion` | 11 | `NO_COMMON_VERSION` | The server offers none of the KMIP versions the client may speak. | Only *Discover Versions*. |
| `StatusHTTP` | 12 | `HTTP` | The HTTPS request was answered with a status other than 200, or with something that is not HTTP. | Perhaps. |
| `StatusListenerClosed` | 13 | `LISTENER_CLOSED` | `listener.Accept()` or `listener.Incoming()` on a listener that was closed (`listener.Close()`), before or while it waited. Not a failure: the end of accepting. | No. |
| `StatusRefused` | 14 | `REFUSED` | The request hook (`Options.RequestHook`) refused the request, or gave back one that changes what the program wrote; its reason is in the message ([checking requests](request-hook.md)). | No, but for a call that sends several requests (`Retire`, `Rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `NothingWasSent` says (from 1.6.0 on). |
| `StatusIntegrity` | 15 | `INTEGRITY` | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. From `OpenBlindIndex`, also what is not a key that `NewBlindIndexKeyForAnyColumn` gave. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing. |
| `StatusPlanChanged` | 16 | `PLAN_CHANGED` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read. |
| `StatusInvalidArgument` | 100 | `INVALID_ARGUMENT` | The program gave something that cannot be passed on: no host in the options, a field the operation requires left out, a text with a zero byte, a nil request, a response of another operation, a negative size, a product the library has no tables for, a profile the library does not have or a version not written `major.minor.patch` (`FindProfile`), a profile file that cannot be read or is refused, or that lacks the version asked for (`LoadProfile`, `LoadProfileFile`, `ValidateProfile`), an object used after `Close` (except `listener.Accept()`, which fails with `StatusListenerClosed`). | No. |
| `StatusInternal` | 101 | `INTERNAL` | A defect of the library: it panicked, and the panic was caught at the C boundary. Only a function that returns a status gives it; a getter gives an empty value instead ([safety](safety.md#c-code-in-a-go-program)). | Not known. |
| `StatusCancelled` | 102 | `CANCELLED` | The program cancelled what `Go`, `GoRaw` or `GoBatch` gave, with `Pending.Cancel` ([contexts](concurrency.md#what-a-context-does)). No time ran out: that is `StatusTimeout`. Or the context of a call ended: `errors.Is` finds [the context's error](concurrency.md#whether-it-had-been-sent) in it. From 1.4.0 on. | Perhaps; `NothingWasSent` says if nothing of it had been sent. |

The sixteen from `StatusConfiguration` to `StatusPlanChanged` are the
library's kinds, the same in every language; what to do
about each is in
[diagnostics.md](../diagnostics.md#error-kinds). The last three exist
only across the C ABI. `StatusInvalidArgument` is a mistake of the program;
`StatusInternal` is a bug to report
([troubleshooting](troubleshooting.md#what-to-send-in-a-report)). A number
this package does not know (a kind added by a newer native library) keeps
its number and prints as `STATUS 99`: build the package against the
headers of the native library it runs with (the same commit, or that
release of `kmipkit_c`).

Some of the mistakes of the program, as they read:

<!-- go-error: no-host -->
```text
error: KMIPKit: host is required
```

<!-- go-error: zero-byte -->
```text
error: KMIPKit: a text holds a zero byte, which C cannot carry
```

<!-- go-error: closed-client -->
```text
error: KMIPKit: the client is closed
```

An object used after its `Close` is of kind `StatusInvalidArgument`, as every
mistake of the program. `errors.Is(err, kmipkit.ErrClosed)` (from 1.4.0 on) tells it
from the others.

and a request the connection's version does not have, refused before it is
sent (`NotInVersion` is true):

<!-- go-error: not-in-version -->
```text
error: KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client.Version` says, agreed with the server when connecting; what the request uses belongs to another.
```

## Errors that are not `*kmipkit.Error`

| Error | When |
|---|---|
| the error of an `io.Reader` or an `io.Writer` | `SealStream` and `OpenStream` return what the stream failed with, as it is ([streams](envelope.md#streams)). |
| `encrypted column customers.iban: ...` | An [encrypted column](field-encryption.md): it wraps the `*kmipkit.Error`, if there is one (`errors.As` finds it). There is none for a text that is not UTF-8, a column that is not base64, or a `NULL` scanned with `String`. |
| a panic: `kmipkit: the done channel of an asynchronous request is unbuffered` | `AsyncPool.Go` or `GoBatch` given an unbuffered channel: a mistake in the program, found the first time it runs. |
| a build error: `kmipkit needs cgo` | The package was built without cgo ([troubleshooting](troubleshooting.md#kmipkit-needs-cgo-cgo-is-off)). |

A `*kmipkit.Refusal` is not an error of the library: it is what a function
of a `Handler` returns to refuse a request of the server
([answering the server](server-requests.md#what-a-handlers-function-does)).

## Hints, and the names in them

`Hint` is advice for the person who writes or runs the program: a setting to
check, an option to turn on. It is not part of `Error()`, so that the
message stays what happened; print it next to the message, as the
examples do. It is `""` when there is nothing to add. Its text is for
people and may change between versions: do not match on it.

The library writes its messages and hints once, for all languages, and the
binding rewrites the names in them into Go's: a hint says `Options.CAFile`,
`Options.Timeout`, `Client.Locate`. A name with no Go equivalent stays as
the C ABI has it (`kmip_...`); that is a gap to report, not a different
error.

A hint of a refusal fits the connection it came on: it names a form of
JSON and XML (`MaskNames`, `EnumerationNames`) only on a connection in
JSON or XML, and the server's profile only on a connection that has none.
A request refused as malformed (*Invalid Message*, *Invalid Field*, or no
reason) on a connection in JSON or XML without a profile, when nothing
more precise is known, has a hint that says servers differ in the forms
they read. Every hint that names the profiles also names
`Client.DetectProfile`, which asks the server which product it is and
names its profile, built in or loaded
([connecting](connecting.md#detecting-the-profile-of-a-server)).

## What is not an error

- A signature or MAC that does not verify: the call succeeds with
  `ValidityIndicator` equal to `kmipkit.ValidityIndicatorInvalid`
  ([cryptography](cryptography.md#sign-and-verify)).
- *Locate* that finds nothing: an empty `UniqueIdentifiers`.
- A request of a batch that failed: `batch.Send` succeeds, and
  `results.Err(receipt)` returns that request's error.
- A panic in a trace function: it is recovered and logged, and the request
  goes on ([safety](safety.md#functions-the-library-calls)).

## In a log

`Error()`, `Message`, `Hint` and `Detail()` carry no key, data or password:
the library writes them without ([secrets](safety.md#secrets)). Nor does any verb of
`fmt` on an `*Error`: what `KeepUnreadAnswer` kept is given by
`UnreadAnswer()` alone, and that is not for a log. They do carry the
server's *Result Message*, identifiers of objects, host names and paths of
certificate files.

A `Status` is an `error` (so that `errors.Is` can take it), and `fmt`
prints an `error` with its `Error` method rather than `String`: the two
return the same name, so `fmt.Println(failure.Kind)` prints `SERVER`, as
`failure.Kind.String()` does; `%d` gives the number.

What the library does, each failure included, is in its own logs when they
are turned on ([the library's logs](diagnostics.md#the-librarys-logs)).
