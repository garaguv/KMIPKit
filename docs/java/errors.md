# Exceptions

Part of the [Java guide](../java.md). Every failure of the library or of
the server is a `KmipException`. It is unchecked (`RuntimeException`), so no
method declares it; this page is where they are declared instead.

## The server's or the library's

A call that works returns its response. One that does not throws one of two
exceptions, both a `KmipException`, and the first question is which:

```java
try {
    client.send(new GetRequest().uniqueIdentifier(key));
} catch (KmipServerException refused) {
    // The server answered, and refused: resultReason() says why.
    System.err.println(refused.getMessage());
} catch (KmipLibraryException failed) {
    // No KMIP answer to act on: kind() says what failed.
    System.err.println(failed.getMessage());
}
```

- **`KmipServerException`**: the server answered in KMIP, and its answer is
  not a success. It refused or failed (`SERVER`), it is doing it later
  (`PENDING`), or it skipped it in a batch (`NOT_PERFORMED`). The message
  starts with `KMIP server: ` and names the operation, the reason and the
  server's own words.
- **`KmipLibraryException`**: there is no KMIP answer to act on. Every
  other kind: a setting, the network, TLS, a timeout, an answer that is not
  valid KMIP, the pool, the library's own refusal of a request. The message
  starts with `KMIPKit: `.

`catch (KmipException error)` still catches both, and `error.origin()` says
which it is as a value, `Origin.SERVER` or `Origin.LIBRARY`, for a program
that holds an exception instead of catching it (the one of a batch, the
cause of a `CompletionException`). `new KmipException(kind, message)`, for
a test double, keeps working: its origin is that of its kind. Which kind
comes from where is the same in every language
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).

## Three questions, three methods

```java
try {
    client.send(new GetRequest().uniqueIdentifier(key));
} catch (KmipException error) {
    System.err.println("error: " + error.getMessage());    // what happened
    if (error.hint() != null) {                            // what may fix it, when the library can tell
        System.err.println("hint: " + error.hint());
    }
    switch (error.kind()) {                                // what to do about it
        case CONNECTION, TIMEOUT -> System.err.println("the server may be down: try later");
        case SERVER -> System.err.println("the server said no: read why");
        default -> throw error;
    }
}
```

`ErrorKind` is the stable part: each kind has a number that never changes
(`kind.number()`), the same in every language
([error kinds](../diagnostics.md#error-kinds)). Decide by the
kind first; look at the rest only for what the kind does not say.

| Method | Gives |
|---|---|
| `kind()` | The `ErrorKind`. |
| `origin()` | `Origin.SERVER` or `Origin.LIBRARY` ([above](#the-servers-or-the-librarys)). |
| `isServer()`, `isLibrary()` | Whether the origin is the one or the other. |
| `getMessage()` | What happened, as text for a person. It starts with `KMIP server: ` or `KMIPKit: `. |
| `hint()` | What may fix it, or null. |
| `detail()` | The technical detail, apart from the message: what OpenSSL or the operating system said, where in the server's answer the problem is; null if there is nothing to add. Never a secret. |
| `resultStatus()`, `resultReason()`, `resultMessage()` | What the server said, for the kind `SERVER`; 0, 0 and null otherwise. |
| `correlationValue()` | For the kind `PENDING`, what to give to *Poll*; empty otherwise. |
| `nothingWasSent()` | Whether it is certain the server received nothing. False once a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). |
| `closedHere()` | Whether the `Connection` of a listener ended because this program closed it, and was not lost ([stopping](server-requests.md#stopping)). From 1.5.0 on. |
| `isConnectionFailure()` | Whether the connection is what failed. |
| `isNotInVersion()` | Whether the request uses what the connection's KMIP version lacks. |
| `values()` | What the error knows as values, an `ErrorValues`, so that a program does not look for them in the text: `requestedIdentifier` and `answeredIdentifier` (an answer about another object; they are whole, and the message has the first 128 characters of each), `unreadableAttributes` (the tags of the attributes not read), `serverVersions` (those the server offered when none is in common, as `"1.4"`), `waited` (for a pool whose connections were all in use; in whole milliseconds, what is less than one is left out), `itemName` with `kmipVersion`, or with `product` and `productVersion` (what that version of KMIP or of a vendor's product lacks), `productVersions` (those a profile knows, when it is asked for another), `tag`, `parentTag`, `expectedTag`, `expectedType` and `foundType` (the item of a message that is not as KMIP defines it, the structure it is in, and what was expected), `missing` and `unexpected` (whether that structure lacks the item, or has it and should not, or more times than KMIP allows), `ttlvProblem` (a `TtlvProblem`; `UNKNOWN` is one of a newer kmipkit_c), `ttlvOffset` and `ttlvValue` (what is wrong with the TTLV, at which byte, and the number it is about), `itemPath` (where a JSON or XML document is wrong), `problem` (what is wrong with a value, a document or a profile, without where), `step` (what a call of several requests was doing when it stopped; `interrupted`, `during`, `mayRepeat`, `done` and `left` say what it had done and what it left in the server, from 2.0.0 on), and `profileFile`, `profileLine`, `profileColumn` and `profileKey` (where a profile is wrong). `setting` is the setting of TLS that cannot be used, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is not of the failure is null, empty or 0 (`ttlvOffset` is then -1). Empty if the failure has none of them. |
| `problems()` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. A list of `LoadProblem`. |
| `sent()` | A `Sent`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. Empty if the server did not refuse it, or if the library did not write it. From 1.6.0 on. |
| `unreadAnswer()` | For the kind `INVALID_RESPONSE`, the start of the answer that could not be read, if the call was told to keep it ([below](#the-answer-that-could-not-be-read)); empty otherwise. It can hold secrets. |
| `unreadEncoding()` | The encoding that answer arrived in, kept or not; empty for any other failure. From 1.6.0 on. |
| `status()`, `statusName()` | The number and short name of the kind (`7`, `"SERVER"`), as the C ABI has them. |
| `toString()` | `KmipServerException[SERVER]: the message (hint: the hint)`, for a log. |

## The answer that could not be read

An answer that arrived whole and cannot be read (TTLV that is not valid,
JSON or XML that is not KMIP) is an `INVALID_RESPONSE` whose message says
what was found, and `detail()` where, not the answer. To have the answer, the call is
told to keep its start: `keepUnreadAnswer(bytes)` on the options, on a
`Call` or on a `Batch`, or in a `Settings`
([settings](settings.md#an-answer-that-cannot-be-read)). It is off unless a
program turns it on.

```java
static void showUnread(Client client, QueryRequest request) {
    try {
        client.send(request, new Call().keepUnreadAnswer(4096));
    } catch (KmipException error) {
        error.unreadAnswer().ifPresent(answer -> {
            System.err.println(answer);          // UnreadAnswer[encoding=JSON, length=93, kept=93, bytes=<redacted>]
            System.err.println(answer.text());   // the answer itself: only while diagnosing
            answer.erase();
        });
    }
}
```

| `UnreadAnswer` | Gives |
|---|---|
| `encoding()` | The `Encoding` the answer arrived in. |
| `bytes()` | The start that was kept, exactly as it arrived: the object's own array, not a copy. |
| `length()` | The length of the whole answer, in bytes. |
| `isTruncated()` | Whether only its start was kept: fewer bytes than `length()`. |
| `text()` | For a person: JSON and XML as they are (what is not UTF-8 as U+FFFD), TTLV in upper-case hexadecimal (`42007B01...`), and, if only the start was kept, a last line `[truncated: 9 of 93 bytes kept]`. |
| `erase()` | Fills the bytes and the text it holds with zeros. |
| `toString()` | The encoding and the sizes only: `UnreadAnswer[encoding=JSON, length=93, kept=9, bytes=<redacted>]`. |
| `UnreadAnswer.MAX` | The most bytes kept, 1 MiB (1048576): a larger limit keeps this many. |

The answer can hold secrets: the key of a *Get*, a password. Nothing else
shows it: not `getMessage()`, `hint()` or `toString()` of the exception,
not a trace event. It is a field the serialization of the exception leaves
out. What a program does with `bytes()` and `text()` is its own: do not
log them; `erase()` when done, knowing that a `String` from `text()`
cannot be erased ([secrets](safety.md#secrets)).

## Was anything sent?

The question that matters after a failed *Create* or *Destroy* is whether
the server may have done it:

```java
static Id createOnce(Client client, CreateRequest request, String name) {
    try {
        return client.send(request).uniqueIdentifier();
    } catch (KmipException error) {
        if (error.nothingWasSent()) {
            throw error;       // the request never left: asking again cannot make a second key
        }
        if (error.isConnectionFailure()) {
            // The connection failed or timed out half way. Was it made? The name tells.
            List<Id> found = client.send(new LocateRequest()
                .attributes(new Attributes().addName(name))).uniqueIdentifiers();
            if (!found.isEmpty()) {
                return found.get(0);
            }
        }
        throw error;
    }
}
```

The library already repeats what is safe to repeat
([connections.md](../connections.md#what-is-sent-again-and-what-is-not)):
an exception that reaches the program is for a request it did not, or could
not, retry.

## What the server said

When the server understood the request and refused it, the kind is `SERVER`
and the exception has the three things KMIP returns:

```java
static byte[] find(Client client, String key) {
    try {
        return client.keyBytes(client.send(new GetRequest().uniqueIdentifier(key)).object());
    } catch (KmipException error) {
        if (error.kind() == ErrorKind.SERVER && error.resultReason() == ResultReason.ITEM_NOT_FOUND) {
            return null;
        }
        throw error;
    }
}
```

`resultReason()` is a value of `io.github.kmipkit.spec.ResultReason`;
`Kmip.valueName(Tag.RESULT_REASON, error.resultReason())` is its name.
`resultMessage()` is the server's own text and differs between servers:
decide by the reason. Two messages as they read:

```text
KMIP server: Get refused (Item Not Found): "no object nothing"
KMIP server: Check refused (Operation Not Supported): "Check is not supported"
```

## Every kind

| `ErrorKind` | Number | It means | Sent? |
|---|---|---|---|
| `CONFIGURATION` | 1 | A setting cannot be used: a file that cannot be read, a certificate or key that is not PEM, a cipher list OpenSSL refuses, a host that is not a name or an address alone (`kms.example.com:5696`). | No, but for a key that does not sign, a signature that cannot be checked here, or an [envelope](envelope.md) or a [transfer](transfer.md) that fails after its first request. Of a key, an envelope, a cloud or a transfer, `nothingWasSent()` is true only if it came before any request (from 2.0.0 on; false before). |
| `CONNECTION` | 2 | The connection could not be opened, or was lost while in use. | Perhaps. |
| `TIMEOUT` | 3 | The server did not answer in the time allowed. From `listener.accept()`: no server connected in the accept timeout (5 minutes by default); the listener is still usable, accept again. | Perhaps (nothing, from `accept()`, or if it was the connection or its TLS handshake that took too long: `nothingWasSent()`). |
| `TLS` | 4 | The TLS handshake failed: a certificate one end did not accept, or no shared version or cipher suite. From `listener.accept()`: of one server that connected; the listener is still usable, accept again. | No. |
| `INVALID_REQUEST` | 5 | The request cannot be written in the connection's KMIP version or in its XML (a control character in a text), is too large, or uses what the declared product lacks. | No. |
| `INVALID_RESPONSE` | 6 | What arrived is not a valid KMIP response to the request: not KMIP in the connection's version, an attribute not as KMIP defines it, or JSON or XML that arrived whole but is not KMIP in that encoding (`the server's answer is not KMIP in JSON: ...`), or a response about another object than the one the request named (`the server's answer is about the object ...`: the server may have done what was asked to either; `identifierCheck(IdentifierCheck.OFF)` on the options, a `Call` or a `Batch`, or in a `Settings` given to `ClientOptions.settings`, `Call.settings`, `Batch.settings` or `Client.setSettings`, stops the comparison: [settings](settings.md#server-compatibility), [decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)). `client.sendRaw` shows what the server sent, over TTLV for JSON or XML that is not KMIP; `keepUnreadAnswer` keeps an answer that cannot be read in `unreadAnswer()` ([above](#the-answer-that-could-not-be-read), [troubleshooting](troubleshooting.md#the-server-answers-something-the-library-does-not-read)). | Yes. |
| `SERVER` | 7 | The server refused or failed. | Yes. |
| `PENDING` | 8 | The server will perform the request later: not a failure ([batches](batches.md#asynchronous-operations)). | Yes. |
| `NOT_PERFORMED` | 9 | A request of a batch the server skipped after an earlier one failed. | Yes, and not done. |
| `POOL_TIMEOUT` | 10 | Every connection of the pool was in use for as long as `poolWait` allows. | No. |
| `NO_COMMON_VERSION` | 11 | The server offers none of the KMIP versions the client may speak. | Only *Discover Versions*. |
| `HTTP` | 12 | The HTTPS request was answered with a status other than 200, or with something that is not HTTP. | Perhaps. |
| `LISTENER_CLOSED` | 13 | `listener.accept()` or `listener.incoming()` on a listener that was closed (`listener.close()`), before or while it waited. Not a failure: the end of accepting. | No. |
| `REFUSED` | 14 | The request hook (`ClientOptions.requestHook`) refused the request, or gave back one that changes what the program wrote; its reason is in the message ([checking requests](request-hook.md)). | No, but for a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `nothingWasSent()` says (from 1.6.0 on). |
| `INTEGRITY` | 15 | Sealed data of [envelope encryption](envelope.md) does not open: it was changed, or the context or the KMS key is not the one it was sealed with, with one message for all, which does not say which; or it is not sealed data, and the message says what is wrong. From 1.1.0 on. | *Decrypt* of the data key, perhaps, which changes nothing. |
| `PLAN_CHANGED` | 16 | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read. |
| `INVALID_ARGUMENT` | 100 | The binding was given something it cannot pass on: no host in the options, a field the operation requires left out (`objectType: is required`, the setter's name), a text with a NUL character (U+0000) or half of a surrogate pair, an item whose tag is not one, a product the library has no tables for; a profile the library does not have, a version not written `major.minor.patch` (`Profile.find`), a profile file that cannot be read or is refused, or that lacks the version asked for (`Profile.fromFile`, `Profile.load`, `Profile.validate`). | No. |
| `INTERNAL` | 101 | A defect of the library: it panicked, and the panic was caught at the C boundary. Or the system gave the library no thread, for an `AsyncPool` or for the probe. | Not known after a panic; nothing if there was no thread (`nothingWasSent()`). |
| `CANCELLED` | 102 | The request was cancelled. A future that was cancelled ends with a `CancellationException` ([cancelling](concurrency.md#without-blocking-the-asynchronous-pool)); for a purge, a `waitFor` and data in parts the exception with this kind is among its causes (from 2.0.0 on). A `waitFor` that blocks throws it when its thread is interrupted or its pool is closed. And `TIMEOUT` is only for a time that ran out. From 1.4.0 on. | |

The first sixteen are the library's, the same in every language; what to do
about each is in
[diagnostics.md](../diagnostics.md#error-kinds). The last three exist
only across the C ABI. `INVALID_ARGUMENT` is a mistake of the program;
`INTERNAL`, if its message says that the library panicked, is a bug to report
([troubleshooting](troubleshooting.md#what-to-send-in-a-report)).

A number this jar does not know (a kind added by a newer native library)
is read as `INTERNAL`, and its number is not kept: one more reason to use
the native library the jar was generated against (the same commit, or that
release of `kmipkit_c`), not a newer one, when the kind matters.

## Exceptions that are not `KmipException`

A few mistakes of the program are reported with Java's own exceptions, as
Java programs expect:

| Exception | When |
|---|---|
| `IllegalStateException` | Using a `Client`, `Pool`, `AsyncPool`, `Batch`, `Listener`, `Incoming`, `Connection`, `Envelope` or `BlindIndex` after it was closed (`the client is closed`), except `listener.accept()` and `listener.incoming()`, which throw a `KmipException` of kind `LISTENER_CLOSED`. Using or closing an object from a function the library called during a call of that same object ([safety](safety.md#functions-the-library-calls)). `batch.send()` on a batch of an `AsyncPool`, `sendAsync()` on one of a `Client`. |
| `NullPointerException` | A null where a value is required: a null request, null options. |
| `IllegalArgumentException` | A `timeout`, `connectTimeout`, `exchangeTimeout`, `handshakeTimeout` or `messageTimeout` of zero; a negative `maxMessageSize`, `maxDepth` or size of a pool; a negative number or duration in the settings of an `Envelope`; a port outside 0 to 65535; a negative `keepUnreadAnswer`; a negative number or duration in a `Retry`; a `Receipt` given to the results of another batch; a certificate that is not of the key in `KmipKey.keyManager`, or none. |
| `UnsupportedOperationException` | `AsyncPool` or `Probe` with a native library built without the feature it belongs to ([troubleshooting](troubleshooting.md#a-library-built-without-a-feature)). |
| `UnsatisfiedLinkError` | The native library cannot be used: it was not found, is not a file, cannot be loaded as a library, has another ABI than the jar ([troubleshooting](troubleshooting.md#the-library-has-another-abi)), or native access is denied ([troubleshooting](troubleshooting.md#unsatisfiedlinkerror-the-library-is-not-found)). Every use of the binding in that JVM throws the same, with the file and the reason. |

From an `AsyncPool`, a `KmipException` arrives as the cause of a
`CompletionException` (`join()`) or an `ExecutionException` (`get()`);
`KmipException.from(failure)` unwraps it
([futures](concurrency.md#without-blocking-the-asynchronous-pool)).

`KmipRefusal` is not a failure of the library: it is what a function of a
`Handler` throws to refuse a request of the server
([answering the server](server-requests.md#what-a-handlers-function-does)).

## Hints, and the names in them

`error.hint()` is advice for the person who writes or runs the program: a setting
to check, an option to turn on. It is not part of `getMessage()`, so that
the message stays what happened; print it next to the message, as the
examples do. It is null when there is nothing to add. Its text is for
people and may change between versions: do not match on it.

A hint of a refusal fits the connection it came on: a form of JSON or XML
(`ClientOptions.maskNames(MaskNames.NUMBER)`) only on a connection in JSON
or XML whose request was written that way, and the server's profile only on
a connection that has none. A request refused as malformed (*Invalid
Message*, *Invalid Field*, or no reason) on a connection in JSON or XML
without a profile, when nothing more precise is known, has a hint that says
servers differ in the forms they read. Every hint that names the profiles
also names `Client.detectProfile()`, which asks the server which product it
is and names its profile, built in or loaded
([detecting a server's profile](connecting.md#detecting-a-servers-profile)).

The library writes its messages and hints once, for all languages, and the
binding rewrites the names in them into Java's: a hint says
`ClientOptions.caFile`, `ClientOptions.timeout`, `Client.locate`; the
message of an `INVALID_ARGUMENT` names the field it is about by its setter
(`objectType: is required`); a group of constants is its class
(`not one of Encoding.*` for the C ABI's `KMIP_ENCODING_*`). A name with no Java
equivalent stays as the C ABI has it (`kmip_...`); that is a gap to
report, not a different error.

## What is not an exception

- A signature or MAC that does not verify: the call succeeds with
  `validityIndicator()` equal to `ValidityIndicator.INVALID`
  ([cryptography](cryptography.md#sign-and-verify)).
- *Locate* that finds nothing: `uniqueIdentifiers()` is empty.
- A request of a batch that failed: `batch.send()` succeeds, and
  `results.get(receipt)` throws that request's exception.
- An exception thrown by a trace function: it is logged on the logger
  `io.github.kmipkit` as `a trace failed; the call goes on`, and the request
  goes on.

## In a log

`getMessage()`, `hint()`, `detail()` and `toString()` carry no key, data or password:
the library writes them without ([secrets](safety.md#secrets)), and they
never show the answer `unreadAnswer()` gives. They do
carry the server's *Result Message*, identifiers of objects, host names and
paths of certificate files.

What the library does, each failure included, is in its own logs when they
are turned on ([the library's logs](diagnostics.md#the-librarys-logs)).
