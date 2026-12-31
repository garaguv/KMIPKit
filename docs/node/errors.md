# Errors

Part of the [Node.js guide](../node.md).

A call that fails rejects with a `KmipError`, of one of two sorts: a
`KmipServerError` (the server answered, and refused) or a `KmipLibraryError`
(there is no answer of the server to act on). A mistake of the program is a
`TypeError`, a `RangeError` or a `StateError` instead, before anything is
sent.

| To know | Read |
|---|---|
| Whether the server refused, or something failed before its answer | [The server's or the library's](#the-servers-or-the-librarys) |
| What each error means | [The errors](#the-errors) |
| What an error carries | [What a `KmipError` says](#what-a-kmiperror-says) |
| Whether the server may have done it | [Was anything sent?](#was-anything-sent) |
| How to see an answer that could not be read | [An answer that cannot be read](#an-answer-that-cannot-be-read) |
| What the program's own mistakes give | [The program's mistakes](#the-programs-mistakes) |
| What fails without an error | [What is not an error](#what-is-not-an-error) |
| What to catch | [What to catch](#what-to-catch) |

## The server's or the library's

<!-- node-example: bindings/node/tests/guide.ts#origin -->
```ts
try {
  const found = await client.get('no-such-key');
  console.log('found', found.uniqueIdentifier); // the server said yes
} catch (error) {
  if (error instanceof KmipServerError) {
    console.log('refused:', error.message); // the server answered, and says why
  } else if (error instanceof KmipLibraryError) {
    console.log('failed:', error.code, error.message); // there is no answer to act on
  } else {
    throw error;
  }
}
```

<!-- node-output: guide#origin -->
```text
refused: KMIP server: Get refused (Item Not Found): "no object no-such-key"
```

- **`KmipServerError`**: the server answered in KMIP, and its answer is not
  a success. The message starts with `KMIP server: ` and names the
  operation, the reason and the server's own words.
- **`KmipLibraryError`**: a setting, the network, TLS, a timeout, an answer
  that is not valid KMIP, the pool, the library's own refusal of a request.
  The message starts with `KMIPKit: `.

`error.origin` says the same as a value: `Origin.SERVER` or `Origin.LIBRARY`.
Which kind comes from where is the same in every language
([where an error comes from](../diagnostics.md#where-an-error-comes-from)).

## The errors

`ServerError`, `Pending` and `NotPerformed` are the server's; the others are
the library's. `kind` is a member of `Status`, the same number in every
language, and `code` its name (`'KMIP_TIMEOUT'`).

| Error | `kind` | Means | Reached the server? |
|---|---|---|---|
| `ConfigurationError` | `CONFIGURATION` | A setting cannot be used: a file that is not there, a key that cannot be read, a host that is not a name or an address alone | No, but for a key that does not sign, a signature that cannot be checked here, or an [envelope](envelope.md) or a [transfer](transfer.md) that fails after its first request. Of a key, an envelope, a cloud or a transfer, `nothingWasSent` is true only if it came before any request (from 2.0.0 on; false before). |
| `ConnectionFailure` | `CONNECTION` | The server cannot be reached, or the connection broke | `nothingWasSent` says |
| `TimeoutFailure` | `TIMEOUT` | The server did not answer in time. From `listener.accept()`: no server connected in time; accept again. | Maybe: `nothingWasSent` says |
| `TlsError` | `TLS` | The TLS handshake failed: the server's certificate is not trusted, or is for another name. From `Listener.accept`: of one server that connected; the listener is still usable, accept again. | No |
| `InvalidRequest` | `INVALID_REQUEST` | The request is not valid KMIP in the version in use (`isNotInVersion`), or uses what the declared product does not have | No |
| `InvalidResponse` | `INVALID_RESPONSE` | The answer is not a KMIP response that the library can read, or is about [another object](settings.md#a-response-about-another-object) | Yes: it may have done it |
| `ServerError` | `SERVER` | The server refused or failed: `resultReason` says why | Yes |
| `Pending` | `PENDING` | Not a failure: the server will do it later ([batches](batches.md#asynchronous-operations)) | Yes |
| `NotPerformed` | `NOT_PERFORMED` | In a batch: not done, because an earlier request failed | Yes, and not done |
| `PoolTimeout` | `POOL_TIMEOUT` | Every connection of the pool was in use for `poolWaitMs` | No |
| `NoCommonVersion` | `NO_COMMON_VERSION` | The server speaks none of the KMIP versions asked for | Only *Discover Versions* |
| `HttpError` | `HTTP` | The HTTPS server answered without a KMIP message | Maybe |
| `ListenerClosed` | `LISTENER_CLOSED` | `listener.accept()` on a listener that was closed: the end of accepting | No |
| `Refused` | `REFUSED` | The [request hook](request-hook.md) refused the request; its reason is in the message | No, but for a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) and is refused after the first: `nothingWasSent` says (from 1.6.0 on). |
| `Integrity` | `INTEGRITY` | Sealed data of the [envelope](envelope.md) does not open: it was changed, or the context or the key is another. One message for all, which does not say which. | *Decrypt* of the data key, perhaps |
| `PlanChanged` | `PLAN_CHANGED` | What a plan says is not so any more: the object of a [purge](../shortcuts.md#destroying-an-object-and-all-trace-of-it), the server or the connection is another, and the message says how. From 2.0.0 on. Make another plan. | Only requests that read |
| `InvalidArgument` | `INVALID_ARGUMENT` | The program gave something only the library can check: a required field left out, a profile it does not have | No |
| `InternalError` | `INTERNAL` | A defect of the library, to report | Maybe |
| `CancelledError` | `CANCELLED` | The program cancelled the request with the `signal` of its call, whose `reason` is the `cause` ([cancelling](concurrency.md#cancelling-a-request)) | Maybe: `nothingWasSent` says |

## What a `KmipError` says

<!-- node-example: bindings/node/tests/guide.ts#server-error -->
```ts
try {
  await client.get('no-such-key');
} catch (error) {
  if (!(error instanceof ServerError)) throw error;
  console.log(String(error)); // the message, and the hint on a line of its own
  console.log(error.code, error.resultReason === ResultReason.ITEM_NOT_FOUND);
  console.log(error.resultMessage); // the server's own words
  console.log('nothing was sent:', error.nothingWasSent);
}
```

<!-- node-output: guide#server-error -->
```text
ServerError: KMIP server: Get refused (Item Not Found): "no object no-such-key"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
KMIP_SERVER true
no object no-such-key
nothing was sent: false
```

| Field | |
|---|---|
| `kind`, `code`, `origin` | The `Status`, its name, and whose it is |
| `message` | What happened, in English |
| `hint` | What may fix it, or `null`. `String(error)` puts it on a second line. |
| `detail` | What OpenSSL or the operating system said, or where in the answer the problem is; or `null`. It is not in the message: write it in a log. |
| `resultStatus`, `resultReason`, `resultMessage` | The server's *Result Status*, *Result Reason* (`ResultReason`) and *Result Message*: `0`, `0` and `null` if the error is not the server's |
| `correlationValue` | Of a `Pending`, what to give to *Poll*; empty otherwise |
| `nothingWasSent` | Whether it is certain that the server received nothing. False once a call that sends several requests (`retire`, `rewrap`, a transfer, a task of [crypto-agility](agility.md)) has sent one, whatever stops it (from 1.6.0 on). |
| `isConnectionFailure` | Whether the connection is what failed |
| `isNotInVersion` | Whether the request uses what the KMIP version of the connection does not have |
| `closedHere` | Whether an `AcceptedConnection` ended because this program closed it, and was not lost ([the listener](server-requests.md)). From 1.5.0 on. |
| `values` | What the error knows as values, an `ErrorValues`, so that a program does not look for them in the text: `requestedIdentifier` and `answeredIdentifier` (an answer about another object; they are whole, and the message has the first 128 characters of each), `unreadableAttributes` (the tags of the attributes not read), `serverVersions` (those the server offered when none is in common, as `"1.4"`), `waitedMs` (for a pool whose connections were all in use; in whole milliseconds, what is less than one is left out), `itemName` with `kmipVersion`, or with `product` and `productVersion` (what that version of KMIP or of a vendor's product lacks), `productVersions` (those a profile knows, when it is asked for another), `tag`, `parentTag`, `expectedTag`, `expectedType` and `foundType` (the item of a message that is not as KMIP defines it, the structure it is in, and what was expected), `missing` and `unexpected` (whether that structure lacks the item, or has it and should not, or more times than KMIP allows), `ttlvProblem` (a `TtlvProblem`), `ttlvOffset` and `ttlvValue` (what is wrong with the TTLV, at which byte, and the number it is about, a `bigint` that `JSON.stringify` writes as a text), `itemPath` (where a JSON or XML document is wrong), `problem` (what is wrong with a value, a document or a profile, without where), `step` (what a call of several requests was doing when it stopped; `interrupted`, `during`, `mayRepeat`, `done` (each a `Done`) and `left` (a `Left`) say what it had done and what it left in the server, from 2.0.0 on), and `profileFile`, `profileLine`, `profileColumn` and `profileKey` (where a profile is wrong). `setting` is the setting of TLS that cannot be used, by [a word that is the same in every language](../tls-recipes.md#which-setting-is-wrong) (from 1.5.0 on). What is not of the failure is `null`, empty or 0. `null` if the failure has none of them. |
| `problems` | All that is wrong in the file of a vendor that was refused ([your own vendor](vendors.md#defining-your-own-vendor)), one by one: its line, its column, its key and what it is; of a profile, the first thing only. From 1.6.0 on. An array of `LoadProblem`. |
| `sent` | A `SentRequest`: how the request that the server refused was written: its operation, the encoding, the settings in use (those of the call, then of the connection, then of its profile) and the profile. It tells whether a setting may be why. `null` if the server did not refuse it, or if the library did not write it. From 1.6.0 on. |
| `unreadAnswer` | [Below](#an-answer-that-cannot-be-read); or `null` |
| `unreadEncoding` | The encoding (`Encoding`) that answer arrived in, kept or not; or `null`. From 1.6.0 on. |

The texts are for people and change between versions: decide by the class,
`kind` and `resultReason`, not by `resultMessage`, which differs between
servers. The names in a hint are those of this package (`Client.locate`,
`Options.timeoutMs`). No error holds key material, nor has the data of the
call in its `cause`: the library's messages name tags and identifiers, never
values, and the *Result Message* is what the server chose to write.

A program can make one, for a test: `new TimeoutFailure('...')`. Its other
fields are the second argument (`KmipErrorFields`).

## Was anything sent?

The question after a failed *Create* or *Destroy* is whether the server may
have done it. `nothingWasSent` is true only when it is certain that it did
not:

```ts
import { KeyPurpose, KmipError } from 'kmipkit';

async function createOnce(name: string): Promise<string> {
  try {
    return String((await client.createAesKey(256, KeyPurpose.ENCRYPT, { name })).uniqueIdentifier);
  } catch (error) {
    if (!(error instanceof KmipError) || !error.isConnectionFailure) throw error;
    if (!error.nothingWasSent) {
      // The connection failed half way. Was it made? The name tells.
      const found = await client.locate({ name });
      if (found.uniqueIdentifiers?.[0]) return String(found.uniqueIdentifiers[0]);
    }
    throw error;
  }
}
```

The library already sends again what is safe to send again
([connections.md](../connections.md#what-is-sent-again-and-what-is-not)): an
error that reaches the program is of a request that it did not, or could not,
repeat.

## An answer that cannot be read

With `keepUnreadAnswer`
([settings](settings.md#keeping-an-answer-that-cannot-be-read)), an
`InvalidResponse` keeps the start of the answer in `unreadAnswer`, an
`UnreadAnswer`:

| Field | |
|---|---|
| `encoding` | The `Encoding` it arrived in |
| `data` | The start that was kept, exactly as received |
| `length`, `isTruncated` | The length of the whole answer, and whether only its start was kept |
| `text` | The answer for a person: JSON and XML as they are, TTLV in hexadecimal |

It can hold a key or a password. `console.log` of the error, or of the
`UnreadAnswer`, shows only the encoding and the sizes: only `data` and `text`
give the rest. How to use it: [diagnostics](diagnostics.md#an-answer-that-cannot-be-read).

## The program's mistakes

| Error | When |
|---|---|
| `TypeError` | A value of the wrong type (a `string` where bytes go), a field that does not exist, a required argument left out |
| `RangeError` | A value out of range (a port of 70000), a zero byte in a text |
| `StateError`, `code` `'ERR_KMIP_CLOSED'` | A client, a pool or another object used after `close()` |
| `StateError`, `code` `'ERR_KMIP_REENTRANT'` | A client used from a function that the same call is waiting for (a request hook, a transport, a handler): it would wait for itself for ever |
| `LibraryError`, `code` `'ERR_KMIP_LIBRARY'` | The native library cannot be loaded, or has another ABI ([troubleshooting](troubleshooting.md#the-library-is-not-found)) |
| `LibraryError`, `code` `'ERR_KMIP_LIBRARY_FEATURE'` | The library loaded was built without the asynchronous pool or the probe, and one of them is used |

These are not a `KmipError` and have no `nothingWasSent`: nothing was sent.

What a function of a handler throws refuses the request of the server
([answering the server](server-requests.md)). What a trace or a log function
throws has nobody waiting for it:
it is a warning of the process (`process.on('warning')`), named
`KmipkitWarning`, and the call goes on. That of a trace says `a trace failed;
the call goes on`, with what it threw.

## What is not an error

- A signature or a MAC that does not verify: `validityIndicator` is
  `ValidityIndicator.INVALID` ([cryptography](cryptography.md#sign-and-verify)).
- *Locate* that finds nothing: `uniqueIdentifiers` is `null` or empty.
- A request of a batch that failed: `batch.send()` resolves, and
  `results.get(receipt)` throws the error of that request
  ([batches](batches.md#each-request-has-its-own-outcome)).

## What to catch

```ts
import { KmipLibraryError, KmipServerError, ResultReason } from 'kmipkit';

async function findKey(identifier: string): Promise<Buffer | null> {
  try {
    const got = await client.get(identifier);
    return got.object?.keyBytes(client.version) ?? null;
  } catch (error) {
    if (
      error instanceof KmipServerError &&
      error.resultReason === ResultReason.ITEM_NOT_FOUND
    ) {
      return null; // the server says there is none
    }
    if (error instanceof KmipLibraryError) {
      console.error(String(error), error.detail); // the KMS cannot be used now
    }
    throw error;
  }
}
```
