# Diagnostics

Part of the [Node.js guide](../node.md). How to find out why something does
not work, in the order that usually finds it soonest. The same tools in every
language are in [diagnostics.md](../diagnostics.md); the failures met first
are in [troubleshooting](troubleshooting.md).

## The error and its hint

Print the whole error: `String(error)` has the message and the hint, which
names the setting or the method to look at, and `error.detail` what OpenSSL
or the operating system said ([errors](errors.md#what-a-kmiperror-says)).

## Checking and previewing a request

`validateRequest` makes every check `send` makes and sends nothing.
`previewRequest` gives the whole message as text, with the size of its Byte
Strings and not their value, and `(hidden)` in the place of a password:

<!-- node-example: bindings/node/tests/guide.ts#preview -->
```ts
const request = createAesKeyRequest(256, KeyPurpose.ENCRYPT, { name: 'backups' });
await client.validateRequest(request); // fails as send would, and sends nothing
console.log(await client.previewRequest(request));
```

<!-- node-output: guide#preview -->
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
        CryptographicUsageMask: Encrypt Decrypt
        Name
          NameValue: backups
          NameType: UninterpretedTextString
```

Both work without a server too, over a transport that sends nothing
([requests](requests.md#without-a-server)).

## Tracing every exchange

`trace` in the options, or `client.setTrace(function)` later, gives a
function an `Event` as each thing happens:

```ts
import { Client, EventKind, type Trace } from 'kmipkit';

const trace: Trace = (event) => {
  const messages: number[] = [EventKind.REQUEST, EventKind.RESPONSE, EventKind.CALL];
  if (messages.includes(event.kind)) console.debug(event.text);
  else console.warn(event.text);
};
const traced = await Client.connect({ ...options, trace });
await traced.close();
```

| `event.kind` | When | Also in the event |
|---|---|---|
| `EventKind.REQUEST` | A message is about to be sent | `message`: the message as text |
| `EventKind.RESPONSE` | A message arrived | `message`, `elapsedUs` |
| `EventKind.RECONNECTING` | The connection is opened again | `host`, `port` |
| `EventKind.RETRYING` | A request is sent again, or connecting is tried again | `attempt`, `attempts`, `error` |
| `EventKind.FAILED` | A call failed | `error`, `hint` |
| `EventKind.CALL` | A call ended, well or not: what [metrics](telemetry.md) are made of | `operation`, `durationUs`, `errorKind`, `resultReason`; `nothingWasSent` (from 1.6.0 on), of a call that was cancelled, whether it is certain that nothing of it was sent |
| `EventKind.POOL_WAITED` | A call waited for a connection of a pool | `durationUs` |

`event.text` is all of it as text.

- **It never shows** a key, data, an IV, a signature or a password: only
  the size of the first ones, and `(hidden)` for a password and for a vendor's text or
  number, which KMIP does not say what it is. It does show names, identifiers and numbers.
- It is told a moment after the thing happens, and nothing waits for it: a
  slow function delays the rest of the program, not the exchange. What it
  throws is a warning of the process.
- `setTrace(null)` stops it.

## The library's logs

The library can say what it does, for all the clients at once. The logs are
off by default. **Without touching the program**, to the standard error or to
a file:

```bash
KMIPKIT_LOG=debug node server.js
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log node server.js
```

From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

**From the program**, to a function, for the logger it has:

```ts
import { disableLogging, enableLogging, loggingLevel } from 'kmipkit';

enableLogging('info', ({ level, target, text }) => {
  console.error(level, target, text);
});
console.log(loggingLevel()); // 'info'; null when they are off
disableLogging();
```

| Level | What it adds |
|---|---|
| `error` | Each call that failed: its message, its kind and its hint |
| `warn` | What the library tolerated: a request sent again, a connection opened again |
| `info` | Connections opened and closed, pools, profiles, listeners |
| `debug` | Each request and response in short, the settings in force, the technical detail of each failure |
| `trace` | Each message as text without its secrets, and the steps of TLS |

A line (`LogLine`) starts with `conn=N call=M`, so that the lines of one
request can be told from the others. It never has a secret; it does have host
names and the names and identifiers of objects. What the program sets wins
over the environment, which is read once. The logs are of the whole process:
a worker thread that turns them on takes them from the function they had, and
once it ends their lines go nowhere until another thread turns them on. Do it
on the thread that lasts. `LogLevel` has the numbers that the
C library gives the levels; no function here takes them. More:
[the library's logs](../diagnostics.md#the-librarys-logs).

## The raw message

Every response keeps the message it was read from: `rawTtlv`, `rawJson` or
`rawXml`, whichever the connection uses. Unlike a trace it has everything,
key material included:

```ts
import { Encoding, Item } from 'kmipkit';

const got = await client.get(key);
const message = Item.decode(got.rawTtlv!, Encoding.TTLV);
console.log(message.describe()); // Byte Strings hidden
console.log(message.encode(Encoding.XML).length); // everything, in KMIP's XML
```

`client.sendRaw(request)` gives the payload of a response as an `Item`,
without reading it into a class: for a server that answers what KMIP does not
say.

## An answer that cannot be read

An answer that arrives whole and is not KMIP is an `InvalidResponse`, and no
trace shows it. To see what the server sent, keep its start:

<!-- node-example: bindings/node/tests/guide.ts#unread-answer -->
```ts
// While diagnosing: keep up to 64 bytes of an answer that cannot be read.
try {
  await client.discoverVersions({ call: { keepUnreadAnswer: 64 } });
} catch (error) {
  if (!(error instanceof InvalidResponse)) throw error;
  console.log(error.message);
  console.log(error.unreadAnswer); // only the encoding and the sizes
  console.log(error.unreadAnswer?.text);
}
```

<!-- node-output: guide#unread-answer -->
```text
KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
UnreadAnswer { encoding: JSON, length: 93, kept: 64, data: <redacted> }
{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"Tex
[truncated: 64 of 93 bytes kept]
```

It is off by default, and only for diagnosing: the answer can hold a key or a
password. Nothing prints it unless the program does. Do not write `data` or
`text` where others read, and turn it off again
([settings](settings.md#keeping-an-answer-that-cannot-be-read)).

## The versions in use

`libraryVersion()`, `opensslVersion()`, `abiVersion()` and `libraryPath()`
say which native library is loaded, and from where
([installation](install.md#how-the-library-is-found)).

## Whether the FIPS module is in use

From 1.5.0 on, `fipsState()` asks the OpenSSL that the library runs with, and gives a
`FipsState`: for the log
of a program when it starts, or to refuse to start without the module.

```ts
import { fipsState } from 'kmipkit';

const state = fipsState();
console.log('FIPS module in use:', state.inUse, state.opensslVersion);
if (state.providerLoaded) {
  console.log(state.providerName, state.providerVersion); // OpenSSL FIPS Provider 3.5.9
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
