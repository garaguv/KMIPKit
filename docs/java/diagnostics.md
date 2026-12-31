# Diagnostics

Part of the [Java guide](../java.md). How to find out why something does
not work: the tools of [diagnostics.md](../diagnostics.md), which are
the same in every language, as Java spells them. The program that uses them
all is [`Diagnostics.java`](../../bindings/java/examples/Diagnostics.java).

| To find out | In Java |
|---|---|
| Whether the server refused, or there was no answer to act on | `catch (KmipServerException e)`, `catch (KmipLibraryException e)`: [exceptions](errors.md#the-servers-or-the-librarys) |
| What sort of failure it is, and what to do | `error.kind()`: [exceptions](errors.md#every-kind) |
| What may fix it | `error.hint()`: [below](#hints) |
| What OpenSSL or the system said | `error.detail()`: [exceptions](errors.md#three-questions-three-methods) |
| Whether a request is valid, and what would be sent, without a server | `client.validateRequest(request)`, `client.previewRequest(request)`: [below](#checking-and-previewing-a-request) |
| What was sent and what came back | `ClientOptions.trace(...)`: [below](#tracing-every-exchange) |
| What the library did: connections, pools, profiles, each request in short | `KMIPKIT_LOG=debug`, `-Dkmipkit.log=debug` or `Kmip.enableLogging`: [below](#the-librarys-logs) |
| The exact bytes the server sent | `response.rawTtlv()`: [below](#the-raw-message) |
| An answer that could not be read | `keepUnreadAnswer(bytes)`, then `error.unreadAnswer()`: [below](#an-answer-that-cannot-be-read) |

The failures met first, with what each looks like, are in
[troubleshooting](troubleshooting.md).

## Hints

```java
try {
    client.get(new GetRequest().uniqueIdentifier("there is no such object"));
} catch (KmipException error) {
    System.err.println("error: " + error.getMessage());
    if (error.hint() != null) {
        System.err.println("hint: " + error.hint());
    }
}
```

<!-- error: no-such-object -->
```text
error: KMIP server: Get refused (Item Not Found): "no object there is no such object"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

The hint is advice for the person who writes or runs the program, null when there
is nothing to add. The library writes it once for every language; the
binding puts Java's names in it (`Client.locate`, `ClientOptions.caFile`)
in place of the C ABI's. It is not part of `getMessage()`, and its words may
change between versions: print it, do not match on it
([exceptions](errors.md#hints-and-the-names-in-them)).

## Checking and previewing a request

```java
CreateRequest create = new CreateRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addName("backups"));
client.validateRequest(create);                      // throws if it cannot be sent on this connection
System.out.println(client.previewRequest(create));   // the message, as it would travel
client.create(create);
```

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
          NameValue: backups
          NameType: UninterpretedTextString
```

Neither sends anything, but both need a connected client: what is valid
depends on the KMIP version the connection agreed on. `validateRequest`
throws the `KmipException` that sending would throw before anything left:
the kind `INVALID_REQUEST` for what the version does not have, or for what
the declared product lacks; `INVALID_ARGUMENT` for a field the operation
requires that was not given. What it checks, and what it does not (what a
particular server supports), is in
[diagnostics.md](../diagnostics.md#checking-and-previewing-a-request).

A `Pool` has both too (from 1.4.0 on), and opens no connection: before the first
one, the request is checked for the newest version the options allow.

Both take a `Call` as a second argument, and `AsyncPool` has both too; the
preview is then written in the forms the call says
([settings](settings.md#a-call)). The preview is the whole message as text,
credentials included, without its secrets
([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

A [shortcut](shortcuts.md#checking-and-previewing) has the two as methods:
`client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").preview()` prints the same
message as above, and `.validate()` checks it, with the call the shortcut
was given.

## Tracing every exchange

```java
static Client traced(ClientOptions options) {
    System.Logger log = System.getLogger("kmip");
    return Client.connect(options.trace(event -> log.log(System.Logger.Level.DEBUG, event.text())));
}
```

The function is given an `Event` each time something happens. `event.text()`
is what to log: its first line says what happened, and the message sent or
received follows on the next lines:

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

kmip: response after 373.664us
ResponseMessage
  ...
    ResultStatus: OperationFailed
    ResultReason: ItemNotFound
    ResultMessage: no object there is no such object

kmip: failed: KMIP server: Get refused (Item Not Found): "no object there is no such object"
kmip: hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
kmip: call Get took 421.302us: SERVER (Item Not Found)
```

| `event.kind()` | When | Also in the `Event` |
|---|---|---|
| `REQUEST` | A request message is sent. | `message()`: the message alone. |
| `RESPONSE` | A response message arrived. | `message()`; `elapsedMicros()`, how long the server took. |
| `RECONNECTING` | The connection is opened again. | `host()`, `port()`. |
| `RETRYING` | A request is sent again ([what is](../connections.md#what-is-sent-again-and-what-is-not)), or connecting is tried again (`connectRetry`). | `attempt()`, `attempts()`, `error()`. |
| `FAILED` | A request failed. | `error()`, `hint()`. |
| `CALL` | A call ended, once, retries included ([metrics and traces](telemetry.md)). From 1.2.0 on. | `operation()`, `durationMicros()`, `errorKind()`, `resultReason()`; `nothingWasSent()` (from 1.6.0 on), of a call that was cancelled, whether it is certain that nothing of it was sent. |
| `POOL_WAITED` | A call waited for a connection of a pool that had every one in use. From 1.2.0 on. | `durationMicros()`. |
| `OTHER` | An event of a newer native library that this jar does not know. | `text()` says what. |

- **No logging framework.** A trace writes nothing anywhere by itself:
  send `event.text()` to `System.Logger`, SLF4J, Log4j or
  `java.util.logging` from the function; the binding depends on none of
  them. The library's own lines, for all its clients, are
  [its logs](#the-librarys-logs).
- **Where it runs.** On the thread that called the client, inside the call.
  The clients of a `Pool` each call it, perhaps at the same time. The trace
  of an `AsyncPool` runs on the library's own thread, which every answer of
  the pool waits for: keep it quick
  ([which thread](concurrency.md#which-thread-runs-your-functions)).
- **What it may do.** It cannot use the client it traces (the trace of an
  `AsyncPool` may change the pool, not wait for it or close it); what it throws is
  dropped and the request goes on ([safety](safety.md#functions-the-library-calls)).
- **Changing it.** `client.setTrace(function)` replaces it on a client that
  is connected, and `client.setTrace(null)` removes it. On a client lent by
  a `Pool` that lasts until the client is given back. `setTrace` of an
  `AsyncPool` does it for the requests sent from then on; those sent before
  may still call the old function until they are answered.
- **Secrets.** Every Byte String and Big Integer is shown as its size, and
  passwords are hidden. Identifiers, names and the server's messages are
  shown ([what a trace never shows](../diagnostics.md#what-a-trace-never-shows)).

`Diagnostics.java` always traces, to standard error; the other examples
trace when `KMIP_TRACE` is set to anything (`Common.java`).

## The library's logs

The library can say what it does: connections opened and closed, pools,
profiles, listeners, each request and response in short, each message
without its secrets. The logs are off by default, and cost nothing then.

**Without touching the program**, the environment variable `KMIPKIT_LOG`
turns them on, to the standard error, or to the file `KMIPKIT_LOG_FILE`
names (appended to, and readable by its owner only). The system property
`kmipkit.log` does the same for one JVM, always to the standard error: it
wins over both variables.

```bash
KMIPKIT_LOG=debug java -jar my-program.jar
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=kmipkit.log java -jar my-program.jar
java -Dkmipkit.log=debug -jar my-program.jar
```

From 1.6.0 on, a program with more rights than who started it (setuid, setgid, or a file with
capabilities) reads neither variable.

**From the program**, `Kmip.enableLogging` gives each line to the Java
platform's own logging, `System.Logger`, and the configuration of what is
behind it (`java.util.logging`, or Log4j or SLF4J with their bridge) says
where it goes:

```java
Kmip.enableLogging(System.Logger.Level.DEBUG);
// ... what is being looked at ...
Kmip.disableLogging();
```

```text
2026-12-10T21:30:12.115Z INFO  kmipkit::client: conn=1 call=- connected to kms.example.com:5696 over TLS in TTLV, KMIP 2.1
2026-12-10T21:30:12.117Z DEBUG kmipkit::client: conn=1 call=3 request: Get in KMIP 2.1 (224 bytes of TTLV)
```

(as the environment variable writes them; a `System.Logger` gives each its
own date and format.)

| `KMIPKIT_LOG` | `System.Logger.Level` | What it adds |
|---|---|---|
| `error` | `ERROR` | Each call that failed: its message, where it comes from, its kind and its hint. |
| `warn` | `WARNING` | What the library tolerated or adjusted: a request sent again, a connection opened again, an answer it read past. |
| `info` | `INFO` | Connections opened and closed, pools, profiles, listeners. |
| `debug` | `DEBUG` | Each request and response in short, the settings in force, the technical detail of each failure. |
| `trace` | `TRACE` | Each message as text without its secrets, and the steps of TLS and of the transport. |

- **Two levels.** The one given to `enableLogging` is what the library
  writes; the logger has one of its own, which the line must pass too.
  With `java.util.logging`, the default, that is `INFO` unless its
  configuration says otherwise, for the logger and for its handler
  (`io.github.kmipkit.level = FINE` and
  `java.util.logging.ConsoleHandler.level = FINE` in its file).
- Each part of the library has its logger: `io.github.kmipkit.client`,
  `.transport`, `.pool`, `.profiles`, `.listener` and `.ffi`, all under
  `io.github.kmipkit`.
- `Kmip.disableLogging()` turns the logs off: when it returns, no line is
  being given to a logger. `Kmip.loggingLevel()` is the level in force
  (`OFF` if they are off). The end of the JVM turns them off too, waiting at
  most two seconds for the lines being written; turning them on after that
  (a shutdown hook, another thread) does nothing.
- What the program sets wins over the property, and the property over
  `KMIPKIT_LOG`. A value that is not a level leaves the logs off, and one
  line on the standard error says so. The property is read once, when the
  native library is loaded, and the variables when it is first used: not at
  all if the property is there or `enableLogging` comes first.
- Every line starts with `conn=N call=M`: the connection and the call it is
  about, so that the lines of one request can be told from those of
  another in a pool.
- A line never carries a secret: keys, passwords, plaintext and ciphertext
  are left out, as in a trace. It does carry host names, names and
  identifiers of objects: the logs are for developing and diagnosing, and
  a program in production leaves them off or at `error`.
- The logger is called inside the call the line is about, on its thread or
  on the library's, so a handler must not use the binding. Only
  `enableLogging` and `disableLogging` may be called there; the lines of
  other threads are then not waited for. Anywhere else they wait for them,
  so do not call them holding a lock the handler needs. `AsyncPool.close()`
  throws `IllegalStateException` there if the line is on the thread of an
  `AsyncPool`, for which it would wait. What a handler throws is dropped.

A trace is the program's, for one client, as events it can read field by
field; the logs are the library's, for every client, as lines for a
person. The same in every language:
[the library's logs](../diagnostics.md#the-librarys-logs).

## The raw message

```java
GetResponse got = client.get(new GetRequest().uniqueIdentifier(key));
byte[] raw = got.rawTtlv();          // or rawJson(), rawXml(): the one of the connection's encoding
System.out.println(raw.length + " bytes of TTLV");
```

Every response, and `BatchResults`, keeps the message it was read from,
byte for byte, in the one of the three that is the connection's encoding;
the other two are null. Unlike the trace, it has everything in it, the key
of a *Get* included, and Java cannot erase it: it lives until the response
is collected ([secrets](safety.md#secrets)). Do not log it.

To read such a message, `Item.decode(Encoding.TTLV, bytes)` turns it into
an item, and `item.describe()` gives the same text as the trace, secrets
hidden. For a response the library refuses to read, the trace has already
shown it: a message is traced before it is interpreted, as long as it is
KMIP in its encoding. JSON or XML that is not KMIP (`the server's answer
is not KMIP in JSON: ...`) gives no response event: the error says where and
what was found, and over TTLV the same request may be read
([diagnostics](../diagnostics.md#the-raw-message)). `client.sendRaw` (and `AsyncPool.sendRaw`)
returns the payload unread, every attribute in it
([requests](requests.md#payloads-the-library-does-not-read)).

## An answer that cannot be read

The [shared page](../diagnostics.md#an-answer-that-cannot-be-read) says what is kept, what is not, and why it is off by default.

An answer that arrived whole and cannot be read, TTLV that is not valid
or JSON or XML that is not KMIP, has no response to take it from, no trace
event and no raw send that reads it. To see it, the client keeps its start
in the exception, when told to:

```java
try {
    client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
} catch (KmipException error) {
    System.err.println("error: " + error.getMessage());
    error.unreadAnswer().ifPresent(answer -> {
        System.err.println(answer);          // UnreadAnswer[encoding=JSON, length=93, kept=93, bytes=<redacted>]
        System.err.println(answer.text());   // JSON and XML as text, TTLV in hexadecimal
    });
}
```

with `options.keepUnreadAnswer(4096)` when the client is made, or
`new Call().keepUnreadAnswer(4096)` for one request
([settings](settings.md#an-answer-that-cannot-be-read)). `answer.text()`
ends with a line `[truncated: 4096 of 15000 bytes kept]` when only the
start was kept; `answer.bytes()` is that start as it arrived, and
`answer.length()` the length of the whole answer
([exceptions](errors.md#the-answer-that-could-not-be-read)).

It is off by default because the answer can hold secrets, a key or a
password, and nothing hides them in it as the trace does: the message,
the hint and `toString()` of the exception never show it, and what the
program prints from it is the program's. Turn it on while diagnosing a
server, not in production; do not log `text()`, and `answer.erase()` when
done ([secrets](safety.md#secrets)).

## Without a server

Three things need no connection at all:

```java
System.out.println(Kmip.libraryVersion());                        // the native library loaded, "1.6.1"
System.out.println(Kmip.tagName(Tag.CRYPTOGRAPHIC_LENGTH));        // "Cryptographic Length"
System.out.println(Kmip.valueName(Tag.STATE, State.PRE_ACTIVE));  // "Pre-Active"
```

`Kmip.libraryVersion()` is the first thing to print in a start-up log line
or a bug report: it says which native library the JVM loaded, and
`Kmip.abiVersion()` its binary interface (`3`)
([troubleshooting](troubleshooting.md#what-to-send-in-a-report)).
`Kmip.libraryPath()`, from 1.3.0 on, is the file it was loaded from: the copy
of the jar's own, or the one the program names. For a library that the loader
of Linux found it is only the name, since it does not say where it was.
`Kmip.openSslVersion()` (from 1.1.0 on) says which OpenSSL that library
runs with, the system's or its own, to know whether an advisory of OpenSSL
concerns the program ([OpenSSL](../releases.md#openssl-in-the-prebuilt-libraries)).

## Whether the FIPS module is in use

From 1.5.0 on, `Kmip.fipsState()` asks the OpenSSL that the library runs with: for the log
of a program when it starts, or to refuse to start without the module.

```java
FipsState state = Kmip.fipsState();
System.out.println("FIPS module in use: " + state.inUse() + ", " + state.openSslVersion());
if (state.providerLoaded()) {
    System.out.println(state.providerName().orElse("?") + " "
        + state.providerVersion().orElse("?")); // OpenSSL FIPS Provider 3.5.9
}
```

It does not say that the program complies with FIPS 140. What each field means,
and which OpenSSL it is about, is in
[FIPS 140](../fips.md#asking-the-library).
