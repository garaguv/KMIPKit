# What is safe: closing, callbacks, native code, secrets

Part of the [Java guide](../java.md). The binding puts native code inside
the JVM. This page is what that means for a program: what must be closed,
what the functions the library calls may do, what happens when native code
fails, and where secrets are. Threads are in
[threads, pools and futures](concurrency.md).

## Native code in the JVM

Every method of the binding that talks to a server ends in a call to the
native library `kmipkit_c`, made with the Foreign Function & Memory API
(`java.lang.foreign`). There is no JNI and no C code of the binding's own:
the native side is the Rust library of this project and the OpenSSL it
links to.

What that changes for a Java program:

| | In pure Java | Here |
|---|---|---|
| Starting the JVM | nothing special | `--enable-native-access` ([install](install.md#native-access)). |
| A blocked thread | can be interrupted | cannot ([threads](concurrency.md#a-request-cannot-be-interrupted)). |
| A virtual thread that blocks | unmounts | is pinned ([virtual threads](concurrency.md#virtual-threads)). |
| TLS | JSSE, `KeyStore` | OpenSSL, PEM files ([connecting](connecting.md#openssl-not-the-jdks-tls)). |
| Memory | all on the Java heap | part of it native, freed by `close()` ([below](#closing)). |
| A bug in the library | an exception | an exception, or, for a memory fault in native code, the end of the process ([below](#when-native-code-fails)). |
| A security manager, an agent, a heap dump | see everything | do not see inside the native library. |

## Closing

Nine classes own something native and are `AutoCloseable`. Open them in a
try-with-resources.

| `close()` of | Does | Waits for |
|---|---|---|
| `Client` | Closes the connection, telling the server first as TLS asks, and frees the client. | A request another thread is making with it. |
| A `Client` taken from a `Pool` | Gives the connection back to the pool; it stays open. | The same. |
| `Pool` | Closes the clients it lent, then its connections. | A request one of those clients is making. |
| `AsyncClient`, taken from an `AsyncPool` | Gives the connection back to the pool once its requests in flight end. | Nothing. |
| `AsyncPool` | Stops taking requests, closes the clients it lent, then closes its connections and its thread. | Every answer still expected. |
| `Batch` | Frees the batch. | Nothing. |
| `Listener` | Interrupts an `accept()` another thread is in (it throws `LISTENER_CLOSED` within a few milliseconds), then stops listening. | That `accept()` to return, which is at once ([stopping](server-requests.md#stopping)). |
| `Incoming` | Closes the connection to the server, if its handshake was not made. | Nothing. |
| `Connection` | Ends a `serve` another thread is in (it throws the kind `CONNECTION`), then closes the connection to the server. | That `serve` to return, which is at once unless a handler's function is running ([stopping](server-requests.md#stopping)). |
| `Envelope` | Frees the envelope and erases the data keys it kept. | The calls running with it. |
| `BlindIndex` | Frees the index and erases its key. | The calls running with it. |

A `JwsKey` and a `KmipKey` also own something native, with nothing secret in it:
they have no `close()`, and the garbage collector frees it.

- **Closing twice does nothing.** `isClosed()` says whether it is closed, on
  every one but `Batch` and `BlindIndex`; on others than `Client`, from 1.3.0 on.
- **Using a closed object throws `IllegalStateException`** (`the client is
  closed`). It never reaches native code: a closed handle cannot be used
  after it is freed.
- **What is never closed** is freed when the garbage collector finds it
  unreachable (a `java.lang.ref.Cleaner`). That is a safety net: the
  connection stays open until the collector runs, which may be never. A
  test of the binding checks that a forgotten client is freed. A trace or a
  request hook may refer to the client or the pool it was given to. But close
  what these refer to, or it is never freed: a transport, its own client or
  pool; a function of a client, a batch of it; one of a pool, a client it lent.
- **A process that ends** without closing (`System.exit`, a kill) closes its
  sockets as any process does; the server sees the connection end.

What a request or a response holds needs no closing. A request is copied
into native memory for the length of one call; a response is copied out
into Java before the method returns, and what the library allocated for it
is freed then. Nothing in a response points into the library, so it can
outlive the client.

## Functions the library calls

Eight kinds of function of the program are called by the library, from
native code, inside a call the program made or on a thread of the library:

| Function | Called during |
|---|---|
| A trace (`Consumer<Event>`) | Any request of the client or pool it was given to. |
| A request hook (`RequestHook`) | Any request of the client or pool it was given to, before it is sent ([checking requests](request-hook.md)). |
| `Transport.exchange` | Any request of the client made with `Client.over`. |
| `AsyncTransport.exchange`, `close` and `tlsDetails` | Any request of the pool made with `AsyncPool.over`; closing it, and `tlsDetails()`. |
| The functions of a `Handler` | `client.serve`, `connection.serve`, `Kmip.respond`. |
| `ProbeOptions.Progress` | [`Probe.run`](probe.md#a-run). |
| The `System.Logger` of the library's logs | Anything the library does, once its [logs](diagnostics.md#the-librarys-logs) are on. |
| The `InputStream` and the `OutputStream` of an `Envelope` | `sealStream` and `openStream`. |

Rules for all of them:

- **They cannot use or close the object the call is for**: the client (and
  its batch and its pool), the connection being served (`peer()` and
  `peerCertificate()` are the exception, and `close()`: the connection ends
  when the function returns). Doing so throws
  `IllegalStateException` in the function, instead of freeing memory the
  call still uses or waiting for itself (of a `Pool`, `acquire` and `close`). Other objects (another client, a
  queue, a logger) they may use. What a call of an `Envelope` calls, its streams
  among them, cannot close that envelope nor change its settings either: the same
  exception (up to 1.3.0, it waited for ever). Those of an `AsyncPool` may use the pool
  ([change it](concurrency.md#changing-the-asynchronous-pool), send a
  request) but not close it nor another `AsyncPool`, nor wait for an answer.
  An `AsyncTransport` cannot close any `AsyncPool`, its own or another, on whatever
  thread it is called: `close()` throws `IllegalStateException`, and `closeNow()`,
  which does not wait, is allowed.
- **Nothing they throw crosses into native code.** What a trace throws is
  dropped, and the request goes on. What a request hook throws refuses
  the request, with what it threw as the reason. What a `Transport` or an
  `AsyncTransport` throws, or what its stage fails with, fails the
  request, as a `KmipException` with its message. What a handler's function
  throws refuses the server's request
  ([which way](server-requests.md#what-a-handlers-function-does)). What a
  progress function or a logger throws is dropped. What the `close` of an
  `AsyncTransport` throws is [logged](diagnostics.md#the-librarys-logs), and the pool
  is closed all the same. What a stream of an
  `Envelope` throws ends the call, and `sealStream` or `openStream` throws it. An
  `Error` (`OutOfMemoryError`, `StackOverflowError`) is caught the same way.
- **They run on a thread the JVM knows**
  ([which one](concurrency.md#which-thread-runs-your-functions)). On an
  `AsyncPool` that is the library's own thread, attached to the JVM as a
  daemon thread: it has no context class loader of an application server
  and no thread-local of yours.
- **They should be quick.** The request, or the whole asynchronous pool,
  waits for them.

How it is made: there is one native entry point per kind of function for
the whole JVM, not one per client. The library passes back a number that
names the Java object in a table; it never holds an address of the Java
heap, and the garbage collector is free to move everything. The table refers
weakly to a trace and a request hook, which their client or pool keeps alive.

## When native code fails

There are three ways, and they look different.

**1. The library reports an error.** Almost everything: a refused
connection, a bad certificate, a server that says no, a response that is
not KMIP. It is a `KmipException` ([exceptions](errors.md)). The JVM is
fine.

**2. The library panics.** A defect in the Rust code that Rust itself
detects (an index out of range, an arithmetic overflow in a debug build).
Every function of the C ABI catches it at the boundary. One that returns
a status returns an error: the program sees a `KmipException` of the kind
`INTERNAL` with the message `the library panicked: this is a defect,
report it`. One that returns a value (a getter of a response, an item's
field) returns an empty one instead, null, 0 or `false`, not an error;
one that returns nothing (a `_free`) just returns
([the C table](../c/safety.md#what-a-program-can-make-the-library-do)).
The panic's message goes to standard error. The JVM goes on. Close that
client and open another; report it.

**3. Native code crashes.** A memory fault (`SIGSEGV`, an access violation
on Windows) in the library or in OpenSSL cannot be caught: the operating
system ends the process. No exception is thrown, no `finally` runs, no
shutdown hook runs. The JVM writes a crash log, `hs_err_pid<pid>.log`, in
the working directory (or where `-XX:ErrorFile=` says), that starts like
this:

```text
# A fatal error has been detected by the Java Runtime Environment:
#
#  SIGSEGV (0xb) at pc=0x000079e1ec1b6a0c, pid=878052, tid=878053
#
# Problematic frame:
# C  [libkmipkit_c.so+0x1b6a0c]
```

and has, further down, the stack of the thread, with the Java frames that
led there (`io.github.kmipkit.Native.kmip_...`, then `Client.send`).

What the project does so that the third does not happen:

- The Rust library has no `unsafe` code of its own, but a few calls to OpenSSL
  in one file; the C ABI, which must
  have it, is where the pointers of other languages are checked
  ([security](../evaluating/security.md#unsafe-and-the-boundary-with-other-languages)).
- The binding never gives the library a pointer it could misuse from Java:
  closed objects are refused in Java, callbacks cannot free what is in use,
  and every structure is laid out as the C header says, which a test
  (`LayoutTest`) computes from the header itself.
- The tests of the C ABI run under the address and undefined-behaviour
  sanitizers on Linux and macOS ([testing.md](../testing.md)).

What it cannot rule out: a defect in OpenSSL, one of the JVM itself ([the
one of Windows before JDK 28](troubleshooting.md#on-windows-without-a-report)
is worked around), and **a native library that does not agree with the jar**.
When it loads the library, the jar checks its binary interface: a library of another ABI is refused
([troubleshooting](troubleshooting.md#the-library-has-another-abi)). A function that is
missing is detected when it is called. A library that claims the jar's ABI
and lays out a structure otherwise (one built apart from a modified
source) is not detected, and using it is
undefined. Ship the jar with a library of its ABI, the release it was
generated against or newer, or both built from the same commit
([releases](../releases.md#the-abi-of-the-c-library)).

`Kmip.libraryVersion()` says the version of the loaded library and
`Kmip.abiVersion()` its ABI, for a start-up check or a log line. What to send when reporting a crash is in
[troubleshooting](troubleshooting.md#the-jvm-crashes).

## What a faulty or malicious server can do

Everything read from the network is read by the Rust library, not by Java,
and is bounded and parsed into errors:

- A response larger than 16 MiB or nested deeper than 64 levels is refused
  before memory is set aside for it, and one with more than 262,144 items
  before they are kept (`maxMessageSize`, `maxDepth` and `maxMessageItems`
  change the three; no depth above 128 is accepted, so that a message cannot
  overflow the stack that reads it).
- A response that is not valid KMIP is a `KmipException` of the kind
  `INVALID_RESPONSE`, never skipped over in silence.
- The server's certificate is verified, and its name, unless the program
  turns that off.

The parsers are fuzzed; what that covers and what it does not is in
[security.md](../evaluating/security.md#what-is-read-from-the-network).
Nothing received is deserialized into Java classes by name, and nothing is
loaded or run: a response becomes records, `Item`s, numbers, texts and
`byte[]`.

## Secrets

The full account for the library, with what is **not** erased, is
[secrets.md](../secrets.md). The JVM adds its own part: Java cannot erase
what the garbage collector manages, except an array the program fills
itself.

**In memory.**

| Where | What happens to a secret there |
|---|---|
| The library's own memory | Erased (overwritten with zeros) when freed, as [secrets.md](../secrets.md#what-is-erased-and-when) lists. |
| Native memory the binding uses to pass a request or read a response | Lives for one call, in a confined `Arena`. Every text and byte string written there is overwritten with zeros when the call ends, then freed. |
| A `byte[]` the program gave (`data(bytes)`, `Item.bytes(tag, bytes)`) | The program's. A request keeps the array it was given; an `Item` keeps a copy. |
| A `byte[]` in a response (`data()`, `client.keyBytes(...)`) | A fresh array on the Java heap. The program can fill it with zeros when done; a response returns its own array each time, so that erases the response's copy too. |
| The raw message of a response (`rawTtlv()`...) | A `byte[]` with everything in it, the key of a *Get* included, kept by the response until the collector frees it. |
| An answer that could not be read (`error.unreadAnswer()`) | Only if the program turned `keepUnreadAnswer` on. The library's copy is erased when the exception is made; the exception holds a copy, its bytes and its text as arrays, until it is collected. `bytes()` is that array: `erase()` fills both with zeros. A `String` from `text()` cannot be erased. Serializing the exception leaves it out. |
| The request a `Transport` is handed (`exchange(byte[] request)`, [own transport](connecting.md#custom-transports)) | A copy of the whole message, key material included, filled with zeros as soon as `exchange` returns or throws. What the transport copied from it, and the array it returns, are the program's; the binding erases its own native copy of the answer. |
| The request an `AsyncTransport` is handed | The same, filled with zeros when the stage ends, when `exchange` throws, or when the transport is closed. |
| An `Item` (the object of a *Get*, a credential built by hand) | Immutable: its bytes cannot be erased, only collected. |
| A `String` (a password, a PKCS#12 password) | Cannot be erased in Java. |
| `ClientOptions`, `ListenerOptions` | Keep the PEM, the archive and the password they were given for as long as they are reachable. |

So a key the program reads with *Get* is in the Java heap, in more than one
place, until the collector runs; and a heap dump of the JVM contains it.
That is true of any Java program that holds a key. The way not to have it
there is not to take it out: [use the key on the server](cryptography.md).

**In logs.**

| Printing | Shows |
|---|---|
| `toString()` of a request, a response, `Attributes`, a `Call` | Sizes in place of bytes: `EncryptRequest[uniqueIdentifier=key-1, data=<5 bytes>, ivCounterNonce=<12 bytes>]`. From 1.6.0 on a text stays on its line, as in an `Item`. |
| `toString()` and `describe()` of an `Item` | The same, for every Byte String and Big Integer: `Key Material=<32 bytes>`, `KeyMaterial: (32 bytes, hidden)`. A *Password* is `<6 characters>`. A text stays on its line: a line break is written `\n`. |
| `toString()` of `ClientOptions`, `ListenerOptions` | `keyPem=<set>`, `pkcs12=<set>`, `password=<set>`; from 1.6.0 on, the `httpsPath` without its query, which may hold a token. The user name, the host and the paths of files are shown. |
| A trace event, `client.previewRequest(...)` | Every byte string and big integer as its size, passwords hidden. So is a vendor's text or number, which KMIP does not say what it is: from 1.6.0 on. Names and identifiers are shown. |
| The library's logs, at any level ([diagnostics](diagnostics.md#the-librarys-logs)) | No key, password or data: a message as a trace shows it. Hosts, names and identifiers are shown: keep their file as the program's other logs. |
| `getMessage()`, `hint()`, `detail()`, `toString()` of a `KmipException` | What was wrong and what the server said (its *Result Message*). Not the values of a request or a response, nor the answer `unreadAnswer()` gives. |
| `toString()` of an `UnreadAnswer` | Its encoding and sizes: `UnreadAnswer[encoding=JSON, length=93, kept=9, bytes=<redacted>]`. |
| `bytes()`, `text()` of an `UnreadAnswer` | **Everything** that was kept of the answer. |
| `rawTtlv()`, `rawJson()`, `rawXml()` of a response or of `BatchResults` | **Everything**: the message as it arrived. |
| `item.encode(...)` | **Everything**: that is what encoding is. |
| The `byte[]` itself (`Arrays.toString`, `HexFormat`) | **Everything.** |

So: log exceptions, events, requests, responses and items freely; never log
a raw message, an encoded item, an array or the text of an unread answer. A test of the binding
(`SecretsTest`) goes over every request and response class by reflection
and fails if a `toString()` shows the bytes it was given.

A tree cannot tell a key from a certificate, so the sizes replace all
bytes: ciphertexts, IVs, signatures and certificates too.

**On the wire.** Everything travels inside TLS. A program that turns
verification off (`insecureSkipVerification(true)`) has encryption without
knowing who is at the other end.
