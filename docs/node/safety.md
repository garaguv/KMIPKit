# What is safe

Part of the [Node.js guide](../node.md). What the package closes, checks and
erases, and what the program has to do.

## Closing

| Object | Closed with | If it is not |
|---|---|---|
| `Client`, `Pool`, `AsyncPool`, `AsyncClient`, `Listener`, `AcceptedConnection`, `Envelope` | `await object.close()`, or `await using` | Freed when it is collected, which may be never. The system closes what is left when the process ends. |
| `Item`, `Attributes`, `BlindIndex` | `object.dispose()`, or `using`: erased and freed now | The same: normal for what has no secret |
| `Incoming` | `object.close()`, or `using`: its connection is closed, if its handshake was not made | The same |
| `JwsKey`, `KmipKey` | Nothing: they hold a public key and a name | Freed when they are collected |

- `close()` waits for the calls in progress; calls made after it are a
  `StateError`. Closing again does nothing. That of a pool closes the clients it
  lent first.
- An object cannot be closed from a function that one of its own calls waits
  for (a request hook, a transport, a handler): it would wait for itself. That
  is a `StateError` too. An `AcceptedConnection` can be closed from its handler:
  it ends when that function does.
- **An `Item` nobody disposes of is freed when it is collected**, and Node.js is
  told how much memory each one keeps, from 1.6.0 on, so that it collects those of
  many bytes in time. A program that reads large answers one after another
  (`sendRaw`, the functions of a handler) needs less with `dispose()`.
- **A client over a transport of the program is not collected while the
  transport refers to it**: close it.
- An error, a response and what `keyBytes` gives are copies: they outlive the
  client.

## Values

Every value is checked before it crosses to the native library: its type, its
range, that a text has no zero byte (that of an `Item` can). What fails is a `TypeError` or a
`RangeError` that names the field, and nothing was sent. A name that a type
does not have is a `TypeError` as well, so a misspelled option is not
ignored. An option that the library loaded is too old to know is a
`LibraryError`, not silence.

What is given is copied when the call is made: a `Buffer` or an array changed
later does not change the request. The native memory is written from one
reading of each value.

## Secrets

### What is erased

| What | By whom |
|---|---|
| The copies of keys, passwords, plaintext and messages that a call gives to the library | The package, when the call ends, whether it worked or not |
| What the library had of them, and its copies of the answer | The library |
| The key inside an `Item`, that of `results.payload` of a batch included | The library, when it is freed: `dispose()` does it now |
| A `Buffer` of a response, of `keyBytes`, of `envelope.open` | **The program**: `buffer.fill(0)` when it is done. `rawTtlv` of a *Get* has the key too. |
| A `string` | **Nobody.** JavaScript cannot erase a string: `password`, `keyPassphrase` and `pkcs12Password` stay in memory until they are collected. Prefer a client certificate. |

A garbage collector may move or keep a copy of an ordinary array; the memory
of a `Buffer` stays where it is, so erasing it erases it. What a program
converts to a string, or writes in JSON, is a copy that nobody erases.

### What is printed

`console.log`, `util.inspect`, `String(...)` and `JSON.stringify` of an item,
a response, an error or a client show the size of a key or of data, and
nothing of a password. Neither the trace nor the logs have a secret. Printing an
item leaves no copy of a key behind. What a function of the program that is only told
something throws is a warning of the process, with its text on one line.

**An object of options is the program's own**: `console.log(options)` prints
its `password`. Do not log it.

An error has no key material: not in its message, its `cause`, nor its other
fields. `unreadAnswer` is the exception, and is `null` unless the program
asked for it ([settings](settings.md#keeping-an-answer-that-cannot-be-read)).

A crash report (`--report-on-fatalerror`), a heap snapshot and a core file have
the memory of the process, secrets included.

## Threads and the event loop

JavaScript has one thread, and no call to the server runs on it
([pools and the event loop](concurrency.md)). A function of the program is
always called on it, never at the same time as another. The addon was run
with the address and undefined-behaviour sanitizers only as far as
[internals](internals.md) says.

## Untrusted input

- **A server's answer** is read by the library within its limits
  (`maxMessageSize`, `maxDepth`, `maxMessageItems`), which is Rust, and fuzzed
  ([security](../evaluating/security.md)). So are `Item.decode` and a profile
  or a policy from a file.
- **Sealed data** names the key it was sealed with, and that name is not
  trusted: an envelope opens only with its own key and those it accepts.
- **A library named by the environment** (`KMIPKIT_LIBRARY`) runs in the
  process: who can set the variable, or write the file, runs what they want.
  A program with more rights than who started it does not read the variable
  ([how the library is found](install.md#how-the-library-is-found)).
