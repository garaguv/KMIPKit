# 0063. The Node.js binding: an addon in C that loads the C library, and promises

**Status:** Accepted · 2026-12-23. Applies
[0020](0020-the-bindings.md) (a binding goes over the C ABI, and offers
all that Rust offers) and [0042](0042-the-c-library-inside-the-packages.md)
(the library travels inside the package) to an eighth language. The numbers between 0051 and this one are those of
other decisions of 1.3.0.

## Context

Node.js runs the JavaScript of a program on one thread. A call that waits
there stops every request the program is serving, so a binding that copied
the shape of the others would be useless. And Node.js cannot call a C
library by itself in the versions in support: something compiled has to be
between them.

## Decision

### 1. How the C library is reached

**An addon of our own, in C, over Node-API, that opens `kmipkit_c` when it
is loaded and finds its functions by name.** One file per platform,
`kmipkit.node`, about 110 KB, is in the package: who installs it needs no
compiler, no `node-gyp` and no install script. Node-API is stable across
versions of Node.js, so one file serves them all.

The addon knows nothing of KMIP. `cargo xtask node` writes, from the two
headers, how each function is called (`native/calls.h`), the offset of
each field of each structure (`src/ffi.ts`), the constants, the request
and response classes and the methods. The rest is TypeScript.

- *It opens the library, and does not link it.* The package carries two
  libraries on Linux, one for the system's OpenSSL and one with OpenSSL
  inside, and `KMIPKIT_LIBRARY` may name another; a library older than the
  package lacks some functions, and only what needs them fails. None of it
  is possible with a library the loader binds first.
- *On Linux it is opened with `RTLD_DEEPBIND`.* The program `node` has an
  OpenSSL of its own and exports its functions. Without the flag, a
  `kmipkit_c` made for the system's OpenSSL would be given those of
  Node.js: another version, with other settings, without a word. A test
  compares the two versions.
- *Not an FFI package.* It would be a runtime dependency, itself an addon
  that somebody else compiles, in every program that uses the binding, and
  it does not solve the hard part: functions of JavaScript called from the
  threads of the library.
- *Not `node:ffi`.* It is experimental, and only the newest of the versions
  in support has it.
- *Not napi-rs over the Rust core.* It would be less code. But the binding
  would then not be over the C ABI: the only one whose behaviour the tests
  of the ABI say nothing about, with a second place where errors, secrets
  and settings cross, and a library of its own to build with two
  flavours of OpenSSL. Nothing it gives is worth breaking the rule.

`kmipkit-agility` has no addon: it uses the one of `kmipkit`, which has the
calls of both headers, to open `kmipkit_agility_c`. The way in is
`kmipkit/internal`, which is no interface for programs, so the two packages go
together: `kmipkit` is a peer dependency of the same minor version, and both
libraries come from one build.

### 2. Threads

**Everything that may wait gives a promise and runs on a thread of the
addon.** There is no synchronous variant of a call to a server, nor an
option for one. What never waits is synchronous, as it would be in any
library of JavaScript: reading and writing items, the constants and names,
the profiles (a small file, at most), what sealed data says of itself, the
evaluation of a policy, the counters of a pool.

- *Threads of its own, not those of libuv.* libuv has four, shared with the
  files, the DNS and the compression of the program. A call may take as long
  as a server likes, and a `Listener` waits for minutes: four of them would
  stop every `readFile`. The threads of the addon are made when they are
  needed, with the stack the calls need
  ([stack.md](../evaluating/stack.md)), and end after ten seconds without
  work.
- *A `Client` does one call at a time*, as in every language: those made
  meanwhile wait for their turn, in order, without a thread each.
- *`AsyncPool` is the pool of the C ABI* ([0015](0015-async-is-a-second-client.md)):
  any number of requests on one thread. `Pool` lends clients, for what needs
  one connection during several requests; who waits for one waits in
  JavaScript, since in the library each would hold a thread.
- *A function of the program that the library asks* (a request hook, a
  transport, a handler, a stream) runs on the thread of JavaScript while
  the thread of the call waits, so it may be asynchronous. A function that
  is only told something (a trace, the logs) is told without waiting: a
  slow one does not slow the calls down.
- *A call made again from a function that the same client waits for* would
  wait for itself for ever: it fails with a `StateError`. Which call a
  function runs for is known by its asynchronous context
  (`AsyncLocalStorage`), as JavaScript has no thread to ask.
- *An open client does not keep the process running; a call in progress
  does,* and so does a `Listener` in `accept` and a `CentralServer`: a
  program with nothing left to do ends, and a server does not.
- *In `kmipkit-agility`* a policy is evaluated on the thread of JavaScript:
  it takes microseconds and never waits. `Policy.fromFile` and `loadProfile`
  read one small file there, as `readFileSync` does. What asks a server or
  reads a folder (the store, the central server and its commands, the keys)
  gives a promise.

### 3. Memory, secrets and the end of things

- What a call gives to C is copied to memory of the call and erased when it
  ends, whether it worked or not: keys, passwords, plaintext, the whole
  message of a transport. The library erases its own. That memory is the
  addon's when the call runs on another thread: a worker that is terminated
  frees the memory of its JavaScript while the call still uses it.
- What a call returns is a `Buffer` of the program, which can erase it. A
  `string` cannot be erased in JavaScript: a password given in the options
  stays until it is collected ([safety.md](../node/safety.md)).
- `close()` waits for the calls in progress and gives a promise;
  `Symbol.asyncDispose` is the same, for `await using`. An `Item` or
  `Attributes` is memory and no more: `dispose()` and `Symbol.dispose` free
  it now.
- An object that is collected without having been closed has its handle
  freed then, on a thread of the addon. When that is, nobody knows, so a
  program closes what it opens. What holds memory alone has `dispose()`,
  what holds a connection or a thread `close()`, in the two packages.
- The library's side refers weakly to a trace or a request hook, so that one
  that refers to its client does not keep it alive for ever. A transport of
  the program is kept until the client is closed: without it, the client is
  nothing.
- `console.log`, `JSON.stringify` and the message of an error never show a
  key, a password or the data of an operation. (An object of options is the
  program's own, and printing it prints its password.) An error has a `cause` only
  when a function of the program threw it, which is then the program's own.

### 4. Errors

The classes, the two subtypes and the fields are those of the other
bindings (`KmipServerError`, `KmipLibraryError`, `kind`, `hint`,
`resultReason`...), with a `code` for each (`KMIP_TIMEOUT`), which is how
Node.js tells errors apart. A mistake of the program is a `TypeError`, a
`RangeError`, a `StateError` (closed, or used from itself) or a
`LibraryError` (the library is missing or too old for what was asked).

### 5. Types, modules and versions

- Written in TypeScript, published as JavaScript with its declarations.
  Only types to erase are used, so Node.js runs the sources as they are
  in the tests.
- **ES modules only.** A program in CommonJS loads them with `require`,
  which works in every version supported, and is tested. Two copies of the
  package, one of each form, would be two sets of classes: an error of one
  is not an `instanceof` of the other.
- **Node.js 22.13 or later.** 22 is the oldest version with long-term
  support on 2026-12-23 (20 ended on 2026-04-30; 22 ends on 2027-04-30),
  and 22.13 is where `require` of an ES module gives no warning.
- Bun and Deno have Node-API, but they were not tried: they are not
  supported.

### 6. The package

**One package with the libraries of every platform**, as the jar and the
NuGet package: five platforms, two libraries on Linux. The alternative is a
package per platform that the main one names as optional dependencies: a
download of 5 MB instead of 35, for five more packages to publish, in
order, with the same version, and an install that breaks when a lock file
was made on another system or when optional dependencies are left out. It
can be changed later without changing the interface.

Measured, as the release workflow builds them: `kmipkit` is 34.5 MB to
download and 111 MB installed, `kmipkit-agility` 27 and 77. With the
libraries of one platform, Linux x86-64, they would be 8.9 and 33, and 6.9
and 22.

Runtime dependencies: none. `@opentelemetry/api` is an optional peer, used
only by `kmipkit/telemetry`.

### 7. What is only here

- Field encryption is two classes without dependencies, `EncryptedString`
  and `EncryptedBytes`, whose `seal` and `open` the program awaits around the
  query, and no adapter for a database library. The converters of the columns
  of TypeORM, Drizzle and Sequelize are synchronous, and sealing is not. A
  package for one with asynchronous hooks, as Spring Boot and ASP.NET have,
  would be a later piece.
- A key of the KMS that signs is `KmipKey`, a type of its own with a function that
  signs, as in C and C++ ([0060](0060-platform-keys.md)). Node.js has no interface
  for a private key that is somewhere else: `node:crypto` and `node:tls` take the
  key itself, or the name of an engine of OpenSSL, which is deprecated.
  The name is that of Java and C++, because `SigningKey` is in `kmipkit-agility` the
  key that signs policies.
- The example of JSON Web Tokens writes the token itself ([0058](0058-signing-tokens.md)):
  `jose` and `jsonwebtoken` take the key and no function that signs. It
  verifies with `node:crypto`, so that it needs no dependency.
- A transfer between two servers takes the turn of both clients at once, and not one
  after the other: two transfers in opposite ways would wait for each other for ever.
- Streams are any iterable of bytes to read, asynchronous or not (a
  `Readable` of Node.js, a `ReadableStream` of the web), and a `Writable` or
  a `WritableStream` to write. None is closed: whoever opened it closes it.

### 8. The release

The two packages are released as the others: a tag of each (`node-v*`,
`node-agility-v*`), their files on GitHub with SBOM and provenance, and then
npm by trusted publishing, with no token. npm lets a package have a trusted
publisher only once it exists, so **the first version of each is published by
hand**, from the file that the workflow built and attested. The alternative,
a token in the repository for the first time, would be a secret to keep and to
withdraw, for one use
([releases](../releases.md#the-first-release-of-the-nodejs-packages)).

## Consequences

- Development needs a C compiler and the tools of TypeScript, pinned in a
  lock file; the package needs none of them.
- The addon is built on the same machines as the C libraries, so that it
  needs no newer glibc than they do.
- A new function in a header is bound by running the generator; a new kind
  of callback needs to be classified there as one that is asked or told.
- Every call crosses two threads, tens of microseconds, which nobody
  notices next to a request to a server.
