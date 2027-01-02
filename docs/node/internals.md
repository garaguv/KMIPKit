# How it is made and tested

Part of the [Node.js guide](../node.md). For who changes the package, or has
to decide whether to trust it. The reasons are in
[decision 0063](../decisions/0063-the-node-binding.md).

## The pieces

| Piece | What it is |
|---|---|
| `native/addon.c` | The addon, in C over Node-API: it opens `kmipkit_c`, calls its functions on the thread of JavaScript or on threads of its own, and brings to JavaScript the functions that the library calls back. It knows nothing of KMIP. |
| `native/calls.h`, `src/ffi.ts` (and that of `bindings/node-agility`) | Generated from the headers of the two C libraries: how each function is called, and where each field of each structure is |
| `src/constants.ts`, `src/vendors.ts`, `src/names.ts`, `src/operations.ts`, `src/types.ts` | Generated: tags and enumerations; the vendor extensions; the JavaScript names of what the library names in its messages; the request and response classes and the methods; the structures by their fields |
| `src/native.ts` | Finds and loads the library and the addon, and checks the ABI and the functions |
| `src/values.ts`, `src/convert.ts` | Check each value before it crosses, copy it to memory of the call, erase it after, and turn a C response into its class |
| `src/life.ts` | When a native object may be freed: the calls in progress, closing, and what was collected without being closed |
| `src/client.ts`, `src/pool.ts`, `src/batch.ts`, `src/serve.ts` | `Client`, `Pool` and `AsyncPool`, `Batch`, `Listener` and handlers |
| `src/item.ts`, `src/attributes.ts`, `src/structures.ts`, `src/structure.ts` | `Item`, `Attributes`, the functions that make the structures used most, and how those of `src/types.ts` cross |
| `src/errors.ts`, `src/logs.ts`, `src/telemetry.ts` | What a program is told |
| `src/envelope.ts`, `src/encrypted.ts` | The envelope and encrypted fields |
| `src/probe.ts`, `src/profiles.ts` | The probe and the profiles |

`cargo xtask node` writes the generated files, from the headers and the
tables every binding is generated from, and `cargo xtask node --check` fails
in CI if one is out of date. Nothing of KMIP (a tag, a value, an operation)
is written by hand.

## How a call goes

`client.get(key)` builds a `GetRequest`, checks each field and copies it to
the memory of the call. The call waits for its turn in the client, and runs
on a thread of the addon while JavaScript goes on. When it ends, the
response is copied into JavaScript, the C response is freed (the library
erases its secrets), the memory of the call is erased, and the promise is
settled.

The memory of a call on another thread is the addon's, not JavaScript's: a
worker that is terminated during the call frees its own at once, and the call
still writes its result. The last call of the worker that ends frees it.
What the library asked the transport of an `AsyncPool` in that worker, and has
no answer, fails when the worker ends.

The addon makes a thread when a call needs one and there is none free, and a
thread without work ends after ten seconds. They are not those of libuv: a
slow server does not hold up the files or the DNS of the program.

An `Item` is memory of the library behind a small object, freed when that is
collected. The addon tells V8 how much each one keeps
(`kmip_item_memory`, `napi_adjust_external_memory`), which counts for when it
collects.

A function of the program that the library asks (a request hook, a
transport, a handler, a stream) runs on the thread of JavaScript, in the
asynchronous context of the call, while the thread of the call waits for what
it gives. One that is only told something (a trace, the logs) is told a
moment later, and nothing waits for it.

## The tests

```bash
cd bindings/node
npm ci --ignore-scripts
npm run build:addon      # with the C compiler of the machine
npm test                 # builds the library and kmipkit-test-server with cargo if needed
npm run check && npm run lint
```

With both already built, `KMIPKIT_LIBRARY` and `KMIPKIT_TEST_SERVER` name
them and the tests do not call cargo.

| File | Tests |
|---|---|
| `tests/library.test.ts` | Loading: the order, the checks of ABI and functions, a library without a feature, the OpenSSL that is used; every function of the headers is bound; CommonJS |
| `tests/codec.test.ts` | Items in every type and encoding, attributes, structures, the vendors, `Version` as text |
| `tests/client.test.ts` | Against the test servers, which every binding shares (`crates/kmipkit-test-server`): operations, refusals, batches, the settings and what they change on the wire, transports of the program, pools, hooks, secrets that are erased, closing |
| `tests/operations.test.ts` | Every operation with every field, from `crates/kmipkit-ffi/tests/operations.txt`, in every form of a call ([testing](../testing.md#every-operation-with-every-field)) |
| `tests/async_client.test.ts` | `AsyncClient`: several requests over one connection, one nobody waits for or lost goes back, closing it in a function of the library and with its pool. A message already encoded, a payload of the program for an operation of KMIP, and the payload of every answer of a batch |
| `tests/worker.test.ts` | Workers that end during a call, with the memory they free overwritten |
| `tests/hints.test.ts` | Every hint of the library read in JavaScript: no name of C or Rust in them |
| `tests/jws.test.ts`, `tests/signing.test.ts` | Tokens, with every algorithm but ML-DSA, and signatures of a `KmipKey`, verified by `node:crypto` |
| `tests/byok.test.ts` | A key wrapped for each cloud, which OpenSSL opens; a KMS that does not wrap |
| `tests/transfer.test.ts` | Objects moved between two servers, the rehearsal, a second run; two transfers in opposite ways |
| `tests/blind_index.test.ts` | The vectors every language checks; the key moved to another KMS key |
| `tests/envelope.test.ts`, `tests/logs.test.ts`, `tests/probe.test.ts`, `tests/serve.test.ts`, `tests/telemetry.test.ts` | What their names say |
| `tests/examples.test.ts` | The examples run as a reader would run them, and leave nothing on the server |
| `tests/docs.test.ts` | This guide: below |

The addon was run under the address and undefined-behaviour sanitizers of
GCC, by hand and on Linux x86-64 only, on 2026-12-23: the tests of clients,
envelopes, transfers, signatures, listeners, the probe, the logs, telemetry,
items and workers, without a finding. The C library was not instrumented, and
the addon was built without `RTLD_DEEPBIND`, which the sanitizer refuses. CI
does not do it.

The battery [`verifications/runners/node`](../../verifications/runners/node/README.md) runs
the checks of the Rust battery against a real server, with this package: all
but those of [the suites that only Rust has](../../verifications/README.md#the-suites).

## Two versions of TypeScript

TypeScript 7 builds the two packages, and checks them and the battery, which is not built:
Node.js runs its TypeScript as it is. In the three, `tsc` is that of
`@typescript/native`, the name their `package.json` gives to `typescript` 7. The package
`typescript` is still 6.0, because two things need its JavaScript API, which 7 replaced with
another: `typescript-eslint`, which takes nothing above 6.0, and the compiler of the
[guide's fragments](#how-the-guide-is-checked) (`tests/docs.ts`). Both packages have a
`tsc`, and npm links that of the first by name, `@typescript/native`.

`node.yml` fails when `tsc` is not 7 in one of the three, and when the versions that
`typescript-eslint` takes change. If 7 is one of them then:

1. Write `compileFragments` of `tests/docs.ts` with the API of 7.
2. In the three `package.json`, make `typescript` the 7 and take out `@typescript/native`.
3. Take out that step of `node.yml`, and the rule for `typescript` in `.github/dependabot.yml`.

Until then a new TypeScript 7 is raised by hand: Dependabot does not read a package with
another name.

## How the guide is checked

`tests/docs.test.ts` reads `docs/node.md`, `docs/node/`, the README of the
package and those of its examples and of the battery:

| What | How |
|---|---|
| A fragment (a `ts` block without a marker) | The compiler (TypeScript 6) checks it as a module of its own, with the names a page takes as given (`client`, `pool`, `key`, `data`...) declared for it |
| A block after `<!-- node-example: path#part -->` | It is that file, or the lines of the file between `// [part]` and `// [/part]` |
| A block after `<!-- node-output: name -->` | It is what `examples/<name>.ts`, or that part of `tests/guide.ts`, printed against the test server. Compared on Linux, without durations and long numbers |
| A command | Every path of the repository it names exists |
| The names | Every name the package exports, and every member of the enumerations of the library, is in the guide; every operation is in the list, and every error in [its page](errors.md) |

`KMIPKIT_WRITE_DOCS=1 npm test` writes the marked blocks instead of comparing
them. The page of crypto-agility is checked by the tests of
`bindings/node-agility`, in the same way.
