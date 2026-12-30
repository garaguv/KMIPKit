# KMIPKit for Node.js

`kmipkit` is a client library for [KMIP](kmip.md), the OASIS protocol that
key management servers (KMS, HSM front ends) speak. A program in TypeScript
or JavaScript uses it to have a server create, store, hand out and use keys,
certificates and secrets, without knowing how the protocol is written.

```ts
import { BlockCipherMode, Client, cryptographicParameters, CryptographicUsageMask } from 'kmipkit';

const client = await Client.connect({
  host: 'kms.example.com',
  caFile: 'ca.pem',
  certificateFile: 'client.pem',
  keyFile: 'client.key',
});
try {
  const { uniqueIdentifier: key } = await client.createAesKey(256, {
    name: 'backups',
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  await client.activate(key); // a new key is Pre-Active: it encrypts nothing yet
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
  });
  const encrypted = await client.encrypt(key, Buffer.from('the data'), {
    cryptographicParameters: gcm,
  });
} finally {
  await client.close();
}
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method of `Client` ([the list](node/operations.md)); the server-to-client ones are answered ([guide](node/server-requests.md)). The shortcuts of the Rust client are there too, with the same names and arguments ([shortcuts](node/shortcuts.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL inside the native library, not by the TLS of Node.js. |
| **The event loop** | No call that waits for the server blocks it. Each one gives a promise and runs on another thread; there is no synchronous variant ([pools and the event loop](node/concurrency.md)). |
| **Servers that are not strict** | The default is what KMIP says. A server that reads only some of the forms KMIP allows gets them from a setting of its connection, of one call or of a batch, or from its **profile** (`profile: Profile.find('Cosmian KMS', '5.30.0')`) ([connecting](node/connecting.md#a-server-that-is-not-strict-its-profile), [profiles.md](profiles.md)). `client.detectProfile()` asks a server which profile it needs, and only suggests it. |
| **Shape** | A `Client`, which does one call at a time. A `Pool` that lends clients. An `AsyncPool` that sends any number of requests at once. |
| **How it is made** | The Rust library of this project behind its [C ABI](c-abi.md), reached through an addon in C over Node-API ([internals](node/internals.md)). |
| **Needs** | Node.js 22.13 or later. The package carries the native library and the addon, for Linux (x86-64 and arm64, glibc 2.34 or newer), macOS 11 or newer (arm64 and x86-64) and Windows (x86-64). Nothing is compiled when it is installed, and no script runs. |
| **Brings in** | No dependency. `@opentelemetry/api` is an optional peer, only for `kmipkit/telemetry`. |
| **Modules** | ES modules, with their TypeScript declarations. A CommonJS program loads them with `require` ([how](node/install.md#es-modules-and-commonjs)). |
| **Is not** | A KMIP server or proxy. A package for the browser. A cryptography library: the server computes, except for the [envelope](node/envelope.md), which encrypts in the program. |
| **State** | Version 1.6.1 (the first release was 1.3.0): on npm as [`kmipkit`](https://www.npmjs.com/package/kmipkit) ([install](node/install.md#from-npm)), tagged `node-v1.6.1`, with a [changelog](../bindings/node/CHANGELOG.md). It has not been used in production by anyone we know of. The Rust library under it is stable since 1.0.0 ([stability](node/stability.md)). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md),
[Java](java.md), [C#](csharp.md), [C++](cpp.md), [Python](python.md),
[Go](go.md).

## Installation

```bash
npm install kmipkit
```

On a system the package has no library for, build it
[from a clone](node/install.md#from-a-clone).

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is
[`examples/quickstart.ts`](../bindings/node/examples/quickstart.ts); it
uses nothing of the other examples, so it can be copied as the first file
of a new project.

<!-- node-example: bindings/node/examples/quickstart.ts -->
```ts
// The first request: connect, have the server make a key, read it back and
// destroy it.
//
// This file is a whole program and uses nothing of the other examples, so
// that it can be copied as the first file of a new project.
//
//     KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//         node quickstart.ts
//
// With a server the library has a profile for, say which it is, its product
// and version: KMIP_PROFILE="Cosmian KMS 5.30.0".

import type { Options } from 'kmipkit';
import { Client, CryptographicUsageMask, KmipError, Profile, versionName } from 'kmipkit';

async function run(): Promise<void> {
  const { KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY, KMIP_PROFILE } = process.env;
  const options: Options = {
    // Where the server is, from the environment.
    host: KMIP_HOST ?? 'localhost',
    port: Number(KMIP_PORT ?? 5696),
    // Whom to trust (the authority that signed the server's certificate) and
    // who we are (a client certificate and its private key).
    caFile: KMIP_CA,
    certificateFile: KMIP_CERT,
    keyFile: KMIP_KEY,
  };
  // Which server it is, if it is a product the library has a profile for: the
  // profile sets what that server needs where it reads only some of the forms
  // KMIP allows. A server that follows KMIP needs none.
  if (KMIP_PROFILE) {
    const at = KMIP_PROFILE.lastIndexOf(' ');
    options.profile =
      at < 0
        ? Profile.find(KMIP_PROFILE, '')
        : Profile.find(KMIP_PROFILE.slice(0, at), KMIP_PROFILE.slice(at + 1));
  }

  // Connecting agrees on the KMIP version the server prefers of those both
  // ends speak.
  const client = await Client.connect(options);
  try {
    console.log(`connected, speaking KMIP ${versionName(client.version)}`);

    // The server makes a 256-bit AES key that may encrypt and decrypt, and
    // answers with its identifier.
    const { uniqueIdentifier: key } = await client.createAesKey(256, {
      usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    });
    console.log(`created ${String(key)}`);

    try {
      // Get returns the object. The library's copy of the key is erased when
      // the call returns; `keyBytes` gives a Buffer of the program, which the
      // program erases.
      const { object } = await client.get(key);
      const material = object.keyBytes(client.version);
      console.log(`read it back: ${String(material.length)} bytes of key`);
      material.fill(0);
    } finally {
      // Also if the Get failed.
      await client.destroy(key);
      console.log(`destroyed ${String(key)}`);
    }
  } finally {
    await client.close();
  }
}

try {
  await run();
} catch (error) {
  if (!(error instanceof KmipError)) throw error;
  // An error says what happened; its hint, what may fix it.
  console.error(`error: ${error.message}`);
  if (error.hint !== null) console.error(`hint: ${error.hint}`);
  process.exitCode = 1;
}
```

Run it against your server. Node.js runs TypeScript as it is from 22.18 on;
with an older one, compile it first.

```bash
export KMIP_HOST=kms.example.com
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
export KMIP_PROFILE="Cosmian KMS 5.30.0"             # only if the server is Cosmian KMS 5.30.0
node quickstart.ts
```

<!-- node-output: quickstart -->
```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server of this repository answers.

### Without a KMIP server

The repository has the one its tests use, which keeps its objects in memory
([what it answers](testing.md#the-fake-server)). In a clone, with the
package [built](node/install.md#from-a-clone):

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, prints `ready` and two ports (the
first is KMIP over TLS, the second HTTPS), and serves until its standard
input is closed. In another terminal, with the first port:

```bash
export KMIPKIT_LIBRARY=$PWD/target/release/libkmipkit_c.so
export KMIP_PORT=38797                             # the first port it printed
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
node bindings/node/examples/quickstart.ts
```

**When it fails** the program prints the error and, when the library can
tell, a hint of what to check. The failures met first are in
[troubleshooting](node/troubleshooting.md).

## How calls work

There is one pattern, and the sixty-six operations follow it:

```ts
import { Attributes, getRequest, ObjectType } from 'kmipkit';

// One method per operation: what Rust's call takes, in its order, and then
// one object with every other field of the request.
const response = await client.create(ObjectType.SYMMETRIC_KEY, {
  attributes: new Attributes().addName('backups'),
});
const made = response.uniqueIdentifier;

const request = getRequest(made); // the same, as an object to keep, check or batch
const got = await client.send(request); // a GetResponse, and TypeScript knows it
console.log(got.object.keyBytes(client.version).length);
```

- **`Client.connect(options)`** gives one connection to one server.
  Everything about the connection is said there, once
  ([every setting](node/settings.md)). `close()` ends it.
- **A method** per operation, named as the specification names it, in camel
  case. A field the request does not have is a `TypeError`.
- **A response** has the fields the specification gives that operation:
  `response.uniqueIdentifier`, `response.object`, `response.data`. One that
  did not come is `null`. It is a copy and outlives the client.
- **A failure** rejects with a `KmipError`: a `KmipServerError` if the server
  answered and refused, a `KmipLibraryError` if there was no answer to act
  on, with a class per kind under them (`ServerError`, `TlsError`,
  `TimeoutFailure`...). It says what happened, a hint of what may fix it and
  whether anything was sent ([errors](node/errors.md)). A mistake of the
  program is a `TypeError` or a `RangeError`, before anything is sent.
- **A structure of KMIP** that is not a plain field (*Cryptographic
  Parameters*, a key, a certificate) is an `Item`; a function with named
  fields makes the ones built most (`cryptographicParameters({ ... })`).
  Attributes are `Attributes`; tags, enumeration values and mask bits are
  constants ([how KMIP looks here](node/requests.md)).

## Guides

Most start from a program of
[`bindings/node/examples/`](../bindings/node/examples/README.md) that runs
against any KMIP server.

### Introduction

| To | Read |
|---|---|
| Install the package; how the library is found; CommonJS, containers, a library of your own | [Installation](node/install.md) |

### Basic

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](node/connecting.md) | [`connect.ts`](../bindings/node/examples/connect.ts) |
| Write a request and read a response: fields, identifiers, attributes, items, constants, `Call` | [Requests, responses and attributes](node/requests.md) | [`encrypt.ts`](../bindings/node/examples/encrypt.ts) |
| Write what a Rust program writes | [Shortcuts](node/shortcuts.md) | [`key-lifecycle.ts`](../bindings/node/examples/key-lifecycle.ts) |
| Create a key, find it, activate it, rotate it, retire it; store one, take one out; certificates | [Keys, certificates and attributes](node/keys.md) | [`key-lifecycle.ts`](../bindings/node/examples/key-lifecycle.ts), [`wrap-export.ts`](../bindings/node/examples/wrap-export.ts), [`certificate.ts`](../bindings/node/examples/certificate.ts) |
| Encrypt, sign, MAC, hash and get random bytes on the server | [Cryptography on the server](node/cryptography.md) | [`encrypt.ts`](../bindings/node/examples/encrypt.ts), [`sign.ts`](../bindings/node/examples/sign.ts) |
| Know what failed and what to do | [Errors](node/errors.md), [Troubleshooting](node/troubleshooting.md) | |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](node/operations.md), and the ones
[the server sends](node/operations.md#sent-by-the-server).

### Advanced

| To | Read | Program |
|---|---|---|
| See every setting, its default and when to change it | [Every setting](node/settings.md) | |
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](node/batches.md) | [`batch.ts`](../bindings/node/examples/batch.ts), [`reencrypt.ts`](../bindings/node/examples/reencrypt.ts) |
| Send many requests at once | [Pools and the event loop](node/concurrency.md) | [`async-pool.ts`](../bindings/node/examples/async-pool.ts), [`pool.ts`](../bindings/node/examples/pool.ts) |
| Talk to servers that read only some forms of KMIP; detect and load profiles | [Connecting](node/connecting.md#a-server-that-is-not-strict-its-profile) | [`profiles.ts`](../bindings/node/examples/profiles.ts) |
| Receive what a server sends: *Put*, *Notify*, *Query* | [Answering the server](node/server-requests.md) | [`listener.ts`](../bindings/node/examples/listener.ts) |
| Measure what a server needs beyond the standard, and write its profile | [The probe](node/probe.md) | [`probe.ts`](../bindings/node/examples/probe.ts) |
| Use what a product adds to KMIP | [Vendor extensions](node/vendors.md) | [`certificate.ts`](../bindings/node/examples/certificate.ts) |
| See what is sent, the logs, an answer that cannot be read | [Diagnostics](node/diagnostics.md) | [`diagnostics.ts`](../bindings/node/examples/diagnostics.ts) |
| Send metrics and traces to an OpenTelemetry backend | [Metrics and traces](node/telemetry.md) | [`telemetry.ts`](../bindings/node/examples/telemetry.ts) |
| Sign with ML-DSA; share a secret with ML-KEM | [Post-quantum keys](node/post-quantum.md) | [`post-quantum.ts`](../bindings/node/examples/post-quantum.ts) |
| Check every request before it leaves | [Checking requests before they leave](node/request-hook.md) | [`request-hook.ts`](../bindings/node/examples/request-hook.ts) |
| Change algorithms without changing the program: policies, rotation, migration, a central server (a package of its own) | [Crypto-agility](node/agility.md) | [`policy.ts`](../bindings/node-agility/examples/policy.ts) |
| Encrypt data and files here, with a key that a KMS key protects | [Envelope encryption](node/envelope.md) | [`envelope.ts`](../bindings/node/examples/envelope.ts) |
| Encrypt fields of a database; find a row by its exact value | [Encrypted fields](node/field-encryption.md) | [`field-encryption.ts`](../bindings/node/examples/field-encryption.ts) |
| Take a password of the program's settings from the KMS | [A secret for the program's settings](node/keys.md#a-secret-for-the-programs-settings) | [`config-secret.ts`](../bindings/node/examples/config-secret.ts) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set | [Signing JSON Web Tokens](node/jwt.md) | [`jwt.ts`](../bindings/node/examples/jwt.ts) |
| Sign with a private key that stays in the KMS, for a library that asks for the signature | [A key of the KMS that signs](node/platform-keys.md) | [`signing-key.ts`](../bindings/node/examples/signing-key.ts) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import | [Taking a key to a cloud](node/byok.md) | [`byok.ts`](../bindings/node/examples/byok.ts) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](node/tape.md) | [`tape.ts`](../bindings/node/examples/tape.ts) |
| Move the keys of a server to another | [Moving keys to another server](node/transfer.md) | [`transfer.ts`](../bindings/node/examples/transfer.ts) |
| Know which certificates of the KMS end soon, and have them issued again | [Certificates that expire, and their renewal](node/agility.md#certificates-that-expire-and-their-renewal) | [`certificate-expiry.ts`](../bindings/node-agility/examples/certificate-expiry.ts) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.4.0 on) | [What is in the KMS, without policies](node/agility.md#what-is-in-the-kms-without-policies) | [`kms-cbom.ts`](../bindings/node-agility/examples/kms-cbom.ts) |

### Guarantees and internals

| To | Read |
|---|---|
| Know what is closed, checked and erased, and what cannot be | [What is safe](node/safety.md) |
| Know what may change, and which versions of Node.js are supported | [Stability](node/stability.md) |
| Know how the package is made and tested | [Internals](node/internals.md) |

The declarations (`.d.ts`) have a comment on every class, function and
field: an editor shows them. There is no reference published apart from them.

## What does not work, and what to use then

| What | Why | Use |
|---|---|---|
| A synchronous call to the server | It would stop the whole program | `await`; at the top level of an ES module too |
| A `Client` for many requests at once | A connection has one request in flight: the others wait for their turn | `AsyncPool` ([pools](node/concurrency.md)) |
| `sync` transformers of an ORM (the converters of TypeORM, Drizzle and Sequelize) with [encrypted fields](node/field-encryption.md) | Sealing asks the KMS, and gives a promise | Seal before the write and open after the read; Prisma's extensions may be asynchronous |
| `node:tls` and `node:https` with a private key that stays in the KMS | They have no option for a function that signs | A proxy in front that ends TLS, with the PKCS#11 module ([TLS](node/platform-keys.md#tls)) |
| `jose` and `jsonwebtoken` signing with a key of the KMS | They take the key itself | [`JwsKey`](node/jwt.md) signs, in a few lines; the library verifies |
| The browser, and runtimes without Node-API addons (edge functions) | There is no native code there | A service of yours, in Node.js, between them |
| Bun and Deno | They have Node-API, but **the package was not tried on them** | Node.js |
| Alpine and other systems with musl; Windows on arm64 | The release builds no library for them | A `glibc` image, or [build it](node/install.md#from-a-clone) |
| A bundler that puts everything in one file | The package looks for its library and its addon next to its own files | Mark `kmipkit` as external ([bundlers](node/install.md#bundlers)) |
| Erasing a password given as a `string` | JavaScript cannot erase a string | `Buffer` where a setting takes one ([secrets](node/safety.md#secrets)) |

## Switching to another library

A program that wants to be able to change library keeps `kmipkit` behind a
few functions of its own (`encrypt`, `decrypt`, `newKey`...): nothing in the
package works against that. Identifiers are strings, keys and data are
`Buffer`s, and the only global state is the loaded library. What stays on the
server (the keys, their names and attributes) is KMIP's: any other KMIP
client reads it ([adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).
