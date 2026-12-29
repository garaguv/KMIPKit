# KMIPKit for Node.js

A client of the Key Management Interoperability Protocol (KMIP 2.0, 2.1 and
3.0) for Node.js 22.13 and later, in TypeScript and JavaScript: every operation
of the specification, over TLS or HTTPS, in TTLV, JSON or XML, with batches, a
pool of clients, an asynchronous pool, and answers to what a server sends to
the client. No call that waits for the server blocks the event loop: each one
returns a promise. It writes what KMIP says by default; a server that reads
only some of the forms KMIP allows gets them from its **profile**
(`profile: Profile.find('Cosmian KMS', '5.30.0')`) or from a setting of the
connection, of one call or of a batch, so that one program talks to several
servers with the same code; `client.detectProfile()` asks a server which
profile it needs, and a profile the library does not have is loaded from a
file at run time. It is the native library of KMIPKit (Rust, with a C
interface) reached through Node-API; the package has no other dependency.

```ts
import {
  BlockCipherMode,
  Client,
  cryptographicParameters,
  CryptographicUsageMask,
  Profile,
} from 'kmipkit';

const client = await Client.connect({
  host: 'kms.example.com',
  caFile: 'ca.pem', // the authority that signed the server's certificate
  certificateFile: 'client.pem', // who this client is
  keyFile: 'client.key',
  // Only for a product the library has a profile for: here Cosmian KMS
  // 5.30.0, which reads only some of the forms KMIP allows. A server that
  // follows KMIP needs none.
  profile: Profile.find('Cosmian KMS', '5.30.0'),
});
try {
  // The calls of the Rust client, with their names and arguments:
  // client.create_aes_key(256).name("backups").usage(ENCRYPT | DECRYPT)
  const { uniqueIdentifier } = await client.createAesKey(256, {
    name: 'backups',
    usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  await client.activate(uniqueIdentifier);
  const gcm = cryptographicParameters({
    blockCipherMode: BlockCipherMode.GCM,
    ivLength: 96, // in bits
    tagLength: 16, // in bytes: GCM needs both
    randomIv: true, // the server makes the IV
  });
  const encrypted = await client.encrypt(uniqueIdentifier, Buffer.from('the data'), {
    cryptographicParameters: gcm,
  });
  console.log(encrypted.data);
} finally {
  await client.close();
}
```

## Status

The package is new: 1.3.0 is its first version. It has one maintainer. What changes is in the
[changelog](https://github.com/garaguv/KMIPKit/blob/main/bindings/node/CHANGELOG.md).
Only a MAJOR version breaks a program, though a MINOR may be stricter
([stability](https://github.com/garaguv/KMIPKit/blob/main/docs/node/stability.md)).

## Installing

```bash
npm install kmipkit
```

The package carries the native library and the addon that reaches it, for the
systems below. On Linux there are two libraries: the one linked to the
system's OpenSSL 3 is tried first, and the one with OpenSSL built in is used
where the first does not load; macOS and Windows have the second only.
Nothing is compiled and no script runs when it is installed:
`--ignore-scripts` changes nothing.

| System | Architecture |
|---|---|
| Linux, glibc 2.34 or newer | x86-64, arm64 |
| macOS 11 or newer | Apple silicon, Intel |
| Windows 10 or newer | x86-64 |

It is an ES module. A CommonJS program loads it with `require('kmipkit')`,
which Node.js allows from 22.12 on. Anywhere else, and to use a C library of
your own: [install](https://github.com/garaguv/KMIPKit/blob/main/docs/node/install.md).

## Documentation

- [The guide](https://github.com/garaguv/KMIPKit/blob/main/docs/node.md): a
  first request in five minutes, then a page per task, every setting, every
  error, every operation, and troubleshooting with the real messages.
- A failure rejects with a `KmipServerError` (the server answered, and
  refused) or a `KmipLibraryError` (no answer to act on), both `KmipError`,
  with a hint. `KMIPKIT_LOG=debug`, or `enableLogging()`, shows what the
  library does.
- [The probe](https://github.com/garaguv/KMIPKit/blob/main/docs/node/probe.md):
  for a server the library has no profile for, the command `kmipkit-probe`, or
  `run` of `kmipkit/probe`, measures what it needs and writes its profile.
- [Envelope encryption](https://github.com/garaguv/KMIPKit/blob/main/docs/node/envelope.md):
  `Envelope` seals data in the program, files and streams too, with a key of
  its own that a KMS key protects, and rotates the KMS key without encrypting
  the data again; `BlindIndex` finds a row by the exact value of an encrypted column.
- Keys that stay in the KMS and sign:
  [JSON Web Tokens](https://github.com/garaguv/KMIPKit/blob/main/docs/node/jwt.md) and
  [anything that asks for a signature](https://github.com/garaguv/KMIPKit/blob/main/docs/node/platform-keys.md).
  Keys that leave it wrapped:
  [to AWS, Azure or Google](https://github.com/garaguv/KMIPKit/blob/main/docs/node/byok.md),
  or [to another KMIP server](https://github.com/garaguv/KMIPKit/blob/main/docs/node/transfer.md).
- [The examples](https://github.com/garaguv/KMIPKit/blob/main/bindings/node/examples/README.md):
  one complete program per task.

## Developing

In a clone of the repository:

```bash
cd bindings/node
npm ci --ignore-scripts                # the versions CI uses
npm run build:addon                    # the addon of this machine, with its C compiler
npm test                               # builds the library and the test server with cargo if needed
npm run check && npm run lint
cargo xtask node --check               # the generated modules are up to date
```

Five modules are generated by `cargo xtask node` and are not edited by hand;
how the package is made and tested is in
[internals](https://github.com/garaguv/KMIPKit/blob/main/docs/node/internals.md).

## License

Apache-2.0, as the rest of KMIPKit.
