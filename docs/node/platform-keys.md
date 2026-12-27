# A key of the KMS that signs or decrypts, in Node.js

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

**Node.js has no interface for a private key that is somewhere else.** Its `KeyObject` holds
the key, and `sign` of `node:crypto`, `node:tls` and `node:https` have no option for a function that
signs in its place. So `KmipKey` is a
type of KMIPKit with a function that signs, as in C and C++: for your own code, and for the
libraries that ask the program for the signature.

## The key

```ts
import { verify } from 'node:crypto';

import { HashingAlgorithm, KmipKey } from 'kmipkit';

const signer = await KmipKey.read(pool, privateKey, publicKey);
const message = Buffer.from('hello');
const signed = await signer.sign(message, { hashingAlgorithm: HashingAlgorithm.SHA_256 });
console.log(verify('sha256', message, signer.publicKey, signed)); // true
```

`publicKey` is a `KeyObject`: `signer.publicKey.export({ format: 'pem', type: 'spki' })` is its PEM.
`signer.privateKeyId` is the identifier of the private key, a `string` or an `Id`, as it was given.
The options of `sign` (`SignOptions`):

| Option | |
|---|---|
| `hashingAlgorithm` | `SHA_256`, `SHA_384` or `SHA_512`; none for Ed25519 |
| `paddingMethod` | Of an RSA key, `PKCS1_V1_5` or `PSS`; none for the others |
| `digested` | What is given is the digest already, not the message. The message is better: Utimaco ESKM 8.54.9 [does not sign a digest well](../platform-keys.md#who-hashes) |

Of an RSA key, with a library that gives only the digest:

```ts
import { createHash } from 'node:crypto';

import { HashingAlgorithm, KmipKey, PaddingMethod } from 'kmipkit';

const rsa = await KmipKey.read(pool, privateKey, publicKey);
const digest = createHash('sha256').update('a document').digest();
const signed = await rsa.sign(digest, {
  hashingAlgorithm: HashingAlgorithm.SHA_256,
  paddingMethod: PaddingMethod.PSS,
  digested: true,
});
```

- The signature of ECDSA is in DER. For R and S, as the Web Crypto API writes them, read a
  [`JwsKey`](jwt.md), which gives them so.
- The key has nothing to close, and signs any number of times at once: each takes a client of the
  pool, and waits if all are in use. **The pool is yours, and has to outlive it.**
- What it does not sign with is a `ConfigurationError`, and nothing is sent. A signature that is
  not of its public key is an `InvalidResponse`, and is not given.

## Decrypting

An RSA key also decrypts, from 1.4.0 on, with [OAEP only](../platform-keys.md#decrypting):

```ts
import { constants, publicEncrypt } from 'node:crypto';

import { HashingAlgorithm, KmipKey } from 'kmipkit';

const rsa = await KmipKey.read(pool, privateKey, publicKey);
const padding = constants.RSA_PKCS1_OAEP_PADDING;
const sealed = publicEncrypt({ key: rsa.publicKey, padding, oaepHash: 'sha256' }, Buffer.from('a data key'));
const opened = await rsa.decrypt(sealed, { hashingAlgorithm: HashingAlgorithm.SHA_256 });
```

The mask has the same hash, as in `node:crypto`. `maskHashingAlgorithm` of `OaepOptions` says another,
for what was encrypted elsewhere: Java uses SHA-1 there if nothing says otherwise. The plaintext is a `Buffer`, yours to
erase.

## The example

[The example](../../bindings/node/examples/signing-key.ts) prints the public key and a
signature:

```sh
node bindings/node/examples/signing-key.ts
```

## TLS

**`node:tls`, `node:https`, `node:http2` and what is over them (Express, Fastify, `undici`) do not
take this object**: `createSecureContext` takes the key itself in `key`, and there is no option for a
function that signs.

The key stays in the KMS all the same with the PKCS#11 module of KMIPKit, on Linux, macOS and Windows.
They are OpenSSL, and the module is [a provider of OpenSSL](../pkcs11.md#as-a-provider-of-openssl) from
1.4.0 on. That page has the two files it needs: `openssl.cnf`, and the PEM file that has the address of
the key.

```js
import { readFileSync } from "node:fs";
import { createServer } from "node:https";

// web.key has the address, not the key.
const options = { cert: readFileSync("web.pem"), key: readFileSync("web.key") };
createServer(options, (_, response) => response.end("hello")).listen(8443);
```

```sh
export KMIP_CONFIG=/etc/kmipkit/config.yaml OPENSSL_CONF=/etc/kmipkit/openssl.cnf
node server.mjs
```

Node.js reads the part of the file that `nodejs_conf` names. With a file that has only `openssl_conf`, it
needs `node --openssl-shared-config server.mjs`, and without it says `DECODER routines::unsupported`. The
Node.js of nodejs.org works, although it has its own OpenSSL inside: 22, 24 and 26 are tried.
Nothing of the package `kmipkit` is used. [A whole server](../../crates/kmipkit-pkcs11/tests/servers/server.mjs) is tried in every change of the
module, with keys of RSA and of EC.

On Windows and macOS it is tried in every change too
([`provider.rs`](../../crates/kmipkit-pkcs11/tests/provider.rs)). What does not depend on Node.js is a
proxy in front that ends TLS and takes the key by PKCS#11, such as nginx.
