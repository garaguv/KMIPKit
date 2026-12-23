# A key of the KMS that signs, in Node.js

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
`signer.privateKeyId` is the identifier of the private key.
The options of `sign` (`SignOptions`):

| Option | |
|---|---|
| `hashingAlgorithm` | `SHA_256`, `SHA_384` or `SHA_512`; none for Ed25519 |
| `paddingMethod` | Of an RSA key, `PKCS1_V1_5` or `PSS`; none for the others |
| `digested` | What is given is the digest already, not the message. The message is better: [some servers](../platform-keys.md#who-hashes) do not sign a digest well |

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
- It does not decrypt: use [`client.decrypt`](operations/decrypt.md).

[The example](../../bindings/node/examples/signing-key.ts) prints the public key and a
signature:

```sh
node bindings/node/examples/signing-key.ts
```

## TLS

**`node:tls`, `node:https`, `node:http2` and what is over them (Express, Fastify, `undici`) cannot
use it**: `createSecureContext` takes the key itself in `key`, and there is no option for a
function that signs.

They are OpenSSL, so the way is the PKCS#11 module of KMIPKit, and **the project has not tried it
with Node.js**. Two things may bring it in:

- [the provider of PKCS#11](../platform-keys.md#openssl-and-what-uses-it), with a Node.js that uses the
  OpenSSL of the system, as some Linux distributions build it. The one from nodejs.org has its own
  inside;
- an OpenSSL *engine* for PKCS#11, in the options `privateKeyEngine` and `privateKeyIdentifier`. Node.js
  has them deprecated, because OpenSSL replaced engines by providers.

What does not depend on Node.js is a proxy in front that ends TLS and
takes the key by PKCS#11, such as nginx.
