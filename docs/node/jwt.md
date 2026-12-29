# Signing JSON Web Tokens in Node.js

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens, and it signs:

```ts
import { JwsKey } from 'kmipkit';

const signer = await JwsKey.read(client, publicKey);
const header = { alg: signer.algorithm, typ: 'JWT', kid: signer.kid };
```

An RSA key signs with RS256; for another algorithm of RSA, say which:
`JwsKey.read(client, publicKey, 'PS256')`. A `JwsKey` has nothing to close, and serves any
number of calls at once, each with a client of the [pool](concurrency.md).

## A token

`sign` takes what JWS signs, `base64url(header) + '.' + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url. That is all there is to a signer: the class `KmsSigner` of
[`jwt.ts`](../../bindings/node/examples/jwt.ts), to copy:

<!-- node-example: bindings/node/examples/jwt.ts#signer -->
```ts
/** Signs tokens with a private key of the KMS: one *Sign* for each. */
export class KmsSigner {
  readonly key: JwsKey;
  readonly #client: Client;
  readonly #privateKey: Identifier;

  constructor(client: Client, privateKey: Identifier, key: JwsKey) {
    this.#client = client;
    this.#privateKey = privateKey;
    this.key = key;
  }

  async token(claims: Record<string, unknown>): Promise<string> {
    const header = { alg: this.key.algorithm, kid: this.key.kid, typ: 'JWT' };
    const signed = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
    const signature = await this.key.sign(this.#client, this.#privateKey, Buffer.from(signed));
    return `${signed}.${signature.toString('base64url')}`;
  }
}

const base64url = (text: string): string => Buffer.from(text).toString('base64url');
```

Then `await signer.token({ sub: 'ana', exp: Math.floor(Date.now() / 1000) + 600 })` is the token.

**The libraries of tokens cannot sign with it.** `jose` and `jsonwebtoken`, the most used, take
the key itself and not a function that signs. So the token is written as above, and **the
library verifies it**: from the JWK Set, a token of KMIPKit is as any other. Do not write the
verification yourself: it is more than the signature.

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published. `jwkSet` makes it, and `key.jwk` is
the JSON Web Key of one alone:

```ts
import { createServer } from 'node:http';

import { JwsKey, jwkSet } from 'kmipkit';

const current = await JwsKey.read(client, publicKey);
const previous = await JwsKey.read(client, 'the-old-public-key-id');
const jwks = jwkSet([current, previous]); // once, when the program starts

const server = createServer((request, response) => {
  if (request.url === '/.well-known/jwks.json') {
    response.setHeader('Content-Type', 'application/jwk-set+json');
    response.setHeader('Cache-Control', 'public, max-age=600');
    response.end(jwks);
    return;
  }
  response.writeHead(404).end();
});
```

Publish it over HTTPS: whoever can change what that address answers can sign tokens.

## The whole of it

[`jwt.ts`](../../bindings/node/examples/jwt.ts) signs, verifies with `node:crypto` from the
JWK Set alone and changes the key:

```sh
node bindings/node/examples/jwt.ts
```
