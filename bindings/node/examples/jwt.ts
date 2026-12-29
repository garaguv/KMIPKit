// JSON Web Tokens signed with a private key that never leaves the KMS, and the
// JWK Set with which others verify them, through the change of the key.
//
// The token is written here by hand, as it is two lines, and verified with
// `node:crypto` alone, as any library of tokens would. docs/jwt.md says how long
// to wait at each step of the change. From 1.3.0 on.
//
//     node jwt.ts

import type { JsonWebKey } from 'node:crypto';
import { createPublicKey, verify } from 'node:crypto';

import type { Client, Identifier } from 'kmipkit';
import {
  Attributes,
  CryptographicAlgorithm,
  cryptographicDomainParameters,
  CryptographicUsageMask,
  JwsKey,
  jwkSet,
  RecommendedCurve,
} from 'kmipkit';

import { retire, run } from './_common.ts';

// [signer]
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
// [/signer]

/** A new P-256 pair. A real program has the identifiers of its keys in its settings. */
async function newSigner(client: Client, made: Identifier[]): Promise<KmsSigner> {
  const curve = cryptographicDomainParameters({ recommendedCurve: RecommendedCurve.P_256 });
  const pair = await client.createKeyPair(CryptographicAlgorithm.EC, 256, {
    commonAttributes: new Attributes(curve),
    usage: [CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY],
  });
  const privateKey = pair.privateKeyUniqueIdentifier;
  const publicKey = pair.publicKeyUniqueIdentifier;
  made.push(privateKey, publicKey);
  await client.activate(privateKey);
  return new KmsSigner(client, privateKey, await JwsKey.read(client, publicKey));
}

/** A receiver of tokens: it has read `jwks` from the program that signs them, and takes only ES256 and
 * the keys that are there. A real one also looks at the claims, such as `exp` and `aud`: use a library
 * of tokens. */
function receive(jwks: string, token: string): string {
  const [header = '', claims = '', signature = ''] = token.split('.');
  const read = (part: string) =>
    JSON.parse(Buffer.from(part, 'base64url').toString()) as Record<string, unknown>;
  const { keys } = JSON.parse(jwks) as { keys: JsonWebKey[] };
  const { alg, kid } = read(header);
  const jwk = keys.find((each) => each['kid'] === kid);
  if (alg !== 'ES256' || jwk?.['alg'] !== 'ES256') return 'refused';
  const good = verify(
    'sha256',
    Buffer.from(`${header}.${claims}`),
    { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature, 'base64url'),
  );
  return good ? String(read(claims)['sub']) : 'refused';
}

async function example(client: Client, made: Identifier[]): Promise<void> {
  const current = await newSigner(client, made);
  // What the program answers at /.well-known/jwks.json.
  let jwks = jwkSet([current.key]);
  console.log(`signs with ${current.key.algorithm}`);

  const token = await current.token({ sub: 'ana' });
  console.log(`the receiver reads: ${receive(jwks, token)}`);
  const [header, , signature] = token.split('.');
  const forged = [header, base64url('{"sub":"eva"}'), signature].join('.');
  console.log(`an altered token: ${receive(jwks, forged)}`);

  // Another key: first it is published, and it does not sign until every
  // receiver has read the set again.
  const following = await newSigner(client, made);
  jwks = jwkSet([current.key, following.key]);
  console.log(`both are published: ${receive(jwks, token)}`);
  // Then it signs, and the old key stays there until its last token expires.
  console.log(`the new key signs: ${receive(jwks, await following.token({ sub: 'luis' }))}`);
  jwks = jwkSet([following.key]);
  console.log(`without the old key, its token: ${receive(jwks, token)}`);
}

await run(async (client) => {
  const made: Identifier[] = [];
  try {
    await example(client, made);
  } finally {
    for (const id of made.reverse()) await retire(client, id);
  }
});
