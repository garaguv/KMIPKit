// Signing JSON Web Tokens with a key of the KMS, and the JWK Set that whoever
// verifies them reads (docs/jwt.md). The header and the claims are the
// program's: this is not a library of tokens.

import { Client } from './client.ts';
import { identifier, idPointer, keepingNow } from './convert.ts';
import type { Id } from './core.ts';
import { attempt, attemptOff } from './errors.ts';
import * as ffi from './ffi.ts';
import { takeBuffer, takeText } from './item.ts';
import { Life } from './life.ts';
import type { Pointer } from './native.ts';
import { lib, off, readText } from './native.ts';
import { bytes, kindOf, text } from './values.ts';

/**
 * The public key of a pair of the KMS that signs tokens: it says the algorithm, asks the KMS for the
 * signature as JWS writes it, and is what the program publishes in its JWK Set.
 *
 *     const key = await JwsKey.read(client, publicKey); // once, when the program starts
 *     const signature = await key.sign(client, privateKey, Buffer.from(`${header}.${claims}`));
 *     const jwks = jwkSet([key]); // what /.well-known/jwks.json answers
 *
 * It does not change, has nothing secret and nothing to close, and serves any number of calls at
 * once. It needs kmipkit_c 1.3.0.
 */
export class JwsKey {
  readonly #life: Life;
  /** The `alg` of the header of its tokens: `ES256`. */
  readonly algorithm: string;
  /** The `kid` of the header of its tokens and of its JWK: the thumbprint of the public key (RFC 7638,
   * SHA-256), which does not say how the KMS names it. */
  readonly kid: string;
  /** The public key as a JSON Web Key, with `kid`, `alg` and `"use":"sig"`. */
  readonly jwk: string;

  /** @internal */
  constructor(handle: Pointer) {
    this.#life = new Life(this, handle, (freed) => off().kmip_jws_key_free(freed), 'key');
    this.algorithm = readText(lib().kmip_jws_key_algorithm(handle)) ?? '';
    this.kid = readText(lib().kmip_jws_key_kid(handle)) ?? '';
    this.jwk = readText(lib().kmip_jws_key_jwk(handle)) ?? '';
  }

  /**
   * Reads the public key `publicKey` (its *Unique Identifier*) with one *Get* of `client`.
   *
   * `algorithm` is only for the keys that have several: of RSA, `RS256` (the default), `RS384`,
   * `RS512`, `PS256`, `PS384` or `PS512`; of Ed25519 and Ed448, `EdDSA` (the default) or the name of
   * the key. It is a setting of the program, never what a token says.
   *
   * What is not a public key, a key JOSE has no algorithm for, one that is not of `algorithm`, and an
   * RSA key of less than 2048 bits are a `ConfigurationError`.
   */
  static async read(
    client: Client,
    publicKey: string | Id,
    algorithm?: string | null,
  ): Promise<JwsKey> {
    const named = identifier(publicKey, 'publicKey');
    const wanted =
      algorithm === undefined || algorithm === null ? null : text(algorithm, 'algorithm');
    return await Client.within(client, async (of, keep) => {
      const out = keep.cell('p');
      const [k, a] = [
        idPointer(named, keep, 'publicKey'),
        wanted === null ? null : keep.text(wanted),
      ];
      await attemptOff(keep, (error) => off().kmip_jws_key_read(of, k, a, out.address, error));
      return new JwsKey(out.get('value')!);
    });
  }

  /** The signature of a token, with one *Sign* of the private key `privateKey` (its *Unique
   * Identifier*), as JWS writes it before base64url: of ECDSA, R and S, each of the size of the curve.
   * `signingInput` is the header and the claims, each in base64url, with a `.` between them.
   *
   * The signature is checked here with the public key before it is given: one that is not right is an
   * `InvalidResponse` (the private key is of another pair, or the server signs in another way). */
  async sign(client: Client, privateKey: string | Id, signingInput: Uint8Array): Promise<Buffer> {
    // Copied before anything waits for the client.
    const [named, given] = [
      identifier(privateKey, 'privateKey'),
      Buffer.from(bytes(signingInput, 'signingInput')),
    ];
    try {
      return await this.#life.use((key) =>
        Client.within(client, async (of, keep) => {
          const out = keep.struct(ffi.kmip_buffer);
          const [k, d, dl] = [
            idPointer(named, keep, 'privateKey'),
            keep.bytes(given),
            given.length,
          ];
          await attemptOff(keep, (error) =>
            off().kmip_jws_key_sign(key, of, k, d, dl, out.address, error),
          );
          return takeBuffer(out);
        }),
      );
    } finally {
      given.fill(0);
    }
  }

  /** @internal */
  get handle(): Pointer {
    return this.#life.handle;
  }
}

/** The JWK Set (RFC 7517), `{"keys":[...]}`, that a program answers at the address its verifiers read:
 * the key that signs, the one that will, and those whose tokens have not expired. The same one twice
 * is there once. It has public keys only. No request is sent. */
export function jwkSet(keys: Iterable<JwsKey>): string {
  const held = [...keys];
  return keepingNow((keep) => {
    const handles = held.map((key) => {
      if (!(key instanceof JwsKey)) throw new TypeError(`expected a JwsKey, not ${kindOf(key)}`);
      return key.handle;
    });
    const [at, out] = [keep.array('p', handles), keep.cell('p')];
    attempt(keep, (error) => lib().kmip_jws_jwk_set(at, held.length, out.address, error));
    return takeText(out.get('value')) ?? '';
  });
}
