// A private key that stays in the KMS and signs, or decrypts, by the name it has there
// (docs/platform-keys.md). Node.js has no interface for a key like it: what
// takes a function that signs can call it, and `node:tls` cannot.

import type { KeyObject } from 'node:crypto';
import { createPublicKey } from 'node:crypto';

import { Client } from './client.ts';
import type { HashingAlgorithm, PaddingMethod } from './constants.ts';
import { identifier, idPointer } from './convert.ts';
import type { Id } from './core.ts';
import { attemptOff, withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { takeBuffer } from './item.ts';
import { Life } from './life.ts';
import type { Pointer } from './native.ts';
import { lib, off, readBytes } from './native.ts';
import { Pool } from './pool.ts';
import { bytes, fields, flag, kindOf, number } from './values.ts';

/** How a `KmipKey` signs. */
export interface SignOptions {
  /** SHA-256, SHA-384 or SHA-512; none for an Ed25519 key. */
  hashingAlgorithm?: HashingAlgorithm | null | undefined;
  /** Of an RSA key, `PKCS1_V1_5` or `PSS` (with the same hash in its mask, and a salt as long as
   * it); none for the others. */
  paddingMethod?: PaddingMethod | null | undefined;
  /** Whether what is given is already the digest of the message. The message is better when it is at
   * hand: some servers hash the digest again. */
  digested?: boolean | undefined;
}
const OPTIONS: ReadonlySet<string> = new Set(['hashingAlgorithm', 'paddingMethod', 'digested']);

/** How a `KmipKey` of RSA decrypts: with OAEP, whose mask is MGF1. */
export interface OaepOptions {
  /** SHA-1, SHA-256, SHA-384 or SHA-512. */
  hashingAlgorithm: HashingAlgorithm;
  /** That of the mask, one of the same; none for the same as `hashingAlgorithm`. */
  maskHashingAlgorithm?: HashingAlgorithm | null | undefined;
}
const OAEP_OPTIONS: ReadonlySet<string> = new Set(['hashingAlgorithm', 'maskHashingAlgorithm']);

type Ask = (
  key: Pointer,
  client: Pointer,
  data: Pointer,
  length: number,
  out: Pointer,
  error: Pointer,
) => Promise<number>;

/**
 * A pair of the KMS that signs: its private key by its name, and its public key.
 *
 *     const key = await KmipKey.read(pool, privateKey, publicKey);
 *     const signature = await key.sign(message, { hashingAlgorithm: HashingAlgorithm.SHA_256 });
 *     verify('sha256', message, key.publicKey, signature); // of node:crypto
 *
 * RSA of 2048 bits or more, which also decrypts, P-256, P-384, P-521 and Ed25519. Each signature is one *Sign* with a
 * client of the pool, which is the program's to close, once nothing uses the key. The key does not
 * change, has nothing secret and nothing to close. It needs kmipkit_c 1.3.0.
 */
export class KmipKey {
  readonly #life: Life;
  readonly #pool: Pool;
  /** The *Unique Identifier* of the private key, as `read` was given it. */
  readonly privateKeyId: string | Id;
  /** The public key, for `node:crypto`. */
  readonly publicKey: KeyObject;

  /** @internal */
  constructor(handle: Pointer, pool: Pool, privateKeyId: string | Id) {
    this.#life = new Life(this, handle, (freed) => off().kmip_signing_key_free(freed), 'key');
    this.#pool = pool;
    this.privateKeyId = privateKeyId;
    const der = withArena((arena) => {
      const length = arena.cell('z');
      const at = lib().kmip_signing_key_public_key(handle, length.address);
      return readBytes(at, length.get('value')) ?? Buffer.alloc(0);
    });
    this.publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
  }

  /** The pair of `privateKey` and `publicKey` (their *Unique Identifiers*). The public key is read with
   * one *Get*; nothing is asked of the private one. Any other kind of key is a
   * `ConfigurationError`. */
  static async read(pool: Pool, privateKey: string | Id, publicKey: string | Id): Promise<KmipKey> {
    if (!(pool instanceof Pool)) throw new TypeError(`expected a Pool, not ${kindOf(pool)}`);
    const [ofPrivate, ofPublic] = [
      identifier(privateKey, 'privateKey'),
      identifier(publicKey, 'publicKey'),
    ];
    return await pool.use((client) =>
      Client.within(client, async (of, keep) => {
        const out = keep.cell('p');
        const [a, b] = [
          idPointer(ofPrivate, keep, 'privateKey'),
          idPointer(ofPublic, keep, 'publicKey'),
        ];
        await attemptOff(keep, (error) =>
          off().kmip_signing_key_read(of, a, b, out.address, error),
        );
        return new KmipKey(out.get('value')!, pool, ofPrivate);
      }),
    );
  }

  /** The signature of `data`: of RSA, as RFC 8017 says; of ECDSA, in DER; of Ed25519, its 64 bytes.
   * It is checked here with the public key before it is given: one that is not right is an
   * `InvalidResponse` (the private key is of another pair, or the server signs in another way). What
   * the key does not sign with is a `ConfigurationError`, and nothing is sent. */
  async sign(data: Uint8Array, options: SignOptions = {}): Promise<Buffer> {
    const { hashingAlgorithm, paddingMethod, digested } = fields(options, OPTIONS, 'SignOptions');
    const hash = number(hashingAlgorithm ?? 0, 'uint32_t', 'SignOptions.hashingAlgorithm');
    const padding = number(paddingMethod ?? 0, 'uint32_t', 'SignOptions.paddingMethod');
    const isDigest = flag(digested ?? false, 'SignOptions.digested');
    return await this.#ask(bytes(data, 'data'), (key, of, d, dl, out, error) =>
      off().kmip_signing_key_sign(key, of, hash, padding, isDigest, d, dl, out, error),
    );
  }

  /** What `data` has, with one *Decrypt*: RSA-OAEP without a label, for whoever encrypted with
   * `publicKey`. The private key must have *Decrypt* in its *Cryptographic Usage Mask*. Another hash,
   * and a key that is not RSA, are a `ConfigurationError`, and nothing is sent. The plaintext is the
   * program's to erase. It needs kmipkit_c 1.4.0. */
  async decrypt(data: Uint8Array, options: OaepOptions): Promise<Buffer> {
    const { hashingAlgorithm, maskHashingAlgorithm } = fields(options, OAEP_OPTIONS, 'OaepOptions');
    const hash = number(hashingAlgorithm, 'uint32_t', 'OaepOptions.hashingAlgorithm');
    const mask = number(maskHashingAlgorithm ?? 0, 'uint32_t', 'OaepOptions.maskHashingAlgorithm');
    return await this.#ask(bytes(data, 'data'), (key, of, d, dl, out, error) =>
      off().kmip_signing_key_decrypt(key, of, hash, mask, d, dl, out, error),
    );
  }

  /** What `call` leaves in its `kmip_buffer`, with a client of the pool. */
  async #ask(data: Uint8Array, call: Ask): Promise<Buffer> {
    // Copied before anything waits for a client.
    const given = Buffer.from(data);
    try {
      return await this.#life.use((key) =>
        this.#pool.use((client) =>
          Client.within(client, async (of, keep) => {
            const out = keep.struct(ffi.kmip_buffer);
            const [d, dl] = [keep.bytes(given), given.length];
            await attemptOff(keep, (error) => call(key, of, d, dl, out.address, error));
            return takeBuffer(out);
          }),
        ),
      );
    } finally {
      given.fill(0);
    }
  }
}
