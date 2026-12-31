// What programs use most, in one call whose answer is read for them: data encrypted and
// decrypted, an object by its name and a key wrapped with another (docs/shortcuts.md).
// `Client` and `AsyncPool` have the methods of `Daily`.

import { Attributes } from './attributes.ts';
import type { WrapMode } from './constants.ts';
import { KeyFormatType, StorageStatusMask, Tag, UnreadableAttributes } from './constants.ts';
import { identifier, idPointer, keepingNow } from './convert.ts';
import type { Call, Identifier, Request, Response } from './core.ts';
import { attempt } from './errors.ts';
import { Item, withBuffer } from './item.ts';
import type { Pointer } from './native.ts';
import { lib, readText } from './native.ts';
import type {
  DecryptResponse,
  EncryptResponse,
  GetAttributesResponse,
  GetResponse,
  LocateResponse,
} from './operations.ts';
import {
  DecryptRequest,
  EncryptRequest,
  GetAttributesRequest,
  GetRequest,
  LocateRequest,
  Operations,
} from './operations.ts';
import { aesGcm, chacha20Poly1305 } from './parameters.ts';
import { modeOf, references } from './shortcuts.ts';
import { bytes } from './values.ts';

/** What `encryptAesGcm` and `encryptChaCha20Poly1305` give: the encrypted data and all that
 * decrypting it needs, but the additional data if there was any. None of it is a secret. To keep
 * it, a program stores the four fields as it likes, and makes it again from them.
 *
 * For files, for data of any size and for what another program has to open, there is `Envelope`,
 * which has a format of its own. From 2.0.0 on. */
export interface EncryptedData {
  /** The key it was encrypted with. */
  readonly key: Identifier;
  /** The nonce that the server made, of 12 bytes. */
  readonly iv: Uint8Array;
  /** The encrypted data, as long as the data was. */
  readonly data: Uint8Array;
  /** The authentication tag, of 16 bytes. */
  readonly tag: Uint8Array;
}

/** What a server keeps of how long and how well an object has to protect (`getProtection`). Null is
 * that it does not say it, unless it is in `unread`. That it says it is not that it does something
 * with it. From 2.0.0 on. */
export interface Protection {
  /** *Protection Period*, in seconds. A year of `addProtection` has 31,557,600. */
  readonly period: number | null;
  /** *Protection Level* (`ProtectionLevel`). */
  readonly level: number | null;
  /** *Quantum Safe*. */
  readonly quantumSafe: boolean | null;
  /** The tags of those of the three that the server gave and could not be read, since they are not of
   * the type that KMIP says. `getAttributes` has them as they came. */
  readonly unread: readonly number[];
}

/** What `findByName` found: nothing (`all` is empty), one object (`one`), or several, among which
 * the program chooses. From 2.0.0 on. */
export interface Found {
  /** The object, only if exactly one has the name. Null is not that there is none: that is an empty
   * `all`. */
  readonly one: Identifier | null;
  /** Every object that the server gave. A server may have more than it gives, and then `one` is null
   * too. */
  readonly all: readonly Identifier[];
}

/** Whether a server is ready for post-quantum cryptography, as far as it says so
 * (`postQuantumReadiness`). Null is that it is not known. From 2.0.0 on. */
export class PostQuantumReadiness {
  /** All of the three that follow: false if one is not, and null if one is not known and none is
   * false. */
  readonly ready: boolean | null;
  /** Whether this connection agreed on its keys with a post-quantum group: what goes through it now
   * is safe from who records it to open it later. */
  readonly connection: boolean | null;
  /** Whether the server says that it is quantum safe: its *Quantum Safe Capability*, or the profile
   * *Quantum Safe Server*. */
  readonly server: boolean | null;
  /** Whether it can agree on a secret with ML-KEM and the like: *Encapsulate* and *Decapsulate*, of
   * KMIP 3.0. */
  readonly encapsulation: boolean | null;
  /** The same in plain words, for people. */
  readonly explanation: string;

  /** A copy of a `kmip_readiness`. @internal */
  constructor(handle: Pointer) {
    const answer = (of: number) => {
      const said = lib().kmip_readiness_answer(handle, of);
      return said === 0 ? null : said === 1;
    };
    this.ready = answer(0);
    this.connection = answer(1);
    this.server = answer(2);
    this.encapsulation = answer(3);
    this.explanation = readText(lib().kmip_readiness_explanation(handle)) ?? '';
  }

  toString(): string {
    return this.explanation;
  }
}

/** A copy of a `kmip_readiness`, which is freed. */
export function takeReadiness(handle: Pointer): PostQuantumReadiness {
  try {
    return new PostQuantumReadiness(handle);
  } finally {
    lib().kmip_readiness_free(handle);
  }
}

/** What the two methods that encrypt and the two that decrypt take besides. */
export interface AdditionalData {
  /** Data that goes with the encrypted data without being encrypted, such as the number of the
   * customer it is of. It is not kept in what encrypting gives: it is given again to decrypt. */
  additionalData?: Uint8Array | null | undefined;
}

/** The checks of the library, which has the rule for every language. */
function check(call: (error: Pointer) => number): void {
  keepingNow((keep) => {
    attempt(keep, call);
  });
}

type Aead = typeof aesGcm;

/** The methods that `Client` and `AsyncPool` share. */
export abstract class Daily extends Operations<'client'> {
  /** Sends a request and gives its response. */
  abstract send<R extends Response>(request: Request<R>, call?: Call | null): Promise<R>;

  async #encrypt(
    aead: Aead,
    key: Identifier,
    data: Uint8Array,
    additionalData: Uint8Array | null | undefined,
    call: Call | null | undefined,
  ): Promise<EncryptedData> {
    identifier(key, 'key');
    const given = bytes(data, 'data').length;
    const request = new EncryptRequest({
      uniqueIdentifier: key,
      cryptographicParameters: aead(true),
      data,
      authenticatedEncryptionAdditionalData: additionalData,
    });
    const answer: EncryptResponse = await this.send(request, call);
    const none = Buffer.alloc(0);
    const encrypted = {
      key: answer.uniqueIdentifier ?? key,
      iv: answer.ivCounterNonce ?? none,
      data: answer.data ?? none,
      tag: answer.authenticatedEncryptionTag ?? none,
    };
    const [iv, tag, size] = [encrypted.iv.length, encrypted.tag.length, encrypted.data.length];
    check((error) => lib().kmip_encrypted_check(iv, tag, size, given, error));
    return encrypted;
  }

  async #decrypt(
    aead: Aead,
    encrypted: EncryptedData,
    additionalData: Uint8Array | null | undefined,
    call: Call | null | undefined,
  ): Promise<Buffer> {
    identifier(encrypted.key, 'key');
    const [iv, tag] = [bytes(encrypted.iv, 'iv'), bytes(encrypted.tag, 'tag')];
    const size = bytes(encrypted.data, 'data').length;
    check((error) => lib().kmip_decrypt_check(iv.length, tag.length, error));
    const request = new DecryptRequest({
      uniqueIdentifier: encrypted.key,
      cryptographicParameters: aead(false),
      data: encrypted.data,
      ivCounterNonce: iv,
      authenticatedEncryptionTag: tag,
      authenticatedEncryptionAdditionalData: additionalData,
    });
    const answer: DecryptResponse = await this.send(request, call);
    const data = answer.data ?? Buffer.alloc(0);
    check((error) => lib().kmip_decrypted_check(data.length, size, error));
    return data;
  }

  /** Encrypts `data` with an AES key of the server, with AES-GCM. The server makes the nonce, and
   * the answer has all that `decryptAesGcm` needs.
   *
   * The data goes to the server, so it is of what fits in a message; and a key is for less than 2^32
   * of them (NIST SP 800-38D). For more, for files and for what another program opens, use
   * `Envelope`. An answer without the nonce or the tag is an `InvalidResponse`: the data could not
   * be decrypted.
   *
   * Rust: `client.encrypt_aes_gcm(key, data)`. From 2.0.0 on. */
  async encryptAesGcm(
    key: Identifier,
    data: Uint8Array,
    { additionalData }: AdditionalData = {},
    call?: Call | null,
  ): Promise<EncryptedData> {
    return await this.#encrypt(aesGcm, key, data, additionalData, call);
  }

  /** Decrypts what `encryptAesGcm` gave. If the key, the data, its nonce, its tag or the additional
   * data are not the same, the server refuses, and nothing is given. A nonce that is not of 12
   * bytes, or a tag that is not of 16, is an `InvalidRequest`, and nothing is sent.
   *
   * Rust: `client.decrypt_aes_gcm(&encrypted)`. From 2.0.0 on. */
  async decryptAesGcm(
    encrypted: EncryptedData,
    { additionalData }: AdditionalData = {},
    call?: Call | null,
  ): Promise<Buffer> {
    return await this.#decrypt(aesGcm, encrypted, additionalData, call);
  }

  /** `encryptAesGcm` with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32 messages too.
   *
   * Rust: `client.encrypt_chacha20_poly1305(key, data)`. From 2.0.0 on. */
  async encryptChaCha20Poly1305(
    key: Identifier,
    data: Uint8Array,
    { additionalData }: AdditionalData = {},
    call?: Call | null,
  ): Promise<EncryptedData> {
    return await this.#encrypt(chacha20Poly1305, key, data, additionalData, call);
  }

  /** Decrypts what `encryptChaCha20Poly1305` gave, as `decryptAesGcm` does.
   *
   * Rust: `client.decrypt_chacha20_poly1305(&encrypted)`. From 2.0.0 on. */
  async decryptChaCha20Poly1305(
    encrypted: EncryptedData,
    { additionalData }: AdditionalData = {},
    call?: Call | null,
  ): Promise<Buffer> {
    return await this.#decrypt(chacha20Poly1305, encrypted, additionalData, call);
  }

  /** Finds the object with a name: none, one or several, told apart. It looks at every type of
   * object, on-line and archived: a certificate or a key of a pair may have the same name as a key.
   *
   * Rust: `client.find_by_name(name)`. From 2.0.0 on. */
  async findByName(name: string, call?: Call | null): Promise<Found> {
    const request = new LocateRequest({
      storageStatusMask: StorageStatusMask.ON_LINE_STORAGE | StorageStatusMask.ARCHIVAL_STORAGE,
      attributes: new Attributes().addName(name),
    });
    const answer: LocateResponse = await this.send(request, call);
    const all = answer.uniqueIdentifiers ?? [];
    const one = keepingNow((keep) => {
      const out = keep.cell('b');
      let located: Pointer | null = null;
      if (answer.locatedItems !== null) {
        located = keep.cell('i').set('value', answer.locatedItems).address;
      }
      attempt(keep, (error) => lib().kmip_located_one(all.length, located, out.address, error));
      return out.get('value');
    });
    return { one: one ? all[0]! : null, all };
  }

  /** Reads a key wrapped with another of the server, `wrappingKey`: its bytes, wrapped alone. If the
   * server gives the key in clear, or wrapped with another, it is an `InvalidResponse`, and the key
   * is not given.
   *
   * `how` is a `WrapMode`, `WrapMode.PADDED` if it is not said, which is what a key made with
   * `createAesKeyFor(256, KeyPurpose.WRAP)` has. A server refuses a way that the wrapping key does not
   * say in its *Cryptographic Parameters*. If it says that it wrapped the key another way, that is an
   * `InvalidResponse` too.
   *
   * Rust: `client.get_wrapped_key(key, wrapping_key, how)`. From 2.0.0 on. */
  async getWrappedKey(
    key: Identifier,
    wrappingKey: Identifier,
    { how }: { readonly how?: WrapMode | null } = {},
    call?: Call | null,
  ): Promise<Buffer> {
    const mode = modeOf(how);
    identifier(key, 'key');
    const keyWrappingSpecification = keepingNow((keep) => {
      const out = keep.cell('p');
      const wrapping = idPointer(wrappingKey, keep, 'wrappingKey');
      attempt(keep, (error) =>
        lib().kmip_get_request_set_wrapped(null, out.address, null, wrapping, mode, error),
      );
      return Item.own(out.get('value'));
    });
    const request = new GetRequest({ uniqueIdentifier: key, keyWrappingSpecification });
    const answer: GetResponse = await this.send(request, call);
    return withBuffer((out) => {
      keepingNow((keep) => {
        const wrapping = idPointer(wrappingKey, keep, 'wrappingKey');
        const object = keep.item(answer.object);
        attempt(keep, (error) => lib().kmip_object_wrapped_key(object, wrapping, mode, out, error));
      });
    });
  }

  /** Takes the seed of a private key of ML-DSA or ML-KEM out of the server. Null is that the server
   * gave the key without it. KMIP 3.0.
   *
   * WARNING: the seed is the private key: once it is out, the server protects it no more. The program
   * erases it (`fill(0)`).
   *
   * Rust: `client.get_private_key_seed(key)`. From 2.0.0 on. */
  async getPrivateKeySeed(key: Identifier, call?: Call | null): Promise<Buffer | null> {
    identifier(key, 'key');
    const keyFormatType = KeyFormatType.SEED_PRIVATE_KEY;
    const request = new GetRequest({ uniqueIdentifier: key, keyFormatType });
    const answer: GetResponse = await this.send(request, call);
    try {
      const seed = withBuffer((out) => {
        keepingNow((keep) => {
          const object = keep.item(answer.object);
          attempt(keep, (error) => lib().kmip_object_private_key_seed(object, out, error));
        });
      });
      // A seed has 32 bytes or more: an empty one is that there is none.
      return seed.length === 0 ? null : seed;
    } finally {
      // It may have the whole private key too, and the program never sees it.
      answer.object.dispose();
      for (const raw of [answer.rawTtlv, answer.rawJson, answer.rawXml]) raw?.fill(0);
    }
  }

  /** What the server keeps of `Attributes.addProtection`, which may be nothing: a server may make the
   * key and drop what it was told.
   *
   * Rust: `client.get_protection(id)`. From 2.0.0 on. */
  async getProtection(uniqueIdentifier: Identifier, call?: Call | null): Promise<Protection> {
    identifier(uniqueIdentifier, 'uniqueIdentifier');
    const asked = [Tag.PROTECTION_PERIOD, Tag.PROTECTION_LEVEL, Tag.QUANTUM_SAFE];
    const request = new GetAttributesRequest({
      uniqueIdentifier,
      attributeReferences: references(asked),
    });
    const unreadableAttributes = call?.unreadableAttributes || UnreadableAttributes.KEEP;
    const how = { ...call, unreadableAttributes };
    const answer: GetAttributesResponse = await this.send(request, how);
    const unread = answer.unreadAttributes.map((item) => item.tag);
    const kept = new Map(Array.from(answer.attributes, (item) => [item.tag, item.value]));
    return {
      period: (kept.get(Tag.PROTECTION_PERIOD) ?? null) as number | null,
      level: (kept.get(Tag.PROTECTION_LEVEL) ?? null) as number | null,
      quantumSafe: (kept.get(Tag.QUANTUM_SAFE) ?? null) as boolean | null,
      unread: unread.filter((tag) => (asked as number[]).includes(tag)),
    };
  }
}
