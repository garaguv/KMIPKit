// The operations whose data goes in several requests, once for both clients: `Client` and `AsyncClient`.

import type { Call, Identifier, Request, Response } from './core.ts';
import { Item } from './item.ts';
import type {
  DecryptOptionsGiven,
  EncryptOptionsGiven,
  MacOptionsGiven,
  MacVerifyOptionsGiven,
  SignatureVerifyOptionsGiven,
  SignOptionsGiven,
} from './operations.ts';
import {
  DecryptResponse,
  decryptRequest,
  EncryptResponse,
  encryptRequest,
  HashRequest,
  HashResponse,
  macRequest,
  MacResponse,
  macVerifyRequest,
  MacVerifyResponse,
  signatureVerifyRequest,
  SignatureVerifyResponse,
  signRequest,
  SignResponse,
} from './operations.ts';
import type { Given } from './structure.ts';
import type { CryptographicParameters } from './types.ts';
import { DecryptParts, EncryptParts, type Line, NOTHING, Parts } from './parts.ts';

/** Begins the parts of a request: each client does it in its way. @internal */
export const BEGIN: unique symbol = Symbol('begin');

/** The methods that give where to add the data. */
export abstract class InParts {
  /** @internal */
  abstract [BEGIN](request: Request<Response>, call: Call | null | undefined): Promise<Line>;

  /** *Encrypt* of data that is given in parts, for what is not whole in memory. The
   * *Block Cipher Mode* has to be said, and the *Tag Length* of GCM; the IV too, unless *Random IV*
   * asks the server for one. From 2.0.0 on.
   *
   * Rust: `client.encrypt(id, data).in_parts()`. */
  async encryptParts(
    uniqueIdentifier: Identifier,
    options?: EncryptOptionsGiven & { readonly call?: Call | null },
  ): Promise<EncryptParts> {
    const { call, ...fields } = options ?? {};
    return new EncryptParts(
      await this[BEGIN](encryptRequest(uniqueIdentifier, NOTHING, fields), call),
      EncryptResponse,
    );
  }

  /** *Decrypt* of data that is given in parts, for what is not whole in memory. Nothing
   * says that the plaintext is right until `finish`: see `Unverified`. From 2.0.0 on.
   *
   * Rust: `client.decrypt(id, data).in_parts()`. */
  async decryptParts(
    uniqueIdentifier: Identifier,
    options?: DecryptOptionsGiven & { readonly call?: Call | null },
  ): Promise<DecryptParts> {
    const { call, ...fields } = options ?? {};
    return new DecryptParts(
      await this[BEGIN](decryptRequest(uniqueIdentifier, NOTHING, fields), call),
      DecryptResponse,
    );
  }

  /** *Sign* of data that is given in parts, for what is not whole in memory. From 2.0.0 on.
   *
   * Rust: `client.sign(id, data).in_parts()`. */
  async signParts(
    uniqueIdentifier: Identifier,
    options?: SignOptionsGiven & { readonly call?: Call | null },
  ): Promise<Parts<SignResponse>> {
    const { call, ...fields } = options ?? {};
    return new Parts(
      await this[BEGIN](signRequest(uniqueIdentifier, NOTHING, fields), call),
      SignResponse,
    );
  }

  /** *Signature Verify* of data that is given in parts, for what is not whole in memory. From 2.0.0 on.
   *
   * Rust: `client.signature_verify(id, data, signature).in_parts()`. */
  async signatureVerifyParts(
    uniqueIdentifier: Identifier,
    signatureData: Uint8Array,
    options?: SignatureVerifyOptionsGiven & { readonly call?: Call | null },
  ): Promise<Parts<SignatureVerifyResponse>> {
    const { call, ...fields } = options ?? {};
    return new Parts(
      await this[BEGIN](
        signatureVerifyRequest(uniqueIdentifier, NOTHING, signatureData, fields),
        call,
      ),
      SignatureVerifyResponse,
    );
  }

  /** *MAC* of data that is given in parts, for what is not whole in memory. From 2.0.0 on.
   *
   * Rust: `client.mac(id, data).in_parts()`. */
  async macParts(
    uniqueIdentifier: Identifier,
    options?: MacOptionsGiven & { readonly call?: Call | null },
  ): Promise<Parts<MacResponse>> {
    const { call, ...fields } = options ?? {};
    return new Parts(
      await this[BEGIN](macRequest(uniqueIdentifier, NOTHING, fields), call),
      MacResponse,
    );
  }

  /** *MAC Verify* of data that is given in parts, for what is not whole in memory. From 2.0.0 on.
   *
   * Rust: `client.mac_verify(id, data, mac).in_parts()`. */
  async macVerifyParts(
    uniqueIdentifier: Identifier,
    macData: Uint8Array,
    options?: MacVerifyOptionsGiven & { readonly call?: Call | null },
  ): Promise<Parts<MacVerifyResponse>> {
    const { call, ...fields } = options ?? {};
    return new Parts(
      await this[BEGIN](macVerifyRequest(uniqueIdentifier, NOTHING, macData, fields), call),
      MacVerifyResponse,
    );
  }

  /** *Hash* of data that is given in parts, for what is not whole in memory. From 2.0.0 on.
   *
   * Rust: `client.hash(parameters, data).in_parts()`. */
  async hashParts(
    cryptographicParameters: Item | Given<CryptographicParameters>,
    call?: Call | null,
  ): Promise<Parts<HashResponse>> {
    return new Parts(
      await this[BEGIN](new HashRequest({ cryptographicParameters }), call),
      HashResponse,
    );
  }
}

/** `Base` with the methods of `InParts`. @internal */
export function inParts<B extends abstract new (...given: never[]) => object>(
  Base: B,
  // A class can only extend a constructor of a type that is not known if it takes `any`.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
): B & (abstract new (...given: any[]) => InParts) {
  abstract class Both extends (Base as unknown as abstract new (...given: never[]) => object) {}
  const { constructor: _, ...methods } = Object.getOwnPropertyDescriptors(InParts.prototype);
  Object.defineProperties(Both.prototype, methods);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return Both as unknown as B & (abstract new (...given: any[]) => InParts);
}
