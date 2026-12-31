/** What `Client.planPurge` says that would be done to an object, and what `Client.purge` did.
 *
 * @module
 */

import type { Keep } from './convert.ts';
import { callToC, identifier, idFromC, idPointer } from './convert.ts';
import type { Call, Id } from './core.ts';
import type { Done } from './errors.ts';
import { readDone } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import type { Pointer, Struct } from './native.ts';
import { readList, readNumbers, readBytes, readText, readTexts } from './native.ts';
import type { Given } from './structure.ts';
import { structured } from './structure.ts';
import type { RevocationReason } from './types.ts';
import { revocationReason } from './types.ts';
import { kindOf } from './values.ts';

/** What an object is linked to (`PurgePlan.links`). From 2.0.0 on. */
export interface PurgeLink {
  /** How (`LinkType`). */
  readonly linkType: number;
  /** To which object. */
  readonly object: string | Id;
}

/** What `Client.purge` would do to an object, and all that it compares before: what
 * `Client.planPurge` read. Of one moment: it is not for later, nor for a second time.
 * `String(plan)` is for a person to read before saying yes. From 2.0.0 on. */
export class PurgePlan {
  /** The version of KMIP of the connection, as `'3.0'`. */
  readonly kmipVersion: string;
  /** Who the server says it is, or null. With the two after it, what tells one server from
   * another. */
  readonly vendorIdentification: string | null;
  /** Its *Server Name*, or null. */
  readonly serverName: string | null;
  /** Its *Server Serial Number*, or null. */
  readonly serverSerialNumber: string | null;
  /** The object, as the server identifies it. */
  readonly uniqueIdentifier: string | Id;
  /** Its *Object Type* (`ObjectType`). */
  readonly objectType: number;
  /** When it was made: its *Initial Date*, in seconds since 1970. */
  readonly initialDate: bigint;
  /** Its *State* (`State`). */
  readonly state: number;
  /** Its names. */
  readonly names: readonly string[];
  /** Its *Cryptographic Algorithm* (`CryptographicAlgorithm`), or null. */
  readonly cryptographicAlgorithm: number | null;
  /** Its *Cryptographic Length*, or null. */
  readonly cryptographicLength: number | null;
  /** What it is linked to, which stays as it is. */
  readonly links: readonly PurgeLink[];
  /** Why, as the program said it (`RevocationReasonCode`), or null. */
  readonly reasonCode: number | null;
  /** The message of that reason, or null. */
  readonly reasonMessage: string | null;
  /** What would be asked for, in order (`Operation`). */
  readonly steps: readonly number[];
  readonly #text: string;
  readonly #plan: Buffer;

  /** @internal */
  constructor(c: Struct<typeof ffi.kmip_purge_plan>) {
    this.kmipVersion = readText(c.get('kmip_version')) ?? '';
    this.vendorIdentification = readText(c.get('vendor_identification'));
    this.serverName = readText(c.get('server_name'));
    this.serverSerialNumber = readText(c.get('server_serial_number'));
    this.uniqueIdentifier = idFromC(c.get('unique_identifier'))!;
    this.objectType = c.get('object_type');
    this.initialDate = c.get('initial_date');
    this.state = c.get('state');
    this.names = readTexts(c.get('names'));
    this.cryptographicAlgorithm = c.get('cryptographic_algorithm') || null;
    this.cryptographicLength = c.get('cryptographic_length') || null;
    this.links = readList(ffi.kmip_purge_link, c.get('links')).map((link) => ({
      linkType: link.get('link_type'),
      object: idFromC(link.get('object'))!,
    }));
    this.reasonCode = c.get('reason_code') || null;
    this.reasonMessage = readText(c.get('reason_message'));
    this.steps = readNumbers(c.get('steps'));
    this.#text = readText(c.get('text')) ?? '';
    const plan = c.get('plan');
    this.#plan = readBytes(plan.get('data'), plan.get('len'))!;
  }

  /** The plan, of several lines. */
  toString(): string {
    return this.#text;
  }

  /** @internal */
  toC(keep: Keep): Pointer {
    const c = keep.struct(ffi.kmip_purge_plan);
    c.get('plan').set('data', keep.bytes(this.#plan)).set('len', this.#plan.length);
    return c.address;
  }
}

/** What `Client.purge` did. From 2.0.0 on. */
export interface Purged {
  /** The object that was. */
  readonly uniqueIdentifier: string | Id;
  /** What was done to it, in order. */
  readonly done: readonly Done[];
  /** Whether the server, asked after, says that there is no such object: that it no longer shows it
   * to this client, and nothing of its disks. */
  readonly confirmed: boolean;
}

/** @internal */
export function purgedFromC(c: Struct<typeof ffi.kmip_purged>): Purged {
  return {
    uniqueIdentifier: idFromC(c.get('unique_identifier'))!,
    done: readDone(c.get('done')),
    confirmed: c.get('confirmed'),
  };
}

/** The object, the reason and the `kmip_call` of a plan. @internal */
export function askedToC(
  uniqueIdentifier: string | Id,
  why: Item | Given<RevocationReason> | null | undefined,
  call: Call | null | undefined,
  keep: Keep,
  cancellable: boolean,
): [Pointer, Pointer | null, Pointer | null] {
  const named = identifier(uniqueIdentifier, 'uniqueIdentifier');
  let given: Pointer | null = null;
  if (why !== null && why !== undefined) {
    const { reason } = structured({ reason: why }, { reason: revocationReason }) as {
      reason: unknown;
    };
    if (!(reason instanceof Item)) {
      throw new TypeError(`reason is an Item (a Revocation Reason), not ${kindOf(reason)}`);
    }
    given = keep.item(reason);
  }
  return [idPointer(named, keep, 'uniqueIdentifier'), given, callToC(call, keep, cancellable)];
}

/** `plan`, or an error if it is not one. @internal */
export function planOf(plan: PurgePlan): PurgePlan {
  if (!(plan instanceof PurgePlan)) {
    throw new TypeError(`expected a PurgePlan, not ${kindOf(plan)}`);
  }
  return plan;
}
