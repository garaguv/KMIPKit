// The certificates of a server: which end soon, and their renewal
// (docs/certificates.md). They need no `Guard`.

import type { AsyncPool, Client, Identifier, State, Version } from 'kmipkit';
import { Item, Tag } from 'kmipkit';
import type { Arena, Pointer } from 'kmipkit/internal';
import { fields, list, milliseconds, number, present } from 'kmipkit/internal';

import { written } from './checks.ts';
import * as ffi from './ffi.ts';
import { lib } from './library.ts';
import { bare, identifierFromC, identifierIn, lendBytes, namedToC } from './migration.ts';
import type { RotationProblem } from './rotation.ts';
import { listing, problemsOf, runSteps } from './rotation.ts';
import { Steps } from './steps.ts';

/** What is added to the name of a certificate while `renewCertificate` has a *Certify* make the new
 * one. */
export const RENEWING_SUFFIX = '-renewing';

/** A certificate of a server: its attributes, and what its X.509 value says. What is not known is
 * null. Its texts come from the server: escape them before a terminal sees them. */
export interface InventoryCertificate {
  /** As the server wrote it, as `publicKey` and `replacedBy`: an `Id.reference` if as a *Reference* of
   * KMIP 3.0. */
  readonly uniqueIdentifier: Identifier;
  /** Empty in one that was renewed. */
  readonly names: readonly string[];
  /** `null` if the server does not say it, or if it cannot be read, which `error` says. */
  readonly state: State | null;
  readonly subject: string | null;
  /** Its *Subject Alternative Names*: `DNS:web.example.com`. */
  readonly alternativeNames: readonly string[];
  readonly issuer: string | null;
  /** In hexadecimal. */
  readonly serialNumber: string | null;
  readonly notBefore: Date | null;
  /** The date in the certificate, not the *Deactivation Date* of the object. */
  readonly notAfter: Date | null;
  /** The identifier of its public key. */
  readonly publicKey: Identifier | null;
  /** The identifier of the one that replaces it. */
  readonly replacedBy: Identifier | null;
  /** Whether it ends within the time asked, or has ended: false if it is not in use, and null if it is
   * not known, which is not a no. */
  readonly expiring: boolean | null;
  /** Why it, or its *State*, could not be read. */
  readonly error: string | null;
  /** What it was signed with, by its name in OpenSSL: `sha256WithRSAEncryption`. From 1.4.0 on, as the
   * two after it. */
  readonly signatureAlgorithm?: string | null;
  /** The algorithm of its public key, by its name in KMIP: `RSA`, `EC`, `ML-DSA-65`. */
  readonly keyAlgorithm?: string | null;
  /** The bits of an RSA, a DSA or an EC key. */
  readonly keyLength?: number | null;
}

/** The certificates a client sees. */
export interface CertificateInventory {
  readonly certificates: readonly InventoryCertificate[];
  /** False if the server did not give every certificate it says it has. */
  readonly complete: boolean;
  /** The library's JSON of it, as it was read (from 1.4.0 on); a copy of this does not have it. */
  readonly json?: string | null;
}

/** What `renewCertificate` did: the server has the new certificate, `created`, whatever the `problems`
 * are, and keeps the one `replaced`. */
export interface Renewed {
  readonly created: InventoryCertificate;
  readonly replaced: InventoryCertificate;
  /** Look at them before you install the new one. Empty if all is as it should be. */
  readonly problems: readonly RotationProblem[];
}

/** How `certificates` reads them. */
export interface CertificatesOptions {
  /** How many each *Locate* asks for: 500 by default. */
  pageSize?: number | undefined;
  /** How long it may take in all, in milliseconds: an hour by default, and with 0; negative, for as long
   * as it takes. If the server has not ended its list by then, it fails; if it has, the objects that
   * were not read yet have their `error`. From 1.6.0 on. */
  timeLimitMs?: number | null | undefined;
  /** Stops the task when it is aborted (docs/node/agility.md, "With an AsyncPool, and stopping a
   * task"). */
  signal?: AbortSignal | null | undefined;
}
const READING: ReadonlySet<string> = new Set(['pageSize', 'timeLimitMs', 'signal']);

/**
 * The certificates `client` sees, and which end within `withinMs` milliseconds or have ended
 * (`InventoryCertificate.expiring`).
 *
 * It only reads: a *Locate* for each page of certificates, then two requests for each one, whose dates
 * are read from the certificate itself. It fails only if they cannot be listed: one that cannot be
 * read has its `error`, and an `expiring` of null, of which a program that warns has to warn too.
 */
export async function certificates(
  client: Client | AsyncPool,
  withinMs: number,
  options: CertificatesOptions = {},
): Promise<CertificateInventory> {
  const { pageSize, timeLimitMs, signal } = fields(options, READING, 'CertificatesOptions');
  const within = milliseconds(withinMs, 'uint64_t', 'withinMs') / 1000n;
  const how = listing(pageSize ?? 500, timeLimitMs);
  const { json } = await runSteps(
    client,
    (arena, out, error) => {
      const { version } = client;
      return lib().kmip_agility_certificates_start_with(within, how(arena), version, out, error);
    },
    signal,
  );
  const answer = JSON.parse(json!) as { complete: boolean; certificates: CertificateJson[] };
  const found = { certificates: answer.certificates.map(certificateOf), complete: answer.complete };
  // It says the same as the other two again: not shown nor compared.
  return Object.defineProperty(found, 'json', { value: json });
}

/** `certificates` a request at a time, which the program sends with a client of KMIP `version`. From
 * 1.6.0 on. */
export function certificatesSteps(
  version: Version,
  withinMs: number,
  options: Omit<CertificatesOptions, 'signal'> = {},
): Steps<CertificateInventory> {
  return new Steps(version, (by, signal) => certificates(by, withinMs, { ...options, signal }));
}

/** How `renewCertificate` renews one. */
export interface RenewalOptions {
  /** After how many seconds the new one is *Active* in the server; at once by default. */
  offset?: number | null | undefined;
  /** The public key of a new pair in the server, for a certificate of another key (*Certify*); the
   * same key by default (*Re-certify*). An `Id.reference` if it is a *Reference* of KMIP 3.0, as the
   * certificate may be (from 1.4.0 on). */
  publicKey?: Identifier | null | undefined;
  /** A PKCS#10 request, DER or PEM; not together with `publicKey`. If its key is that of the
   * certificate it is a *Re-certify*, otherwise a *Certify*. */
  certificateRequest?: Uint8Array | null | undefined;
  /** The attributes of the request, without a *Name* and, with an `offset`, without an *Activation
   * Date*. If there are none, a *Certify* of a `publicKey` has the subject of the old certificate. */
  attributes?: readonly Item[] | null | undefined;
  /** Stops the task when it is aborted (docs/node/agility.md, "With an AsyncPool, and stopping a
   * task"). */
  signal?: AbortSignal | null | undefined;
}
const RENEWAL: ReadonlySet<string> = new Set([
  'offset',
  'publicKey',
  'certificateRequest',
  'attributes',
  'signal',
]);

/**
 * Renews a certificate: the server issues another for the same subject, by *Re-certify* or, for
 * another key, by *Certify*, and its names move to it. The old one is neither revoked nor destroyed.
 *
 * Look at `Renewed.problems` before you install the new one: once the server made it this does not
 * fail. Before it, it fails with an `AgilityError` (`NOT_KNOWN` if the certificate cannot be read,
 * `SEVERAL` if it is not known which one renews it, `REFUSED` if what is asked cannot be done), or with
 * what the request failed with: many servers do not have *Re-certify*. Call it again with the same
 * options if it was interrupted or has problems: it goes on with the certificate made before.
 */
export async function renewCertificate(
  client: Client | AsyncPool,
  certificate: Identifier,
  options: RenewalOptions = {},
): Promise<Renewed> {
  const given = fields(options, RENEWAL, 'RenewalOptions');
  const attributes = present(given.attributes) ? list(given.attributes, 'attributes') : [];
  const start = (arena: Arena, out: Pointer, error: Pointer) => {
    const c = arena.struct(ffi.kmip_agility_renewal);
    namedToC(certificate, c.get('certificate'), arena, 'certificate');
    if (given.offset !== undefined && given.offset !== null) {
      const seconds = number(given.offset, 'uint32_t', 'offset');
      c.set('offset', arena.cell('u').set('value', seconds).address);
    }
    if (given.publicKey !== undefined && given.publicKey !== null) {
      namedToC(given.publicKey, c.get('public_key'), arena, 'publicKey');
    }
    lendBytes(given.certificateRequest, c.get('certificate_request'), arena, 'certificateRequest');
    if (attributes.length > 0) {
      const wanted = Item.structure(Tag.ATTRIBUTES, ...(attributes as Item[]));
      lendBytes(wanted.encode(), c.get('attributes'), arena, 'attributes');
    }
    return lib().kmip_agility_renewal_start(c.address, client.version, out, error);
  };
  const { json } = await runSteps(client, start, given.signal, true);
  const answer = JSON.parse(json!) as {
    created: CertificateJson;
    replaced: CertificateJson;
    problems: { kind: string; message: string }[];
  };
  return {
    created: certificateOf(answer.created),
    replaced: certificateOf(answer.replaced),
    problems: problemsOf(answer.problems),
  };
}

/** `renewCertificate` a request at a time, which the program sends with a client of KMIP `version`. From
 * 1.6.0 on. */
export function renewCertificateSteps(
  version: Version,
  certificate: Identifier,
  options: Omit<RenewalOptions, 'signal'> = {},
): Steps<Renewed> {
  return new Steps(version, (by, signal) =>
    renewCertificate(by, certificate, { ...options, signal }),
  );
}

interface CertificateJson {
  unique_identifier: string;
  unique_identifier_kind?: number;
  names: string[];
  state: number | null;
  subject: string | null;
  alternative_names: string[];
  issuer: string | null;
  serial_number: string | null;
  not_before: number | null;
  not_after: number | null;
  public_key: string | null;
  public_key_kind?: number | null;
  replaced_by: string | null;
  replaced_by_kind?: number | null;
  expiring: boolean | null;
  error: string | null;
  signature_algorithm?: string | null;
  key_algorithm?: string | null;
  key_length?: number | null;
}

/** The JSON the library reads, of the certificates there are now. */
export function certificatesJson({ certificates, complete }: CertificateInventory): string {
  const seconds = (date: Date | null) => (date === null ? null : Math.floor(+date / 1000));
  return written({
    complete,
    certificates: certificates.map((its): CertificateJson => ({
      unique_identifier: bare(its.uniqueIdentifier),
      names: [...its.names],
      state: its.state,
      subject: its.subject,
      alternative_names: [...its.alternativeNames],
      issuer: its.issuer,
      serial_number: its.serialNumber,
      not_before: seconds(its.notBefore),
      not_after: seconds(its.notAfter),
      public_key: its.publicKey === null ? null : bare(its.publicKey),
      replaced_by: its.replacedBy === null ? null : bare(its.replacedBy),
      expiring: its.expiring,
      error: its.error,
      signature_algorithm: its.signatureAlgorithm ?? null,
      key_algorithm: its.keyAlgorithm ?? null,
      key_length: its.keyLength ?? null,
    })),
  });
}

function certificateOf(value: CertificateJson): InventoryCertificate {
  const date = (seconds: number | null) => (seconds === null ? null : new Date(seconds * 1000));
  return {
    uniqueIdentifier: identifierFromC(value.unique_identifier, value.unique_identifier_kind),
    names: value.names,
    state: value.state,
    subject: value.subject,
    alternativeNames: value.alternative_names,
    issuer: value.issuer,
    serialNumber: value.serial_number,
    notBefore: date(value.not_before),
    notAfter: date(value.not_after),
    publicKey: identifierIn(value.public_key, value.public_key_kind),
    replacedBy: identifierIn(value.replaced_by, value.replaced_by_kind),
    expiring: value.expiring,
    error: value.error,
    signatureAlgorithm: value.signature_algorithm ?? null,
    keyAlgorithm: value.key_algorithm ?? null,
    keyLength: value.key_length ?? null,
  };
}
