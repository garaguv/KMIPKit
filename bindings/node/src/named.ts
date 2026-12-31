// A structure of KMIP given by its name in `types` where several may be:
// `{ symmetricKey: { keyBlock: {...} } }`. It is a plain object, which by its fields alone does not
// say which one it is.

import { ObjectType } from './constants.ts';
import { Item } from './item.ts';
import type { Given, Structure } from './structure.ts';
import * as types from './types.ts';
import { kindOf, snake } from './values.ts';

type Of<N extends keyof typeof types> = (typeof types)[N] extends Structure<infer T> ? T : never;

/** Exactly one of the structures `K` of `types`, by its name, with its fields. */
export type Named<K extends keyof typeof types> = {
  [N in K]: { readonly [P in N]: Given<Of<N>> } & { readonly [P in Exclude<K, N>]?: undefined };
}[K];

/** The structures among which one is given. */
class OneOf<K extends keyof typeof types> {
  readonly #names: ReadonlySet<string>;

  constructor(...names: K[]) {
    this.#names = new Set(names);
  }

  /** Which one is given: its name. */
  nameOf(given: Named<K>): K {
    const all = kindOf(given) === 'an object' ? Object.entries(given) : [];
    const said = all.filter(([, fields]) => fields !== undefined).map(([name]) => name);
    if (said.length !== 1 || !this.#names.has(said[0]!)) {
      throw new TypeError(
        `an Item is given, or one structure by its name in types: ${[...this.#names].join(', ')}`,
      );
    }
    return said[0] as K;
  }

  /** The item of the one that is given. */
  toItem(given: Named<K>): Item {
    const name = this.nameOf(given);
    const structure = types[name] as unknown as { toItem(fields: unknown): Item };
    return structure.toItem((given as Record<string, unknown>)[name]);
  }

  /** The item that is given, or that of the structure. */
  item(given: Item | Named<K>): Item {
    return given instanceof Item ? given : this.toItem(given);
  }
}

/** What *Register* takes: an object by its name in `types` (`{ symmetricKey: {...} }`). From 2.0.0
 * on. */
export type ManagedObject = Named<
  | 'certificate'
  | 'certificateRequest'
  | 'opaqueObject'
  | 'pgpKey'
  | 'privateKey'
  | 'publicKey'
  | 'secretData'
  | 'splitKey'
  | 'symmetricKey'
  | 'passwordCredential'
  | 'deviceCredential'
  | 'otpCredential'
  | 'hashedPasswordCredential'
>;
/** @internal */
export const managedObject = new OneOf(
  'symmetricKey',
  'publicKey',
  'privateKey',
  'secretData',
  'certificate',
  'certificateRequest',
  'opaqueObject',
  'pgpKey',
  'splitKey',
  'passwordCredential',
  'deviceCredential',
  'otpCredential',
  'hashedPasswordCredential',
);

/** The *Object Type* of a managed object given by its name. @internal */
export function objectTypeOf(given: ManagedObject): ObjectType {
  const name = managedObject.nameOf(given);
  if (name === 'otpCredential') return ObjectType.ONE_TIME_PASSWORD_CREDENTIAL;
  return ObjectType[snake(name).toUpperCase() as keyof typeof ObjectType];
}

/** An attribute that is a structure, by its name in `types` (`{ name: {...} }`). From 2.0.0 on. */
export type AttributeSource = Named<
  | 'name'
  | 'rotateName'
  | 'alternativeName'
  | 'applicationSpecificInformation'
  | 'cryptographicDomainParameters'
  | 'cryptographicParameters'
  | 'digest'
  | 'keyValueLocation'
  | 'link'
  | 'revocationReason'
  | 'deactivationReason'
  | 'usageLimits'
  | 'x509CertificateIdentifier'
  | 'x509CertificateIssuer'
  | 'x509CertificateSubject'
  | 'vendorAttribute'
>;
/** @internal */
export const attributeSource = new OneOf(
  'name',
  'rotateName',
  'alternativeName',
  'applicationSpecificInformation',
  'cryptographicDomainParameters',
  'cryptographicParameters',
  'digest',
  'keyValueLocation',
  'link',
  'revocationReason',
  'deactivationReason',
  'usageLimits',
  'x509CertificateIdentifier',
  'x509CertificateIssuer',
  'x509CertificateSubject',
  'vendorAttribute',
);

/** A credential, by its name in `types` (`{ credentialUsernameAndPassword: {...} }`). From 2.0.0
 * on. */
export type CredentialSource = Named<
  | 'credentialUsernameAndPassword'
  | 'credentialDevice'
  | 'credentialAttestation'
  | 'credentialOneTimePassword'
  | 'credentialHashedPassword'
  | 'credentialTicket'
  | 'credentialPassword'
  | 'credentialCertificate'
>;
/** @internal */
export const credentialSource = new OneOf(
  'credentialUsernameAndPassword',
  'credentialDevice',
  'credentialAttestation',
  'credentialOneTimePassword',
  'credentialHashedPassword',
  'credentialTicket',
  'credentialPassword',
  'credentialCertificate',
);
