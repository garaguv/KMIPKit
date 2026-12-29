/**
 * Crypto-agility for KMIPKit: policies kept outside the program, applied to every request a client
 * sends, and keys made as their recipes say.
 *
 *     import { Client } from 'kmipkit';
 *     import { Guard, Mode, Policy } from 'kmipkit-agility';
 *
 *     const guard = new Guard(Policy.fromFile('payments.yaml'), Mode.ENFORCE);
 *     const client = await Client.connect({ ...options, requestHook: guard.hook });
 *     const { uniqueIdentifier } = await guard.createKey(client, 'payments-dek', 'orders-2026');
 *
 * The guide is docs/node/agility.md in the repository; what a policy says, docs/agility.md.
 *
 * @module
 */

export type {
  CentralOptions,
  ClientReport,
  ClientStatus,
  PolicyStanding,
  PolicyStatus,
  PublishedPolicy,
  StandingState,
  Delivery,
  DeliveryAnswer,
  ValidateOptions,
} from './central.ts';
export {
  CentralServer,
  CentralStatus,
  checkWithServer,
  deprecate,
  restore,
  validate,
} from './central.ts';
export type {
  CertificateInventory,
  CertificatesOptions,
  InventoryCertificate,
  RenewalOptions,
  Renewed,
} from './certificates.ts';
export {
  certificates,
  certificatesSteps,
  RENEWING_SUFFIX,
  renewCertificate,
  renewCertificateSteps,
} from './certificates.ts';
export type {
  Capability,
  CheckAnswer,
  CheckOutcome,
  CheckState,
  KmsCheck,
  KmsReport,
  RecipeCheck,
} from './checks.ts';
export type { AgilityErrorFields, SignatureCheck, Unfinished } from './errors.ts';
export { AgilityError, AgilityStatus, SignatureState } from './errors.ts';
export type { Finding, ReencryptOptions, VerifyDualOptions } from './guard.ts';
export {
  FindingKind,
  Guard,
  MIGRATING_SUFFIX,
  Mode,
  PolicyTag,
  PUBLIC_SUFFIX,
  TAG_ATTRIBUTE,
  TAG_NAMESPACE,
  TAG_VENDOR,
} from './guard.ts';
export { loadLibrary } from './library.ts';
export type { Encrypted, EncryptedFields, KeySignature, OldKey, SignWith } from './migration.ts';
export { encryptedOf } from './migration.ts';
export type { Recipe } from './policy.ts';
export { Policy, SigningKey, TrustedKey } from './policy.ts';
export type {
  Created,
  InventoryKey,
  InventoryOptions,
  MadeUnder,
  MarkedPolicy,
  Rotated,
  RotationProblem,
  RotationProblemKind,
  RulesToday,
} from './rotation.ts';
export { Inventory, inventory, inventorySteps } from './rotation.ts';
export type { Step } from './steps.ts';
export { Steps } from './steps.ts';
export type {
  AnyConnection,
  Change,
  Connection,
  ConnectionFunction,
  OptionsConnection,
  Stored,
  StoreOptions,
} from './store.ts';
export { ChangeKind, loadProfile, loadProfileText, Source, Store, Unavailable } from './store.ts';
