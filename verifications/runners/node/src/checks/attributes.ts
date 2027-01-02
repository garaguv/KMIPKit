// Attributes: for each one the server says it supports, whether a client can
// set it, read it back and find objects by it, or, for the ones only the server
// sets, whether the server sets it.
//
// The counterpart of verifications/runners/c/checks_attributes.c and
// verifications/runners/rust/src/checks/attributes.rs.
//
// An attribute is an item here (a tag, a type and a value or other items
// inside), where the Rust library has a type for each: the tables below say how
// to build each item, and two attributes are the same if their items are.

import {
  cryptographicParameters,
  AddAttributeRequest,
  AlternativeNameType,
  ArchiveRequest,
  Attributes,
  BlockCipherMode,
  CertificateType,
  CreateRequest,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  DestroyRequest,
  EncryptRequest,
  GetAttributesRequest,
  GetRequest,
  Item,
  ItemType,
  KeyFormatType,
  KeyValueLocationType,
  KmipError,
  LinkType,
  LocateRequest,
  ModifyAttributeRequest,
  NistKeyType,
  ObjectType,
  ObtainLeaseRequest,
  PaddingMethod,
  ProtectionLevel,
  ProtectionStorageMask,
  RecommendedCurve,
  RevocationReasonCode,
  RevokeRequest,
  RotateNameType,
  State,
  Tag,
  UsageLimitsUnit,
  Version,
  tagInVersion,
  tagName,
} from 'kmipkit';
import * as kit from '../kit.ts';
import * as local from '../local.ts';

import { Area } from '../catalogue.ts';
import { type Session, Way, versionLabel } from '../harness.ts';
import { CIPHER_USAGE } from '../kit.ts';
import { gcm, issued, selfSigned } from './operations.ts';

const AREA = Area.ATTRIBUTE;

// A date far in the future: 1 January 2100.
const LATER = 4102444800;
// A date in the past: 14 November 2023.
const EARLIER = 1700000000;

const CERTIFICATE_NAME = 'kmipkit-interop-attributes';

// An extension value: the standard defines no Opaque Data Type.
export const OPAQUE_DATA_TYPE = 0x80000001;

// ---- Reading attributes -----------------------------------------------------
/**
 * How to ask for an attribute: by its tag, or, for a vendor attribute,
 * by the vendor and the name.
 */
function referenceTo(attribute: Item): Item {
  if (attribute.tag !== Tag.ATTRIBUTE) {
    return kit.makeReference(attribute.tag);
  }
  const reference = Item.structure(Tag.ATTRIBUTE_REFERENCE);
  for (const tag of [Tag.VENDOR_IDENTIFICATION, Tag.ATTRIBUTE_NAME]) {
    const child = attribute.child(tag);
    if (child !== null) {
      reference.add(child.clone());
    }
  }
  return reference;
}

/** The request of Get Attributes for one attribute. */
function requestFor(identifier: string, reference: Item): GetAttributesRequest {
  return new GetAttributesRequest({
    uniqueIdentifier: identifier,
    attributeReferences: [reference],
  });
}

/** Get Attributes: what the server returns for one reference. */
async function readAttribute(
  s: Session,
  identifier: string,
  reference: Item,
): Promise<Item[] | null> {
  const answer = await s.go('Get Attributes', requestFor(identifier, reference));
  if (answer === null) {
    return null;
  }
  return [...answer.attributes];
}

/**
 * Whether the object has the attribute with the value the client gave
 * it. The server may add what it computes (the count of Usage Limits).
 */
function has(found: readonly Item[], expected: Item): boolean {
  if (expected.tag === Tag.PROTECTION_STORAGE_MASK) {
    // KMIP 3.0, 4.50: the attribute records which of the requested
    // values were used, so any of them, and only them.
    const asked = expected.getInteger() || 0;
    for (const mask of found) {
      const value = mask.tag === Tag.PROTECTION_STORAGE_MASK ? mask.getInteger() : null;
      if (value && (value & asked) === value) {
        return true;
      }
    }
    return false;
  }
  if (expected.tag !== Tag.USAGE_LIMITS) {
    return kit.itemsContain(found, expected);
  }
  for (const limits of found) {
    if (
      limits.tag === Tag.USAGE_LIMITS &&
      kit.itemEqual(limits.child(Tag.USAGE_LIMITS_TOTAL), expected.child(Tag.USAGE_LIMITS_TOTAL)) &&
      kit.itemEqual(limits.child(Tag.USAGE_LIMITS_UNIT), expected.child(Tag.USAGE_LIMITS_UNIT))
    ) {
      return true;
    }
  }
  return false;
}

async function expectAttribute(s: Session, identifier: string, expected: Item): Promise<boolean> {
  const reference = referenceTo(expected);
  const found = await readAttribute(s, identifier, reference);
  if (found === null) {
    if (s.wasLibraryError()) {
      // The library cannot read the response: say whether the value is
      // there, for the report, and keep the failure (the first failure
      // of an attempt is the one that counts, so reading again does not
      // change it).
      const payload = await kit.sendTolerant(
        s,
        'Get Attributes',
        requestFor(identifier, reference),
      );
      if (payload !== null) {
        const attributes = payload.child(Tag.ATTRIBUTES);
        const byHand = attributes !== null ? [...attributes] : [];
        const value = has(byHand, expected) ? 'the one that was set' : 'another';
        s.note(`read by hand, accepting the server's encoding, the value is ${value}`);
      }
    }
    return false;
  }
  if (found.length === 0) {
    return s.failWrong('Get Attributes does not return the attribute');
  }
  return s.ensure(has(found, expected), `Get Attributes returns ${kit.itemsLine(found)}`);
}

/** Create: an AES-256 key with this attribute. */
async function createWith(s: Session, attribute: Item): Promise<string | null> {
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256);
  // The server sets the Protection Storage Mask (KMIP 2.1, 4.44): the client
  // says in Protection Storage Masks which it takes, here each one of these.
  const storage = attribute.tag === Tag.PROTECTION_STORAGE_MASK;
  if (!storage) {
    attributes.addItem(attribute.clone());
  }
  const protectionStorageMasks = storage
    ? [ProtectionStorageMask.SOFTWARE, ProtectionStorageMask.HARDWARE]
    : null;
  // A key has one Cryptographic Usage Mask: the one being tried, if that is
  // the attribute.
  if (attribute.tag !== Tag.CRYPTOGRAPHIC_USAGE_MASK) {
    attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  }
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes, protectionStorageMasks }),
  );
  if (created === null) {
    return null;
  }
  s.track(created.uniqueIdentifier);
  return String(created.uniqueIdentifier);
}

/**
 * "null" or "Some(...)": how the Rust verifier prints an attribute that
 * may not be there.
 */
function optionalLine(attribute: Item | null): string {
  return attribute === null ? 'None' : `Some(${kit.itemLine(attribute)})`;
}

// ---- Attributes a client sets -------------------------------------------------
/** What kind of value an attribute of the table has. */
const ValueKind = {
  // `number`: seconds since 1970
  DATE: 0,
  // `text`
  TEXT: 1,
  // `number`: 0 or 1
  BOOLEAN: 2,
  // `number`
  ENUMERATION: 3,
  // `number`: seconds
  INTERVAL: 4,
  // `number`: the bits
  MASK: 5,
  // a structure: `build` makes it
  BUILT: 6,
} as const;
type ValueKind = (typeof ValueKind)[keyof typeof ValueKind];

/** When a client may set an attribute. */
const Settable = {
  // when the object is created and later
  ALWAYS: 0,
  // Only when the object is created. Its rules say "Modifiable by client:
  // No", and a server may count an Add Attribute as a change of the value
  // it set itself ("The server policy MAY further restrict these attribute
  // characteristics", Spec 2.1, Attributes).
  AT_CREATION: 1,
} as const;
type Settable = (typeof Settable)[keyof typeof Settable];

interface ClientAttribute {
  row: string;
  /** The attribute as the Rust verifier prints it: the report lists what was sent with it, and both reports are to say the same. */
  printed: string;
  tag: number;
  kind: ValueKind;
  settable: Settable;
  /** The value, of the kinds that are a number. */
  number?: number;
  /** The value (ValueKind.TEXT). */
  text?: string;
  /** Makes the item (ValueKind.BUILT). */
  build?: (s: Session) => Item;
}

function buildAlternativeName(): Item {
  return Item.structure(
    Tag.ALTERNATIVE_NAME,
    Item.text(Tag.ALTERNATIVE_NAME_VALUE, 'kmipkit-interop-alternative'),
    Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING),
  );
}

function buildApplicationInformation(): Item {
  return Item.structure(
    Tag.APPLICATION_SPECIFIC_INFORMATION,
    Item.text(Tag.APPLICATION_NAMESPACE, 'kmipkit-interop'),
    Item.text(Tag.APPLICATION_DATA, 'application data'),
  );
}

function buildParameters(): Item {
  return cryptographicParameters({
    blockCipherMode: BlockCipherMode.CBC,
    paddingMethod: PaddingMethod.PKCS5,
  });
}

function buildLink(s: Session): Item {
  return kit.makeLink(s, LinkType.PARENT_LINK, 'kmipkit-interop-parent');
}

function buildName(): Item {
  return kit.makeName('kmipkit-interop-named');
}

function buildRotateName(s: Session): Item {
  return rotateName(s, 'kmipkit-interop-rotated');
}

function rotateName(s: Session, value: string): Item {
  // A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0
  // made it a Text String.
  if (s.version === Version.V3_0) {
    return Item.text(Tag.ROTATE_NAME, value);
  }
  return Item.structure(
    Tag.ROTATE_NAME,
    Item.text(Tag.ROTATE_NAME_VALUE, value),
    Item.enumeration(Tag.ROTATE_NAME_TYPE, RotateNameType.UNINTERPRETED_TEXT_STRING),
  );
}

/**
 * The value of an attribute for which the server has a rule of its own,
 * in the flexible way; null the standard way and for the others.
 */
function byTheRuleOfTheServer(
  s: Session,
  wanted: ClientAttribute,
  identifier: string,
): Item | null {
  // INTEROP
  // Date:     2026-12-08
  // Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
  // Change:   the flexible way, a Rotate Name is set with Add Attribute and
  //           is the Unique Identifier of its object, instead of a name of
  //           the suite's.
  // Reason:   the server refuses any other Rotate Name: "rotate_name must
  //           equal the key's UID".
  // Standard: "The key management system MAY specify rules by which the
  //           client creates valid rotate names. Clients are informed of such
  //           rules by a mechanism that is not specified by this standard."
  //           (Spec 2.1, Rotate Name). The standard way stays the first one
  //           tried.
  if (wanted.tag !== Tag.ROTATE_NAME || s.way !== Way.FLEXIBLE) {
    return null;
  }
  s.note('the Rotate Name is the Unique Identifier of the object: a rule of the server');
  return rotateName(s, identifier);
}

/** Usage Limits of `total` objects, with no count: the server keeps it. */
function makeUsageLimits(total: number): Item {
  return Item.structure(
    Tag.USAGE_LIMITS,
    Item.longInteger(Tag.USAGE_LIMITS_TOTAL, total),
    Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
  );
}

function buildUsageLimits(): Item {
  return makeUsageLimits(1000);
}

function buildVendorAttribute(): Item {
  return Item.structure(
    Tag.ATTRIBUTE,
    Item.text(Tag.VENDOR_IDENTIFICATION, 'kmipkit'),
    Item.text(Tag.ATTRIBUTE_NAME, 'interop'),
    Item.text(Tag.ATTRIBUTE_VALUE, 'a vendor value'),
  );
}

const CLIENT_ATTRIBUTES = [
  {
    row: 'Activation Date',
    printed: 'ActivationDate(4102444800)',
    tag: Tag.ACTIVATION_DATE,
    kind: ValueKind.DATE,
    number: LATER,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Alternative Name',
    printed:
      'AlternativeName(AlternativeName { value: "kmipkit-interop-alternative", ' +
      'name_type: UninterpretedTextString })',
    tag: Tag.ALTERNATIVE_NAME,
    kind: ValueKind.BUILT,
    build: buildAlternativeName,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Application Specific Information',
    printed:
      'ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: ' +
      '"kmipkit-interop", data: Some("application data") })',
    tag: Tag.APPLICATION_SPECIFIC_INFORMATION,
    kind: ValueKind.BUILT,
    build: buildApplicationInformation,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Comment',
    printed: 'Comment("a comment by kmipkit-interop")',
    tag: Tag.COMMENT,
    kind: ValueKind.TEXT,
    text: 'a comment by kmipkit-interop',
    settable: Settable.ALWAYS,
  },
  {
    row: 'Contact Information',
    printed: 'ContactInformation("kmipkit-interop@example.com")',
    tag: Tag.CONTACT_INFORMATION,
    kind: ValueKind.TEXT,
    text: 'kmipkit-interop@example.com',
    settable: Settable.ALWAYS,
  },
  {
    row: 'Cryptographic Parameters',
    printed:
      'CryptographicParameters(CryptographicParameters { block_cipher_mode: ' +
      'Some(Cbc), padding_method: Some(Pkcs5), hashing_algorithm: None, ' +
      'key_role_type: None, digital_signature_algorithm: None, ' +
      'cryptographic_algorithm: None, random_iv: None, iv_length: None, tag_length: ' +
      'None, fixed_field_length: None, invocation_field_length: None, ' +
      'counter_length: None, initial_counter_value: None, salt_length: None, ' +
      'mask_generator: None, mask_generator_hashing_algorithm: None, p_source: None, ' +
      'trailer_field: None, kem_algorithm: None, deterministic: None, ' +
      'context_string: None, input_key_material: None, internal: None, external_mu: ' +
      'None, random: None })',
    tag: Tag.CRYPTOGRAPHIC_PARAMETERS,
    kind: ValueKind.BUILT,
    build: buildParameters,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Cryptographic Usage Mask',
    printed: 'CryptographicUsageMask(CryptographicUsageMask(20))',
    tag: Tag.CRYPTOGRAPHIC_USAGE_MASK,
    kind: ValueKind.MASK,
    number: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Deactivation Date',
    printed: 'DeactivationDate(4102531200)',
    tag: Tag.DEACTIVATION_DATE,
    kind: ValueKind.DATE,
    number: LATER + 86400,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Description',
    printed: 'Description("a description by kmipkit-interop")',
    tag: Tag.DESCRIPTION,
    kind: ValueKind.TEXT,
    text: 'a description by kmipkit-interop',
    settable: Settable.ALWAYS,
  },
  {
    row: 'Extractable',
    printed: 'Extractable(false)',
    tag: Tag.EXTRACTABLE,
    kind: ValueKind.BOOLEAN,
    number: 0,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Link',
    printed:
      'Link(Link { link_type: ParentLink, linked_object: ' + 'Id("kmipkit-interop-parent") })',
    tag: Tag.LINK,
    kind: ValueKind.BUILT,
    build: buildLink,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Name',
    printed:
      'Name(Name { value: "kmipkit-interop-named", name_type: ' + 'UninterpretedTextString })',
    tag: Tag.NAME,
    kind: ValueKind.BUILT,
    build: buildName,
    settable: Settable.ALWAYS,
  },
  {
    row: 'NIST Key Type',
    printed: 'NistKeyType(SymmetricDataEncryptionKey)',
    tag: Tag.NIST_KEY_TYPE,
    kind: ValueKind.ENUMERATION,
    number: NistKeyType.SYMMETRIC_DATA_ENCRYPTION_KEY,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Object Group',
    printed: 'ObjectGroup("kmipkit-interop-group")',
    tag: Tag.OBJECT_GROUP,
    kind: ValueKind.TEXT,
    text: 'kmipkit-interop-group',
    settable: Settable.ALWAYS,
  },
  {
    row: 'PKCS#12 Friendly Name',
    printed: 'Pkcs12FriendlyName("kmipkit-interop-friendly")',
    tag: Tag.PKCS_12_FRIENDLY_NAME,
    kind: ValueKind.TEXT,
    text: 'kmipkit-interop-friendly',
    settable: Settable.ALWAYS,
  },
  {
    row: 'Process Start Date',
    printed: 'ProcessStartDate(4102448400)',
    tag: Tag.PROCESS_START_DATE,
    kind: ValueKind.DATE,
    number: LATER + 3600,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Protect Stop Date',
    printed: 'ProtectStopDate(4102452000)',
    tag: Tag.PROTECT_STOP_DATE,
    kind: ValueKind.DATE,
    number: LATER + 7200,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Protection Level',
    printed: 'ProtectionLevel(High)',
    tag: Tag.PROTECTION_LEVEL,
    kind: ValueKind.ENUMERATION,
    number: ProtectionLevel.HIGH,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Protection Period',
    printed: 'ProtectionPeriod(86400)',
    tag: Tag.PROTECTION_PERIOD,
    kind: ValueKind.INTERVAL,
    number: 86400,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Protection Storage Mask',
    printed: 'ProtectionStorageMask(ProtectionStorageMask(3))',
    tag: Tag.PROTECTION_STORAGE_MASK,
    kind: ValueKind.MASK,
    number: ProtectionStorageMask.SOFTWARE | ProtectionStorageMask.HARDWARE,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Quantum Safe',
    printed: 'QuantumSafe(true)',
    tag: Tag.QUANTUM_SAFE,
    kind: ValueKind.BOOLEAN,
    number: 1,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Rotate Automatic',
    printed: 'RotateAutomatic(true)',
    tag: Tag.ROTATE_AUTOMATIC,
    kind: ValueKind.BOOLEAN,
    number: 1,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Rotate Interval',
    printed: 'RotateInterval(86400)',
    tag: Tag.ROTATE_INTERVAL,
    kind: ValueKind.INTERVAL,
    number: 86400,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Rotate Name',
    printed:
      'RotateName(RotateName { value: "kmipkit-interop-rotated", name_type: ' +
      'UninterpretedTextString })',
    tag: Tag.ROTATE_NAME,
    kind: ValueKind.BUILT,
    build: buildRotateName,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Rotate Offset',
    printed: 'RotateOffset(3600)',
    tag: Tag.ROTATE_OFFSET,
    kind: ValueKind.INTERVAL,
    number: 3600,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Sensitive',
    printed: 'Sensitive(true)',
    tag: Tag.SENSITIVE,
    kind: ValueKind.BOOLEAN,
    number: 1,
    settable: Settable.ALWAYS,
  },
  {
    row: 'Usage Limits',
    printed: 'UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })',
    tag: Tag.USAGE_LIMITS,
    kind: ValueKind.BUILT,
    build: buildUsageLimits,
    settable: Settable.AT_CREATION,
  },
  {
    row: 'Vendor Attribute',
    printed:
      'Vendor(VendorAttribute { vendor_identification: "kmipkit", attribute_name: ' +
      '"interop", attribute_value: Some(TextString("a vendor value")) })',
    tag: Tag.ATTRIBUTE,
    kind: ValueKind.BUILT,
    build: buildVendorAttribute,
    settable: Settable.ALWAYS,
  },
];

/** The item of an attribute of the table. */
function attributeOf(s: Session, attribute: ClientAttribute): Item {
  if (attribute.kind === ValueKind.DATE) {
    return Item.dateTime(attribute.tag, attribute.number!);
  }
  if (attribute.kind === ValueKind.TEXT) {
    return Item.text(attribute.tag, attribute.text!);
  }
  if (attribute.kind === ValueKind.BOOLEAN) {
    return Item.boolean(attribute.tag, (attribute.number ?? 0) !== 0);
  }
  if (attribute.kind === ValueKind.ENUMERATION) {
    return Item.enumeration(attribute.tag, attribute.number!);
  }
  if (attribute.kind === ValueKind.INTERVAL) {
    return Item.interval(attribute.tag, attribute.number!);
  }
  if (attribute.kind === ValueKind.MASK) {
    return Item.mask(attribute.tag, attribute.number!);
  }
  return attribute.build!(s);
}

async function setWithCreate(s: Session, argument: ClientAttribute): Promise<boolean> {
  const attribute = attributeOf(s, argument);
  const identifier = await createWith(s, attribute);
  return identifier !== null && (await expectAttribute(s, identifier, attribute));
}

async function setOnAnExistingObject(s: Session, argument: ClientAttribute): Promise<boolean> {
  let attribute = attributeOf(s, argument);
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  attribute = byTheRuleOfTheServer(s, argument, identifier) || attribute;
  const added = await s.go(
    'Add Attribute',
    new AddAttributeRequest({ uniqueIdentifier: identifier, newAttribute: attribute }),
  );
  if (added === null) {
    // A server may give every object the attribute when it is created
    // (Sensitive, false): there is then nothing to add, and Modify
    // Attribute is the operation.
    if (s.refusalReason() !== 'Attribute Single Valued') {
      return false;
    }
    s.forgive();
    s.note('the object had the attribute: set with Modify Attribute');
    const modified = await s.go(
      'Modify Attribute',
      new ModifyAttributeRequest({ uniqueIdentifier: identifier, newAttribute: attribute }),
    );
    if (modified === null) {
      return false;
    }
  }
  return await expectAttribute(s, identifier, attribute);
}

/**
 * Every object has a Protection Storage Mask, so that there is none without
 * it: a key is found by the mask it has, and not by the other one.
 */
async function locateByStorage(s: Session, attribute: Item): Promise<boolean> {
  const identifier = await createWith(s, attribute);
  if (identifier === null) {
    return false;
  }
  const found = await readAttribute(s, identifier, referenceTo(attribute));
  if (found === null) {
    return false;
  }
  const its = kit.itemsGet(found, Tag.PROTECTION_STORAGE_MASK);
  if (its === null) {
    return s.failWrong('Get Attributes does not return the attribute');
  }
  if (!s.ensure(has([its], attribute), `it has ${kit.itemLine(its)}`)) {
    return false;
  }
  const mine = its.getInteger() ?? 0;
  // One that has both is not found by a third.
  const other = (attribute.getInteger() ?? 0) & ~mine || ProtectionStorageMask.ON_PROCESSOR;
  for (const [mask, finds] of [[mine, true] as const, [other, false] as const]) {
    const located = await s.go(
      'Locate',
      new LocateRequest({
        attributes: new Attributes().addMask(Tag.PROTECTION_STORAGE_MASK, mask),
      }),
    );
    if (located === null) {
      return false;
    }
    const there = (located.uniqueIdentifiers || []).some((each) => each === identifier);
    const how = finds ? 'does not find' : 'finds';
    if (
      !s.ensure(
        there === finds,
        `Locate by the Protection Storage Mask ${mask} ${how} the key, which has ${mine}`,
      )
    ) {
      return false;
    }
  }
  return true;
}

async function locateBy(s: Session, argument: ClientAttribute): Promise<boolean> {
  let attribute = attributeOf(s, argument);
  if (argument.tag === Tag.PROTECTION_STORAGE_MASK) {
    return locateByStorage(s, attribute);
  }
  let withIt: string | null;
  if (argument.tag === Tag.ROTATE_NAME && s.way === Way.FLEXIBLE) {
    withIt = await kit.createAes(s, 256, CIPHER_USAGE);
    if (withIt === null) {
      return false;
    }
    attribute = byTheRuleOfTheServer(s, argument, withIt) || attribute;
    const added = await s.go(
      'Add Attribute',
      new AddAttributeRequest({ uniqueIdentifier: withIt, newAttribute: attribute }),
    );
    if (added === null) {
      return false;
    }
  } else {
    withIt = await createWith(s, attribute);
  }
  if (withIt === null) {
    return false;
  }
  const without = await kit.createAes(s, 256, CIPHER_USAGE);
  if (without === null) {
    return false;
  }
  const located = await s.go(
    'Locate',
    new LocateRequest({ attributes: new Attributes().addItem(attribute.clone()) }),
  );
  if (located === null) {
    return false;
  }
  const identifiers = located.uniqueIdentifiers || [];
  const findsWith = identifiers.some((found) => found === withIt);
  const findsWithout = identifiers.some((found) => found === without);
  if (
    !s.ensure(findsWith, `Locate does not find the object (${identifiers.length} others found)`)
  ) {
    return false;
  }
  return s.ensure(!findsWithout, 'Locate also finds the object that does not have the attribute');
}

async function setByTheClient(s: Session): Promise<void> {
  for (const attribute of CLIENT_ATTRIBUTES) {
    const storage = attribute.tag === Tag.PROTECTION_STORAGE_MASK;
    const given = storage
      ? 'Protection Storage Masks: Software, Hardware'
      : `the attribute ${attribute.printed}`;
    let sent = `Create (AES-256, ${given}); Get Attributes (the attribute)`;
    // [attributes/set-with-create]
    // The server keeps the attribute that the Create gives, and Get Attributes gives it back with
    // the same value.
    // It makes 28 checks: Activation Date | Alternative Name | Application Specific Information |
    // Comment | and more.
    // KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
    // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
    //     </Attributes>
    //   </RequestPayload>
    await s.check(
      AREA,
      attribute.row,
      'set with Create and read back',
      sent,
      setWithCreate,
      attribute,
    );

    if (attribute.settable === Settable.ALWAYS) {
      sent =
        `Create (AES-256); Add Attribute (${attribute.printed}), or Modify Attribute ` +
        'if the object has it already; Get Attributes (the attribute)';
      // [attributes/set-on-an-object]
      // An object that exists takes the attribute, or another value of it if it has one, and Get
      // Attributes gives it back.
      // It makes 22 checks: Activation Date | Alternative Name | Application Specific Information |
      // Comment | and more.
      // KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in
      // 3.0).
      // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
      // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
      //   <Operation type="Enumeration" value="AddAttribute"/>
      //   <RequestPayload>
      //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      //     <NewAttribute>
      //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
      //     </NewAttribute>
      //   </RequestPayload>
      await s.check(
        AREA,
        attribute.row,
        'set on an existing object and read back',
        sent,
        setOnAnExistingObject,
        attribute,
      );
    }

    const then = storage
      ? 'Get Attributes (the attribute); Locate (the attribute); ' +
        'Locate (the other mask, which must not find it)'
      : 'Create another without it; Locate (the attribute)';
    sent = `Create (AES-256, ${given}); ${then}`;
    // [operations/locate/by-attribute]
    // Of two keys, Locate finds the one that has the attribute, and not the other.
    // It makes 28 checks: by Activation Date | by Alternative Name | by Application Specific
    // Information | by Comment | and more.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
    // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
    //     </Attributes>
    //   </RequestPayload>
    const beside = attribute.row === 'Name' ? ', beside a key without it' : '';
    await s.check(
      Area.OPERATION,
      'Locate',
      `by ${attribute.row}${beside}`,
      sent,
      locateBy,
      attribute,
    );
  }
}

// ---- Attributes the server sets -------------------------------------------------
/**
 * The object on which an attribute the server sets is read, and what is
 * sent to make it.
 */
const Fixture = {
  // a key just created
  NEW_KEY: 'Create (AES-256)',
  // a key created and activated
  ACTIVE_KEY: 'Create (AES-256); Activate',
  // a key revoked as compromised, with a Compromise Occurrence Date
  COMPROMISED_KEY:
    'Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence ' + 'Date)',
  // a key revoked and destroyed
  DESTROYED_KEY: 'Create (AES-256); Activate; Revoke; Destroy',
  // the key that replaced another in Re-key
  REPLACEMENT_KEY: 'Create (AES-256); Activate; Re-key',
  // the private key of an EC P-256 pair the server generated
  EC_PRIVATE_KEY: 'Create Key Pair (EC, P-256)',
  // a registered X.509 certificate
  CERTIFICATE: 'Register (Certificate, X.509, self-signed here)',
  // a certificate the server issued with Certify
  ISSUED_CERTIFICATE: 'Certify (a certificate the server issues)',
  // a certificate the server issued with Certify of a public key it holds,
  // which the certificate links to
  KEY_CERTIFICATE: 'Certify (of a public key the server holds)',
  // a registered opaque object
  OPAQUE_OBJECT: 'Register (Opaque Object)',
  // a symmetric key registered without its Key Value, which is kept
  // elsewhere: the only object KMIP says has Key Value Present, and the one
  // a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1)
  KEY_WITHOUT_VALUE: 'Register (AES-256 key without its Key Value, with a Key Value Location)',
} as const;
type Fixture = (typeof Fixture)[keyof typeof Fixture];

/** Where the Key Value of `Fixture.KEY_WITHOUT_VALUE` is said to be. */
function keyValueLocation(): Item {
  return Item.structure(
    Tag.KEY_VALUE_LOCATION,
    Item.text(Tag.KEY_VALUE_LOCATION_VALUE, 'kmipkit-interop-elsewhere'),
    Item.enumeration(Tag.KEY_VALUE_LOCATION_TYPE, KeyValueLocationType.UNINTERPRETED_TEXT_STRING),
  );
}

/** Revoke: the key was compromised, at a date the server is told. */
async function revokeAsCompromised(s: Session, identifier: string): Promise<boolean> {
  const reason = Item.structure(
    Tag.REVOCATION_REASON,
    Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE),
    Item.text(Tag.REVOCATION_MESSAGE, 'kmipkit interoperability test'),
  );
  const revoked = await s.go(
    'Revoke',
    new RevokeRequest({
      uniqueIdentifier: identifier,
      revocationReason: reason,
      compromiseOccurrenceDate: EARLIER,
    }),
  );
  return revoked !== null;
}

/**
 * Makes the object of a fixture on the server: the object, and the
 * public key it must link to, if it is made with one.
 */
async function fixtureMake(s: Session, fixture: Fixture): Promise<[string, string | null] | null> {
  if (fixture === Fixture.EC_PRIVATE_KEY) {
    return await kit.createKeyPair(
      s,
      CryptographicAlgorithm.EC,
      256,
      RecommendedCurve.P_256,
      CryptographicUsageMask.SIGN,
      CryptographicUsageMask.VERIFY,
    );
  }
  if (fixture === Fixture.KEY_CERTIFICATE) {
    // KMIP links the certificate to the public key it certifies (2.1,
    // 6.1.7): only if the server holds that key. A PKCS#10 request has its
    // key in it, which is no object of the server.
    const made = await selfSigned(s, CERTIFICATE_NAME);
    return made !== null ? [made[0], made[2]] : null;
  }
  const identifier = await fixtureObject(s, fixture);
  return identifier !== null ? [identifier, null] : null;
}

/** The fixtures that are one object. */
async function fixtureObject(s: Session, fixture: Fixture): Promise<string | null> {
  if (fixture === Fixture.NEW_KEY) {
    return await kit.createAes(s, 256, CIPHER_USAGE);
  }
  if (fixture === Fixture.ACTIVE_KEY) {
    return await kit.activeAes(s, 256, CIPHER_USAGE);
  }
  if (fixture === Fixture.COMPROMISED_KEY) {
    const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
    if (identifier === null || !(await revokeAsCompromised(s, identifier))) {
      return null;
    }
    return identifier;
  }
  if (fixture === Fixture.DESTROYED_KEY) {
    const identifier = await kit.activeAes(s, 256, CIPHER_USAGE);
    if (
      identifier === null ||
      !(await kit.revoke(s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION))
    ) {
      return null;
    }
    if ((await s.go('Destroy', new DestroyRequest({ uniqueIdentifier: identifier }))) === null) {
      return null;
    }
    return identifier;
  }
  if (fixture === Fixture.REPLACEMENT_KEY) {
    const old = await kit.activeAes(s, 256, CIPHER_USAGE);
    if (old === null) {
      return null;
    }
    return await kit.reKey(s, old);
  }
  if (fixture === Fixture.CERTIFICATE) {
    const der = local.ok(s, local.certificate(local.rsaKey(), CERTIFICATE_NAME));
    if (der === null) {
      return null;
    }
    const certificate = Item.structure(
      Tag.CERTIFICATE,
      Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
      Item.bytes(Tag.CERTIFICATE_VALUE, der),
    );
    return await kit.register(s, certificate);
  }
  if (fixture === Fixture.ISSUED_CERTIFICATE) {
    return await issued(s, CERTIFICATE_NAME);
  }
  if (fixture === Fixture.KEY_WITHOUT_VALUE) {
    // A key block with no Key Value: the format, the algorithm and the
    // length, and nothing else.
    const block = Item.structure(
      Tag.KEY_BLOCK,
      Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
      Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
      Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    );
    const attributes = kit
      .keyAttributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE)
      .addItem(keyValueLocation());
    return await kit.register(s, kit.makeKey(Tag.SYMMETRIC_KEY, block), attributes);
  }
  const data = kit.kitBytes(95, 64);
  const opaque = Item.structure(
    Tag.OPAQUE_OBJECT,
    Item.enumeration(Tag.OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE),
    Item.bytes(Tag.OPAQUE_DATA_VALUE, data),
  );
  return await kit.register(s, opaque);
}

// Whether the value the server set is the one it must be. Each function is
// given an attribute that already has the tag asked for.
type Expectation = (attribute: Item | null) => boolean;

function isBoolean(attribute: Item | null, expected: boolean): boolean {
  return attribute !== null && attribute.getBoolean() === expected;
}

function isEnumeration(attribute: Item | null, expected: number): boolean {
  if (attribute === null) {
    return false;
  }
  const value = attribute.getEnumeration();
  return value !== null && value === expected;
}

function isTrue(attribute: Item | null): boolean {
  return isBoolean(attribute, true);
}

function isFalse(attribute: Item | null): boolean {
  return isBoolean(attribute, false);
}

function isTheCertificateName(attribute: Item | null): boolean {
  return (
    attribute !== null &&
    attribute.type === ItemType.TEXT_STRING &&
    attribute.getText() === CERTIFICATE_NAME
  );
}

/** A certificate of an RSA-2048 key is longer than this. */
function isOver500(attribute: Item | null): boolean {
  const length = attribute !== null ? attribute.getInteger() : null;
  return length !== null && length > 500;
}

function isX509(attribute: Item | null): boolean {
  return isEnumeration(attribute, CertificateType.X_509);
}

function isTheDateGiven(attribute: Item | null): boolean {
  const date = attribute !== null ? attribute.getDateTime() : null;
  return date === BigInt(EARLIER);
}

function isAes(attribute: Item | null): boolean {
  return isEnumeration(attribute, CryptographicAlgorithm.AES);
}

function isOnP256(attribute: Item | null): boolean {
  return kit.childEnumeration(attribute, Tag.RECOMMENDED_CURVE) === RecommendedCurve.P_256;
}

function is256(attribute: Item | null): boolean {
  const length = attribute !== null ? attribute.getInteger() : null;
  return length !== null && length === 256;
}

function hasADigestValue(attribute: Item | null): boolean {
  return (kit.childBytes(attribute, Tag.DIGEST_VALUE) ?? Buffer.alloc(0)).length > 0;
}

function isASymmetricKeyFormat(attribute: Item | null): boolean {
  return (
    isEnumeration(attribute, KeyFormatType.RAW) ||
    isEnumeration(attribute, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY)
  );
}

function isTheLocationGiven(attribute: Item | null): boolean {
  return kit.itemEqual(attribute, keyValueLocation());
}

function isSymmetricKey(attribute: Item | null): boolean {
  return isEnumeration(attribute, ObjectType.SYMMETRIC_KEY);
}

function isTheOpaqueDataType(attribute: Item | null): boolean {
  return isEnumeration(attribute, OPAQUE_DATA_TYPE);
}

function isKeyCompromise(attribute: Item | null): boolean {
  return (
    kit.childEnumeration(attribute, Tag.REVOCATION_REASON_CODE) ===
    RevocationReasonCode.KEY_COMPROMISE
  );
}

function isAtLeastOne(attribute: Item | null): boolean {
  const generation = attribute !== null ? attribute.getInteger() : null;
  return generation !== null && generation >= 1;
}

function isActive(attribute: Item | null): boolean {
  return isEnumeration(attribute, State.ACTIVE);
}

function isDestroyed(attribute: Item | null): boolean {
  return (
    isEnumeration(attribute, State.DESTROYED) ||
    isEnumeration(attribute, State.DESTROYED_COMPROMISED)
  );
}

interface ServerAttribute {
  row: string;
  tag: number;
  fixture: Fixture;
  /** null when any value will do. */
  expected: Expectation | null;
}

const SERVER_ATTRIBUTES: ServerAttribute[] = [
  { row: 'Activation Date', tag: Tag.ACTIVATION_DATE, fixture: Fixture.ACTIVE_KEY, expected: null },
  {
    row: 'Always Sensitive',
    tag: Tag.ALWAYS_SENSITIVE,
    fixture: Fixture.NEW_KEY,
    expected: isFalse,
  },
  {
    row: 'Certificate Attributes',
    tag: Tag.CERTIFICATE_SUBJECT_CN,
    fixture: Fixture.CERTIFICATE,
    expected: isTheCertificateName,
  },
  {
    row: 'Certificate Attributes',
    tag: Tag.CERTIFICATE_ISSUER_CN,
    fixture: Fixture.CERTIFICATE,
    expected: isTheCertificateName,
  },
  {
    row: 'Certificate Attributes',
    tag: Tag.CERTIFICATE_SUBJECT_CN,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: isTheCertificateName,
  },
  {
    row: 'Certificate Length',
    tag: Tag.CERTIFICATE_LENGTH,
    fixture: Fixture.CERTIFICATE,
    expected: isOver500,
  },
  {
    row: 'Certificate Length',
    tag: Tag.CERTIFICATE_LENGTH,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: null,
  },
  {
    row: 'Certificate Type',
    tag: Tag.CERTIFICATE_TYPE,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: isX509,
  },
  {
    row: 'Digital Signature Algorithm',
    tag: Tag.DIGITAL_SIGNATURE_ALGORITHM,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: null,
  },
  {
    row: 'X.509 Certificate Identifier',
    tag: Tag.X_509_CERTIFICATE_IDENTIFIER,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: null,
  },
  {
    row: 'X.509 Certificate Issuer',
    tag: Tag.X_509_CERTIFICATE_ISSUER,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: null,
  },
  {
    row: 'X.509 Certificate Subject',
    tag: Tag.X_509_CERTIFICATE_SUBJECT,
    fixture: Fixture.ISSUED_CERTIFICATE,
    expected: null,
  },
  { row: 'Link', tag: Tag.LINK, fixture: Fixture.KEY_CERTIFICATE, expected: null },
  {
    row: 'Certificate Type',
    tag: Tag.CERTIFICATE_TYPE,
    fixture: Fixture.CERTIFICATE,
    expected: isX509,
  },
  {
    row: 'Compromise Date',
    tag: Tag.COMPROMISE_DATE,
    fixture: Fixture.COMPROMISED_KEY,
    expected: null,
  },
  {
    row: 'Compromise Occurrence Date',
    tag: Tag.COMPROMISE_OCCURRENCE_DATE,
    fixture: Fixture.COMPROMISED_KEY,
    expected: isTheDateGiven,
  },
  {
    row: 'Cryptographic Algorithm',
    tag: Tag.CRYPTOGRAPHIC_ALGORITHM,
    fixture: Fixture.NEW_KEY,
    expected: isAes,
  },
  {
    row: 'Cryptographic Domain Parameters',
    tag: Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
    fixture: Fixture.EC_PRIVATE_KEY,
    expected: isOnP256,
  },
  {
    row: 'Cryptographic Length',
    tag: Tag.CRYPTOGRAPHIC_LENGTH,
    fixture: Fixture.NEW_KEY,
    expected: is256,
  },
  {
    row: 'Deactivation Date',
    tag: Tag.DEACTIVATION_DATE,
    fixture: Fixture.DESTROYED_KEY,
    expected: null,
  },
  { row: 'Destroy Date', tag: Tag.DESTROY_DATE, fixture: Fixture.DESTROYED_KEY, expected: null },
  { row: 'Digest', tag: Tag.DIGEST, fixture: Fixture.NEW_KEY, expected: hasADigestValue },
  {
    row: 'Digital Signature Algorithm',
    tag: Tag.DIGITAL_SIGNATURE_ALGORITHM,
    fixture: Fixture.CERTIFICATE,
    expected: null,
  },
  { row: 'Extractable', tag: Tag.EXTRACTABLE, fixture: Fixture.NEW_KEY, expected: isTrue },
  { row: 'Fresh', tag: Tag.FRESH, fixture: Fixture.NEW_KEY, expected: isTrue },
  { row: 'Initial Date', tag: Tag.INITIAL_DATE, fixture: Fixture.NEW_KEY, expected: null },
  {
    row: 'Key Format Type',
    tag: Tag.KEY_FORMAT_TYPE,
    fixture: Fixture.NEW_KEY,
    expected: isASymmetricKeyFormat,
  },
  {
    row: 'Key Value Location',
    tag: Tag.KEY_VALUE_LOCATION,
    fixture: Fixture.KEY_WITHOUT_VALUE,
    expected: isTheLocationGiven,
  },
  {
    row: 'Key Value Present',
    tag: Tag.KEY_VALUE_PRESENT,
    fixture: Fixture.KEY_WITHOUT_VALUE,
    expected: isFalse,
  },
  { row: 'Last Change Date', tag: Tag.LAST_CHANGE_DATE, fixture: Fixture.NEW_KEY, expected: null },
  { row: 'Lease Time', tag: Tag.LEASE_TIME, fixture: Fixture.NEW_KEY, expected: null },
  { row: 'Link', tag: Tag.LINK, fixture: Fixture.EC_PRIVATE_KEY, expected: null },
  {
    row: 'Never Extractable',
    tag: Tag.NEVER_EXTRACTABLE,
    fixture: Fixture.NEW_KEY,
    expected: isFalse,
  },
  { row: 'Object Type', tag: Tag.OBJECT_TYPE, fixture: Fixture.NEW_KEY, expected: isSymmetricKey },
  {
    row: 'Opaque Data Type',
    tag: Tag.OPAQUE_DATA_TYPE,
    fixture: Fixture.OPAQUE_OBJECT,
    expected: isTheOpaqueDataType,
  },
  {
    row: 'Original Creation Date',
    tag: Tag.ORIGINAL_CREATION_DATE,
    fixture: Fixture.NEW_KEY,
    expected: null,
  },
  {
    row: 'Random Number Generator',
    tag: Tag.RANDOM_NUMBER_GENERATOR,
    fixture: Fixture.NEW_KEY,
    expected: null,
  },
  {
    row: 'Revocation Reason',
    tag: Tag.REVOCATION_REASON,
    fixture: Fixture.COMPROMISED_KEY,
    expected: isKeyCompromise,
  },
  { row: 'Rotate Date', tag: Tag.ROTATE_DATE, fixture: Fixture.REPLACEMENT_KEY, expected: null },
  {
    row: 'Rotate Generation',
    tag: Tag.ROTATE_GENERATION,
    fixture: Fixture.REPLACEMENT_KEY,
    expected: isAtLeastOne,
  },
  {
    row: 'Rotate Latest',
    tag: Tag.ROTATE_LATEST,
    fixture: Fixture.REPLACEMENT_KEY,
    expected: isTrue,
  },
  { row: 'Sensitive', tag: Tag.SENSITIVE, fixture: Fixture.NEW_KEY, expected: isFalse },
  { row: 'State', tag: Tag.STATE, fixture: Fixture.ACTIVE_KEY, expected: isActive },
  { row: 'State', tag: Tag.STATE, fixture: Fixture.DESTROYED_KEY, expected: isDestroyed },
  {
    row: 'Unique Identifier',
    tag: Tag.UNIQUE_IDENTIFIER,
    fixture: Fixture.NEW_KEY,
    expected: null,
  },
  {
    row: 'X.509 Certificate Identifier',
    tag: Tag.X_509_CERTIFICATE_IDENTIFIER,
    fixture: Fixture.CERTIFICATE,
    expected: null,
  },
  {
    row: 'X.509 Certificate Issuer',
    tag: Tag.X_509_CERTIFICATE_ISSUER,
    fixture: Fixture.CERTIFICATE,
    expected: null,
  },
  {
    row: 'X.509 Certificate Subject',
    tag: Tag.X_509_CERTIFICATE_SUBJECT,
    fixture: Fixture.CERTIFICATE,
    expected: null,
  },
];

async function setByTheServerBody(s: Session, wanted: ServerAttribute): Promise<boolean> {
  // Before making an object a server may refuse to make.
  if (!tagInVersion(wanted.tag, s.version)) {
    return s.failNotInVersion(
      `${tagName(wanted.tag)} does not exist in KMIP ${versionLabel(s.version)}`,
    );
  }
  const made = await fixtureMake(s, wanted.fixture);
  if (made === null) {
    return false;
  }
  const [identifier, public_] = made;
  const found = await readAttribute(s, identifier, kit.makeReference(wanted.tag));
  if (found === null) {
    return false;
  }
  const attribute = kit.itemsGet(found, wanted.tag);
  if (attribute === null) {
    // Lease Time need not have a value ("SHALL always have a value: No"):
    // a server that gives no leases has none, and what it answers to
    // Obtain Lease says so.
    if (
      wanted.tag === Tag.LEASE_TIME &&
      (await s.go('Obtain Lease', new ObtainLeaseRequest({ uniqueIdentifier: identifier }))) ===
        null
    ) {
      return false;
    }
    return s.failWrong('Get Attributes does not return the attribute');
  }
  s.note(`the server's value: ${kit.itemLine(attribute)}`);
  if (wanted.tag === Tag.LINK && public_ !== null) {
    const link = kit.makeLink(s, LinkType.PUBLIC_KEY_LINK, public_);
    if (
      !s.ensure(
        kit.itemsContain(found, link),
        `no Public Key Link to the public key: ${kit.itemsLine(found)}`,
      )
    ) {
      return false;
    }
  }
  if (wanted.tag === Tag.UNIQUE_IDENTIFIER) {
    const text = kit.itemText(attribute);
    if (
      !s.ensure(text !== null && text === identifier, `the attribute is ${kit.itemLine(attribute)}`)
    ) {
      return false;
    }
  }
  if (wanted.expected === null) {
    return true;
  }
  // In KMIP 3.0 Revoke leaves the object Compromised whatever the reason
  // (6.1.51), and State only for a compromise (4.67).
  const compromised =
    wanted.tag === Tag.STATE && isEnumeration(attribute, State.DESTROYED_COMPROMISED);
  return s.ensure(
    wanted.expected(attribute) && (!compromised || s.version >= Version.V3_0),
    `the attribute is ${kit.itemLine(attribute)}`,
  );
}

async function setByTheServer(s: Session): Promise<void> {
  for (const attribute of SERVER_ATTRIBUTES) {
    // The name of a standard tag is always known.
    const name = tagName(attribute.tag);
    const made = attribute.fixture;
    // [attributes/set-by-the-server]
    // The server sets the attribute by itself after that operation, with the value that KMIP says
    // it has then.
    // It makes 48 checks: Activation Date: set by the server: Activation Date after Create
    // (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after Create
    // (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN after Register
    // (Certificate, X.509, self-signed here) | Certificate Attributes: set by the server:
    // Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | and more.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    // It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after Create
    // (AES-256); Activate (in the others change AttributeReference):
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ActivationDate"/>
    //   </RequestPayload>
    await s.check(
      AREA,
      attribute.row,
      `set by the server: ${name} after ${made}`,
      `${made}; Get Attributes (${name})`,
      setByTheServerBody,
      attribute,
    );
  }
}

// ---- Special cases ------------------------------------------------------------
/**
 * The attribute goes as an item the library does not check (add_raw): a
 * Rotate Name written as KMIP 3.0 writes it, a Text String, in a message of
 * a version where it is a structure or does not exist.
 */
async function rotateNameAsText(s: Session): Promise<boolean> {
  const value = 'kmipkit-interop-rotated';
  if (s.version === Version.V2_0) {
    return s.failNotInVersion('Rotate Name does not exist in KMIP 2.0');
  }
  const attributes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    .addRaw(Item.text(Tag.ROTATE_NAME, value))
    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE);
  const created = await s.go(
    'Create',
    new CreateRequest({ objectType: ObjectType.SYMMETRIC_KEY, attributes }),
  );
  if (created === null) {
    return false;
  }
  s.track(created.uniqueIdentifier);
  const identifier = String(created.uniqueIdentifier);
  // Read by hand: the library would refuse the answer for the same reason.
  const payload = await kit.sendTolerant(
    s,
    'Get Attributes',
    requestFor(identifier, kit.makeReference(Tag.ROTATE_NAME)),
  );
  if (payload === null) {
    return false;
  }
  let found = false;
  for (const child of payload) {
    const name = child.child(Tag.ROTATE_NAME);
    if (name !== null && name.type === ItemType.TEXT_STRING && name.getText() === value) {
      found = true;
    }
  }
  return s.ensure(found, `Get Attributes returns ${kit.itemLine(payload)}`);
}

async function archiveDate(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  if ((await s.go('Archive', new ArchiveRequest({ uniqueIdentifier: identifier }))) === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.ARCHIVE_DATE);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(found !== null, 'Get Attributes does not return the attribute');
}

async function shortIdentifierAsRead(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.SHORT_UNIQUE_IDENTIFIER);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(
    found !== null && found.type === ItemType.BYTE_STRING && (found.getBytes() ?? []).length > 0,
    `Get Attributes returns ${optionalLine(found)}`,
  );
}

/**
 * Bytes as text between quotes, for a note; what is not printable ASCII
 * is written as \xNN.
 */
function quoted(data: Buffer): string {
  const out = ['"'];
  for (const byte of data) {
    if (byte === 0x22 || byte === 0x5c) {
      out.push('\\' + String.fromCharCode(byte));
    } else if (0x20 <= byte && byte < 0x7f) {
      out.push(String.fromCharCode(byte));
    } else {
      out.push(`\\x${byte.toString(16).padStart(2, '0')}`);
    }
  }
  out.push('"');
  return out.join('');
}

async function shortIdentifierByHand(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null) {
    return false;
  }
  const payload = await kit.sendTolerant(
    s,
    'Get Attributes',
    requestFor(identifier, kit.makeReference(Tag.SHORT_UNIQUE_IDENTIFIER)),
  );
  if (payload === null) {
    return false;
  }
  const attributes = payload.child(Tag.ATTRIBUTES);
  const first = attributes !== null && attributes.length > 0 ? attributes.at(0)! : null;
  if (
    first === null ||
    first.tag !== Tag.SHORT_UNIQUE_IDENTIFIER ||
    first.type !== ItemType.BYTE_STRING
  ) {
    return s.failWrong(`Get Attributes returns ${kit.itemLine(attributes)}`);
  }
  const short = first.getBytes() || Buffer.alloc(0);
  s.note(`${short.length} bytes: ${quoted(short)}`);
  return s.ensure(short.length > 0, 'the Short Unique Identifier is empty');
}

/**
 * Get must not return the key value in the clear, where it returns that
 * of an ordinary key.
 */
async function refusedInTheClear(s: Session, identifier: string): Promise<boolean> {
  const ordinary = await kit.createAes(s, 256, CIPHER_USAGE);
  if (ordinary === null || (await kit.getBytes(s, ordinary)) === null) {
    return false;
  }
  const got = await s.go('Get', new GetRequest({ uniqueIdentifier: identifier }));
  if (got !== null) {
    return s.failWrong(`Get returns ${kit.describe(s, got.object)}`);
  }
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`Get is refused with ${s.refusalReason()}`);
  s.forgive();
  return true;
}

/**
 * Create with one Boolean attribute; then either Get must be refused
 * (`thenRead` 0) or the attribute `thenRead` must be true.
 */
interface ProtectedKey {
  createdWith: number;
  value: boolean;
  thenRead: number;
}

async function protectedKeyBody(s: Session, key: ProtectedKey): Promise<boolean> {
  const identifier = await createWith(s, Item.boolean(key.createdWith, key.value));
  if (identifier === null) {
    return false;
  }
  if (key.thenRead === 0) {
    return await refusedInTheClear(s, identifier);
  }
  const found = await kit.attribute(s, identifier, key.thenRead);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(isTrue(found), `Get Attributes returns ${optionalLine(found)}`);
}

async function freshAfterGet(s: Session): Promise<boolean> {
  const identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  if (identifier === null || (await kit.get(s, identifier)) === null) {
    return false;
  }
  const found = await kit.attribute(s, identifier, Tag.FRESH);
  if (found instanceof kit.Failed) {
    return false;
  }
  return s.ensure(isFalse(found), `Get Attributes returns ${optionalLine(found)}`);
}

async function encryptOnce(s: Session, identifier: string, nonce: number): Promise<boolean> {
  const request = new EncryptRequest({
    uniqueIdentifier: identifier,
    cryptographicParameters: gcm(),
    data: kit.kitBytes(96, 16),
    ivCounterNonce: kit.kitBytes(nonce, 12),
  });
  return (await s.go('Encrypt', request)) !== null;
}

async function usageLimitsCount(s: Session): Promise<boolean> {
  const identifier = await createWith(s, makeUsageLimits(2));
  if (identifier === null || !(await kit.activate(s, identifier))) {
    return false;
  }
  if (!(await encryptOnce(s, identifier, 97)) || !(await encryptOnce(s, identifier, 98))) {
    return false;
  }
  const third = await encryptOnce(s, identifier, 99);
  const refusal = s.setAside();
  const found = await kit.attribute(s, identifier, Tag.USAGE_LIMITS);
  if (found instanceof kit.Failed) {
    return false;
  }
  s.note(`after three uses: ${optionalLine(found)}`);
  if (third) {
    return s.failWrong('a key limited to two uses encrypted three times');
  }
  s.putBack(refusal);
  if (!s.wasRefused()) {
    return false;
  }
  s.note(`the third Encrypt is refused with ${s.refusalReason()}`);
  s.forgive();
  // 2.1 §4.59: the count is of the uses that remain.
  const count = found !== null ? found.child(Tag.USAGE_LIMITS_COUNT) : null;
  return s.ensure(
    count !== null && count.getLongInteger() === 0n,
    'the Usage Limits Count is not 0 after the two uses',
  );
}

async function activationDateInThePast(s: Session): Promise<boolean> {
  const identifier = await createWith(s, Item.dateTime(Tag.ACTIVATION_DATE, EARLIER));
  return identifier !== null && (await kit.expectState(s, identifier, State.ACTIVE));
}

async function specialCases(s: Session): Promise<void> {
  // [attributes/rotate-name]
  // The server takes a Rotate Name written as a text, and gives it back.
  // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Rotate Name',
    'written as a Text String, as KMIP 3.0 writes it',
    'Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), ' +
      'read by hand',
    rotateNameAsText,
  );

  // [attributes/archive-date]
  // A key that was archived has the date of it.
  // KMIP: Archive (6.1.4); Archive Date (4.5).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Archive"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Archive Date',
    'set by the server: Archive Date after Archive',
    'Create (AES-256); Archive; Get Attributes (Archive Date)',
    archiveDate,
  );

  // [attributes/short-unique-identifier/set-by-the-server-as-the-library]
  // The key has a Short Unique Identifier, as bytes, which the library reads.
  // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Short Unique Identifier',
    'set by the server, as the library reads it',
    'Create (AES-256); Get Attributes (Short Unique Identifier)',
    shortIdentifierAsRead,
  );
  // [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
  // The key has a Short Unique Identifier, and it is not empty, though it comes as text where KMIP
  // has bytes.
  // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Short Unique Identifier',
    'set by the server, accepting a Text String where the standard has a Byte ' + 'String',
    'Create (AES-256); Get Attributes (Short Unique Identifier); the response is ' + 'read by hand',
    shortIdentifierByHand,
  );

  const sensitive = { createdWith: Tag.SENSITIVE, value: true, thenRead: 0 };
  const alwaysSensitive = {
    createdWith: Tag.SENSITIVE,
    value: true,
    thenRead: Tag.ALWAYS_SENSITIVE,
  };
  const notExtractable = { createdWith: Tag.EXTRACTABLE, value: false, thenRead: 0 };
  const neverExtractable = {
    createdWith: Tag.EXTRACTABLE,
    value: false,
    thenRead: Tag.NEVER_EXTRACTABLE,
  };
  // [attributes/sensitive]
  // Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives one that
  // was not.
  // KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Sensitive type="Boolean" value="true"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Sensitive',
    'a sensitive key is not returned in the clear',
    'Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which ' +
      'must work; Get of the first, which must fail',
    protectedKeyBody,
    sensitive,
  );
  // [attributes/always-sensitive]
  // A key that was made Sensitive is Always Sensitive.
  // KMIP: Always Sensitive (4.3).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Always Sensitive',
    'true for a key created sensitive',
    'Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)',
    protectedKeyBody,
    alwaysSensitive,
  );
  // [attributes/extractable]
  // Get refuses a key that was made not Extractable, and gives one that was not.
  // KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
  // 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <Extractable type="Boolean" value="false"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Extractable',
    'a key that is not extractable is not returned',
    'Create (AES-256, Extractable false); Create (AES-256); Get of the second, ' +
      'which must work; Get of the first, which must fail',
    protectedKeyBody,
    notExtractable,
  );
  // [attributes/never-extractable]
  // A key that was made not Extractable is Never Extractable.
  // KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="NeverExtractable"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Never Extractable',
    'true for a key created not extractable',
    'Create (AES-256, Extractable false); Get Attributes (Never Extractable)',
    protectedKeyBody,
    neverExtractable,
  );

  // [attributes/fresh]
  // Fresh is false once a Get has given the key.
  // KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="GetAttributes"/>
  //   <RequestPayload>
  //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
  //     <AttributeReference type="Enumeration" value="Fresh"/>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Fresh',
    'false once the key has been returned',
    'Create (AES-256); Get; Get Attributes (Fresh)',
    freshAfterGet,
  );
  // [attributes/usage-limits]
  // A key for two objects encrypts two and refuses the third, and its count goes down.
  // KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
  // 6.1.23 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <UsageLimits>
  //         <UsageLimitsTotal type="LongInteger" value="2"/>
  //         <UsageLimitsUnit type="Enumeration" value="Object"/>
  //       </UsageLimits>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Usage Limits',
    'the count goes down with use',
    'Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, ' +
      'IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)',
    usageLimitsCount,
  );
  // [attributes/activation-date]
  // A key made with an Activation Date that is past is Active at once.
  // KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
  // It sends, in KMIP 2.1:
  //   <Operation type="Enumeration" value="Create"/>
  //   <RequestPayload>
  //     <ObjectType type="Enumeration" value="SymmetricKey"/>
  //     <Attributes>
  //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
  //       <CryptographicLength type="Integer" value="256"/>
  //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
  //       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
  //     </Attributes>
  //   </RequestPayload>
  await s.check(
    AREA,
    'Activation Date',
    'a date in the past at Create makes the key Active',
    'Create (AES-256, Activation Date in the past); Get Attributes (State)',
    activationDateInThePast,
  );
}

// ---- The Digest of the Key Material -------------------------------------------

interface Made {
  readonly algorithm: CryptographicAlgorithm;
  readonly private_: boolean;
}

/** The Digest of a key the server makes: it is calculated on the Key Material (2.1 section 4.21, 3.0
 * section 4.24), and says that two copies are one key. */
async function digestOfTheMaterial(s: Session, { algorithm, private_ }: Made): Promise<boolean> {
  let identifier: string | undefined | null;
  if (algorithm === CryptographicAlgorithm.AES) {
    identifier = await kit.createAes(s, 256, CIPHER_USAGE);
  } else {
    const [bits, curve] =
      algorithm === CryptographicAlgorithm.RSA ? [2048, 0] : [256, RecommendedCurve.P_256];
    const { SIGN, VERIFY } = CryptographicUsageMask;
    const pair = await kit.createKeyPair(s, algorithm, bits, curve, SIGN, VERIFY);
    identifier = pair?.[private_ ? 0 : 1];
  }
  if (!identifier) return false;
  const found = await kit.attributes(s, identifier, [Tag.DIGEST]);
  if (found === null) return false;
  const formatName = (format: number) =>
    format === 0 ? 'no format' : s.enumName(Tag.KEY_FORMAT_TYPE, format);
  let compared = 0;
  for (const digest of found) {
    const value = kit.childBytes(digest, Tag.DIGEST_VALUE);
    if (digest.tag !== Tag.DIGEST || value === null) continue;
    const said = kit.childEnumeration(digest, Tag.KEY_FORMAT_TYPE);
    const material = await materialOf(s, identifier, said);
    if (material === null) return false;
    const hashing = kit.childEnumeration(digest, Tag.HASHING_ALGORITHM);
    const right = local.hashed(hashing, material.bytes);
    if (right === null) continue;
    if (
      !s.ensure(
        value.equals(right),
        `the Digest is not the ${s.enumName(Tag.HASHING_ALGORITHM, hashing)} of the Key Material ` +
          `in ${formatName(material.format)}, and says that it is of ${formatName(said)}`,
      )
    ) {
      return false;
    }
    compared += 1;
  }
  return compared > 0 || s.failNotRun('the server gives no Digest that can be compared');
}

/** Get in this format, as the server sends it: the Key Format Type, and what a Digest is made of: the bytes
 * of the Key Material, or its TTLV if it is a structure. */
async function materialOf(
  s: Session,
  uniqueIdentifier: string,
  keyFormatType: number,
): Promise<{ format: number; bytes: Buffer } | null> {
  const client = await s.client();
  if (client === null) return null;
  let payload: Item;
  try {
    payload = await client.sendRaw(new GetRequest({ uniqueIdentifier, keyFormatType }));
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    if (error.isConnectionFailure) await s.reconnect();
    s.failStep('Get', error);
    return null;
  }
  const block = [...payload].map((item) => item.child(Tag.KEY_BLOCK)).find((one) => one !== null);
  const material = block?.child(Tag.KEY_VALUE)?.child(Tag.KEY_MATERIAL);
  if (!block || !material) {
    s.failWrong('Get returned no Key Material');
    return null;
  }
  return {
    format: kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE),
    bytes:
      material.type === ItemType.BYTE_STRING
        ? (material.getBytes() ?? Buffer.alloc(0))
        : material.encode(),
  };
}

async function digests(s: Session): Promise<void> {
  const { AES, RSA, EC } = CryptographicAlgorithm;
  for (const [variant, algorithm, private_] of [
    ['AES-256', AES, false],
    ['RSA-2048, the private key', RSA, true],
    ['RSA-2048, the public key', RSA, false],
    ['EC P-256, the private key', EC, true],
    ['EC P-256, the public key', EC, false],
  ] as const) {
    // [attributes/digest-of-the-key-material]
    // The Digest that the server says of a key is the hash of its Key Material in the format that
    // the Digest names.
    // It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key | EC P-256,
    // the private key | and more.
    // KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
    // It sends, in KMIP 2.1, for AES-256:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Digest"/>
    //   </RequestPayload>
    await s.check(
      AREA,
      'Digest: of the Key Material',
      variant,
      `${algorithm === AES ? 'Create' : 'Create Key Pair'}; Get Attributes (Digest); Get in the ` +
        'format the Digest says; the hash of its Key Material with OpenSSL',
      digestOfTheMaterial,
      { algorithm, private_ },
    );
  }
}

export async function run(s: Session): Promise<void> {
  await setByTheClient(s);
  await setByTheServer(s);
  await specialCases(s);
  await digests(s);
}
