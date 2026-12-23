// The structures Cosmian KMS adds to KMIP, built from named fields: `Cosmian`
// of `kmipkit/vendors` has them (`Cosmian.certificateAttributes`).

import { withArena } from './errors.ts';
import * as ffi from './ffi.ts';
import { Item } from './item.ts';
import { lib } from './native.ts';
import { fields, snake, text } from './values.ts';

const NAMES = [
  'subjectCn',
  'subjectO',
  'subjectOu',
  'subjectEmail',
  'subjectC',
  'subjectSt',
  'subjectL',
  'subjectUid',
  'subjectSerialNumber',
  'subjectTitle',
  'subjectDc',
  'subjectDnQualifier',
  'issuerCn',
  'issuerO',
  'issuerOu',
  'issuerEmail',
  'issuerC',
  'issuerSt',
  'issuerL',
  'issuerUid',
  'issuerSerialNumber',
  'issuerTitle',
  'issuerDc',
  'issuerDnQualifier',
] as const;

/** The fields of Cosmian's *Certificate Attributes*, each a Text String of KMIP's (KMIP 2.1 4.6):
 * `subjectCn` is *Certificate Subject CN*. One left out is sent empty, as the server wants all 24
 * of them. */
export type CertificateAttributesFields = { [N in (typeof NAMES)[number]]?: string | undefined };

/**
 * Cosmian KMS's *Certificate Attributes* (`Cosmian.Tag.CERTIFICATE_ATTRIBUTES`): the subject and
 * the issuer of the certificate *Certify* makes, as that server reads them, for
 * `Attributes.addItem`.
 *
 * The standard way, one attribute per field (`addText(Tag.CERTIFICATE_SUBJECT_CN, ...)`), is what
 * KMIP says and what other servers read; Cosmian KMS 5.30.0 refuses it ("the subject name is not
 * found in the attributes") and reads this structure instead (docs/interop.md in the repository).
 */
export function certificateAttributes(given: CertificateAttributesFields): Item {
  const of = fields(given, new Set<string>(NAMES), 'certificateAttributes');
  return withArena((arena) => {
    const c = arena.struct(ffi.kmip_cosmian_certificate_attributes);
    for (const name of NAMES) {
      const value = text(of[name] ?? '', `certificateAttributes: ${name}`);
      c.set(snake(name) as 'subject_cn', arena.text(value));
    }
    return Item.own(lib().kmip_item_cosmian_certificate_attributes(c.address));
  });
}
