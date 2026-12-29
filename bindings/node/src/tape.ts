// The attributes of the keys of tapes, as the *Tape Library Client* profile of KMIP writes them
// (docs/tape.md): the barcode of a tape in an *Alternative Name*, and its *Key Associated Data*
// (KAD), the bytes by which its key is found, in an *Application Specific Information*.

import { Attributes } from './attributes.ts';
import type { TapeFormat } from './constants.ts';
import type { Keep } from './convert.ts';
import { keepingNow } from './convert.ts';
import { attempt } from './errors.ts';
import { takeText } from './item.ts';
import type { Pointer } from './native.ts';
import { lib } from './native.ts';
import { bytes, number, text } from './values.ts';

/** The format and the two KADs, checked, in the memory of a call. */
function tapeOf(
  keep: Keep,
  format: TapeFormat,
  unauthenticatedKad: Uint8Array,
  authenticatedKad: Uint8Array,
): [number, Pointer, number, Pointer, number] {
  const u = bytes(unauthenticatedKad, 'unauthenticatedKad');
  const a = bytes(authenticatedKad, 'authenticatedKad');
  const which = number(format, 'uint32_t', 'format');
  return [which, keep.bytes(u), u.length, keep.bytes(a), a.length];
}

/**
 * The key identifier of a tape: its KAD as a text, two hexadecimal digits in upper case for each byte,
 * first those of the unauthenticated KAD and then those of the authenticated one. It is the
 * *Application Data* of the key. The KMS is not asked.
 *
 * Give each KAD with the length it has on the tape, not filled up to its maximum: other bytes are
 * another key. One of the two can be empty. An `InvalidArgument` if a KAD is longer than the format
 * allows, or if both are empty.
 */
export function keyIdentifier(
  format: TapeFormat,
  unauthenticatedKad: Uint8Array,
  authenticatedKad: Uint8Array,
): string {
  return keepingNow((keep) => {
    const tape = tapeOf(keep, format, unauthenticatedKad, authenticatedKad);
    const out = keep.cell('p');
    attempt(keep, (error) => lib().kmip_tape_key_identifier(...tape, out.address, error));
    return takeText(out.get('value'))!;
  });
}

/**
 * The attributes that the *Create*, or the *Register*, of the key of a tape needs: the *Alternative
 * Name* with the `barcode`, and that of `attributesToLocate`. The algorithm, the length, the usage and
 * a name are for the program to give:
 *
 *     const none = new Uint8Array();
 *     await client.createAesKey(256, {
 *       usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
 *       attributes: tape.attributesToCreate(TapeFormat.LTO6, kad, none, 'XXA012L6'),
 *     });
 *
 * An `InvalidArgument` for what `keyIdentifier` refuses, and for an empty barcode.
 */
export function attributesToCreate(
  format: TapeFormat,
  unauthenticatedKad: Uint8Array,
  authenticatedKad: Uint8Array,
  barcode: string,
): Attributes {
  const made = new Attributes();
  keepingNow((keep) => {
    const tape = tapeOf(keep, format, unauthenticatedKad, authenticatedKad);
    const name = keep.text(text(barcode, 'barcode'));
    attempt(keep, (error) =>
      lib().kmip_tape_attributes_to_create(...tape, name, made.handle, error),
    );
  });
  return made;
}

/**
 * The attributes that the *Locate* of the key of a tape needs: only the *Application Specific
 * Information*. The barcode is not one of them: the profile forbids to look for the key by it, since
 * two keys can have the same. An `InvalidArgument` for what `keyIdentifier` refuses.
 */
export function attributesToLocate(
  format: TapeFormat,
  unauthenticatedKad: Uint8Array,
  authenticatedKad: Uint8Array,
): Attributes {
  const made = new Attributes();
  keepingNow((keep) => {
    const tape = tapeOf(keep, format, unauthenticatedKad, authenticatedKad);
    attempt(keep, (error) => lib().kmip_tape_attributes_to_locate(...tape, made.handle, error));
  });
  return made;
}
