package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * The attributes of the keys of tapes, as the <em>Tape Library Client</em>
 * profile of KMIP writes them ({@code kmip_tape_*} in C): the barcode of a tape
 * in an <em>Alternative Name</em>, and its <em>Key Associated Data</em> (KAD), the
 * bytes by which its key is found, in an <em>Application Specific Information</em>.
 *
 * <pre>{@code
 * byte[] none = {};
 * CreateResponse made = client.create(new CreateRequest()
 *     .objectType(ObjectType.SYMMETRIC_KEY)
 *     .attributes(Tape.attributesToCreate(TapeFormat.LTO6, kad, none, "XXA012L6")
 *         .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
 *         .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
 *         .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)));
 *
 * // Later, with the KAD that was read from the tape:
 * LocateResponse found = client.locate(new LocateRequest()
 *     .attributes(Tape.attributesToLocate(TapeFormat.LTO6, kad, none)));
 * }</pre>
 *
 * <p>Nothing here asks the KMS. docs/tape.md says what is left to the program.
 * From 1.6.0 on.
 */
@SuppressWarnings("restricted")
public final class Tape {
    private Tape() {}

    /** The call of C that adds attributes to a list. */
    private interface Adding {
        int to(Marshal marshal, MemorySegment list, MemorySegment error);
    }

    /**
     * The key identifier of a tape: its KAD as a text, two hexadecimal digits in
     * upper case for each byte, first those of the unauthenticated KAD and then
     * those of the authenticated one. It is the <em>Application Data</em> of the
     * key.
     *
     * <p>Give each KAD with the length it has on the tape, not filled up to its
     * maximum: other bytes are another key. One of the two can be empty.
     *
     * @param format the format of the tape
     * @param unauthenticatedKad the unauthenticated KAD
     * @param authenticatedKad the authenticated KAD
     * @return the text
     * @throws KmipException {@link ErrorKind#INVALID_ARGUMENT} if a KAD is longer
     *     than the format allows, or if both are empty
     */
    public static String keyIdentifier(TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad) {
        present(format, unauthenticatedKad, authenticatedKad);
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_tape_key_identifier(format.number(),
                marshal.cBytes(unauthenticatedKad), unauthenticatedKad.length,
                marshal.cBytes(authenticatedKad), authenticatedKad.length, out, error), error);
            return Read.ownedText(out.get(ADDRESS, 0));
        }
    }

    /**
     * The attributes that the <em>Create</em>, or the <em>Register</em>, of the key
     * of a tape needs: the <em>Alternative Name</em> with the barcode, and that of
     * {@link #attributesToLocate}. The program adds the rest to the list: the
     * algorithm, the length, the usage, and a name if it wants one.
     *
     * @param format the format of the tape
     * @param unauthenticatedKad the unauthenticated KAD
     * @param authenticatedKad the authenticated KAD
     * @param barcode the barcode of the cartridge, as people read it
     * @return a new list with the two
     * @throws KmipException {@link ErrorKind#INVALID_ARGUMENT} as
     *     {@link #keyIdentifier}, and if the barcode is empty
     */
    public static Attributes attributesToCreate(
            TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad, String barcode) {
        present(format, unauthenticatedKad, authenticatedKad);
        Objects.requireNonNull(barcode, "barcode");
        return added((marshal, list, error) -> Native.kmip_tape_attributes_to_create(format.number(),
            marshal.cBytes(unauthenticatedKad), unauthenticatedKad.length,
            marshal.cBytes(authenticatedKad), authenticatedKad.length,
            marshal.cText(barcode, "barcode"), list, error));
    }

    /**
     * The attributes that the <em>Locate</em> of the key of a tape needs: only the
     * <em>Application Specific Information</em>. The barcode is not one of them:
     * the profile forbids to look for the key by it, since two keys can have the
     * same.
     *
     * @param format the format of the tape
     * @param unauthenticatedKad the unauthenticated KAD
     * @param authenticatedKad the authenticated KAD
     * @return a new list with it
     * @throws KmipException {@link ErrorKind#INVALID_ARGUMENT} as {@link #keyIdentifier}
     */
    public static Attributes attributesToLocate(
            TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad) {
        present(format, unauthenticatedKad, authenticatedKad);
        return added((marshal, list, error) -> Native.kmip_tape_attributes_to_locate(format.number(),
            marshal.cBytes(unauthenticatedKad), unauthenticatedKad.length,
            marshal.cBytes(authenticatedKad), authenticatedKad.length, list, error));
    }

    private static void present(TapeFormat format, byte[] unauthenticatedKad, byte[] authenticatedKad) {
        Objects.requireNonNull(format, "format");
        Objects.requireNonNull(unauthenticatedKad, "unauthenticatedKad");
        Objects.requireNonNull(authenticatedKad, "authenticatedKad");
    }

    private static Attributes added(Adding adding) {
        MemorySegment list = Native.kmip_attributes_new();
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            KmipException.check(adding.to(marshal, list, error), error);
            return Attributes.read(list);
        } finally {
            Native.kmip_attributes_free(list);
        }
    }
}
