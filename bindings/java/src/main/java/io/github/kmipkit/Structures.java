package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Objects;

/**
 * The structures of KMIP almost every program builds, made from named
 * fields: each method gives the {@link Item} that the field of a request,
 * an attribute or an object takes, built by the library as the Rust API
 * builds it, so that no tag is written by hand.
 *
 * <pre>{@code
 * client.revoke(new RevokeRequest()
 *     .uniqueIdentifier(id)
 *     .revocationReason(Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)));
 *
 * Item key = Structures.symmetricKey(Structures.keyBlock(
 *     KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
 * client.register(new RegisterRequest()
 *     .objectType(ObjectType.SYMMETRIC_KEY)
 *     .object(key)
 *     .attributes(attributes));
 * }</pre>
 *
 * <p><em>Cryptographic Parameters</em> has many fields: {@link
 * CryptographicParameters} builds it. A <em>Protocol Version</em> is read with
 * {@link ProtocolVersion}. Any other structure is built with {@link
 * Item#structure(int, Item...)}.
 */
public final class Structures {
    private Structures() {}

    /**
     * A <em>Name</em> of type <em>Uninterpreted Text String</em>: what
     * <em>Add Attribute</em> ({@code newAttribute}) and <em>Modify
     * Attribute</em> take. KMIP 2.x writes it as a structure of <em>Name
     * Value</em> and <em>Name Type</em>, 3.0 as a Text String: the library
     * sends the form of the connection's version. In a list of attributes,
     * {@link Attributes#addName(String)} adds the same.
     *
     * @param value the name
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the name has a NUL
     */
    public static Item name(String value) {
        Objects.requireNonNull(value, "value");
        try (Marshal marshal = new Marshal()) {
            return Item.owned(Native.kmip_item_name(marshal.cText(value, "the name")), "the name");
        }
    }

    /**
     * A <em>Revocation Reason</em> with its code alone: what <em>Revoke</em>
     * takes.
     *
     * @param code its code ({@link io.github.kmipkit.spec.RevocationReasonCode})
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the code is 0
     */
    public static Item revocationReason(int code) {
        return revocationReason(code, null);
    }

    /**
     * A <em>Revocation Reason</em> with its code and a <em>Revocation
     * Message</em>.
     *
     * @param code its code ({@link io.github.kmipkit.spec.RevocationReasonCode})
     * @param message the message, or null for none
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the code is 0 or
     *     the message has a NUL
     */
    public static Item revocationReason(int code, String message) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment text = marshal.cText(message, "the revocation message");
            return Item.owned(Native.kmip_item_revocation_reason(code, text), "the revocation reason");
        }
    }

    /**
     * An <em>Attribute Reference</em> to an attribute by its tag: what <em>Adjust
     * Attribute</em> and <em>Delete Attribute</em> take. From 1.5.0 on.
     *
     * @param attributeTag the tag of the attribute ({@link io.github.kmipkit.spec.Tag#STATE}...),
     *     of KMIP or of a vendor
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if it is not the tag of an attribute
     */
    public static Item attributeReference(int attributeTag) {
        return Starts.attributeReference(attributeTag);
    }

    /**
     * An <em>Attribute Reference</em> to a vendor attribute, by its name. From 1.5.0 on.
     *
     * @param name its vendor and its name
     * @return the item
     */
    public static Item attributeReference(VendorAttributeName name) {
        return Starts.attributeReference(name);
    }

    /**
     * <em>Cryptographic Domain Parameters</em>, what <em>Create Key Pair</em>
     * takes for an elliptic curve or a DSA or DH key (as an attribute:
     * {@link Attributes#addItem(Item)}).
     *
     * @param recommendedCurve the curve ({@link io.github.kmipkit.spec.RecommendedCurve}), or 0 for none
     * @param qlength the bit length of Q, or 0 for none: one of 0 is made with {@link Item#structure}
     * @return the item
     */
    public static Item cryptographicDomainParameters(int recommendedCurve, int qlength) {
        return Item.owned(Native.kmip_item_cryptographic_domain_parameters(recommendedCurve, qlength),
            "the cryptographic domain parameters");
    }

    /**
     * A <em>Key Block</em> in the clear, not wrapped, with its algorithm and
     * length: what {@link #symmetricKey}, {@link #privateKey}, {@link
     * #publicKey} and {@link #secretData} hold.
     *
     * @param keyFormatType its format ({@link io.github.kmipkit.spec.KeyFormatType}:
     *     {@code RAW}, {@code OPAQUE}, {@code PKCS_8}, {@code PKCS_1}, {@code X_509}...)
     * @param keyMaterial the key, in that format
     * @param cryptographicAlgorithm its algorithm ({@link
     *     io.github.kmipkit.spec.CryptographicAlgorithm}), or 0 for none
     * @param cryptographicLength its length in bits, or 0 for none: a Key
     *     Block with a length of 0 is made with {@link Item#structure}
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the format is 0
     */
    public static Item keyBlock(int keyFormatType, byte[] keyMaterial, int cryptographicAlgorithm,
            int cryptographicLength) {
        Objects.requireNonNull(keyMaterial, "keyMaterial");
        try (Marshal marshal = new Marshal()) {
            return Item.owned(Native.kmip_item_key_block(keyFormatType, marshal.cBytes(keyMaterial),
                keyMaterial.length, cryptographicAlgorithm, cryptographicLength), "the key block");
        }
    }

    /**
     * A <em>Key Block</em> with neither algorithm nor length: a secret's
     * bytes, in the {@code OPAQUE} format, for {@link #secretData}.
     *
     * @param keyFormatType its format ({@link io.github.kmipkit.spec.KeyFormatType})
     * @param keyMaterial the bytes
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the format is 0
     */
    public static Item keyBlock(int keyFormatType, byte[] keyMaterial) {
        return keyBlock(keyFormatType, keyMaterial, 0, 0);
    }

    /**
     * A <em>Symmetric Key</em>: the {@code object} of <em>Register</em>, with
     * {@code objectType} {@code ObjectType.SYMMETRIC_KEY}.
     *
     * @param keyBlock its key block ({@link #keyBlock})
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if {@code keyBlock} is
     *     not a Key Block
     */
    public static Item symmetricKey(Item keyBlock) {
        return holding(keyBlock, Native::kmip_item_symmetric_key, "the symmetric key");
    }

    /**
     * A <em>Private Key</em>: the {@code object} of <em>Register</em>, with
     * {@code objectType} {@code ObjectType.PRIVATE_KEY}.
     *
     * @param keyBlock its key block ({@link #keyBlock})
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if {@code keyBlock} is
     *     not a Key Block
     */
    public static Item privateKey(Item keyBlock) {
        return holding(keyBlock, Native::kmip_item_private_key, "the private key");
    }

    /**
     * A <em>Public Key</em>: the {@code object} of <em>Register</em>, with
     * {@code objectType} {@code ObjectType.PUBLIC_KEY}.
     *
     * @param keyBlock its key block ({@link #keyBlock})
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if {@code keyBlock} is
     *     not a Key Block
     */
    public static Item publicKey(Item keyBlock) {
        return holding(keyBlock, Native::kmip_item_public_key, "the public key");
    }

    /**
     * A <em>Secret Data</em>: the {@code object} of <em>Register</em>, with
     * {@code objectType} {@code ObjectType.SECRET_DATA}.
     *
     * @param secretDataType its type ({@link io.github.kmipkit.spec.SecretDataType}:
     *     {@code PASSWORD}, {@code SEED})
     * @param keyBlock its key block, usually {@code OPAQUE} ({@link #keyBlock(int, byte[])})
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the type is 0 or
     *     {@code keyBlock} is not a Key Block
     */
    public static Item secretData(int secretDataType, Item keyBlock) {
        return holding(keyBlock, block -> Native.kmip_item_secret_data(secretDataType, block), "the secret data");
    }

    /**
     * A <em>Certificate</em>: the {@code object} of <em>Register</em>, with
     * {@code objectType} {@code ObjectType.CERTIFICATE}.
     *
     * @param certificateType its type ({@link io.github.kmipkit.spec.CertificateType}:
     *     {@code X_509})
     * @param value the certificate (DER for X.509)
     * @return the item
     * @throws KmipException ({@link ErrorKind#INVALID_ARGUMENT}) if the type is 0
     */
    public static Item certificate(int certificateType, byte[] value) {
        Objects.requireNonNull(value, "value");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment copy = arena.allocate(Math.max(value.length, 1));
            MemorySegment.copy(value, 0, copy, JAVA_BYTE, 0, value.length);
            return Item.owned(Native.kmip_item_certificate(certificateType, copy, value.length), "the certificate");
        }
    }

    /** An object around a key block, which the C function takes and frees. */
    private static Item holding(Item keyBlock, java.util.function.UnaryOperator<MemorySegment> make, String what) {
        Objects.requireNonNull(keyBlock, "keyBlock");
        return Item.owned(make.apply(keyBlock.toNative()), what);
    }
}
