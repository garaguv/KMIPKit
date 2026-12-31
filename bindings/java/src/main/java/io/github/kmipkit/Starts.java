package io.github.kmipkit;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The requests the shortcuts start with, filled as the Rust client fills
 * them (docs/shortcuts.md, "What the shortcuts fill"): the same for a
 * {@link Client} ({@link Shortcuts}) and an {@link AsyncPool}
 * ({@link AsyncShortcuts}), which differ only in what sends them.
 */
final class Starts {
    private Starts() {}

    /** Rust's {@code create(object_type)}: the type, and nothing else. */
    static CreateRequest create(int objectType) {
        return new CreateRequest().objectType(objectType);
    }

    /**
     * Rust's {@code create_symmetric_key(algorithm, length)}: a Symmetric Key,
     * with the algorithm and then the length first in its attributes.
     */
    static CreateRequest createSymmetricKey(int algorithm, int length) {
        return create(ObjectType.SYMMETRIC_KEY).attributes(algorithmAndLength(algorithm, length));
    }

    /** Rust's {@code create_aes_key(length)}: {@link #createSymmetricKey} with AES. */
    static CreateRequest createAesKey(int length) {
        return createSymmetricKey(CryptographicAlgorithm.AES, length);
    }

    /** Rust's {@code create_key_pair(algorithm, length)}: both in the common attributes. */
    static CreateKeyPairRequest createKeyPair(int algorithm, int length) {
        return new CreateKeyPairRequest().commonAttributes(algorithmAndLength(algorithm, length));
    }

    private static Attributes algorithmAndLength(int algorithm, int length) {
        return new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length);
    }

    /** A function of C that fills the lists of a new key: one, or the three of a pair. */
    private interface Kind {
        int fill(MemorySegment[] lists, MemorySegment error);
    }

    private static Attributes[] lists(int count, Kind kind) {
        MemorySegment[] lists = new MemorySegment[count];
        try (Marshal marshal = new Marshal()) {
            for (int index = 0; index < count; index++) {
                lists[index] = marshal.cAttributes(new Attributes());
            }
            MemorySegment error = marshal.pointer();
            KmipException.check(kind.fill(lists, error), error);
            Attributes[] made = new Attributes[count];
            for (int index = 0; index < count; index++) {
                made[index] = Attributes.copied(lists[index]);
            }
            return made;
        }
    }

    private static CreateRequest key(Kind kind) {
        return create(ObjectType.SYMMETRIC_KEY).attributes(lists(1, kind)[0]);
    }

    private static CreateKeyPairRequest pair(Kind kind) {
        Attributes[] made = lists(3, kind);
        return new CreateKeyPairRequest()
            .commonAttributes(made[0]).privateKeyAttributes(made[1]).publicKeyAttributes(made[2]);
    }

    /** Rust's {@code create_aes_key_for(length, purpose)}. */
    static CreateRequest createAesKeyFor(int length, KeyPurpose purpose) {
        Objects.requireNonNull(purpose, "purpose");
        return key((lists, error) -> Native.kmip_create_request_set_aes_key_for(
            MemorySegment.NULL, lists[0], length, purpose.number(), error));
    }

    /** Rust's {@code create_hmac_key(hashing_algorithm, length)}. */
    static CreateRequest createHmacKey(int hashingAlgorithm, int length) {
        return key((lists, error) -> Native.kmip_create_request_set_hmac_key(
            MemorySegment.NULL, lists[0], hashingAlgorithm, length, error));
    }

    /** Rust's {@code create_rsa_key_pair(length, purpose)}. */
    static CreateKeyPairRequest createRsaKeyPair(int length, KeyPurpose purpose) {
        Objects.requireNonNull(purpose, "purpose");
        return pair((lists, error) -> Native.kmip_create_key_pair_request_set_rsa(
            MemorySegment.NULL, lists[0], lists[1], lists[2], length, purpose.number(), error));
    }

    /** Rust's {@code create_ec_key_pair(curve, purpose)}. */
    static CreateKeyPairRequest createEcKeyPair(int curve, KeyPurpose purpose) {
        Objects.requireNonNull(purpose, "purpose");
        return pair((lists, error) -> Native.kmip_create_key_pair_request_set_ec(
            MemorySegment.NULL, lists[0], lists[1], lists[2], curve, purpose.number(), error));
    }

    /** Rust's {@code create_key_pair_of(algorithm)}. */
    static CreateKeyPairRequest createKeyPairOf(int algorithm) {
        return pair((lists, error) -> Native.kmip_create_key_pair_request_set_algorithm_of(
            MemorySegment.NULL, lists[0], lists[1], lists[2], algorithm, error));
    }

    /** The item of what was given; null for null. */
    static Item item(ItemSource source) {
        return source == null ? null : source.item();
    }

    /** The items of what was given. */
    static List<Item> items(ItemSource first, ItemSource... more) {
        List<Item> items = new ArrayList<>(more.length + 1);
        items.add(item(first));
        for (ItemSource each : more) {
            items.add(item(each));
        }
        return items;
    }

    /** {@link #objectTypeOf(Item)}. */
    static int objectTypeOf(ItemSource object) {
        return objectTypeOf(item(object));
    }

    /** Rust's {@code register(object)}: the object, and its type read from it. */
    static RegisterRequest register(Item object) {
        return new RegisterRequest().objectType(objectTypeOf(object)).object(object);
    }

    /** A function of C that reads what a file has: its attributes, and the object. */
    private interface FileOf {
        int read(MemorySegment list, MemorySegment object, MemorySegment data, Marshal marshal, MemorySegment error);
    }

    private static RegisterRequest file(byte[] data, String what, FileOf file) {
        Objects.requireNonNull(data, what);
        try (Marshal marshal = new Marshal()) {
            MemorySegment list = marshal.cAttributes(new Attributes());
            MemorySegment object = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(file.read(list, object, marshal.cBytes(data), marshal, error), error);
            Item made = Item.owned(object.get(ValueLayout.ADDRESS, 0), what);
            return register(made).attributes(Attributes.copied(list));
        }
    }

    /** Rust's {@code register_symmetric_key(algorithm, key, usage)}. */
    static RegisterRequest registerSymmetricKey(int algorithm, byte[] key, int usage) {
        return file(key, "key", (list, object, data, marshal, error) ->
            Native.kmip_register_request_set_symmetric_key(
                MemorySegment.NULL, list, object, algorithm, data, key.length, usage, error));
    }

    /** Rust's {@code register_private_key(key, usage, passphrase)}. */
    static RegisterRequest registerPrivateKey(byte[] key, int usage, String passphrase) {
        return file(key, "key", (list, object, data, marshal, error) ->
            Native.kmip_register_request_set_private_key(MemorySegment.NULL, list, object, data,
                key.length, usage, marshal.cText(passphrase, "passphrase"), error));
    }

    /** Rust's {@code register_public_key(key, usage)}. */
    static RegisterRequest registerPublicKey(byte[] key, int usage) {
        return file(key, "key", (list, object, data, marshal, error) ->
            Native.kmip_register_request_set_public_key(
                MemorySegment.NULL, list, object, data, key.length, usage, error));
    }

    /** Rust's {@code register_certificate(certificate, usage)}. */
    static RegisterRequest registerCertificate(byte[] certificate, int usage) {
        return file(certificate, "certificate", (list, object, data, marshal, error) ->
            Native.kmip_register_request_set_certificate(
                MemorySegment.NULL, list, object, data, certificate.length, usage, error));
    }

    /** The <em>Object Type</em> of a managed object, read from it. */
    static int objectTypeOf(Item object) {
        int objectType = Objects.requireNonNull(object, "object").objectType().orElse(0);
        if (objectType == 0) {
            String tag = Kmip.tagName(object.tag());
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "the object is not a managed "
                + "object (a Symmetric Key, a Certificate, a Secret Data...) but "
                + (tag != null ? tag : String.format("the tag 0x%06X", object.tag()))
                + "; build it with Structures (symmetricKey, privateKey, certificate...)");
        }
        return objectType;
    }

    /** Rust's {@code locate()}: no condition yet. */
    static LocateRequest locate() {
        return new LocateRequest();
    }

    /**
     * An <em>Attribute Reference</em> to a standard attribute (Rust: a
     * {@code Tag} given where an {@code AttributeReference} is taken).
     */
    static Item attributeReference(int attributeTag) {
        MemorySegment reference = Native.kmip_item_attribute_reference(attributeTag);
        if (reference.equals(MemorySegment.NULL)) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, String.format(
                "0x%06X is not the tag of an attribute: give a constant of Tag (Tag.STATE...)", attributeTag));
        }
        return Item.owned(reference, "the attribute reference");
    }

    /** An <em>Attribute Reference</em> to a vendor attribute (Rust: {@code AttributeReference::Vendor}). */
    static Item attributeReference(VendorAttributeName name) {
        return name.item(Tag.ATTRIBUTE_REFERENCE);
    }

    /** An <em>Attribute Reference</em> given as an item, sent as it is. */
    static Item attributeReference(Item reference) {
        return Objects.requireNonNull(reference, "attributeReference");
    }

    static ActivateRequest activate(Id id) {
        return new ActivateRequest().uniqueIdentifier(required(id));
    }

    static DestroyRequest destroy(Id id) {
        return new DestroyRequest().uniqueIdentifier(required(id));
    }

    static GetRequest get(Id id) {
        return new GetRequest().uniqueIdentifier(required(id));
    }

    static GetAttributesRequest getAttributes(Id id) {
        return new GetAttributesRequest().uniqueIdentifier(required(id));
    }

    static RevokeRequest revoke(Id id, Item reason) {
        return new RevokeRequest().uniqueIdentifier(required(id))
            .revocationReason(Objects.requireNonNull(reason, "reason"));
    }

    static AddAttributeRequest addAttribute(Id id, Item attribute) {
        return new AddAttributeRequest().uniqueIdentifier(required(id))
            .newAttribute(Objects.requireNonNull(attribute, "attribute"));
    }

    static SetAttributeRequest setAttribute(Id id, Item attribute) {
        return new SetAttributeRequest().uniqueIdentifier(required(id))
            .newAttribute(Objects.requireNonNull(attribute, "attribute"));
    }

    static ModifyAttributeRequest modifyAttribute(Id id, Item attribute) {
        return new ModifyAttributeRequest().uniqueIdentifier(required(id))
            .newAttribute(Objects.requireNonNull(attribute, "attribute"));
    }

    static DeleteAttributeRequest deleteAttribute(Id id, int attributeTag) {
        return new DeleteAttributeRequest().uniqueIdentifier(required(id))
            .attributeReference(attributeReference(attributeTag));
    }

    static DeleteAttributeRequest deleteAttribute(Id id, Item attributeReference) {
        return new DeleteAttributeRequest().uniqueIdentifier(required(id))
            .attributeReference(attributeReference(attributeReference));
    }

    static ReKeyRequest reKey(Id id) {
        return new ReKeyRequest().uniqueIdentifier(required(id));
    }

    static ReKeyKeyPairRequest reKeyKeyPair(Id privateKeyId) {
        return new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(required(privateKeyId));
    }

    static CertifyRequest certify(Id id) {
        return new CertifyRequest().uniqueIdentifier(required(id));
    }

    static EncryptRequest encrypt(Id id, OperationData data) {
        return new EncryptRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"));
    }

    static DecryptRequest decrypt(Id id, OperationData data) {
        return new DecryptRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"));
    }

    static SignRequest sign(Id id, OperationData data) {
        return new SignRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"));
    }

    static SignatureVerifyRequest signatureVerify(Id id, OperationData data, byte[] signature) {
        return new SignatureVerifyRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"))
            .signatureData(Objects.requireNonNull(signature, "signature"));
    }

    static MacRequest mac(Id id, OperationData data) {
        return new MacRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"));
    }

    static MacVerifyRequest macVerify(Id id, OperationData data, byte[] mac) {
        return new MacVerifyRequest().uniqueIdentifier(required(id)).data(Objects.requireNonNull(data, "data"))
            .macData(Objects.requireNonNull(mac, "mac"));
    }

    static Id required(Id id) {
        return Objects.requireNonNull(id, "id");
    }

    /** The bytes a shortcut was given, as its request takes them. */
    static OperationData data(byte[] data) {
        return OperationData.of(Objects.requireNonNull(data, "data"));
    }
}
