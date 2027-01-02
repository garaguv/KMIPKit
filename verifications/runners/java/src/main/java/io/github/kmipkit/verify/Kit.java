package io.github.kmipkit.verify;

import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.ExportRequest;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.Request;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.MaskGenerator;
import io.github.kmipkit.spec.NameType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.checks.Algorithms;
import io.github.kmipkit.verify.checks.Objects;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Small steps most checks share: making keys on the server, reading
 * attributes, building parameters. The counterpart of
 * verifications/runners/rust/src/kit.rs and verifications/runners/c/kit.c.
 *
 * <p>Where the Rust library has a type for each structure of KMIP (a key
 * block, an attribute, cryptographic parameters), the binding has items: a
 * tag, a type and a value or other items inside, as in the C ABI. The
 * functions here build and read the items the checks use most.
 *
 * <p>Steps (the functions that take a {@link Session}) throw {@link Fail} if
 * the server or the library did not do it. The objects they create are
 * tracked: the session destroys them when the check ends.
 */
public final class Kit {
    private Kit() {}

    /** Encrypt and Decrypt. */
    public static final int CIPHER_USAGE = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
    /** MAC Generate and MAC Verify. */
    public static final int MAC_USAGE = CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.MAC_VERIFY;
    /** Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by encrypting). */
    public static final int WRAP_USAGE = CryptographicUsageMask.WRAP_KEY | CryptographicUsageMask.UNWRAP_KEY
        | CIPHER_USAGE;

    // ---- Bytes

    /** Bytes that are different for every {@code seed}, to use as keys and data. */
    public static byte[] bytes(int seed, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) ((i & 0xFF) * 31 + seed);
        }
        return bytes;
    }

    /** The bytes of a text, in UTF-8. */
    public static byte[] text(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** Lower-case hexadecimal, shortened in the middle when long. */
    public static String hex(byte[] bytes) {
        String all = HexFormat.of().formatHex(bytes);
        if (all.length() > 48) {
            return all.substring(0, 16) + "…" + all.substring(all.length() - 16) + " (" + bytes.length + " bytes)";
        }
        return all;
    }

    // ---- Names

    /**
     * The name the specification gives to {@code value} of the enumeration
     * that tag {@code tag} holds ("Operation Not Supported"), or the number as
     * 0x00000000 when the value has no name. This is how the Rust library
     * prints an enumeration value.
     */
    public static String enumName(int tag, int value) {
        String name = Kmip.valueName(tag, value);
        return name != null ? name : String.format("0x%08X", value);
    }

    /** The name of a tag, or its number as 0x000000. */
    public static String tagLabel(int tag) {
        String name = Kmip.tagName(tag);
        return name != null ? name : String.format("0x%06X", tag);
    }

    // ---- Reading items

    /** The first item with this tag, or null. */
    public static Item itemsGet(List<Item> items, int tag) {
        for (Item item : items) {
            if (item.tag() == tag) {
                return item;
            }
        }
        return null;
    }

    /**
     * The text of a Name; null if the item is another thing. KMIP 3.0 made a
     * Text String of what is in 2.x a structure with the text and its type
     * ({@link #makeName} builds the structure, and the library writes it as
     * the version has it): the same name is read back in either form.
     */
    public static String nameText(Item item) {
        if (item.tag() != Tag.NAME) {
            return null;
        }
        if (item.type() == ItemType.TEXT_STRING) {
            return item.textValue();
        }
        if (childEnumeration(item, Tag.NAME_TYPE) != NameType.UNINTERPRETED_TEXT_STRING) {
            return null;
        }
        Item value = item.child(Tag.NAME_VALUE);
        return value != null ? value.textValue() : null;
    }

    /**
     * Whether two items are the same: tag, type and value, all the way down,
     * or the same Name in the form of two versions.
     */
    public static boolean itemEqual(Item a, Item b) {
        if (a == null || b == null) {
            return a == b;
        }
        String name = nameText(a);
        return name != null && name.equals(nameText(b)) || a.equals(b);
    }

    /** Whether one of the items is equal to {@code item} ({@link #itemEqual}). */
    public static boolean itemsContain(List<Item> items, Item item) {
        return items.stream().anyMatch(each -> itemEqual(each, item));
    }

    /**
     * The value of the Enumeration {@code tag} directly inside {@code parent};
     * 0 if there is none (no enumeration of KMIP has the value 0 but Result
     * Status).
     */
    public static int childEnumeration(Item parent, int tag) {
        Item child = parent != null ? parent.child(tag) : null;
        Integer value = child != null ? child.enumerationValue() : null;
        return value != null ? value : 0;
    }

    /** The bytes of the Byte String or Big Integer {@code tag} directly inside {@code parent}; null if none. */
    public static byte[] childBytes(Item parent, int tag) {
        Item child = parent != null ? parent.child(tag) : null;
        return child != null ? child.bytesValue() : null;
    }

    /** The text of the item {@code tag} directly inside {@code parent}, or null. */
    public static String childText(Item parent, int tag) {
        Item child = parent != null ? parent.child(tag) : null;
        return child != null ? child.textValue() : null;
    }

    /**
     * An item in one line, for messages: what the library's describe() says,
     * with its lines joined by commas and without the indentation. "nothing"
     * for null.
     */
    public static String itemLine(Item item) {
        if (item == null) {
            return "nothing";
        }
        String described = item.describe();
        if (described == null) {
            return "nothing";
        }
        StringBuilder line = new StringBuilder();
        for (String part : described.split("\n")) {
            // The indentation says nothing in one line.
            int start = 0;
            while (start < part.length() && part.charAt(start) == ' ') {
                start++;
            }
            String kept = part.substring(start);
            if (kept.isEmpty()) {
                continue;
            }
            if (!line.isEmpty()) {
                line.append(", ");
            }
            line.append(kept);
        }
        return line.toString();
    }

    /** The same for several items: "[a; b]". */
    public static String itemsLine(List<Item> items) {
        List<String> lines = new ArrayList<>();
        for (Item item : items) {
            lines.add(itemLine(item));
        }
        return "[" + String.join("; ", lines) + "]";
    }

    // ---- Building items

    /** The attribute Name, of type Uninterpreted Text String. */
    public static Item makeName(String name) {
        return Item.structure(Tag.NAME, Item.text(Tag.NAME_VALUE, name),
            Item.enumeration(Tag.NAME_TYPE, NameType.UNINTERPRETED_TEXT_STRING));
    }

    /** A Link attribute of {@code linkType} to the object {@code linked}. */
    public static Item makeLink(Session s, int linkType, String linked) {
        return Item.structure(Tag.LINK, Item.enumeration(Tag.LINK_TYPE, linkType),
            Item.uniqueIdentifier(Tag.LINKED_OBJECT_IDENTIFIER, linked, s.version()));
    }

    /**
     * The tag of the attribute that holds a link of this type: 2.x has one
     * Link with its type inside; 3.0, an attribute for each type.
     */
    public static int linkTag(Session s, int linkType) {
        if (s.version() != KmipVersion.V3_0) {
            return Tag.LINK;
        }
        return switch (linkType) {
            case LinkType.CERTIFICATE_LINK -> Tag.CERTIFICATE_LINK;
            case LinkType.PRIVATE_KEY_LINK -> Tag.PRIVATE_KEY_LINK;
            case LinkType.PUBLIC_KEY_LINK -> Tag.PUBLIC_KEY_LINK;
            case LinkType.PKCS_12_CERTIFICATE_LINK -> Tag.PKCS_12_CERTIFICATE_LINK;
            case LinkType.PKCS_12_PASSWORD_LINK -> Tag.PKCS_12_PASSWORD_LINK;
            case LinkType.REPLACED_OBJECT_LINK -> Tag.REPLACED_OBJECT_LINK;
            case LinkType.REPLACEMENT_OBJECT_LINK -> Tag.REPLACEMENT_OBJECT_LINK;
            default -> Tag.LINK;
        };
    }

    /** The attribute that says {@code linked} is linked so, as the version has it ({@link #linkTag}). */
    public static Item makeLinkAttribute(Session s, int linkType, String linked) {
        int tag = linkTag(s, linkType);
        return tag == Tag.LINK ? makeLink(s, linkType, linked) : Item.reference(tag, linked);
    }

    /** An Attribute Reference to a standard attribute. */
    public static Item makeReference(int attributeTag) {
        return Item.enumeration(Tag.ATTRIBUTE_REFERENCE, attributeTag);
    }

    /** The fields every key block ends with: 0 leaves them out. */
    private static Item finishBlock(Item block, int algorithm, int bits) {
        if (algorithm != 0) {
            block = block.with(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm));
        }
        if (bits != 0) {
            block = block.with(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, bits));
        }
        return block;
    }

    /**
     * A key block whose key material is a byte string in {@code format}.
     * {@code algorithm} 0 and {@code bits} 0 leave those fields out.
     */
    public static Item makeKeyBlock(int format, byte[] material, int algorithm, int bits) {
        return makeTransparentBlock(format, Item.bytes(Tag.KEY_MATERIAL, material), algorithm, bits);
    }

    /** A key block with a transparent key structure: {@code material} is the Key Material item. */
    public static Item makeTransparentBlock(int format, Item material, int algorithm, int bits) {
        Item block = Item.structure(Tag.KEY_BLOCK, Item.enumeration(Tag.KEY_FORMAT_TYPE, format),
            Item.structure(Tag.KEY_VALUE, material));
        return finishBlock(block, algorithm, bits);
    }

    /** A managed object that is a key block and nothing else: Tag.SYMMETRIC_KEY, PUBLIC_KEY or PRIVATE_KEY. */
    public static Item makeKey(int tag, Item block) {
        return Item.structure(tag, block);
    }

    /** A Symmetric Key with {@code material} in the Raw format. */
    public static Item symmetricKey(byte[] material, int algorithm, int bits) {
        return makeKey(Tag.SYMMETRIC_KEY, makeKeyBlock(KeyFormatType.RAW, material, algorithm, bits));
    }

    /** The Object Type of a managed object item, from its tag; 0 if it is not one. */
    public static int objectType(Item object) {
        if (object == null) {
            return 0;
        }
        return switch (object.tag()) {
            case Tag.CERTIFICATE -> ObjectType.CERTIFICATE;
            case Tag.SYMMETRIC_KEY -> ObjectType.SYMMETRIC_KEY;
            case Tag.PUBLIC_KEY -> ObjectType.PUBLIC_KEY;
            case Tag.PRIVATE_KEY -> ObjectType.PRIVATE_KEY;
            case Tag.SPLIT_KEY -> ObjectType.SPLIT_KEY;
            case Tag.SECRET_DATA -> ObjectType.SECRET_DATA;
            case Tag.OPAQUE_OBJECT -> ObjectType.OPAQUE_OBJECT;
            case Tag.PGP_KEY -> ObjectType.PGP_KEY;
            case Tag.CERTIFICATE_REQUEST -> ObjectType.CERTIFICATE_REQUEST;
            default -> 0;
        };
    }

    /**
     * Cryptographic Parameters, built field by field: 0 and null mean "not
     * given". {@link #item()} writes them in the order the specification
     * lists the fields.
     *
     * <pre>
     *     Item p = new Kit.Parameters().mode(BlockCipherMode.GCM).algorithm(CryptographicAlgorithm.AES)
     *         .tagLength(16).item();
     * </pre>
     */
    public static final class Parameters {
        private int blockCipherMode;
        private int paddingMethod;
        private int hashingAlgorithm;
        private int keyRoleType;
        private int digitalSignatureAlgorithm;
        private int cryptographicAlgorithm;
        private Boolean randomIv;
        private Integer ivLength;
        private Integer tagLength;
        private Integer fixedFieldLength;
        private Integer invocationFieldLength;
        private Integer counterLength;
        private Integer initialCounterValue;
        private Integer saltLength;
        private int maskGenerator;
        private int maskGeneratorHashingAlgorithm;
        private byte[] pSource;
        private Integer trailerField;
        private int kemAlgorithm;
        private byte[] contextString;

        public Parameters mode(int value) {
            blockCipherMode = value;
            return this;
        }

        public Parameters padding(int value) {
            paddingMethod = value;
            return this;
        }

        public Parameters hash(int value) {
            hashingAlgorithm = value;
            return this;
        }

        public Parameters keyRole(int value) {
            keyRoleType = value;
            return this;
        }

        public Parameters signature(int value) {
            digitalSignatureAlgorithm = value;
            return this;
        }

        public Parameters algorithm(int value) {
            cryptographicAlgorithm = value;
            return this;
        }

        public Parameters randomIv(boolean value) {
            randomIv = value;
            return this;
        }

        public Parameters ivLength(int value) {
            ivLength = value;
            return this;
        }

        public Parameters tagLength(int value) {
            tagLength = value;
            return this;
        }

        public Parameters fixedFieldLength(int value) {
            fixedFieldLength = value;
            return this;
        }

        public Parameters invocationFieldLength(int value) {
            invocationFieldLength = value;
            return this;
        }

        public Parameters counterLength(int value) {
            counterLength = value;
            return this;
        }

        public Parameters initialCounterValue(int value) {
            initialCounterValue = value;
            return this;
        }

        public Parameters saltLength(int value) {
            saltLength = value;
            return this;
        }

        public Parameters maskGenerator(int value) {
            maskGenerator = value;
            return this;
        }

        public Parameters maskGeneratorHash(int value) {
            maskGeneratorHashingAlgorithm = value;
            return this;
        }

        public Parameters pSource(byte[] value) {
            pSource = value.clone();
            return this;
        }

        public Parameters trailerField(int value) {
            trailerField = value;
            return this;
        }

        public Parameters kem(int value) {
            kemAlgorithm = value;
            return this;
        }

        public Parameters contextString(byte[] value) {
            contextString = value.clone();
            return this;
        }

        /** The Cryptographic Parameters structure. */
        public Item item() {
            List<Item> fields = new ArrayList<>();
            enumeration(fields, Tag.BLOCK_CIPHER_MODE, blockCipherMode);
            enumeration(fields, Tag.PADDING_METHOD, paddingMethod);
            enumeration(fields, Tag.HASHING_ALGORITHM, hashingAlgorithm);
            enumeration(fields, Tag.KEY_ROLE_TYPE, keyRoleType);
            enumeration(fields, Tag.DIGITAL_SIGNATURE_ALGORITHM, digitalSignatureAlgorithm);
            enumeration(fields, Tag.CRYPTOGRAPHIC_ALGORITHM, cryptographicAlgorithm);
            if (randomIv != null) {
                fields.add(Item.bool(Tag.RANDOM_IV, randomIv));
            }
            integer(fields, Tag.IV_LENGTH, ivLength);
            integer(fields, Tag.TAG_LENGTH, tagLength);
            integer(fields, Tag.FIXED_FIELD_LENGTH, fixedFieldLength);
            integer(fields, Tag.INVOCATION_FIELD_LENGTH, invocationFieldLength);
            integer(fields, Tag.COUNTER_LENGTH, counterLength);
            integer(fields, Tag.INITIAL_COUNTER_VALUE, initialCounterValue);
            integer(fields, Tag.SALT_LENGTH, saltLength);
            enumeration(fields, Tag.MASK_GENERATOR, maskGenerator);
            enumeration(fields, Tag.MASK_GENERATOR_HASHING_ALGORITHM, maskGeneratorHashingAlgorithm);
            if (pSource != null) {
                fields.add(Item.bytes(Tag.P_SOURCE, pSource));
            }
            integer(fields, Tag.TRAILER_FIELD, trailerField);
            enumeration(fields, Tag.KEM_ALGORITHM, kemAlgorithm);
            if (contextString != null) {
                fields.add(Item.bytes(Tag.CONTEXT_STRING, contextString));
            }
            return Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS, fields);
        }

        private static void enumeration(List<Item> fields, int tag, int value) {
            if (value != 0) {
                fields.add(Item.enumeration(tag, value));
            }
        }

        private static void integer(List<Item> fields, int tag, Integer value) {
            if (value != null) {
                fields.add(Item.integer(tag, value));
            }
        }
    }

    /**
     * Cryptographic parameters for a block cipher mode ({@code padding} 0:
     * none). GCM has its Tag Length, which KMIP 2.1 (4.16) says SHALL be
     * provided.
     */
    public static Item mode(int algorithm, int mode, int padding) {
        Parameters parameters = new Parameters().mode(mode).padding(padding).algorithm(algorithm);
        return (mode == BlockCipherMode.GCM ? parameters.tagLength(16) : parameters).item();
    }

    /**
     * Cryptographic parameters naming an algorithm, a padding and a hash (0:
     * not given). The paddings with a mask, OAEP and PSS, name its hash too,
     * the same one: KMIP 2.1 (4.16) says SHA-1 for one that is left out,
     * whatever the other is. PSS has its Salt Length too, that of the digest:
     * one left out is the block size.
     */
    public static Item padded(int algorithm, int padding, int hash) {
        Parameters parameters = new Parameters().padding(padding).hash(hash).algorithm(algorithm);
        if (hash != 0 && padding == PaddingMethod.PSS) {
            parameters.saltLength(saltOf(hash));
        }
        if (hash != 0 && (padding == PaddingMethod.OAEP || padding == PaddingMethod.PSS)) {
            parameters.maskGenerator(MaskGenerator.MGF1).maskGeneratorHash(hash);
        }
        return parameters.item();
    }

    /** The bytes of a digest, for the Salt Length of PSS. */
    public static int saltOf(int hash) {
        return hash == HashingAlgorithm.SHA_512 ? 64 : hash == HashingAlgorithm.SHA_384 ? 48 : 32;
    }

    /** The attributes for registering a key: Cryptographic Algorithm, Length and Usage Mask. */
    public static Attributes keyAttributes(int algorithm, int bits, int usage) {
        return new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
    }

    // ---- Steps

    /** Create: an AES key, named, in the Pre-Active state. Returns its identifier. */
    public static String createAes(Session s, int bits, int usage) throws Fail {
        Attributes attributes = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits).addName(s.name()).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
        String id = text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        return id;
    }

    /** Activate. */
    public static void activate(Session s, String id) throws Fail {
        s.go("Activate", new ActivateRequest().uniqueIdentifier(id));
    }

    /** Create and Activate: an AES key ready to use. */
    public static String activeAes(Session s, int bits, int usage) throws Fail {
        String id = createAes(s, bits, usage);
        activate(s, id);
        return id;
    }

    /** Register: stores {@code object} with {@code attributes} (may be null) and a name. */
    public static String register(Session s, Item object, Attributes attributes) throws Fail {
        Attributes all = attributes != null ? attributes : new Attributes();
        all.addName(s.name());
        String id = text(s.go("Register",
            new RegisterRequest().objectType(objectType(object)).attributes(all).object(object)).uniqueIdentifier());
        s.track(id);
        return id;
    }

    /**
     * The Cryptographic Length of a key of this many bytes: that of a 3DES key
     * does not count the parity bit every byte has.
     */
    public static int keyBits(int algorithm, int bytes) {
        return bytes * (algorithm == CryptographicAlgorithm._3DES ? 7 : 8);
    }

    /** Register and Activate: a symmetric key the check knows the bytes of. */
    public static String registerSymmetric(Session s, int algorithm, byte[] material, int usage) throws Fail {
        return registerSymmetric(s, algorithm, material, usage, null);
    }

    /** The same, with these Cryptographic Parameters as an attribute of the key; null for none. */
    public static String registerSymmetric(Session s, int algorithm, byte[] material, int usage, Item parameters)
            throws Fail {
        int bits = keyBits(algorithm, material.length);
        Attributes attributes = keyAttributes(algorithm, bits, usage);
        if (parameters != null) {
            attributes.addItem(parameters);
        }
        String id = register(s, symmetricKey(material, algorithm, bits), attributes);
        activate(s, id);
        return id;
    }

    /** The identifiers of a key pair. */
    public record Pair(String privateId, String publicId) {}

    /**
     * {@code byValue}: the algorithm goes as its number, unchecked, which is
     * how an algorithm of a later KMIP version is put in a message of this
     * one (the library does not write its name there).
     */
    private static Pair createKeyPair(Session s, int algorithm, boolean byValue, int bits, int curve,
            int privateUsage, int publicUsage) throws Fail {
        String name = s.name();
        Attributes common = new Attributes();
        if (byValue) {
            common.addRaw(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm));
        } else {
            common.addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
        }
        if (bits != 0) {
            common.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits);
        }
        if (curve != 0) {
            common.addItem(Item.structure(Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
                Item.enumeration(Tag.RECOMMENDED_CURVE, curve)));
        }
        Attributes privateAttributes = new Attributes().addName(name + "-private")
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, privateUsage);
        Attributes publicAttributes = new Attributes().addName(name + "-public")
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, publicUsage);
        CreateKeyPairResponse pair = s.go("Create Key Pair", new CreateKeyPairRequest().commonAttributes(common)
            .privateKeyAttributes(privateAttributes).publicKeyAttributes(publicAttributes));
        s.track(pair.publicKeyUniqueIdentifier());
        s.track(pair.privateKeyUniqueIdentifier());
        return new Pair(text(pair.privateKeyUniqueIdentifier()), text(pair.publicKeyUniqueIdentifier()));
    }

    /**
     * Create Key Pair, leaving both keys Pre-Active. {@code bits} 0 and
     * {@code curve} 0 leave Cryptographic Length and Cryptographic Domain
     * Parameters out.
     */
    public static Pair createKeyPair(Session s, int algorithm, int bits, int curve, int privateUsage,
            int publicUsage) throws Fail {
        return createKeyPair(s, algorithm, false, bits, curve, privateUsage, publicUsage);
    }

    /** Create Key Pair and Activate both keys. */
    public static Pair keyPair(Session s, int algorithm, int bits, int curve, int privateUsage, int publicUsage)
            throws Fail {
        Pair pair = createKeyPair(s, algorithm, bits, curve, privateUsage, publicUsage);
        activate(s, pair.privateId());
        activate(s, pair.publicId());
        return pair;
    }

    /** {@link #createKeyPair} with the algorithm sent as its number, unchecked. */
    public static Pair createKeyPairByValue(Session s, int algorithm, int bits, int curve, int privateUsage,
            int publicUsage) throws Fail {
        return createKeyPair(s, algorithm, true, bits, curve, privateUsage, publicUsage);
    }

    /** {@link #keyPair} with the algorithm sent as its number, unchecked. */
    public static Pair keyPairByValue(Session s, int algorithm, int bits, int curve, int privateUsage,
            int publicUsage) throws Fail {
        Pair pair = createKeyPairByValue(s, algorithm, bits, curve, privateUsage, publicUsage);
        activate(s, pair.privateId());
        activate(s, pair.publicId());
        return pair;
    }

    /** Get Attributes: the attributes with these tags (all, if none is given). */
    public static List<Item> attributes(Session s, String id, int... tags) throws Fail {
        GetAttributesRequest request = new GetAttributesRequest().uniqueIdentifier(id);
        if (tags.length > 0) {
            List<Item> references = new ArrayList<>();
            for (int tag : tags) {
                references.add(makeReference(tag));
            }
            request.attributeReferences(references);
        }
        GetAttributesResponse answer = s.go("Get Attributes", request);
        return answer.attributes() != null ? answer.attributes().items() : List.of();
    }

    /** Get Attributes: the one attribute with this tag; null if the object does not have it. */
    public static Item attribute(Session s, String id, int tag) throws Fail {
        return itemsGet(attributes(s, id, tag), tag);
    }

    /**
     * Whether it failed because the server says that it does not have the
     * object, and not that this client may not see it.
     */
    public static boolean isGone(Fail f) {
        return List.of("Item Not Found", "Object Not Found", "Object Destroyed").contains(f.refusalReason());
    }

    /** What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV. */
    public static void isSealed(byte[] iv, byte[] tag) throws Fail {
        Session.ensure(tag.length == 16, () -> "the tag has " + tag.length + " bytes, and 16 were asked for");
        Session.ensure(iv.length > 0, "the IV/Counter/Nonce is empty");
    }

    /**
     * Tracks those of {@code found}, what Locate gives by a Name that only this
     * check uses, that have it, and gives them. A server may give others too,
     * which are not of the check: they are told, and never destroyed.
     */
    public static List<String> trackNamed(Session s, List<Id> found, String name) {
        List<String> own = new ArrayList<>();
        for (Id id : found) {
            boolean its;
            try {
                its = attributes(s, id.text(), Tag.NAME).stream().anyMatch(each -> name.equals(nameText(each)));
            } catch (Fail f) {
                its = false;
            }
            if (its) {
                s.track(id);
                own.add(id.text());
            } else {
                s.note("Locate gives " + id.text() + " too, which is not of this check: it is left as it was");
            }
        }
        return own;
    }

    /** Get Attributes: the State of an object. */
    public static int state(Session s, String id) throws Fail {
        Item found = attribute(s, id, Tag.STATE);
        if (found == null || found.enumerationValue() == null) {
            throw Fail.wrong("Get Attributes(State) returned " + itemLine(found));
        }
        return found.enumerationValue();
    }

    /** Fails unless the object is in {@code expected} state. */
    public static void expectState(Session s, String id, int expected) throws Fail {
        int found = state(s, id);
        Session.ensure(found == expected,
            () -> "the State is " + enumName(Tag.STATE, found) + ", expected " + enumName(Tag.STATE, expected));
    }

    /** Revoke with this reason. */
    public static void revoke(Session s, String id, int revocationReasonCode) throws Fail {
        Item reason = Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, revocationReasonCode),
            Item.text(Tag.REVOCATION_MESSAGE, "kmipkit interoperability test"));
        s.go("Revoke", new RevokeRequest().uniqueIdentifier(id).revocationReason(reason));
    }

    /** Get: the object. */
    public static Item get(Session s, String id) throws Fail {
        return s.go("Get", new GetRequest().uniqueIdentifier(id)).object();
    }

    /** The key block of an object, or null if it is one that has none. */
    public static Item keyBlock(Item object) {
        if (object == null) {
            return null;
        }
        return switch (object.tag()) {
            case Tag.PRIVATE_KEY, Tag.PUBLIC_KEY, Tag.SYMMETRIC_KEY, Tag.PGP_KEY, Tag.SECRET_DATA, Tag.SPLIT_KEY ->
                object.child(Tag.KEY_BLOCK);
            default -> null;
        };
    }

    /** The Key Material of a key block that is not wrapped, or null. */
    public static Item keyMaterial(Item block) {
        // A wrapped key has Key Wrapping Data, and its Key Value is not to be
        // read as key material.
        if (block == null || block.child(Tag.KEY_WRAPPING_DATA) != null) {
            return null;
        }
        Item value = block.child(Tag.KEY_VALUE);
        return value != null ? value.child(Tag.KEY_MATERIAL) : null;
    }

    /**
     * The key (or secret) of an object as bytes, if its key material is a
     * byte string that is not wrapped; null if it is not.
     */
    public static byte[] keyBytes(Session s, Item object) {
        if (object == null) {
            return null;
        }
        try {
            return Kmip.objectKeyBytes(object, s.version());
        } catch (KmipException e) {
            return null;
        }
    }

    /** Get: the bytes of a Symmetric Key. */
    public static byte[] getBytes(Session s, String id) throws Fail {
        return bytesOf(s, id, ObjectType.SYMMETRIC_KEY);
    }

    /** Get: the bytes of an object, which must be of this type. */
    public static byte[] bytesOf(Session s, String id, int expected) throws Fail {
        Item object = get(s, id);
        Session.ensure(objectType(object) == expected, () -> "Get returned a " + describe(object) + ", not a "
            + enumName(Tag.OBJECT_TYPE, expected));
        Item block = keyBlock(object);
        if (block == null) {
            throw Fail.wrong("Get returned no key block");
        }
        return blockBytes(block);
    }

    /** Re-key: the new key, which must be another object. */
    public static String reKey(Session s, String old) throws Fail {
        return reKey(s, old, new ReKeyRequest());
    }

    /** The same, with what {@code request} adds to it. */
    public static String reKey(Session s, String old, ReKeyRequest request) throws Fail {
        String id = text(s.go("Re-key", request.uniqueIdentifier(old)).uniqueIdentifier());
        s.track(id);
        Session.ensure(!old.equals(id), "Re-key returned the same Unique Identifier");
        return id;
    }

    /** Get in a format (0: the server's choice): the key block. */
    public static Item getBlock(Session s, String id, int format) throws Fail {
        GetResponse got = s.go("Get", new GetRequest().uniqueIdentifier(id).keyFormatType(format));
        Item block = keyBlock(got.object());
        if (block == null) {
            throw Fail.wrong("Get returned no key block: " + describe(got.object()));
        }
        return block;
    }

    /**
     * The SubjectPublicKeyInfo of a public key, by whatever name this server
     * gives it: a check that tries something else does not fail for a format.
     *
     * <p>It is the format X.509 of KMIP, whose PKCS#8 is of private keys only.
     * A server that refuses it is asked as Cosmian KMS calls it, and then for
     * the key as it gives it when nobody says a format.
     */
    public static byte[] publicKeyInfo(Session s, String id) throws Fail {
        Fail refused;
        try {
            return blockBytes(getBlock(s, id, KeyFormatType.X_509));
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
            refused = f;
        }
        try {
            byte[] der = blockBytes(getBlock(s, id, KeyFormatType.PKCS_8));
            s.note("the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP has for private "
                + "keys only");
            return der;
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
        }
        Item block;
        try {
            block = getBlock(s, id, 0);
        } catch (Fail f) {
            throw refused;
        }
        int format = childEnumeration(block, Tag.KEY_FORMAT_TYPE);
        s.note("the server refuses the public key in X.509: read as it gives it, "
            + enumName(Tag.KEY_FORMAT_TYPE, format));
        return format == KeyFormatType.RAW ? Algorithms.publicKeyInfo(
            childEnumeration(block, Tag.CRYPTOGRAPHIC_ALGORITHM), blockBytes(block))
            : Local.publicKeyToDer(Objects.publicOf(s, block));
    }

    /** The byte-string key material of a key block; fails the check if it has none. */
    public static byte[] blockBytes(Item block) throws Fail {
        Item material = keyMaterial(block);
        int format = childEnumeration(block, Tag.KEY_FORMAT_TYPE);
        if (material != null && material.type() == ItemType.BYTE_STRING) {
            return material.bytesValue();
        }
        if (material != null && format == KeyFormatType.TRANSPARENT_SYMMETRIC_KEY && material.child(Tag.KEY) != null) {
            return childBytes(material, Tag.KEY);
        }
        throw Fail.wrong("the key block (" + enumName(Tag.KEY_FORMAT_TYPE, format)
            + ") has no byte-string key material: " + (material == null ? "nothing" : "another structure"));
    }

    /** What an object is, without its secrets, for messages. */
    public static String describe(Item object) {
        String type = enumName(Tag.OBJECT_TYPE, objectType(object));
        Item block = keyBlock(object);
        if (block == null) {
            return type;
        }
        return type + " with a " + enumName(Tag.KEY_FORMAT_TYPE, childEnumeration(block, Tag.KEY_FORMAT_TYPE))
            + " key block" + (block.child(Tag.KEY_WRAPPING_DATA) != null ? " (wrapped)" : "");
    }

    /** The text of an identifier of a response, or null. */
    public static String text(io.github.kmipkit.Id id) {
        return id != null ? id.text() : null;
    }

    // ---- Reading what the library rejects

    /*
     * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
     * Change: a copy of an item of a response in which Short Unique Identifier
     *   sent as a Text String becomes a Byte String, and Protection Period,
     *   Rotate Interval and Rotate Offset sent as Long Integers become
     *   Intervals.
     * Reason: Cosmian KMS sends them so, the library rejects the whole response
     *   (rightly), and the checks of Export and Get Attributes could not look at
     *   the rest of it. The variants "as the library reads it" of those checks
     *   record the rejection itself.
     * Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte
     *   String), 4.38, 4.63 and 4.66 (Interval).
     *
     * The attributes of a later KMIP version than the message's are left out
     * too: the server has no business sending them, and the library rejects
     * them.
     */
    private static Item tolerable(Item item, KmipVersion version) {
        int tag = item.tag();
        int type = item.type();
        if (type == ItemType.STRUCTURE) {
            List<Item> children = new ArrayList<>();
            for (Item child : item.children()) {
                int childTag = child.tag();
                // A tag the standard does not define at all (a vendor's) stays.
                if (tag == Tag.ATTRIBUTES && Kmip.tagName(childTag) != null && !Kmip.tagInVersion(childTag, version)) {
                    continue;
                }
                children.add(tolerable(child, version));
            }
            return Item.structure(tag, children);
        }
        if (type == ItemType.TEXT_STRING && tag == Tag.SHORT_UNIQUE_IDENTIFIER) {
            return Item.bytes(tag, item.textValue().getBytes(StandardCharsets.UTF_8));
        }
        if (type == ItemType.LONG_INTEGER
                && (tag == Tag.PROTECTION_PERIOD || tag == Tag.ROTATE_INTERVAL || tag == Tag.ROTATE_OFFSET)) {
            long seconds = item.longValue();
            long interval = seconds < 0 || seconds > 0xFFFFFFFFL ? 0xFFFFFFFFL : seconds;
            return Item.interval(tag, (int) interval);
        }
        return item;
    }

    /**
     * Sends a request and gives the payload of the response as the server sent
     * it (Client.sendRaw), after tolerating what Cosmian KMS 5.30.0 sends in a
     * way the library rejects (see the INTEROP note above). It arrives whole
     * the flexible way too: a raw send never sets attributes apart.
     */
    public static Item sendTolerant(Session s, String step, Request<?> request) throws Fail {
        Item payload = tolerable(s.goRaw(step, request, null), s.version());
        // The items are not read as attributes: State, which the checks look
        // for, must be what the library would read.
        Item attributes = payload.child(Tag.ATTRIBUTES);
        Item state = attributes != null ? attributes.child(Tag.STATE) : null;
        if (state != null && state.type() != ItemType.ENUMERATION) {
            throw new Fail(Outcome.library(step, "the response cannot be read, even accepting the encodings of "
                + "`kit::tolerable`: State is not an Enumeration"));
        }
        return payload;
    }

    /** What Export answered, read by {@link #export}. */
    public record Exported(int objectType, String uniqueIdentifier, Item object, List<Item> attributes) {}

    /**
     * Export, read tolerantly (see {@link #sendTolerant}): the check "Export
     * as the library reads it" records what happens without that.
     */
    public static Exported export(Session s, ExportRequest request) throws Fail {
        Item payload = sendTolerant(s, "Export", request);
        Item attributes = payload.child(Tag.ATTRIBUTES);
        Item object = null;
        // The object is the field that is a managed object.
        for (Item field : payload.children()) {
            if (objectType(field) != 0) {
                object = field;
            }
        }
        if (object == null) {
            throw Fail.wrong("Export: the response has no object");
        }
        return new Exported(childEnumeration(payload, Tag.OBJECT_TYPE), childText(payload, Tag.UNIQUE_IDENTIFIER),
            object, attributes != null ? attributes.children() : List.of());
    }

    /** Get Attributes for every attribute, read tolerantly. */
    public static List<Item> allAttributes(Session s, String id) throws Fail {
        Item payload = sendTolerant(s, "Get Attributes", new GetAttributesRequest().uniqueIdentifier(id));
        Item attributes = payload.child(Tag.ATTRIBUTES);
        return attributes != null ? attributes.children() : List.of();
    }
}
