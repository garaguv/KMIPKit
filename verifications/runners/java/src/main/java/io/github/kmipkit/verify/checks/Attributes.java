package io.github.kmipkit.verify.checks;

import io.github.kmipkit.AddAttributeRequest;
import io.github.kmipkit.ArchiveRequest;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.ModifyAttributeRequest;
import io.github.kmipkit.ObtainLeaseRequest;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.spec.AlternativeNameType;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.KeyValueLocationType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.NistKeyType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.ProtectionLevel;
import io.github.kmipkit.spec.ProtectionStorageMask;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.RotateNameType;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UsageLimitsUnit;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Way;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Attributes: for each one the server says it supports, whether a client can
 * set it, read it back and find objects by it, or, for the ones only the
 * server sets, whether the server sets it.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/attributes.rs (and of
 * verifications/runners/c/checks_attributes.c, whose report text this one matches).
 * An attribute is an item here (a tag, a type and a value or other items
 * inside), where the Rust library has a type for each: the tables below say
 * how to build each item, and two attributes are the same if their items are.
 */
public final class Attributes {
    private Attributes() {}

    private static final Area AREA = Area.ATTRIBUTE;

    /** A date far in the future: 1 January 2100. */
    private static final long LATER = 4_102_444_800L;
    /** A date in the past: 14 November 2023. */
    private static final long EARLIER = 1_700_000_000L;

    private static final String CERTIFICATE_NAME = "kmipkit-interop-attributes";

    /** An extension value: the standard defines no Opaque Data Type. */
    static final int OPAQUE_DATA_TYPE = 0x80000001;

    public static void run(Session s) {
        setByTheClient(s);
        setByTheServer(s);
        specialCases(s);
        digests(s);
    }

    // ---- The Digest of the keys the server makes

    /** A key the server makes, and what is asked of it. */
    private record Digested(String variant, int algorithm, int bits, boolean isPrivate) {}

    /**
     * It is calculated on the <em>Key Material</em> (2.1 §4.21, 3.0 §4.24), and
     * says that two copies are one key.
     */
    private static void digests(Session s) {
        for (Digested one : List.of(
                new Digested("AES-256", CryptographicAlgorithm.AES, 256, false),
                new Digested("RSA-2048, the private key", CryptographicAlgorithm.RSA, 2048, true),
                new Digested("RSA-2048, the public key", CryptographicAlgorithm.RSA, 2048, false),
                new Digested("EC P-256, the private key", CryptographicAlgorithm.EC, 256, true),
                new Digested("EC P-256, the public key", CryptographicAlgorithm.EC, 256, false))) {
            boolean aes = one.algorithm() == CryptographicAlgorithm.AES;
            // [attributes/digest-of-the-key-material]
            // The Digest that the server says of a key is the hash of its Key Material in the
            // format that the Digest names.
            // It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key |
            // EC P-256, the private key | and more.
            // KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
            // It sends, in KMIP 2.1, for AES-256:
            //   <Operation type="Enumeration" value="GetAttributes"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <AttributeReference type="Enumeration" value="Digest"/>
            //   </RequestPayload>
            s.check(AREA, "Digest: of the Key Material", one.variant(),
                (aes ? "Create" : "Create Key Pair") + "; Get Attributes (Digest); Get in the format the Digest says; "
                    + "the hash of its Key Material with OpenSSL", x -> {
                    if (aes) {
                        ofTheKeyMaterial(x, Kit.createAes(x, one.bits(), Kit.CIPHER_USAGE));
                        return;
                    }
                    Kit.Pair pair = Kit.createKeyPair(x, one.algorithm(), one.bits(),
                        one.algorithm() == CryptographicAlgorithm.EC ? RecommendedCurve.P_256 : 0,
                        CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY);
                    ofTheKeyMaterial(x, one.isPrivate() ? pair.privateId() : pair.publicId());
                });
        }
    }

    private static void ofTheKeyMaterial(Session s, String id) throws Fail {
        int compared = 0;
        for (Item digest : Kit.attributes(s, id, Tag.DIGEST)) {
            if (digest.tag() != Tag.DIGEST || digest.child(Tag.DIGEST_VALUE) == null) {
                continue;
            }
            int said = Kit.childEnumeration(digest, Tag.KEY_FORMAT_TYPE);
            Item object = s.go("Get", new GetRequest().uniqueIdentifier(id).keyFormatType(said)).object();
            Item block = object == null ? null : object.child(Tag.KEY_BLOCK);
            Item value = block == null ? null : block.child(Tag.KEY_VALUE);
            Item material = value == null ? null : value.child(Tag.KEY_MATERIAL);
            Session.ensure(material != null, "Get returned no Key Material");
            // Of a structure, what is hashed is its TTLV.
            byte[] bytes = material.type() == ItemType.BYTE_STRING ? material.bytesValue() : material.encode(Encoding.TTLV);
            int hash = Kit.childEnumeration(digest, Tag.HASHING_ALGORITHM);
            byte[] right = Local.hashed(hash, bytes);
            if (right == null) {
                continue;
            }
            Session.ensure(Arrays.equals(Kit.childBytes(digest, Tag.DIGEST_VALUE), right),
                () -> "the Digest is not the " + Kit.enumName(Tag.HASHING_ALGORITHM, hash) + " of the Key Material in "
                    + formatOf(Kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE)) + ", and says that it is of "
                    + formatOf(said));
            compared++;
        }
        if (compared == 0) {
            throw Fail.notRun("the server gives no Digest that can be compared");
        }
    }

    private static String formatOf(int format) {
        return format == 0 ? "no format" : Kit.enumName(Tag.KEY_FORMAT_TYPE, format);
    }

    // ---- Reading attributes

    /** How to ask for an attribute: by its tag, or, for a vendor attribute, by the vendor and the name. */
    private static Item referenceTo(Item attribute) {
        if (attribute.tag() != Tag.ATTRIBUTE) {
            return Kit.makeReference(attribute.tag());
        }
        return Item.structure(Tag.ATTRIBUTE_REFERENCE, attribute.child(Tag.VENDOR_IDENTIFICATION),
            attribute.child(Tag.ATTRIBUTE_NAME));
    }

    /** The request of Get Attributes for one attribute. */
    private static GetAttributesRequest requestFor(String id, Item reference) {
        return new GetAttributesRequest().uniqueIdentifier(id).attributeReferences(List.of(reference));
    }

    /** Get Attributes: what the server returns for one reference. */
    private static List<Item> readAttribute(Session s, String id, Item reference) throws Fail {
        GetAttributesResponse answer = s.go("Get Attributes", requestFor(id, reference));
        return answer.attributes() != null ? answer.attributes().items() : List.of();
    }

    /**
     * Whether the object has the attribute with the value the client gave it.
     * The server may add what it computes (the count of Usage Limits).
     */
    private static boolean has(List<Item> found, Item expected) {
        if (expected.tag() == Tag.PROTECTION_STORAGE_MASK) {
            // KMIP 3.0, 4.50: the attribute records which of the requested
            // values were used, so any of them, and only them.
            Integer asked = expected.integerValue();
            for (Item mask : found) {
                Integer value = mask.tag() == Tag.PROTECTION_STORAGE_MASK ? mask.integerValue() : null;
                if (asked != null && value != null && value != 0 && (value & asked) == value) {
                    return true;
                }
            }
            return false;
        }
        if (expected.tag() != Tag.USAGE_LIMITS) {
            return Kit.itemsContain(found, expected);
        }
        for (Item limits : found) {
            if (limits.tag() == Tag.USAGE_LIMITS
                    && java.util.Objects.equals(limits.child(Tag.USAGE_LIMITS_TOTAL),
                        expected.child(Tag.USAGE_LIMITS_TOTAL))
                    && java.util.Objects.equals(limits.child(Tag.USAGE_LIMITS_UNIT),
                        expected.child(Tag.USAGE_LIMITS_UNIT))) {
                return true;
            }
        }
        return false;
    }

    private static void expectAttribute(Session s, String id, Item expected) throws Fail {
        Item reference = referenceTo(expected);
        List<Item> found;
        try {
            found = readAttribute(s, id, reference);
        } catch (Fail failure) {
            if (failure.wasLibraryError()) {
                // The library cannot read the response: say whether the value
                // is there, for the report, and keep the failure (the first
                // failure of an attempt is the one that counts).
                try {
                    Item payload = Kit.sendTolerant(s, "Get Attributes", requestFor(id, reference));
                    Item attributes = payload.child(Tag.ATTRIBUTES);
                    List<Item> byHand = attributes != null ? attributes.children() : List.of();
                    s.note("read by hand, accepting the server's encoding, the value is "
                        + (has(byHand, expected) ? "the one that was set" : "another"));
                } catch (Fail ignored) {
                    // The failure that counts is the first one.
                }
            }
            throw failure;
        }
        if (found.isEmpty()) {
            throw Fail.wrong("Get Attributes does not return the attribute");
        }
        Session.ensure(has(found, expected), () -> "Get Attributes returns " + Kit.itemsLine(found));
    }

    /**
     * Create: an AES-256 key with this attribute. The server sets the Protection
     * Storage Mask (KMIP 2.1, 4.44): the client says in Protection Storage Masks
     * which it takes, here each one of these.
     */
    private static String createWith(Session s, Item attribute) throws Fail {
        io.github.kmipkit.Attributes attributes = new io.github.kmipkit.Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256);
        CreateRequest request = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes);
        if (attribute.tag() == Tag.PROTECTION_STORAGE_MASK) {
            request.protectionStorageMasks(List.of(ProtectionStorageMask.SOFTWARE, ProtectionStorageMask.HARDWARE));
        } else {
            attributes.addItem(attribute);
        }
        // A key has one Cryptographic Usage Mask: the one being tried, if that
        // is the attribute.
        if (attribute.tag() != Tag.CRYPTOGRAPHIC_USAGE_MASK) {
            attributes.addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE);
        }
        String id = Kit.text(s.go("Create", request).uniqueIdentifier());
        s.track(id);
        return id;
    }

    /** "None" or "Some(...)": how the Rust verifier prints an attribute that may not be there. */
    private static String optionalLine(Item attribute) {
        return attribute == null ? "None" : "Some(" + Kit.itemLine(attribute) + ")";
    }

    // ---- Attributes a client sets

    /** When a client may set an attribute. */
    private enum Settable {
        /** When the object is created and later. */
        ALWAYS,
        /**
         * Only when the object is created. Its rules say "Modifiable by
         * client: No", and a server may count an Add Attribute as a change of
         * the value it set itself ("The server policy MAY further restrict
         * these attribute characteristics", Spec 2.1, Attributes).
         */
        AT_CREATION
    }

    /**
     * An attribute of the table. {@code printed} is the attribute as the Rust
     * verifier prints it: the report lists what was sent with it, and the
     * reports of every language are to say the same.
     */
    private record ClientAttribute(String row, String printed, Function<Session, Item> build, Settable settable) {}

    private static ClientAttribute fixed(String row, String printed, Item item, Settable settable) {
        return new ClientAttribute(row, printed, s -> item, settable);
    }

    /** A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0 made it a Text String. */
    private static Item rotateName(Session s) {
        return rotateName(s, "kmipkit-interop-rotated");
    }

    static Item rotateName(Session s, String value) {
        if (s.version() == KmipVersion.V3_0) {
            return Item.text(Tag.ROTATE_NAME, value);
        }
        return Item.structure(Tag.ROTATE_NAME, Item.text(Tag.ROTATE_NAME_VALUE, value),
            Item.enumeration(Tag.ROTATE_NAME_TYPE, RotateNameType.UNINTERPRETED_TEXT_STRING));
    }

    /** Whether the flexible way follows a rule of the server for this attribute. */
    private static boolean ruled(Session s, ClientAttribute attribute) {
        return attribute.row().equals("Rotate Name") && s.way() == Way.FLEXIBLE;
    }

    /**
     * The value of an attribute for which the server has a rule of its own,
     * in the flexible way; the item as it is the standard way and for the
     * others.
     */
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
    private static Item byTheRuleOfTheServer(Session s, ClientAttribute attribute, Item item, String id) {
        if (!ruled(s, attribute)) {
            return item;
        }
        s.note("the Rotate Name is the Unique Identifier of the object: a rule of the server");
        return rotateName(s, id);
    }

    /** Usage Limits of {@code total} objects, with no count: the server keeps it. */
    private static Item usageLimits(long total) {
        return Item.structure(Tag.USAGE_LIMITS, Item.longInteger(Tag.USAGE_LIMITS_TOTAL, total),
            Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT));
    }

    private static List<ClientAttribute> clientAttributes() {
        Settable always = Settable.ALWAYS;
        Settable atCreation = Settable.AT_CREATION;
        List<ClientAttribute> all = new ArrayList<>();
        all.add(fixed("Activation Date", "ActivationDate(4102444800)",
            Item.dateTime(Tag.ACTIVATION_DATE, LATER), always));
        all.add(fixed("Alternative Name",
            "AlternativeName(AlternativeName { value: \"kmipkit-interop-alternative\", "
                + "name_type: UninterpretedTextString })",
            Item.structure(Tag.ALTERNATIVE_NAME, Item.text(Tag.ALTERNATIVE_NAME_VALUE, "kmipkit-interop-alternative"),
                Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING)),
            always));
        all.add(fixed("Application Specific Information",
            "ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "
                + "\"kmipkit-interop\", data: Some(\"application data\") })",
            Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION, Item.text(Tag.APPLICATION_NAMESPACE, "kmipkit-interop"),
                Item.text(Tag.APPLICATION_DATA, "application data")),
            always));
        all.add(fixed("Comment", "Comment(\"a comment by kmipkit-interop\")",
            Item.text(Tag.COMMENT, "a comment by kmipkit-interop"), always));
        all.add(fixed("Contact Information", "ContactInformation(\"kmipkit-interop@example.com\")",
            Item.text(Tag.CONTACT_INFORMATION, "kmipkit-interop@example.com"), always));
        all.add(fixed("Cryptographic Parameters",
            "CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), "
                + "padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, "
                + "digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, "
                + "iv_length: None, tag_length: None, fixed_field_length: None, "
                + "invocation_field_length: None, counter_length: None, initial_counter_value: None, "
                + "salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, "
                + "p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, "
                + "context_string: None, input_key_material: None, internal: None, external_mu: None, "
                + "random: None })",
            new Kit.Parameters().mode(BlockCipherMode.CBC).padding(PaddingMethod.PKCS5).item(), always));
        all.add(fixed("Cryptographic Usage Mask", "CryptographicUsageMask(CryptographicUsageMask(20))",
            Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY),
            atCreation));
        all.add(fixed("Deactivation Date", "DeactivationDate(4102531200)",
            Item.dateTime(Tag.DEACTIVATION_DATE, LATER + 86_400), always));
        all.add(fixed("Description", "Description(\"a description by kmipkit-interop\")",
            Item.text(Tag.DESCRIPTION, "a description by kmipkit-interop"), always));
        all.add(fixed("Extractable", "Extractable(false)", Item.bool(Tag.EXTRACTABLE, false), atCreation));
        all.add(new ClientAttribute("Link",
            "Link(Link { link_type: ParentLink, linked_object: Id(\"kmipkit-interop-parent\") })",
            s -> Kit.makeLink(s, LinkType.PARENT_LINK, "kmipkit-interop-parent"), always));
        all.add(fixed("Name",
            "Name(Name { value: \"kmipkit-interop-named\", name_type: UninterpretedTextString })",
            Kit.makeName("kmipkit-interop-named"), always));
        all.add(fixed("NIST Key Type", "NistKeyType(SymmetricDataEncryptionKey)",
            Item.enumeration(Tag.NIST_KEY_TYPE, NistKeyType.SYMMETRIC_DATA_ENCRYPTION_KEY), atCreation));
        all.add(fixed("Object Group", "ObjectGroup(\"kmipkit-interop-group\")",
            Item.text(Tag.OBJECT_GROUP, "kmipkit-interop-group"), always));
        all.add(fixed("PKCS#12 Friendly Name", "Pkcs12FriendlyName(\"kmipkit-interop-friendly\")",
            Item.text(Tag.PKCS_12_FRIENDLY_NAME, "kmipkit-interop-friendly"), always));
        all.add(fixed("Process Start Date", "ProcessStartDate(4102448400)",
            Item.dateTime(Tag.PROCESS_START_DATE, LATER + 3_600), always));
        all.add(fixed("Protect Stop Date", "ProtectStopDate(4102452000)",
            Item.dateTime(Tag.PROTECT_STOP_DATE, LATER + 7_200), always));
        all.add(fixed("Protection Level", "ProtectionLevel(High)",
            Item.enumeration(Tag.PROTECTION_LEVEL, ProtectionLevel.HIGH), always));
        all.add(fixed("Protection Period", "ProtectionPeriod(86400)",
            Item.interval(Tag.PROTECTION_PERIOD, 86_400), always));
        all.add(fixed("Protection Storage Mask", "ProtectionStorageMask(ProtectionStorageMask(3))",
            Item.mask(Tag.PROTECTION_STORAGE_MASK, ProtectionStorageMask.SOFTWARE | ProtectionStorageMask.HARDWARE),
            atCreation));
        all.add(fixed("Quantum Safe", "QuantumSafe(true)", Item.bool(Tag.QUANTUM_SAFE, true), always));
        all.add(fixed("Rotate Automatic", "RotateAutomatic(true)", Item.bool(Tag.ROTATE_AUTOMATIC, true),
            atCreation));
        all.add(fixed("Rotate Interval", "RotateInterval(86400)", Item.interval(Tag.ROTATE_INTERVAL, 86_400), always));
        all.add(new ClientAttribute("Rotate Name",
            "RotateName(RotateName { value: \"kmipkit-interop-rotated\", name_type: UninterpretedTextString })",
            Attributes::rotateName, always));
        all.add(fixed("Rotate Offset", "RotateOffset(3600)", Item.interval(Tag.ROTATE_OFFSET, 3_600), always));
        all.add(fixed("Sensitive", "Sensitive(true)", Item.bool(Tag.SENSITIVE, true), always));
        all.add(fixed("Usage Limits", "UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
            usageLimits(1000), atCreation));
        all.add(fixed("Vendor Attribute",
            "Vendor(VendorAttribute { vendor_identification: \"kmipkit\", attribute_name: \"interop\", "
                + "attribute_value: Some(TextString(\"a vendor value\")) })",
            Item.structure(Tag.ATTRIBUTE, Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
                Item.text(Tag.ATTRIBUTE_NAME, "interop"), Item.text(Tag.ATTRIBUTE_VALUE, "a vendor value")),
            always));
        return all;
    }

    private static void setByTheClient(Session s) {
        for (ClientAttribute attribute : clientAttributes()) {
            boolean storage = attribute.row().equals("Protection Storage Mask");
            String given = storage ? "Protection Storage Masks: Software, Hardware"
                : "the attribute " + attribute.printed();
            String then = storage ? "Get Attributes (the attribute); Locate (the attribute); "
                + "Locate (the other mask, which must not find it)"
                : "Create another without it; Locate (the attribute)";
            // [attributes/set-with-create]
            // The server keeps the attribute that the Create gives, and Get Attributes gives it
            // back with the same value.
            // It makes 28 checks: Activation Date | Alternative Name | Application Specific
            // Information | Comment | and more.
            // KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
            // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
            // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
            // more):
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
            s.check(AREA, attribute.row(), "set with Create and read back",
                "Create (AES-256, " + given + "); Get Attributes (the attribute)",
                x -> {
                    Item item = attribute.build().apply(x);
                    String id = createWith(x, item);
                    expectAttribute(x, id, item);
                });
            if (attribute.settable() == Settable.ALWAYS) {
                // [attributes/set-on-an-object]
                // An object that exists takes the attribute, or another value of it if it has one,
                // and Get Attributes gives it back.
                // It makes 22 checks: Activation Date | Alternative Name | Application Specific
                // Information | Comment | and more.
                // KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1,
                // 6.1.40 in 3.0).
                // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
                // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
                // more):
                //   <Operation type="Enumeration" value="AddAttribute"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <NewAttribute>
                //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
                //     </NewAttribute>
                //   </RequestPayload>
                s.check(AREA, attribute.row(), "set on an existing object and read back",
                    "Create (AES-256); Add Attribute (" + attribute.printed()
                        + "), or Modify Attribute if the object has it already; Get Attributes (the attribute)",
                    x -> {
                        String id = Kit.createAes(x, 256, Kit.CIPHER_USAGE);
                        Item item = byTheRuleOfTheServer(x, attribute, attribute.build().apply(x), id);
                        try {
                            x.go("Add Attribute", new AddAttributeRequest().uniqueIdentifier(id).newAttribute(item));
                        } catch (Fail f) {
                            // A server may give every object the attribute when it is created
                            // (Sensitive, false): there is then nothing to add, and Modify Attribute
                            // is the operation.
                            if (!f.refusalReason().equals("Attribute Single Valued")) {
                                throw f;
                            }
                            x.note("the object had the attribute: set with Modify Attribute");
                            x.go("Modify Attribute",
                                new ModifyAttributeRequest().uniqueIdentifier(id).newAttribute(item));
                        }
                        expectAttribute(x, id, item);
                    });
            }
            // [operations/locate/by-attribute]
            // Of two keys, Locate finds the one that has the attribute, and not the other.
            // It makes 28 checks: by Activation Date | by Alternative Name | by Application
            // Specific Information | by Comment | and more.
            // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
            // It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
            // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
            // more):
            //   <Operation type="Enumeration" value="Locate"/>
            //   <RequestPayload>
            //     <Attributes>
            //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(Area.OPERATION, "Locate", // Another check looks for a key by its name alone.
                "by " + attribute.row() + (attribute.row().equals("Name") ? ", beside a key without it" : ""),
                "Create (AES-256, " + given + "); " + then,
                x -> locateBy(x, attribute));
        }
    }

    /**
     * Every object has a Protection Storage Mask, so that there is none without
     * it: a key is found by the mask it has, and not by the other one.
     */
    private static void locateByStorage(Session s, Item attribute) throws Fail {
        String id = createWith(s, attribute);
        List<Item> found = readAttribute(s, id, referenceTo(attribute));
        Item its = Kit.itemsGet(found, Tag.PROTECTION_STORAGE_MASK);
        if (its == null) {
            throw Fail.wrong("Get Attributes does not return the attribute");
        }
        Session.ensure(has(List.of(its), attribute), () -> "it has " + Kit.itemLine(its));
        int has = its.integerValue();
        int missing = attribute.integerValue() & ~has;
        // One that has both is not found by a third.
        int other = missing != 0 ? missing : ProtectionStorageMask.ON_PROCESSOR;
        for (boolean finds : new boolean[] {true, false}) {
            int mask = finds ? has : other;
            LocateResponse located = s.go("Locate", new LocateRequest().attributes(
                new io.github.kmipkit.Attributes().addMask(Tag.PROTECTION_STORAGE_MASK, mask)));
            List<Id> ids = located.uniqueIdentifiers() != null ? located.uniqueIdentifiers() : List.of();
            Session.ensure(ids.stream().anyMatch(each -> id.equals(each.text())) == finds,
                () -> "Locate by the Protection Storage Mask " + mask + (finds ? " does not find" : " finds")
                    + " the key, which has " + has);
        }
    }

    private static void locateBy(Session s, ClientAttribute wanted) throws Fail {
        Item attribute = wanted.build().apply(s);
        if (attribute.tag() == Tag.PROTECTION_STORAGE_MASK) {
            locateByStorage(s, attribute);
            return;
        }
        String with;
        if (ruled(s, wanted)) {
            with = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
            attribute = byTheRuleOfTheServer(s, wanted, attribute, with);
            s.go("Add Attribute", new AddAttributeRequest().uniqueIdentifier(with).newAttribute(attribute));
        } else {
            with = createWith(s, attribute);
        }
        String without = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        LocateResponse located = s.go("Locate",
            new LocateRequest().attributes(new io.github.kmipkit.Attributes().addItem(attribute)));
        List<Id> found = located.uniqueIdentifiers() != null ? located.uniqueIdentifiers() : List.of();
        boolean findsWith = false;
        boolean findsWithout = false;
        for (Id id : found) {
            if (with.equals(id.text())) {
                findsWith = true;
            }
            if (without.equals(id.text())) {
                findsWithout = true;
            }
        }
        int count = found.size();
        Session.ensure(findsWith, () -> "Locate does not find the object (" + count + " others found)");
        Session.ensure(!findsWithout, "Locate also finds the object that does not have the attribute");
    }

    // ---- Attributes the server sets

    /** An object made, and the public key it must link to; null if it is not made with one. */
    private record Made(String id, String publicKey) {}

    /** The object on which an attribute the server sets is read. */
    private enum Fixture {
        /** A key just created. */
        NEW_KEY("Create (AES-256)"),
        /** A key created and activated. */
        ACTIVE_KEY("Create (AES-256); Activate"),
        /** A key revoked as compromised, with a Compromise Occurrence Date. */
        COMPROMISED_KEY("Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)"),
        /** A key revoked and destroyed. */
        DESTROYED_KEY("Create (AES-256); Activate; Revoke; Destroy"),
        /** The key that replaced another in Re-key. */
        REPLACEMENT_KEY("Create (AES-256); Activate; Re-key"),
        /** The private key of an EC P-256 pair the server generated. */
        EC_PRIVATE_KEY("Create Key Pair (EC, P-256)"),
        /** A registered X.509 certificate. */
        CERTIFICATE("Register (Certificate, X.509, self-signed here)"),
        /** A certificate the server issued with Certify. */
        ISSUED_CERTIFICATE("Certify (a certificate the server issues)"),
        /**
         * A certificate the server issued with Certify of a public key it
         * holds, which the certificate links to.
         */
        KEY_CERTIFICATE("Certify (of a public key the server holds)"),
        /** A registered opaque object. */
        OPAQUE_OBJECT("Register (Opaque Object)"),
        /**
         * A symmetric key registered without its Key Value, which is kept
         * elsewhere: the only object KMIP says has Key Value Present, and the
         * one a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1).
         */
        KEY_WITHOUT_VALUE("Register (AES-256 key without its Key Value, with a Key Value Location)");

        final String sent;

        Fixture(String sent) {
            this.sent = sent;
        }

        /** Makes the object on the server. */
        Made make(Session s) throws Fail {
            switch (this) {
                case EC_PRIVATE_KEY: {
                    Kit.Pair pair = Kit.createKeyPair(s, CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256,
                        CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY);
                    return new Made(pair.privateId(), pair.publicId());
                }
                case KEY_CERTIFICATE: {
                    // KMIP links the certificate to the public key it
                    // certifies (2.1, 6.1.7): only if the server holds that
                    // key. A PKCS#10 request has its key in it, which is no
                    // object of the server.
                    Operations.Certified made = Operations.selfSigned(s, CERTIFICATE_NAME);
                    return new Made(made.certificate(), made.publicId());
                }
                default:
                    return new Made(makeAlone(s), null);
            }
        }

        private String makeAlone(Session s) throws Fail {
            switch (this) {
                case NEW_KEY:
                    return Kit.createAes(s, 256, Kit.CIPHER_USAGE);
                case ACTIVE_KEY:
                    return Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
                case COMPROMISED_KEY: {
                    String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
                    revokeAsCompromised(s, id);
                    return id;
                }
                case DESTROYED_KEY: {
                    String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
                    Kit.revoke(s, id, RevocationReasonCode.CESSATION_OF_OPERATION);
                    s.go("Destroy", new DestroyRequest().uniqueIdentifier(id));
                    return id;
                }
                case REPLACEMENT_KEY:
                    return Kit.reKey(s, Kit.activeAes(s, 256, Kit.CIPHER_USAGE));
                case CERTIFICATE: {
                    byte[] der = Local.certificate(Local.rsa(), CERTIFICATE_NAME);
                    Item certificate = Item.structure(Tag.CERTIFICATE,
                        Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
                        Item.bytes(Tag.CERTIFICATE_VALUE, der));
                    return Kit.register(s, certificate, null);
                }
                case ISSUED_CERTIFICATE:
                    return Operations.issued(s, CERTIFICATE_NAME);
                case OPAQUE_OBJECT: {
                    Item opaque = Item.structure(Tag.OPAQUE_OBJECT,
                        Item.enumeration(Tag.OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE),
                        Item.bytes(Tag.OPAQUE_DATA_VALUE, Kit.bytes(95, 64)));
                    return Kit.register(s, opaque, null);
                }
                case KEY_WITHOUT_VALUE: {
                    // A key block with no Key Value: the format, the algorithm
                    // and the length, and nothing else.
                    Item block = Item.structure(Tag.KEY_BLOCK,
                        Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
                        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256));
                    return Kit.register(s, Kit.makeKey(Tag.SYMMETRIC_KEY, block),
                        Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE)
                            .addItem(keyValueLocation()));
                }
                default:
                    throw new IllegalStateException(name());
            }
        }
    }

    /** Where the Key Value of {@link Fixture#KEY_WITHOUT_VALUE} is said to be. */
    private static Item keyValueLocation() {
        return Item.structure(Tag.KEY_VALUE_LOCATION,
            Item.text(Tag.KEY_VALUE_LOCATION_VALUE, "kmipkit-interop-elsewhere"),
            Item.enumeration(Tag.KEY_VALUE_LOCATION_TYPE, KeyValueLocationType.UNINTERPRETED_TEXT_STRING));
    }

    /** Revoke: the key was compromised, at a date the server is told. */
    private static void revokeAsCompromised(Session s, String id) throws Fail {
        Item reason = Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE),
            Item.text(Tag.REVOCATION_MESSAGE, "kmipkit interoperability test"));
        s.go("Revoke", new RevokeRequest().uniqueIdentifier(id).revocationReason(reason)
            .compromiseOccurrenceDate(EARLIER));
    }

    private static boolean isBoolean(Item attribute, boolean expected) {
        return Boolean.valueOf(expected).equals(attribute.booleanValue());
    }

    private static boolean isEnumeration(Item attribute, int expected) {
        Integer value = attribute.enumerationValue();
        return value != null && value == expected;
    }

    private static boolean isTrue(Item attribute) {
        return attribute != null && isBoolean(attribute, true);
    }

    private static boolean isFalse(Item attribute) {
        return attribute != null && isBoolean(attribute, false);
    }

    private static boolean isTheCertificateName(Item attribute) {
        return attribute.type() == ItemType.TEXT_STRING && CERTIFICATE_NAME.equals(attribute.textValue());
    }

    /** A certificate of an RSA-2048 key is longer than this. */
    private static boolean isOver500(Item attribute) {
        Integer length = attribute.integerValue();
        return length != null && length > 500;
    }

    private static boolean isX509(Item attribute) {
        return isEnumeration(attribute, CertificateType.X_509);
    }

    private static boolean isTheDateGiven(Item attribute) {
        Long date = attribute.dateTimeValue();
        return date != null && date == EARLIER;
    }

    private static boolean hasADigestValue(Item attribute) {
        byte[] value = Kit.childBytes(attribute, Tag.DIGEST_VALUE);
        return value != null && value.length > 0;
    }

    private static boolean isASymmetricKeyFormat(Item attribute) {
        return isEnumeration(attribute, KeyFormatType.RAW)
            || isEnumeration(attribute, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
    }

    private static boolean isAtLeastOne(Item attribute) {
        Integer generation = attribute.integerValue();
        return generation != null && generation >= 1;
    }

    /** An attribute the server sets; {@code expected} null when any value will do. */
    private record ServerAttribute(String row, int tag, Fixture fixture, Predicate<Item> expected) {}

    private static List<ServerAttribute> serverAttributes() {
        List<ServerAttribute> all = new ArrayList<>();
        all.add(new ServerAttribute("Activation Date", Tag.ACTIVATION_DATE, Fixture.ACTIVE_KEY, null));
        all.add(new ServerAttribute("Always Sensitive", Tag.ALWAYS_SENSITIVE, Fixture.NEW_KEY, Attributes::isFalse));
        all.add(new ServerAttribute("Certificate Attributes", Tag.CERTIFICATE_SUBJECT_CN, Fixture.CERTIFICATE,
            Attributes::isTheCertificateName));
        all.add(new ServerAttribute("Certificate Attributes", Tag.CERTIFICATE_ISSUER_CN, Fixture.CERTIFICATE,
            Attributes::isTheCertificateName));
        all.add(new ServerAttribute("Certificate Attributes", Tag.CERTIFICATE_SUBJECT_CN, Fixture.ISSUED_CERTIFICATE,
            Attributes::isTheCertificateName));
        all.add(new ServerAttribute("Certificate Length", Tag.CERTIFICATE_LENGTH, Fixture.CERTIFICATE,
            Attributes::isOver500));
        all.add(new ServerAttribute("Certificate Length", Tag.CERTIFICATE_LENGTH, Fixture.ISSUED_CERTIFICATE, null));
        all.add(new ServerAttribute("Certificate Type", Tag.CERTIFICATE_TYPE, Fixture.ISSUED_CERTIFICATE,
            Attributes::isX509));
        all.add(new ServerAttribute("Digital Signature Algorithm", Tag.DIGITAL_SIGNATURE_ALGORITHM,
            Fixture.ISSUED_CERTIFICATE, null));
        all.add(new ServerAttribute("X.509 Certificate Identifier", Tag.X_509_CERTIFICATE_IDENTIFIER,
            Fixture.ISSUED_CERTIFICATE, null));
        all.add(new ServerAttribute("X.509 Certificate Issuer", Tag.X_509_CERTIFICATE_ISSUER,
            Fixture.ISSUED_CERTIFICATE, null));
        all.add(new ServerAttribute("X.509 Certificate Subject", Tag.X_509_CERTIFICATE_SUBJECT,
            Fixture.ISSUED_CERTIFICATE, null));
        all.add(new ServerAttribute("Link", Tag.LINK, Fixture.KEY_CERTIFICATE, null));
        all.add(new ServerAttribute("Certificate Type", Tag.CERTIFICATE_TYPE, Fixture.CERTIFICATE, Attributes::isX509));
        all.add(new ServerAttribute("Compromise Date", Tag.COMPROMISE_DATE, Fixture.COMPROMISED_KEY, null));
        all.add(new ServerAttribute("Compromise Occurrence Date", Tag.COMPROMISE_OCCURRENCE_DATE,
            Fixture.COMPROMISED_KEY, Attributes::isTheDateGiven));
        all.add(new ServerAttribute("Cryptographic Algorithm", Tag.CRYPTOGRAPHIC_ALGORITHM, Fixture.NEW_KEY,
            a -> isEnumeration(a, CryptographicAlgorithm.AES)));
        all.add(new ServerAttribute("Cryptographic Domain Parameters", Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
            Fixture.EC_PRIVATE_KEY, a -> Kit.childEnumeration(a, Tag.RECOMMENDED_CURVE) == RecommendedCurve.P_256));
        all.add(new ServerAttribute("Cryptographic Length", Tag.CRYPTOGRAPHIC_LENGTH, Fixture.NEW_KEY,
            a -> a.integerValue() != null && a.integerValue() == 256));
        all.add(new ServerAttribute("Deactivation Date", Tag.DEACTIVATION_DATE, Fixture.DESTROYED_KEY, null));
        all.add(new ServerAttribute("Destroy Date", Tag.DESTROY_DATE, Fixture.DESTROYED_KEY, null));
        all.add(new ServerAttribute("Digest", Tag.DIGEST, Fixture.NEW_KEY, Attributes::hasADigestValue));
        all.add(new ServerAttribute("Digital Signature Algorithm", Tag.DIGITAL_SIGNATURE_ALGORITHM, Fixture.CERTIFICATE,
            null));
        all.add(new ServerAttribute("Extractable", Tag.EXTRACTABLE, Fixture.NEW_KEY, Attributes::isTrue));
        all.add(new ServerAttribute("Fresh", Tag.FRESH, Fixture.NEW_KEY, Attributes::isTrue));
        all.add(new ServerAttribute("Initial Date", Tag.INITIAL_DATE, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("Key Format Type", Tag.KEY_FORMAT_TYPE, Fixture.NEW_KEY,
            Attributes::isASymmetricKeyFormat));
        all.add(new ServerAttribute("Key Value Location", Tag.KEY_VALUE_LOCATION, Fixture.KEY_WITHOUT_VALUE,
            a -> Kit.itemEqual(a, keyValueLocation())));
        all.add(new ServerAttribute("Key Value Present", Tag.KEY_VALUE_PRESENT, Fixture.KEY_WITHOUT_VALUE,
            Attributes::isFalse));
        all.add(new ServerAttribute("Last Change Date", Tag.LAST_CHANGE_DATE, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("Lease Time", Tag.LEASE_TIME, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("Link", Tag.LINK, Fixture.EC_PRIVATE_KEY, null));
        all.add(new ServerAttribute("Never Extractable", Tag.NEVER_EXTRACTABLE, Fixture.NEW_KEY, Attributes::isFalse));
        all.add(new ServerAttribute("Object Type", Tag.OBJECT_TYPE, Fixture.NEW_KEY,
            a -> isEnumeration(a, ObjectType.SYMMETRIC_KEY)));
        all.add(new ServerAttribute("Opaque Data Type", Tag.OPAQUE_DATA_TYPE, Fixture.OPAQUE_OBJECT,
            a -> isEnumeration(a, OPAQUE_DATA_TYPE)));
        all.add(new ServerAttribute("Original Creation Date", Tag.ORIGINAL_CREATION_DATE, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("Random Number Generator", Tag.RANDOM_NUMBER_GENERATOR, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("Revocation Reason", Tag.REVOCATION_REASON, Fixture.COMPROMISED_KEY,
            a -> Kit.childEnumeration(a, Tag.REVOCATION_REASON_CODE) == RevocationReasonCode.KEY_COMPROMISE));
        all.add(new ServerAttribute("Rotate Date", Tag.ROTATE_DATE, Fixture.REPLACEMENT_KEY, null));
        all.add(new ServerAttribute("Rotate Generation", Tag.ROTATE_GENERATION, Fixture.REPLACEMENT_KEY,
            Attributes::isAtLeastOne));
        all.add(new ServerAttribute("Rotate Latest", Tag.ROTATE_LATEST, Fixture.REPLACEMENT_KEY, Attributes::isTrue));
        all.add(new ServerAttribute("Sensitive", Tag.SENSITIVE, Fixture.NEW_KEY, Attributes::isFalse));
        all.add(new ServerAttribute("State", Tag.STATE, Fixture.ACTIVE_KEY, a -> isEnumeration(a, State.ACTIVE)));
        all.add(new ServerAttribute("State", Tag.STATE, Fixture.DESTROYED_KEY,
            a -> isEnumeration(a, State.DESTROYED) || isEnumeration(a, State.DESTROYED_COMPROMISED)));
        all.add(new ServerAttribute("Unique Identifier", Tag.UNIQUE_IDENTIFIER, Fixture.NEW_KEY, null));
        all.add(new ServerAttribute("X.509 Certificate Identifier", Tag.X_509_CERTIFICATE_IDENTIFIER,
            Fixture.CERTIFICATE, null));
        all.add(new ServerAttribute("X.509 Certificate Issuer", Tag.X_509_CERTIFICATE_ISSUER, Fixture.CERTIFICATE,
            null));
        all.add(new ServerAttribute("X.509 Certificate Subject", Tag.X_509_CERTIFICATE_SUBJECT, Fixture.CERTIFICATE,
            null));
        return all;
    }

    private static void setByTheServer(Session s) {
        for (ServerAttribute wanted : serverAttributes()) {
            // The name of a standard tag is always known.
            String name = Kmip.tagName(wanted.tag());
            String made = wanted.fixture().sent;
            // [attributes/set-by-the-server]
            // The server sets the attribute by itself after that operation, with the value that
            // KMIP says it has then.
            // It makes 48 checks: Activation Date: set by the server: Activation Date after Create
            // (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after
            // Create (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN
            // after Register (Certificate, X.509, self-signed here) | Certificate Attributes: set
            // by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed
            // here) | and more.
            // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
            // It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
            // Create (AES-256); Activate (in the others change AttributeReference):
            //   <Operation type="Enumeration" value="GetAttributes"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <AttributeReference type="Enumeration" value="ActivationDate"/>
            //   </RequestPayload>
            s.check(AREA, wanted.row(), "set by the server: " + name + " after " + made,
                made + "; Get Attributes (" + name + ")", x -> setByTheServer(x, wanted));
        }
    }

    private static void setByTheServer(Session s, ServerAttribute wanted) throws Fail {
        // Before making an object a server may refuse to make.
        if (!Kmip.tagInVersion(wanted.tag(), s.version())) {
            throw new Fail(Outcome.notInVersion(
                Kmip.tagName(wanted.tag()) + " does not exist in KMIP " + s.version()));
        }
        Made made = wanted.fixture().make(s);
        String id = made.id();
        List<Item> found = readAttribute(s, id, Kit.makeReference(wanted.tag()));
        Item attribute = Kit.itemsGet(found, wanted.tag());
        if (attribute == null) {
            // Lease Time need not have a value ("SHALL always have a value:
            // No"): a server that gives no leases has none, and what it
            // answers to Obtain Lease says so.
            if (wanted.tag() == Tag.LEASE_TIME) {
                s.go("Obtain Lease", new ObtainLeaseRequest().uniqueIdentifier(id));
            }
            throw Fail.wrong("Get Attributes does not return the attribute");
        }
        s.note("the server's value: " + Kit.itemLine(attribute));
        if (wanted.tag() == Tag.LINK && made.publicKey() != null) {
            Session.ensure(Kit.itemsContain(found, Kit.makeLink(s, LinkType.PUBLIC_KEY_LINK, made.publicKey())),
                () -> "no Public Key Link to the public key: " + Kit.itemsLine(found));
        }
        if (wanted.tag() == Tag.UNIQUE_IDENTIFIER) {
            Session.ensure(id.equals(attribute.textValue()), () -> "the attribute is " + Kit.itemLine(attribute));
        }
        if (wanted.expected() != null) {
            // In KMIP 3.0 Revoke leaves the object Compromised whatever the
            // reason (6.1.51), and State only for a compromise (4.67).
            boolean compromised = wanted.tag() == Tag.STATE && isEnumeration(attribute, State.DESTROYED_COMPROMISED);
            Session.ensure(wanted.expected().test(attribute)
                && (!compromised || s.version() == KmipVersion.V3_0), () -> "the attribute is " + Kit.itemLine(attribute));
        }
    }

    // ---- Special cases

    /**
     * The attribute goes as an item the library does not check (addRaw): a
     * Rotate Name written as KMIP 3.0 writes it, a Text String, in a message
     * of a version where it is a structure or does not exist.
     */
    private static void rotateNameAsText(Session s) throws Fail {
        String value = "kmipkit-interop-rotated";
        if (s.version() == KmipVersion.V2_0) {
            throw new Fail(Outcome.notInVersion("Rotate Name does not exist in KMIP 2.0"));
        }
        io.github.kmipkit.Attributes attributes = new io.github.kmipkit.Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addRaw(Item.text(Tag.ROTATE_NAME, value))
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE);
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        // Read by hand: the library would refuse the answer for the same reason.
        Item payload = Kit.sendTolerant(s, "Get Attributes", requestFor(id, Kit.makeReference(Tag.ROTATE_NAME)));
        boolean found = false;
        for (Item field : payload.children()) {
            Item name = field.child(Tag.ROTATE_NAME);
            if (name != null && name.type() == ItemType.TEXT_STRING && value.equals(name.textValue())) {
                found = true;
            }
        }
        Session.ensure(found, () -> "Get Attributes returns " + Kit.itemLine(payload));
    }

    private static void archiveDate(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        s.go("Archive", new ArchiveRequest().uniqueIdentifier(id));
        Item found = Kit.attribute(s, id, Tag.ARCHIVE_DATE);
        Session.ensure(found != null, "Get Attributes does not return the attribute");
    }

    private static void shortIdentifierAsRead(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Item found = Kit.attribute(s, id, Tag.SHORT_UNIQUE_IDENTIFIER);
        Session.ensure(found != null && found.type() == ItemType.BYTE_STRING && found.bytesValue().length > 0,
            () -> "Get Attributes returns " + optionalLine(found));
    }

    /** Bytes as text between quotes, for a note; what is not printable ASCII is written as \xNN. */
    private static String quoted(byte[] bytes) {
        StringBuilder out = new StringBuilder("\"");
        for (byte b : bytes) {
            int c = b & 0xFF;
            if (c == '"' || c == '\\') {
                out.append('\\').append((char) c);
            } else if (c >= 0x20 && c < 0x7F) {
                out.append((char) c);
            } else {
                out.append(String.format("\\x%02x", c));
            }
        }
        return out.append('"').toString();
    }

    private static void shortIdentifierByHand(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Item payload = Kit.sendTolerant(s, "Get Attributes",
            requestFor(id, Kit.makeReference(Tag.SHORT_UNIQUE_IDENTIFIER)));
        Item attributes = payload.child(Tag.ATTRIBUTES);
        Item first = attributes != null ? attributes.at(0) : null;
        if (first == null || first.tag() != Tag.SHORT_UNIQUE_IDENTIFIER || first.type() != ItemType.BYTE_STRING) {
            throw Fail.wrong("Get Attributes returns " + Kit.itemLine(attributes));
        }
        byte[] identifier = first.bytesValue();
        s.note(identifier.length + " bytes: " + quoted(identifier));
        Session.ensure(identifier.length > 0, "the Short Unique Identifier is empty");
    }

    /** Get must not return the key value in the clear, where it returns that of an ordinary key. */
    private static void refusedInTheClear(Session s, String id) throws Fail {
        Kit.getBytes(s, Kit.createAes(s, 256, Kit.CIPHER_USAGE));
        GetResponse got;
        try {
            got = s.go("Get", new GetRequest().uniqueIdentifier(id));
        } catch (Fail failure) {
            if (!failure.wasRefused()) {
                throw failure;
            }
            s.note("Get is refused with " + failure.refusalReason());
            return;
        }
        throw Fail.wrong("Get returns " + Kit.describe(got.object()));
    }

    /** Create with one Boolean attribute; then either Get must be refused ({@code thenRead} 0) or the attribute {@code thenRead} must be true. */
    private static void protectedKey(Session s, int createdWith, boolean value, int thenRead) throws Fail {
        String id = createWith(s, Item.bool(createdWith, value));
        if (thenRead == 0) {
            refusedInTheClear(s, id);
            return;
        }
        Item found = Kit.attribute(s, id, thenRead);
        Session.ensure(isTrue(found), () -> "Get Attributes returns " + optionalLine(found));
    }

    private static void freshAfterGet(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Kit.get(s, id);
        Item found = Kit.attribute(s, id, Tag.FRESH);
        Session.ensure(isFalse(found), () -> "Get Attributes returns " + optionalLine(found));
    }

    private static void encryptOnce(Session s, String id, int nonce) throws Fail {
        s.go("Encrypt", new EncryptRequest().uniqueIdentifier(id).data(Kit.bytes(96, 16))
            .cryptographicParameters(Operations.gcm()).ivCounterNonce(Kit.bytes(nonce, 12)));
    }

    private static void usageLimitsCount(Session s) throws Fail {
        String id = createWith(s, usageLimits(2));
        Kit.activate(s, id);
        encryptOnce(s, id, 97);
        encryptOnce(s, id, 98);
        Fail third = null;
        try {
            encryptOnce(s, id, 99);
        } catch (Fail failure) {
            third = failure;
        }
        Item found = Kit.attribute(s, id, Tag.USAGE_LIMITS);
        s.note("after three uses: " + optionalLine(found));
        if (third == null) {
            throw Fail.wrong("a key limited to two uses encrypted three times");
        }
        s.note("the third Encrypt is refused with " + Operations.refusal(third));
        // 2.1 §4.59: the count is of the uses that remain.
        Item count = found != null ? found.child(Tag.USAGE_LIMITS_COUNT) : null;
        Session.ensure(count != null && Long.valueOf(0).equals(count.longValue()),
            "the Usage Limits Count is not 0 after the two uses");
    }

    private static void activationDateInThePast(Session s) throws Fail {
        String id = createWith(s, Item.dateTime(Tag.ACTIVATION_DATE, EARLIER));
        Kit.expectState(s, id, State.ACTIVE);
    }

    private static void specialCases(Session s) {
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
        s.check(AREA, "Rotate Name", "written as a Text String, as KMIP 3.0 writes it",
            "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand",
            Attributes::rotateNameAsText);

        // [attributes/archive-date]
        // A key that was archived has the date of it.
        // KMIP: Archive (6.1.4); Archive Date (4.5).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Archive"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(AREA, "Archive Date", "set by the server: Archive Date after Archive",
            "Create (AES-256); Archive; Get Attributes (Archive Date)", Attributes::archiveDate);

        // [attributes/short-unique-identifier/set-by-the-server-as-the-library]
        // The key has a Short Unique Identifier, as bytes, which the library reads.
        // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
        //   </RequestPayload>
        s.check(AREA, "Short Unique Identifier", "set by the server, as the library reads it",
            "Create (AES-256); Get Attributes (Short Unique Identifier)", Attributes::shortIdentifierAsRead);
        // [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
        // The key has a Short Unique Identifier, and it is not empty, though it comes as text where
        // KMIP has bytes.
        // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
        //   </RequestPayload>
        s.check(AREA, "Short Unique Identifier",
            "set by the server, accepting a Text String where the standard has a Byte String",
            "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand",
            Attributes::shortIdentifierByHand);

        // [attributes/sensitive]
        // Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives
        // one that was not.
        // KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1,
        // 6.1.25 in 3.0).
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
        s.check(AREA, "Sensitive", "a sensitive key is not returned in the clear",
            "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, "
                + "which must fail",
            x -> protectedKey(x, Tag.SENSITIVE, true, 0));
        // [attributes/always-sensitive]
        // A key that was made Sensitive is Always Sensitive.
        // KMIP: Always Sensitive (4.3).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
        //   </RequestPayload>
        s.check(AREA, "Always Sensitive", "true for a key created sensitive",
            "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
            x -> protectedKey(x, Tag.SENSITIVE, true, Tag.ALWAYS_SENSITIVE));
        // [attributes/extractable]
        // Get refuses a key that was made not Extractable, and gives one that was not.
        // KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
        // in 3.0).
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
        s.check(AREA, "Extractable", "a key that is not extractable is not returned",
            "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the "
                + "first, which must fail",
            x -> protectedKey(x, Tag.EXTRACTABLE, false, 0));
        // [attributes/never-extractable]
        // A key that was made not Extractable is Never Extractable.
        // KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="NeverExtractable"/>
        //   </RequestPayload>
        s.check(AREA, "Never Extractable", "true for a key created not extractable",
            "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
            x -> protectedKey(x, Tag.EXTRACTABLE, false, Tag.NEVER_EXTRACTABLE));

        // [attributes/fresh]
        // Fresh is false once a Get has given the key.
        // KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Fresh"/>
        //   </RequestPayload>
        s.check(AREA, "Fresh", "false once the key has been returned",
            "Create (AES-256); Get; Get Attributes (Fresh)", Attributes::freshAfterGet);
        // [attributes/usage-limits]
        // A key for two objects encrypts two and refuses the third, and its count goes down.
        // KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and
        // 2.1, 6.1.23 in 3.0).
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
        s.check(AREA, "Usage Limits", "the count goes down with use",
            "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) "
                + "three times; Get Attributes (Usage Limits)",
            Attributes::usageLimitsCount);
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
        s.check(AREA, "Activation Date", "a date in the past at Create makes the key Active",
            "Create (AES-256, Activation Date in the past); Get Attributes (State)",
            Attributes::activationDateInThePast);
    }
}
