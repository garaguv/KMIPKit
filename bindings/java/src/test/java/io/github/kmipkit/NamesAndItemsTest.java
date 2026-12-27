package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Extensions;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What needs no server: names, items, attributes (tests/c/abi.c, first part). */
class NamesAndItemsTest {
    @Test
    void namesAndStatuses() {
        assertEquals("OK", Kmip.statusName(0));
        assertEquals("TIMEOUT", Kmip.statusName(ErrorKind.TIMEOUT.number()));
        assertEquals("INVALID_ARGUMENT", Kmip.statusName(ErrorKind.INVALID_ARGUMENT.number()));
        assertNull(Kmip.statusName(999));
        assertEquals("Unique Identifier", Kmip.tagName(Tag.UNIQUE_IDENTIFIER));
        assertNull(Kmip.tagName(0x123456));
        assertEquals("Symmetric Key", Kmip.valueName(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY));
        assertEquals("Re-key", Kmip.valueName(Tag.OPERATION, Operation.RE_KEY));
        assertEquals("Encrypt", Kmip.valueName(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT));
        assertNull(Kmip.valueName(Tag.OBJECT_TYPE, 0x7777));
        assertNull(Kmip.valueName(Tag.NAME_VALUE, 1));
        assertTrue(Kmip.tagInVersion(Tag.UNIQUE_IDENTIFIER, KmipVersion.V2_0));
        assertTrue(Kmip.tagInVersion(Tag.ROTATE_NAME, KmipVersion.V2_1));
        assertFalse(Kmip.tagInVersion(Tag.ROTATE_NAME, KmipVersion.V2_0));
        assertFalse(Kmip.tagInVersion(0x123456, KmipVersion.V2_0));
        assertTrue(Kmip.libraryVersion().length() >= 5);
        assertEquals("Cosmian KMS", Kmip.vendorProduct("cosmian"));
        assertNull(Kmip.vendorProduct("no such product"));
        assertTrue(Kmip.vendorProducts().contains("Cosmian KMS"));
        VendorEntry tag = Kmip.vendorTags("cosmian").stream()
            .filter(entry -> "CertificateAttributes".equals(entry.wireName())).findFirst().orElseThrow();
        assertEquals(new VendorEntry(Kmip.vendorTag("Cosmian KMS", "CertificateAttributes"), "Certificate Attributes",
            "CertificateAttributes", io.github.kmipkit.spec.ItemType.STRUCTURE, null, java.util.List.of(), "5.30.0",
            false, null), tag);
        VendorEntry value = Kmip.vendorValues("cosmian").stream()
            .filter(entry -> "GCMSIV".equals(entry.wireName())).findFirst().orElseThrow();
        assertEquals("Block Cipher Mode", value.enumeration());
        assertEquals(java.util.List.of(io.github.kmipkit.spec.Tag.BLOCK_CIPHER_MODE), value.tags());
        assertEquals(java.util.List.of(), Kmip.vendorTags("no such product"));
        assertEquals(Cosmian.Tag.CERTIFICATE_ATTRIBUTES, Kmip.vendorTag("Cosmian KMS", "CertificateAttributes"));
        assertEquals(0, Kmip.vendorTag("Cosmian KMS", "NoSuchTag"));
        assertTrue(Cosmian.Tag.CERTIFICATE_ATTRIBUTES >= Extensions.TAG_FIRST
            && Cosmian.Tag.CERTIFICATE_ATTRIBUTES <= Extensions.TAG_LAST);
        assertTrue(Integer.compareUnsigned(Cosmian.BlockCipherMode.GCM_SIV, Extensions.ENUMERATION_FIRST) >= 0);
        assertEquals(0, Kmip.vendorValue("Cosmian KMS", Tag.BLOCK_CIPHER_MODE, "NoSuchMode"));

        int both = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
        assertEquals("Encrypt | Decrypt", Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, both));
        assertEquals("0", Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 0));
        assertEquals("Encrypt | 0x80000000", Kmip.maskDescribe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 0x80000004));
        assertNull(Kmip.maskDescribe(Tag.OBJECT_TYPE, 1));
    }

    @Test
    void items() {
        Item parameters = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS,
            Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
            Item.integer(Tag.TAG_LENGTH, 16),
            Item.text(Tag.NAME_VALUE, "héllo"));
        // An item is checked by the library when it is used.
        assertThrows(KmipException.class, () -> Item.structure(0x12).encode(Encoding.TTLV));

        // The identifier of an object has the type its version gives it.
        assertEquals(ItemType.TEXT_STRING,
            Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, "a-key", KmipVersion.V2_1).type());
        assertEquals(ItemType.IDENTIFIER,
            Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, "a-key", KmipVersion.V3_0).type());
        Item mask = Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        assertEquals(ItemType.INTEGER, mask.type());
        assertEquals(12, mask.integerValue());

        assertEquals(Tag.CRYPTOGRAPHIC_PARAMETERS, parameters.tag());
        assertEquals(ItemType.STRUCTURE, parameters.type());
        assertEquals(3, parameters.count());
        assertEquals(BlockCipherMode.GCM, parameters.child(Tag.BLOCK_CIPHER_MODE).enumerationValue());
        assertEquals(16, parameters.at(1).integerValue());
        assertNull(parameters.at(0).integerValue());
        assertNull(parameters.at(3));
        assertEquals("héllo", parameters.find(Tag.NAME_VALUE).textValue());
        assertArrayEquals("héllo".getBytes(StandardCharsets.UTF_8),
            parameters.at(2).textValue().getBytes(StandardCharsets.UTF_8));

        // The three encodings, there and back.
        for (Encoding encoding : Encoding.values()) {
            Item decoded = Item.decode(encoding, parameters.encode(encoding));
            assertEquals(parameters, decoded, encoding.toString());
            assertEquals(BlockCipherMode.GCM, decoded.at(0).enumerationValue());
        }
        assertTrue(parameters.describe().contains("GCM"));
        assertEquals(parameters.hashCode(),
            Item.decode(Encoding.TTLV, parameters.encode(Encoding.TTLV)).hashCode());

        // JSON and XML with the names a vendor uses, and with numbers.
        Item theirs = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY));
        Naming names = new Naming().vendor("cosmian").vendorNames(true).hexadecimalEnumerations(true);
        for (Encoding encoding : Encoding.values()) {
            byte[] plain = theirs.encode(encoding);
            byte[] named = theirs.encode(encoding, names);
            if (encoding != Encoding.TTLV) {
                String text = new String(named, StandardCharsets.UTF_8);
                assertTrue(text.contains("CertificateAttributes"), text);
                assertTrue(text.contains("0x00000002") && !text.contains("SymmetricKey"), text);
                String plainText = new String(plain, StandardCharsets.UTF_8);
                assertFalse(plainText.contains("CertificateAttributes"), plainText);
                assertTrue(plainText.contains("SymmetricKey"), plainText);
            }
            Item back = Item.decode(encoding, named, names);
            assertEquals(Cosmian.Tag.CERTIFICATE_ATTRIBUTES, back.tag());
            assertEquals(1, back.count());
            if (encoding != Encoding.TTLV) {
                // Without the vendor, its name means nothing.
                KmipException refused = assertThrows(KmipException.class, () -> Item.decode(encoding, named));
                assertEquals(ErrorKind.INVALID_ARGUMENT, refused.kind());
            }
        }
        KmipException unknown = assertThrows(KmipException.class,
            () -> theirs.encode(Encoding.JSON, new Naming().vendor("no such product")));
        assertEquals(ErrorKind.INVALID_ARGUMENT, unknown.kind());

        // The text for a person names what is the vendor's only when told whose.
        assertFalse(theirs.describe().contains("Certificate Attributes"));
        assertTrue(theirs.describe(names).startsWith("Certificate Attributes\n"), theirs.describe(names));
        assertEquals(theirs.describe(), theirs.describe(null));
        assertThrows(IllegalArgumentException.class,
            () -> theirs.describe(new Naming().vendor("no such product")));

        // An item read within limits: its size in bytes, and how deep it nests.
        for (Encoding encoding : Encoding.values()) {
            byte[] whole = theirs.encode(encoding);
            assertEquals(theirs, Item.decode(encoding, whole, null, whole.length, 2));
            assertEquals(theirs, Item.decode(encoding, whole, null, 0, 0));
            KmipException large = assertThrows(KmipException.class,
                () -> Item.decode(encoding, whole, null, whole.length - 1, 0));
            assertEquals(ErrorKind.INVALID_ARGUMENT, large.kind());
            KmipException deep = assertThrows(KmipException.class,
                () -> Item.decode(encoding, whole, null, 0, 1));
            assertEquals(ErrorKind.INVALID_ARGUMENT, deep.kind());
            assertThrows(IllegalArgumentException.class, () -> Item.decode(encoding, whole, null, -1, 0));
        }

        // What is not KMIP is an error with a message, not a crash.
        KmipException garbage = assertThrows(KmipException.class,
            () -> Item.decode(Encoding.TTLV, new byte[] {1, 2, 3}));
        assertEquals(ErrorKind.INVALID_ARGUMENT, garbage.kind());
        assertEquals(ErrorKind.INVALID_ARGUMENT.number(), garbage.status());
        assertFalse(garbage.getMessage().isEmpty());
    }

    /** What was read deeper than a message is sent is handed back to the library all the same. */
    @Test
    void anItemReadDeepIsUsed() {
        String xml = "<SymmetricKey><KeyBlock><KeyFormatType type=\"Enumeration\" value=\"Raw\"/><KeyValue>"
            + "<KeyMaterial type=\"ByteString\" value=\"010203\"/><Attributes><Attribute>"
            + "<VendorIdentification type=\"TextString\" value=\"acme\"/>"
            + "<AttributeName type=\"TextString\" value=\"deep\"/>"
            + "<AttributeValue>".repeat(70) + "</AttributeValue>".repeat(70)
            + "</Attribute></Attributes></KeyValue></KeyBlock></SymmetricKey>";
        Item key = Item.decode(Encoding.XML, xml.getBytes(StandardCharsets.UTF_8), null, 0, 100);
        assertTrue(key.describe().startsWith("SymmetricKey\n"), key.describe());
        assertTrue(key.toString().contains("Symmetric"), key.toString());
        assertTrue(key.asLink().isEmpty());
        assertEquals(ObjectType.SYMMETRIC_KEY, Starts.register(key).objectType());
        assertArrayEquals(new byte[] {1, 2, 3}, Kmip.objectKeyBytes(key, KmipVersion.V2_1));
        assertEquals("deep", io.github.kmipkit.types.VendorAttribute.of(key.find(Tag.ATTRIBUTE)).attributeName());
    }

    @Test
    void itemsAreValues() {
        Item key = Item.bytes(Tag.KEY_MATERIAL, new byte[] {1, 2, 3});
        assertEquals(key, Item.bytes(Tag.KEY_MATERIAL, new byte[] {1, 2, 3}));
        assertNotEquals(key, Item.bytes(Tag.KEY_MATERIAL, new byte[] {1, 2, 4}));
        // The bytes of a key are not printed.
        assertFalse(key.toString().contains("010203"), key.toString());
        byte[] copy = key.bytesValue();
        copy[0] = 9;
        assertEquals(1, key.bytesValue()[0]);
        Item password = Item.text(Tag.PASSWORD, "secret");
        assertFalse(password.toString().contains("secret"), password.toString());
        assertEquals(978307200L, Item.dateTime(Tag.ACTIVATION_DATE, 978307200L).dateTimeValue());
        assertEquals(Long.MAX_VALUE, Item.longInteger(Tag.USAGE_LIMITS_TOTAL, Long.MAX_VALUE).longValue());
        assertEquals(true, Item.bool(Tag.SENSITIVE, true).booleanValue());
        assertEquals(60, Item.interval(Tag.LEASE_TIME, 60).intervalValue());
    }

    @Test
    void itemsPrintTheNamesOfTheirValues() {
        // An enumeration by the name of its value, a vendor's in hexadecimal.
        assertEquals("State=Pre-Active", Item.enumeration(Tag.STATE, io.github.kmipkit.spec.State.PRE_ACTIVE).toString());
        assertEquals("State=0x80000001", Item.enumeration(Tag.STATE, 0x80000001).toString());
        // A mask by the names of its bits; a number that is not a mask as it is.
        assertEquals("Cryptographic Usage Mask=Encrypt | Decrypt",
            Item.integer(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).toString());
        assertEquals("Cryptographic Length=256", Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256).toString());
        Item name = new Attributes().addName("k").items().get(0);
        assertEquals("Name{Name Value=k, Name Type=Uninterpreted Text String}", name.toString());
    }

    @Test
    void aTextOnSeveralLinesStaysOnItsLine() {
        // As describe() writes it: the line break escaped, a structure still
        // one, the next item still the next.
        Item text = Item.text(Tag.NAME_VALUE, "line1\nline2");
        assertEquals("Name Value=line1\\nline2", text.toString());
        assertEquals("NameValue: line1\\nline2\n", text.describe());
        Item name = new Attributes().addName("a\r\n\tb\u001b c:\\k\u2028").items().get(0);
        assertEquals("Name{Name Value=a\\r\\n\\tb\\u{1b} c:\\\\k\\u{2028}, Name Type=Uninterpreted Text String}",
            name.toString());
        assertEquals("Name\n  NameValue: a\\r\\n\\tb\\u{1b} c:\\\\k\\u{2028}\n  NameType: UninterpretedTextString\n",
            name.describe());
        assertEquals("Name Value=clé ☃", Item.text(Tag.NAME_VALUE, "clé ☃").toString());
    }

    @Test
    void attributes() {
        Attributes attributes = new Attributes()
            .addName("a key")
            .addBoolean(Tag.SENSITIVE, true)
            .addDateTime(Tag.ACTIVATION_DATE, 978307200L)
            .addItem(Item.text(Tag.OBJECT_GROUP, "group"));
        assertThrows(NullPointerException.class, () -> attributes.addText(Tag.OBJECT_GROUP, null));
        assertEquals(4, attributes.size());
        assertEquals(true, attributes.first(Tag.SENSITIVE).booleanValue());
        assertNull(attributes.first(Tag.STATE));
        assertEquals(Tag.ACTIVATION_DATE, attributes.at(2).tag());
        assertEquals("a key", attributes.name());
        assertEquals(attributes, new Attributes()
            .addName("a key")
            .addBoolean(Tag.SENSITIVE, true)
            .addDateTime(Tag.ACTIVATION_DATE, 978307200L)
            .addItem(Item.text(Tag.OBJECT_GROUP, "group")));
    }

    @Test
    void identifiersAndData() {
        assertEquals(IdKind.TEXT, Id.of("a").kind());
        assertEquals(IdKind.NAME, Id.name("a").kind());
        OperationData data = OperationData.of(new byte[] {1, 2, 3});
        assertFalse(data.toString().contains("010203"), data.toString());
    }

    /** An item that was read is written again, though C text cannot hold what is in it. */
    @Test
    void aTextWithANulIsWrittenAgain() {
        for (Item text : List.of(Item.text(Tag.COMMENT, "a\0b"), Item.identifier(Tag.COMMENT, "a\0b"),
                Item.reference(Tag.COMMENT, "a\0b"), Item.nameReference(Tag.COMMENT, "\0"))) {
            Item item = Item.structure(Tag.ATTRIBUTES, text);
            for (Encoding encoding : List.of(Encoding.TTLV, Encoding.JSON)) {
                byte[] bytes = item.encode(encoding);
                Item read = Item.decode(encoding, bytes);
                assertEquals(item, read);
                assertArrayEquals(bytes, read.encode(encoding));
            }
        }
    }

    /** What is wrong with a document, and where, as values. */
    @Test
    void aDocumentThatIsWrongSaysWhereAsValues() {
        // A BatchCount, an integer, of 3 bytes.
        byte[] ttlv = {0x42, 0, 0x0D, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0};
        ErrorValues values = assertThrows(KmipException.class, () -> Item.decode(Encoding.TTLV, ttlv))
            .values().orElseThrow();
        assertEquals(TtlvProblem.INVALID_LENGTH, values.ttlvProblem());
        // One of a newer library is not taken for none.
        assertEquals(TtlvProblem.UNKNOWN, TtlvProblem.of(99));
        assertEquals(null, TtlvProblem.of(0));
        assertEquals(3, values.ttlvValue());
        assertEquals(io.github.kmipkit.spec.ItemType.INTEGER, values.foundType().intValue());
        // What the failure does not say is null, and not a 0.
        assertEquals(null, values.expectedTag());
        assertEquals(null, values.expectedType());
        assertTrue(values.ttlvOffset() >= 0, values.toString());
        byte[] json = "{\"tag\":\"RequestMessage\",\"value\":[{\"tag\":\"BatchCount\",\"type\":\"Integer\",\"value\":\"x\"}]}"
            .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        values = assertThrows(KmipException.class, () -> Item.decode(Encoding.JSON, json)).values().orElseThrow();
        assertEquals("RequestMessage/BatchCount", values.itemPath());
        assertFalse(values.problem().isEmpty());
        assertEquals(-1, values.ttlvOffset());
    }
}
