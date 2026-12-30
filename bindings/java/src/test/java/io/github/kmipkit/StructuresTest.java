package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.lang.foreign.MemorySegment;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** The structures built from named fields, and what the library checks before sending. */
class StructuresTest {

    @Test
    void cryptographicParametersHaveTheFieldsGiven() {
        Item gcm = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .tagLength(16)
            .randomIv(true)
            .pSource(new byte[] {1, 2})
            .item();
        assertEquals(Tag.CRYPTOGRAPHIC_PARAMETERS, gcm.tag());
        assertEquals(4, gcm.count());
        assertEquals(BlockCipherMode.GCM, gcm.child(Tag.BLOCK_CIPHER_MODE).enumerationValue());
        assertEquals(16, gcm.child(Tag.TAG_LENGTH).integerValue());
        assertEquals(Boolean.TRUE, gcm.child(Tag.RANDOM_IV).booleanValue());
        assertArrayEquals(new byte[] {1, 2}, gcm.child(Tag.P_SOURCE).bytesValue());
        // Nothing set is an empty structure, and null leaves a field out.
        assertEquals(0, new CryptographicParameters().item().count());
        assertEquals(0, new CryptographicParameters().tagLength(16).tagLength(null).item().count());
    }

    @Test
    void theStructuresOfEveryProgram() {
        Item name = Structures.name("backup");
        assertEquals(Tag.NAME, name.tag());
        assertEquals("backup", name.child(Tag.NAME_VALUE).textValue());
        assertNotNull(name.child(Tag.NAME_TYPE));

        Item reason = Structures.revocationReason(RevocationReasonCode.KEY_COMPROMISE, "lost");
        assertEquals(Tag.REVOCATION_REASON, reason.tag());
        assertEquals(RevocationReasonCode.KEY_COMPROMISE,
            reason.child(Tag.REVOCATION_REASON_CODE).enumerationValue());
        assertEquals("lost", reason.child(Tag.REVOCATION_MESSAGE).textValue());
        assertNull(Structures.revocationReason(RevocationReasonCode.UNSPECIFIED).child(Tag.REVOCATION_MESSAGE));

        Item domain = Structures.cryptographicDomainParameters(RecommendedCurve.P_256, 0);
        assertEquals(Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS, domain.tag());
        assertEquals(1, domain.count());

        byte[] material = new byte[32];
        Item block = Structures.keyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256);
        assertEquals(Tag.KEY_BLOCK, block.tag());
        assertArrayEquals(material, block.find(Tag.KEY_MATERIAL).bytesValue());
        assertEquals(256, block.child(Tag.CRYPTOGRAPHIC_LENGTH).integerValue());
        assertEquals(Tag.SYMMETRIC_KEY, Structures.symmetricKey(block).tag());
        assertEquals(Tag.PRIVATE_KEY, Structures.privateKey(block).tag());
        assertEquals(Tag.PUBLIC_KEY, Structures.publicKey(block).tag());
        Item secret = Structures.secretData(SecretDataType.PASSWORD,
            Structures.keyBlock(KeyFormatType.OPAQUE, "a password".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertEquals(Tag.SECRET_DATA, secret.tag());
        assertEquals(SecretDataType.PASSWORD, secret.child(Tag.SECRET_DATA_TYPE).enumerationValue());
        Item certificate = Structures.certificate(CertificateType.X_509, new byte[] {0x30, 0});
        assertEquals(Tag.CERTIFICATE, certificate.tag());
        assertArrayEquals(new byte[] {0x30, 0}, certificate.child(Tag.CERTIFICATE_VALUE).bytesValue());
        // The block given is not changed: an item is a value.
        assertEquals(Tag.KEY_BLOCK, block.tag());
    }

    @Test
    void whatIsNotAStructureIsRefused() {
        assertEquals(ErrorKind.INVALID_ARGUMENT,
            assertThrows(KmipException.class, () -> Structures.revocationReason(0)).kind());
        assertEquals(ErrorKind.INVALID_ARGUMENT,
            assertThrows(KmipException.class, () -> Structures.keyBlock(0, new byte[1])).kind());
        assertEquals(ErrorKind.INVALID_ARGUMENT, assertThrows(KmipException.class,
            () -> Structures.symmetricKey(Item.text(Tag.NAME_VALUE, "not a key block"))).kind());
        assertEquals(ErrorKind.INVALID_ARGUMENT,
            assertThrows(KmipException.class, () -> Structures.name("a\0b")).kind());
    }

    @Test
    void protocolVersionsAreReadAndWritten() {
        Item item = new ProtocolVersion(1, 4).item();
        ProtocolVersion read = ProtocolVersion.of(item);
        assertEquals(new ProtocolVersion(1, 4), read);
        assertEquals("1.4", read.toString());
        assertEquals(Optional.empty(), read.kmipVersion());
        ProtocolVersion latest = ProtocolVersion.of(KmipVersion.V2_1);
        assertEquals("2.1", latest.toString());
        assertEquals(Optional.of(KmipVersion.V2_1), latest.kmipVersion());
        assertTrue(read.compareTo(latest) < 0);
        assertEquals(List.of(latest, read), ProtocolVersion.all(List.of(latest.item(), item)));
        assertEquals(ErrorKind.INVALID_ARGUMENT,
            assertThrows(KmipException.class, () -> ProtocolVersion.of(Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2))).kind());
        assertThrows(IllegalArgumentException.class, () -> new ProtocolVersion(256, 0));
    }

    @Test
    void eachCosmianCertificateAttributeHasAPlaceOfItsOwn() throws ReflectiveOperationException {
        Set<Integer> places = new HashSet<>();
        for (Method setter : Cosmian.CertificateAttributes.class.getMethods()) {
            if (Modifier.isStatic(setter.getModifiers())
                || setter.getReturnType() != Cosmian.CertificateAttributes.class) {
                continue;
            }
            Object attributes = setter.invoke(new Cosmian.CertificateAttributes(), "a value");
            Item item = ((Cosmian.CertificateAttributes) attributes).item();
            List<Integer> given = IntStream.range(0, item.count())
                .filter(at -> item.at(at).textValue().equals("a value")).boxed().toList();
            assertEquals(1, given.size(), setter.getName());
            places.addAll(given);
        }
        assertEquals(24, places.size());
    }

    @Test
    void cosmianCertificateAttributesAreThoseOfC() {
        Item subject = new Cosmian.CertificateAttributes()
            .subjectCn("backup-signer")
            .subjectO("Example")
            .subjectC("ES")
            .issuerDnQualifier("z")
            .item();
        assertEquals(Cosmian.Tag.CERTIFICATE_ATTRIBUTES, subject.tag());
        assertEquals(24, subject.count());
        assertEquals("backup-signer", subject.at(0).textValue());
        assertEquals("", subject.at(2).textValue());
        assertEquals("z", subject.at(23).textValue());
        assertEquals(24, Cosmian.CertificateAttributes.subject("a").item().count());

        // The same item as C's kmip_item_cosmian_certificate_attributes.
        try (Marshal marshal = new Marshal()) {
            MemorySegment c = marshal.sized(Structs.KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES);
            c.set(ADDRESS, Layouts.offset(Structs.KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES, "subject_cn"),
                marshal.cText("backup-signer", "cn"));
            c.set(ADDRESS, Layouts.offset(Structs.KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES, "subject_o"),
                marshal.cText("Example", "o"));
            c.set(ADDRESS, Layouts.offset(Structs.KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES, "subject_c"),
                marshal.cText("ES", "c"));
            c.set(ADDRESS, Layouts.offset(Structs.KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES, "issuer_dn_qualifier"),
                marshal.cText("z", "dn"));
            Item fromC = Item.owned(Native.kmip_item_cosmian_certificate_attributes(c), "C's");
            assertEquals(fromC, subject);
        }
    }

    @Test
    void requiredFieldsAreCheckedAndUnknownValuesSent() {
        AtomicInteger sent = new AtomicInteger();
        Client client = Client.over(request -> {
            sent.incrementAndGet();
            throw new IllegalStateException("no server");
        }, KmipVersion.V2_1);
        try (client) {
            // A field KMIP requires is checked before anything is sent.
            KmipException missing = assertThrows(KmipException.class, () -> client.create(new CreateRequest()));
            assertEquals(ErrorKind.INVALID_ARGUMENT, missing.kind());
            assertTrue(missing.nothingWasSent());
            KmipException noBlock = assertThrows(KmipException.class,
                () -> client.register(new RegisterRequest().objectType(ObjectType.SYMMETRIC_KEY)));
            assertTrue(noBlock.nothingWasSent(), noBlock.toString());
            assertEquals(0, sent.get());

            // A value no version defines (a vendor's, a later one's) is sent
            // as it is: the server decides.
            CreateRequest unknown = new CreateRequest().objectType(12345);
            client.validateRequest(unknown);
            assertThrows(KmipException.class, () -> client.create(unknown));
            assertEquals(1, sent.get());
            String preview = client.previewRequest(unknown);
            assertTrue(preview.contains("12345") || preview.contains("3039"), preview);
        }
    }

    /** A link is a Link in 2.x and the attribute of its kind in 3.0, and reads back the same. */
    @Test
    void aLinkIsWrittenAsEachVersionHasIt() {
        int replacement = io.github.kmipkit.spec.LinkType.REPLACEMENT_OBJECT_LINK;
        assertEquals(Tag.LINK, Item.linkTag(replacement, KmipVersion.V2_1));
        assertEquals(Tag.REPLACEMENT_OBJECT_LINK, Item.linkTag(replacement, KmipVersion.V3_0));
        assertEquals(Tag.DERIVED_OBJECT_LINK,
            Item.linkTag(io.github.kmipkit.spec.LinkType.DERIVED_KEY_LINK, KmipVersion.V3_0));
        for (KmipVersion version : List.of(KmipVersion.V2_0, KmipVersion.V2_1, KmipVersion.V3_0)) {
            Item link = Item.link(replacement, "new-key", version);
            assertEquals(Item.linkTag(replacement, version), link.tag());
            assertEquals(java.util.Optional.of(new Item.Link(replacement, "new-key")), link.asLink());
        }
        assertTrue(Item.text(Tag.NAME, "x").asLink().isEmpty());
        assertEquals(Id.of("new-key"),
            new io.github.kmipkit.types.Link().linkedObject("new-key").linkedObject());
    }
}
