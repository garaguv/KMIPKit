package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AdjustmentType;
import io.github.kmipkit.spec.AlternativeNameType;
import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.AttestationType;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.DerivationMethod;
import io.github.kmipkit.spec.EndpointRole;
import io.github.kmipkit.spec.InteropFunction;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.NameType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.ResultStatus;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.SplitKeyMethod;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.WrappingMethod;
import io.github.kmipkit.types.Certificate;
import io.github.kmipkit.types.CredentialDevice;
import io.github.kmipkit.types.CredentialUsernameAndPassword;
import io.github.kmipkit.types.CryptographicDomainParameters;
import io.github.kmipkit.types.KeyBlock;
import io.github.kmipkit.types.KeyInformation;
import io.github.kmipkit.types.KeyWrappingSpecification;
import io.github.kmipkit.types.MessageExtension;
import io.github.kmipkit.types.Name;
import io.github.kmipkit.types.Nonce;
import io.github.kmipkit.types.RequestBatchItem;
import io.github.kmipkit.types.RequestHeader;
import io.github.kmipkit.types.RequestMessage;
import io.github.kmipkit.types.ResponseBatchItem;
import io.github.kmipkit.types.ResponseHeader;
import io.github.kmipkit.types.ResponseMessage;
import io.github.kmipkit.types.RevocationReason;
import io.github.kmipkit.types.SymmetricKey;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The common tests: one for each case of {@code tests/common/cases.txt}, under
 * the same name in every language (docs/testing.md#the-common-tests). Those that
 * were here before are in the other files.
 */
class CommonCasesTest {
    /** A client over a transport of the program, which keeps the messages it is given. */
    private static final class InMemory implements AutoCloseable {
        final List<Item> sent = new ArrayList<>();
        final Client client;

        InMemory() {
            this(KmipVersion.V2_1);
        }

        InMemory(KmipVersion version) {
            client = Client.over(this::exchange, version);
        }

        private byte[] exchange(byte[] request) {
            sent.add(Item.decode(Encoding.TTLV, request));
            return Kmip.respond(new Handler(), request).reply();
        }

        /** The Unique Identifier of each request of the message sent; null if it has none. */
        List<String> identifiers() {
            return sent.get(0).childrenWith(Tag.BATCH_ITEM).stream()
                .map(each -> each.child(Tag.REQUEST_PAYLOAD).child(Tag.UNIQUE_IDENTIFIER))
                .map(identifier -> identifier == null ? null : identifier.textValue()).toList();
        }

        @Override
        public void close() {
            client.close();
        }
    }

    private static KmipException fails(ErrorKind kind, org.junit.jupiter.api.function.Executable task) {
        KmipException failed = assertThrows(KmipException.class, task);
        assertEquals(kind, failed.kind(), failed.toString());
        return failed;
    }

    private static String utf8(String digits) {
        return new String(unhex(digits), StandardCharsets.UTF_8);
    }

    // Items, structures and requests.

    private static Item item(String type, String value) {
        int tag = Tag.COMMENT;
        return switch (type) {
            case "integer" -> Item.integer(tag, Integer.parseInt(value));
            case "long" -> Item.longInteger(tag, Long.parseLong(value));
            case "big" -> Item.bigInteger(tag, unhex(value));
            case "number" -> Item.bigInteger(tag, new java.math.BigInteger(value).toByteArray());
            case "enumeration" -> Item.enumeration(tag, Integer.parseUnsignedInt(value));
            case "boolean" -> Item.bool(tag, Boolean.parseBoolean(value));
            case "text" -> Item.text(tag, utf8(value));
            case "bytes" -> Item.bytes(tag, unhex(value));
            case "date" -> Item.dateTime(tag, Long.parseLong(value));
            case "interval" -> Item.interval(tag, Integer.parseUnsignedInt(value));
            case "date-micros" -> Item.dateTimeExtended(tag, Long.parseLong(value));
            case "identifier" -> Item.identifier(tag, utf8(value));
            case "reference" -> Item.reference(tag, utf8(value));
            case "name-reference" -> Item.nameReference(tag, utf8(value));
            default -> throw new IllegalArgumentException(type);
        };
    }

    private static String value(String type, Item item) {
        return switch (type) {
            case "integer" -> item.integerValue().toString();
            case "long" -> item.longValue().toString();
            case "enumeration" -> Integer.toUnsignedString(item.enumerationValue());
            case "boolean" -> item.booleanValue().toString();
            case "date", "date-micros" -> item.dateTimeValue().toString();
            case "interval" -> Integer.toUnsignedString(item.intervalValue());
            default -> {
                byte[] bytes = type.equals("big") || type.equals("bytes") ? item.bytesValue()
                    : item.textValue().getBytes(StandardCharsets.UTF_8);
                yield bytes.length == 0 ? "-" : HexFormat.of().formatHex(bytes);
            }
        };
    }

    @Test
    void commonItemWrittenAndRead() {
        for (String[] row : rows("item_written_and_read")) {
            byte[] written = unhex(row[2]);
            assertArrayEquals(written, item(row[0], row[1]).encode(Encoding.TTLV), row[2]);
            Item read = Item.decode(Encoding.TTLV, written);
            assertEquals(row[1], value(row[0], read), row[2]);
            assertArrayEquals(written, read.encode(Encoding.TTLV), row[2]);
        }
    }

    @Test
    void commonItemEqualToAnother() {
        for (String[] row : rows("item_equal_to_another")) {
            Item one = item(row[0], row[1]);
            Item other = item(row[2], row[3]);
            boolean equal = row[4].equals("equal");
            assertEquals(equal, one.equals(other), String.join(" ", row));
            assertEquals(equal, Item.structure(Tag.ATTRIBUTES, one).equals(Item.structure(Tag.ATTRIBUTES, other)),
                String.join(" ", row));
        }
    }

    @Test
    void commonItemReadWithinLimits() {
        for (String[] row : rows("item_read_within_limits")) {
            org.junit.jupiter.api.function.Executable read = () -> Item.decode(Encoding.TTLV, unhex(row[0]),
                new Naming(), Long.parseLong(row[1]), Long.parseLong(row[2]), Long.parseLong(row[3]));
            if (row[4].equals("read")) {
                org.junit.jupiter.api.Assertions.assertDoesNotThrow(read);
            } else {
                String said = assertThrows(KmipException.class, read).getMessage();
                assertTrue(said.contains(row[4].replace('_', ' ')), said);
            }
        }
    }

    @Test
    void commonItemShownToAPerson() {
        List<Item> items = new ArrayList<>(Collections.nCopies(50_000, Item.bytes(Tag.DATA, new byte[0])));
        items.add(Item.decode(Encoding.TTLV, unhex(rows("item_shown_to_a_person").get(0)[0])));
        Item many = Item.structure(Tag.ATTRIBUTES, items);
        List<Item> all = new ArrayList<>(List.of(many));
        rows("item_shown_to_a_person").forEach(row -> all.add(Item.decode(Encoding.TTLV, unhex(row[0]))));
        for (Item item : all) {
            assertTrue(item.describe().contains("hidden"));
            assertFalse(item.describe().contains("s3cr3t"));
            assertFalse(item.toString().contains("s3cr3t"));
        }
        List<String> lines = many.describe().lines().toList();
        String last = "... (cut at 1 MiB, " + (50_002 - (lines.size() - 1)) + " items not shown whole)";
        assertEquals(last, lines.get(lines.size() - 1));
        assertTrue(many.toString().endsWith(", " + last + "}"));
    }

    /** A server that asks once, and what it is answered. */
    private static final class Asking implements Transport, Responder {
        private final long most;
        private byte[] request = unhex(rows("message_of_too_many_items").get(0)[0]);
        private byte[] answer;

        Asking(long most) {
            this.most = most;
        }

        @Override
        public byte[] exchange(byte[] sent) {
            return Kmip.respond(new Handler(), sent).reply();
        }

        @Override
        public byte[] receive() {
            byte[] next = request;
            request = null;
            return next;
        }

        @Override
        public void reply(byte[] response) {
            answer = response.clone();
        }

        @Override
        public long maxMessageItems() {
            return most;
        }
    }

    @Test
    void commonMessageOfTooManyItems() {
        TestServer server = TestServer.get();
        KmipException refused = fails(ErrorKind.INVALID_RESPONSE,
            () -> Client.connect(server.options().maxMessageItems(2)));
        assertEquals(TtlvProblem.TOO_MANY_ITEMS, refused.values().orElseThrow().ttlvProblem());
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().maxMessageItems(-1));
        for (long most : new long[] {0, 2}) {
            Asking asking = new Asking(most);
            try (Client client = Client.over(asking, KmipVersion.V2_1)) {
                assertEquals(ServeEnd.CLOSED, client.serve(new Handler()));
            }
            assertEquals(most == 2, new String(asking.answer, StandardCharsets.ISO_8859_1).contains("item limit"));
        }
    }

    @Test
    void commonItemOfPkcs11ByItsName() {
        for (String[] row : rows("item_of_pkcs11_by_its_name")) {
            Encoding encoding = row[0].equals("xml") ? Encoding.XML : Encoding.JSON;
            byte[] text = unhex(row[1]);
            if (row[3].equals("refused")) {
                fails(ErrorKind.INVALID_ARGUMENT, () -> Item.decode(encoding, text));
                continue;
            }
            Item item = Item.decode(encoding, text);
            assertArrayEquals(unhex(row[2]), item.encode(Encoding.TTLV), row[2]);
            String written = new String(item.encode(encoding), StandardCharsets.UTF_8);
            assertTrue(written.contains(row[3]), written);
        }
    }

    @Test
    void commonItemTextThatIsNoText() {
        String half = "a" + Character.MIN_SURROGATE;
        fails(ErrorKind.INVALID_ARGUMENT, () -> Item.text(Tag.COMMENT, half).encode(Encoding.TTLV));
        try (InMemory on = new InMemory()) {
            fails(ErrorKind.INVALID_ARGUMENT, () -> on.client.destroy(half).send());
            assertEquals(List.of(), on.sent);
        }
    }

    @Test
    void commonPayloadAsAnItem() {
        KmipVersion version = KmipVersion.V2_1;
        for (String[] row : rows("payload_as_an_item")) {
            Item item = Item.decode(Encoding.TTLV, unhex(row[1]));
            Id key = Id.of("a-key");
            Item made = switch (row[0]) {
                case "get-request" -> {
                    GetRequest read = GetRequest.of(item, version);
                    assertEquals(key, read.uniqueIdentifier());
                    fails(ErrorKind.INVALID_ARGUMENT, () -> CreateRequest.of(item, version));
                    fails(ErrorKind.INVALID_ARGUMENT, () -> GetResponse.of(item, version));
                    yield read.item(version);
                }
                case "encrypt-request" -> {
                    EncryptRequest read = EncryptRequest.of(item, version);
                    assertEquals(key, read.uniqueIdentifier());
                    yield read.item(version);
                }
                case "get-response" -> {
                    GetResponse read = GetResponse.of(item, version);
                    assertEquals(key, read.uniqueIdentifier());
                    yield read.item(version);
                }
                default -> {
                    EncryptResponse read = EncryptResponse.of(item, version);
                    assertEquals(key, read.uniqueIdentifier());
                    assertEquals(1, read.extensions().size());
                    yield read.item(version);
                }
            };
            assertEquals(row[1], hex(made));
        }
        KmipException byName = fails(ErrorKind.INVALID_REQUEST,
            () -> new GetRequest().uniqueIdentifier(Id.name("a name")).item(version));
        assertTrue(byName.isNotInVersion());
    }

    @Test
    void commonNamesOfTheStandard() {
        Map<String, KmipVersion> versions =
            Map.of("2.0", KmipVersion.V2_0, "2.1", KmipVersion.V2_1, "3.0", KmipVersion.V3_0);
        for (String[] row : rows("names_of_the_standard")) {
            String name = new String(unhex(row[1]), StandardCharsets.UTF_8);
            OptionalInt expected =
                row[2].equals("-") ? OptionalInt.empty() : OptionalInt.of(Integer.parseInt(row[2], 16));
            if (row[0].equals("tag")) {
                assertEquals(expected.orElse(0), Kmip.tagFromName(name), name);
                continue;
            }
            int tag = Integer.parseInt(row[0], 16);
            assertEquals(expected, Kmip.valueFromName(tag, name), name);
            versions.forEach((written, version) -> {
                expected.ifPresent(value -> assertEquals(
                    List.of(row[3].split(",")).contains(written), Kmip.valueInVersion(tag, value, version), name));
                assertFalse(Kmip.valueInVersion(tag, 0x7777, version));
            });
        }
    }

    @Test
    void commonNamesInJsonAndXml() {
        for (String[] row : rows("names_in_json_and_xml")) {
            int number = Integer.parseInt(row[1], 16);
            if (row[0].equals("list")) {
                String values = String.join(",", Kmip.valuesOf(number).stream().map(Integer::toHexString).toList());
                assertEquals(row[2], values.isEmpty() ? "-" : values);
                continue;
            }
            String name = row[2].equals("-") ? null : utf8(row[2]);
            String wireName = row[3].equals("-") ? null : utf8(row[3]);
            if (row[0].equals("tag")) {
                assertEquals(name, Kmip.tagName(number));
                assertEquals(wireName, Kmip.tagWireName(number));
            } else {
                int tag = Integer.parseInt(row[0], 16);
                assertEquals(name, Kmip.valueName(tag, number));
                assertEquals(wireName, Kmip.valueWireName(tag, number));
            }
        }
        List<Integer> tags = Kmip.allTags();
        assertFalse(tags.isEmpty());
        assertEquals(tags.stream().distinct().sorted().toList(), tags);
        for (int tag : tags) {
            assertEquals(tag, Kmip.tagFromName(Kmip.tagWireName(tag)));
            for (int value : Kmip.valuesOf(tag)) {
                assertEquals(OptionalInt.of(value), Kmip.valueFromName(tag, Kmip.valueWireName(tag, value)));
            }
        }
    }

    @Test
    void commonMessageWithItsHeader() {
        List<String[]> lines = rows("message_with_its_header");
        RequestHeader header = new RequestHeader().version(KmipVersion.V2_1)
            .maximumResponseSize(4096).clientCorrelationValue("a-call").serverCorrelationValue("a-log")
            .asynchronousIndicator(AsynchronousIndicator.OPTIONAL).attestationCapableIndicator(true)
            .attestationTypes(List.of(AttestationType.TPM_QUOTE))
            .credentials(List.of(new CredentialUsernameAndPassword().username("ana").password("a-word").item()))
            .batchErrorContinuationOption(BatchErrorContinuationOption.CONTINUE)
            .batchOrderOption(true).timeStamp(1_700_000_000L);
        RequestBatchItem batch = new RequestBatchItem().operation(Operation.DESTROY)
            .uniqueBatchItemId(new byte[] {1})
            .payload(new DestroyRequest().uniqueIdentifier("a-key").item(KmipVersion.V2_1).children());
        RequestMessage request = new RequestMessage().header(header).batchItems(List.of(batch));
        assertEquals(lines.get(0)[0], hex(request.item()));
        assertFalse(request.toString().contains("a-word"));

        ResponseMessage answer = ResponseMessage.of(Item.decode(Encoding.TTLV, unhex(lines.get(1)[0])));
        ResponseHeader said = answer.header();
        assertEquals(KmipVersion.V2_1, said.version());
        assertEquals(1_700_000_000L, said.timeStamp());
        assertEquals(new Nonce().id(new byte[] {10}).value(new byte[] {11}), said.nonce());
        assertArrayEquals(new byte[] {12}, said.serverHashedPassword());
        assertEquals(List.of(AttestationType.TPM_QUOTE), said.attestationTypes());
        assertEquals("a-call", said.clientCorrelationValue());
        assertEquals("a-log", said.serverCorrelationValue());
        assertEquals(1, answer.batchItems().size());
        ResponseBatchItem result = answer.batchItems().getFirst();
        assertEquals(Operation.DESTROY, result.operation());
        assertArrayEquals(new byte[] {1}, result.uniqueBatchItemId());
        assertEquals(ResultStatus.SUCCESS, result.resultStatus());
        assertEquals(Id.of("a-key"),
            DestroyResponse.of(result.payload(), said.version()).uniqueIdentifier());
    }

    @Test
    void commonMessageAsItsType() {
        Map<String, UnaryOperator<Item>> types = Map.of(
            "request", item -> RequestMessage.of(item).item(),
            "response", item -> ResponseMessage.of(item).item(),
            "request_header", item -> RequestHeader.of(item).item(),
            "response_header", item -> ResponseHeader.of(item).item());
        for (String[] row : rows("message_as_its_type")) {
            UnaryOperator<Item> again = types.get(row[0]);
            Item item = Item.decode(Encoding.TTLV, unhex(row[1]));
            if (row[2].equals("read_only")) {
                ResponseMessage read = ResponseMessage.of(item);
                assertEquals(ResultStatus.OPERATION_FAILED, read.batchItems().getFirst().resultStatus());
                assertEquals(0, read.batchItems().getFirst().resultReason());
                assertTrue(assertThrows(KmipException.class, read::item).getMessage().contains("Result Reason"));
                continue;
            }
            if (row[2].equals("refused")) {
                assertThrows(KmipException.class, () -> again.apply(item), row[1]);
                continue;
            }
            Item made = again.apply(item);
            String expected = row[2].equals("same") ? row[1] : row[2];
            assertEquals(expected, hex(made));
            for (Encoding encoding : List.of(Encoding.JSON, Encoding.XML)) {
                assertEquals(expected, hex(again.apply(Item.decode(encoding, made.encode(encoding)))));
            }
        }
        ResponseBatchItem result = new ResponseBatchItem().operation(Operation.DESTROY);
        ResponseHeader header = new ResponseHeader().version(KmipVersion.V2_1);
        RequestBatchItem wrapped = new RequestBatchItem().operation(Operation.DESTROY)
            .payload(List.of(new DestroyRequest().uniqueIdentifier("a-key").item(KmipVersion.V2_1)));
        assertTrue(assertThrows(KmipException.class, result::item).getMessage().contains("resultStatus"));
        assertTrue(assertThrows(KmipException.class, header::item).getMessage().contains("timeStamp"));
        assertThrows(KmipException.class, wrapped::item);
    }

    @Test
    void commonStructureMissingOrUnexpected() {
        for (String[] row : rows("structure_missing_or_unexpected")) {
            Item item = Item.decode(Encoding.TTLV, unhex(row[0]));
            ErrorValues values = assertThrows(KmipException.class, () -> Name.of(item)).values().orElseThrow();
            assertEquals(Integer.parseInt(row[1], 16), values.tag());
            assertEquals(row[2].equals("missing"), values.missing(), row[0]);
            assertEquals(row[2].equals("unexpected"), values.unexpected(), row[0]);
        }
    }

    @Test
    void commonVendorAttributeByItsName() {
        VendorAttributeName name = VendorAttributeName.of("example", "tier");
        Map<String, String> written = new HashMap<>();
        for (String[] row : rows("vendor_attribute_by_its_name")) {
            written.put(row[0], row[2]);
            Object value = switch (row[0]) {
                case "text" -> utf8(row[1]);
                case "integer" -> Integer.valueOf(row[1]);
                case "boolean" -> Boolean.valueOf(row[1]);
                case "date" -> Instant.ofEpochSecond(Long.parseLong(row[1]));
                case "bytes" -> unhex(row[1]);
                case "long" -> Item.longInteger(Tag.ATTRIBUTE_VALUE, Long.parseLong(row[1]));
                default -> null;
            };
            if (value == null) {
                continue;
            }
            Attributes list = new Attributes().addVendorAttribute(VendorAttributeName.of("other", "tier"), "x")
                .addItem(Item.structure(Tag.ATTRIBUTE,
                    Item.text(Tag.VENDOR_IDENTIFICATION, "example"), Item.text(Tag.ATTRIBUTE_NAME, "tier")))
                .addVendorAttribute(name, value);
            assertEquals(row[2], hex(list.at(2)));
            assertEquals(row[2], hex(Item.vendorAttribute(name, value)));
            assertTrue(row[2].endsWith(hex(list.vendorAttribute(name))), row[2]);
            assertNull(list.vendorAttribute(VendorAttributeName.of("example", "other")));
        }
        try (InMemory on = new InMemory()) {
            assertThrows(KmipException.class, () -> on.client.createSymmetricKey(CryptographicAlgorithm.AES, 256, KeyPurpose.ENCRYPT)
                .vendorAttribute(name, 365).send());
            assertThrows(KmipException.class, () -> on.client.getAttributes("key").attribute(name).send());
            assertThrows(KmipException.class, () -> on.client.deleteAttribute("key", name).send());
            assertEquals(3, on.sent.size());
            assertTrue(hex(on.sent.get(0)).contains(written.get("integer")));
            assertTrue(hex(on.sent.get(1)).contains(written.get("reference")));
            assertTrue(hex(on.sent.get(2)).contains(written.get("reference")));
        }
        fails(ErrorKind.INVALID_ARGUMENT, () -> Item.vendorAttribute(name, Item.integer(Tag.COMMENT, 1)));
    }

    private static String hex(Item item) {
        return HexFormat.of().formatHex(item.encode(Encoding.TTLV));
    }

    @Test
    void commonStructureWhereAnItemIsAsked() {
        List<String> sent = new ArrayList<>();
        Transport transport = request -> {
            sent.add(HexFormat.of().formatHex(request));
            return new byte[0];
        };
        GetRequest get = new GetRequest().uniqueIdentifier("a-key").keyFormatType(KeyFormatType.RAW)
            .keyWrappingSpecification(new KeyWrappingSpecification().wrappingMethod(WrappingMethod.ENCRYPT)
                .encryptionKeyInformation(new KeyInformation().uniqueIdentifier(Id.of("kek"))));
        // What a program of before wrote goes on compiling: null is that of an item.
        assertNull(new GetRequest().keyWrappingSpecification(null).keyWrappingSpecification());
        assertNull(new GetAttributesRequest().attributeReferences(null).attributeReferences());
        RevocationReason reason = new RevocationReason().code(RevocationReasonCode.SUPERSEDED).message("old");
        try (Client client = Client.over(transport, KmipVersion.V2_1)) {
            assertThrows(KmipException.class, () -> client.send(get));
            assertThrows(KmipException.class, () -> client.revoke("a-key", reason).send());
            assertThrows(KmipException.class, () -> client.retire("a-key", reason).state(State.ACTIVE).send());
            Name name = new Name().value("b-key").nameType(NameType.UNINTERPRETED_TEXT_STRING);
            assertThrows(KmipException.class, () -> client.addAttribute("a-key", name).send());
            assertThrows(KmipException.class,
                () -> client.createAesKey(128, KeyPurpose.ENCRYPT).attribute(name).send());
            Certificate certificate = new Certificate().certificateType(CertificateType.X_509)
                .certificateValue(new byte[] {1, 2});
            assertThrows(KmipException.class, () -> client.send(new ValidateRequest().certificates(certificate)));
            client.addCredential(new CredentialUsernameAndPassword().username("user").password("pass"));
            assertThrows(KmipException.class, () -> client.send(get));
        }
        List<String[]> expected = rows("structure_where_an_item_is_asked");
        assertEquals(expected.size(), sent.size());
        int last = sent.size() - 1;
        assertTrue(sent.get(last).contains(expected.get(last)[1]), sent.get(last));
        for (int at = 0; at < last; at++) {
            assertTrue(sent.get(at).endsWith(expected.get(at)[1]), sent.get(at));
        }
    }

    @Test
    void commonAdjustmentOfEachType() {
        List<String> sent = new ArrayList<>();
        Transport transport = request -> {
            sent.add(HexFormat.of().formatHex(request));
            return new byte[0];
        };
        List<String[]> expected = rows("adjustment_of_each_type");
        try (Client client = Client.over(transport, KmipVersion.V2_1)) {
            for (String[] row : expected) {
                AdjustAttributeRequest adjust = new AdjustAttributeRequest().uniqueIdentifier("a-key")
                    .attributeReference(Structures.attributeReference(Tag.ACTIVATION_DATE))
                    .adjustmentType(AdjustmentType.INCREMENT)
                    .adjustmentValue(Item.decode(Encoding.TTLV, unhex(row[1])));
                assertThrows(KmipException.class, () -> client.send(adjust));
            }
        }
        assertEquals(expected.size(), sent.size());
        for (int at = 0; at < sent.size(); at++) {
            assertTrue(sent.get(at).endsWith(expected.get(at)[1]), sent.get(at));
        }
    }

    @Test
    void commonStructureThatIsRegistered() {
        List<String> sent = new ArrayList<>();
        Transport transport = request -> {
            sent.add(HexFormat.of().formatHex(request));
            return new byte[0];
        };
        byte[] bytes = new byte[16];
        for (int at = 0; at < bytes.length; at++) {
            bytes[at] = (byte) at;
        }
        SymmetricKey key = new SymmetricKey().keyBlock(new KeyBlock().keyFormatType(KeyFormatType.RAW)
            .keyMaterial(bytes).cryptographicAlgorithm(CryptographicAlgorithm.AES).cryptographicLength(128));
        try (Client client = Client.over(transport, KmipVersion.V2_1)) {
            assertThrows(KmipException.class, () -> client.register(key).send());
        }
        assertTrue(sent.get(0).endsWith(rows("structure_that_is_registered").get(0)[0]), sent.get(0));
    }

    @Test
    void commonMessageExtensions() {
        Map<String, String> written = new HashMap<>();
        rows("message_extensions").forEach(row -> written.put(row[0], row[1]));
        MessageExtension gold = new MessageExtension().vendorIdentification("example")
            .criticalityIndicator(false).vendorExtension(List.of(Item.text(0x540001, "gold")));
        MessageExtension seven = new MessageExtension().vendorIdentification("acme")
            .criticalityIndicator(true).vendorExtension(List.of(Item.integer(0x540002, 7)));
        DestroyRequest destroy = new DestroyRequest().uniqueIdentifier("key");
        for (String kind : List.of("read", "critical")) {
            List<String> sent = new ArrayList<>();
            Transport transport = request -> {
                sent.add(HexFormat.of().formatHex(request));
                return unhex(written.get(kind));
            };
            try (Client client = Client.over(transport, KmipVersion.V2_1); Batch batch = client.batch()) {
                Call call = new Call().messageExtension(gold).messageExtension(seven);
                if (kind.equals("read")) {
                    assertEquals(List.of(gold.item()), client.send(destroy, call).messageExtensions().stream()
                        .map(MessageExtension::item).toList());
                } else {
                    assertThrows(KmipException.class, () -> client.send(destroy, call));
                }
                batch.add(destroy);
                batch.messageExtensions(batch.add(destroy), List.of(gold, seven));
                try {
                    batch.send();
                } catch (KmipException one) {
                    // The answer has one item: only what was sent matters.
                }
            }
            assertEquals(2, sent.size());
            for (String message : sent) {
                assertEquals(message.length() - written.get("request").length(),
                    message.indexOf(written.get("request")));
            }
        }
    }

    @Test
    void commonRefusalInAnotherVersion() {
        DestroyRequest destroy = new DestroyRequest().uniqueIdentifier("key");
        for (String[] row : rows("refusal_in_another_version")) {
            try (Client client = Client.over(request -> unhex(row[1]), KmipVersion.V2_1); Batch batch = client.batch()) {
                batch.add(destroy);
                if (row[0].equals("done")) {
                    fails(ErrorKind.INVALID_RESPONSE, () -> client.send(destroy));
                    fails(ErrorKind.INVALID_RESPONSE, batch::send);
                    continue;
                }
                for (KmipException refused : List.of(fails(ErrorKind.SERVER, () -> client.send(destroy)),
                    fails(ErrorKind.SERVER, batch::send))) {
                    assertEquals(ResultReason.INVALID_MESSAGE, refused.resultReason());
                    assertEquals("it cannot be read", refused.resultMessage());
                    assertTrue(refused.getMessage().contains("it cannot be read"), refused.getMessage());
                    assertTrue(refused.getMessage().contains("KMIP 1.4"), refused.getMessage());
                }
            }
        }
    }

    @Test
    void commonVendorOfTheProgram() throws IOException {
        Path path = TestServer.repository().resolve("vendors/example.yaml");
        String acme = Kmip.loadVendor(path);
        assertEquals("Acme KMS", acme);
        assertTrue(Kmip.vendorProducts().contains(acme));
        Naming names = new Naming().vendor(acme).vendorNames(true);
        rows("vendor_of_the_program").forEach(row -> {
            byte[] json = Item.decode(Encoding.TTLV, unhex(row[0])).encode(Encoding.JSON, names);
            assertTrue(new String(json, StandardCharsets.UTF_8).contains(row[1]));
            assertEquals(row[0], hex(Item.decode(Encoding.JSON, json, names)));
        });
        String text = Files.readString(path);
        assertEquals(acme, Kmip.loadVendorText(text));
        KmipException refused = assertThrows(KmipException.class,
            () -> Kmip.loadVendorText(text.replace("name: Rack Position", "name: Rack Place")));
        assertEquals(ErrorKind.INVALID_ARGUMENT, refused.kind());
        assertTrue(refused.getMessage().contains("something else"), refused.getMessage());
        String wrong = text.replace("\"54A001\"", "\"420001\"").replace("8000A002", "00000002");
        String all = assertThrows(KmipException.class, () -> Kmip.loadVendorText(wrong)).getMessage();
        assertTrue(all.contains("420001") && all.contains("00000002"), all);
    }

    @Test
    void commonVendorFileThatIsChecked() throws IOException {
        String text = Files.readString(TestServer.repository().resolve("vendors/example.yaml"))
            .replace("product: Acme KMS", "product: Acme KMS that is checked");
        List<String> known = Kmip.vendorProducts();
        Kmip.validateVendor(text);
        assertEquals(known, Kmip.vendorProducts());
        String wrong = text.replace("\"54A001\"", "\"420001\"").replace("8000A002", "00000002");
        List<String[]> rows = rows("vendor_file_that_is_checked");
        for (Executable check : List.<Executable>of(
                () -> Kmip.validateVendor(wrong), () -> Kmip.loadVendorText(wrong))) {
            KmipException refused = assertThrows(KmipException.class, check);
            assertEquals(ErrorKind.INVALID_ARGUMENT, refused.kind());
            List<LoadProblem> problems = refused.problems();
            assertEquals(rows.size(), problems.size());
            assertTrue(problems.get(0).line() < problems.get(1).line());
            for (int index = 0; index < rows.size(); index++) {
                LoadProblem problem = problems.get(index);
                assertTrue(problem.line() > 0 && problem.column() > 0);
                assertEquals(rows.get(index)[0], problem.key());
                assertTrue(problem.message().contains(rows.get(index)[1]), problem.message());
            }
        }
        KmipException other = assertThrows(KmipException.class, () -> Item.decode(Encoding.JSON, new byte[0]));
        assertEquals(List.of(), other.problems());
    }

    @Test
    void commonSettingsAsANaming() {
        Naming names = new Settings()
            .tagNames(TagNames.HEXADECIMAL)
            .enumerationNames(EnumerationNames.HEXADECIMAL)
            .maskNames(MaskNames.NUMBER)
            .extensionNames(ExtensionNames.BY_NAME)
            .jsonNumbers(JsonNumbers.HEXADECIMAL)
            .jsonDateTimes(JsonDateTimes.HEXADECIMAL)
            .structureTypes(StructureTypes.WRITTEN)
            .xmlNamespace(XmlNamespace.WRITTEN)
            .textReading(TextReading.STRICT)
            .naming("Cosmian KMS");
        Naming plain = new Settings().naming();
        byte[] username = "{\"tag\":\"username\",\"type\":\"TextString\",\"value\":\"x\"}"
            .getBytes(StandardCharsets.UTF_8);
        for (String[] row : rows("settings_as_a_naming")) {
            Item item = Item.decode(Encoding.TTLV, unhex(row[0]));
            assertArrayEquals(unhex(row[1]), item.encode(Encoding.JSON, names));
            assertArrayEquals(unhex(row[2]), item.encode(Encoding.XML, names));
            assertArrayEquals(item.encode(Encoding.JSON), item.encode(Encoding.JSON, plain));
        }
        assertThrows(KmipException.class, () -> Item.decode(Encoding.JSON, username, names));
        assertEquals("x", Item.decode(Encoding.JSON, username, plain).textValue());
    }

    @Test
    void commonProfileThatIsRefused() {
        rows("profile_that_is_refused").forEach(row -> {
            String text = new String(unhex(row[0]), StandardCharsets.UTF_8);
            String message = assertThrows(KmipException.class, () -> Profile.loadText(text)).getMessage();
            assertTrue(message.contains(row[1]), message);
            assertTrue(message.chars().noneMatch(c -> Character.isISOControl(c) || c == 0x2028), message);
        });
    }

    @Test
    void commonRequestWithAnEmptyIdentifier() {
        try (InMemory on = new InMemory(); Batch batch = on.client.batch()) {
            batch.add(new DestroyRequest().uniqueIdentifier(""));
            batch.add(new DestroyRequest());
            batch.send();
            assertEquals(Arrays.asList("", null), on.identifiers());
        }
    }

    @Test
    void commonRequestWithAnEmptyText() {
        try (InMemory on = new InMemory()) {
            for (Call call : List.of(new Call().clientCorrelationValue(""), new Call())) {
                fails(ErrorKind.SERVER, () -> on.client.send(new DestroyRequest().uniqueIdentifier("a-key"), call));
            }
            Item given = on.sent.get(0).child(Tag.REQUEST_HEADER).child(Tag.CLIENT_CORRELATION_VALUE);
            assertEquals("", given.textValue());
            assertNull(on.sent.get(1).child(Tag.REQUEST_HEADER).child(Tag.CLIENT_CORRELATION_VALUE));
        }
    }

    @Test
    void commonRequestWithLimitsOfZero() {
        // Refused as it is set: there is no call to send.
        assertThrows(IllegalArgumentException.class, () -> new HeaderFields().maximumResponseSize(0));
        assertThrows(IllegalArgumentException.class, () -> new Call().exchangeTimeout(Duration.ZERO));
    }

    @Test
    void commonRequestOfReProvision() {
        try (InMemory on = new InMemory()) {
            Item certificate = Structures.certificate(CertificateType.X_509, "der".getBytes(StandardCharsets.UTF_8));
            fails(ErrorKind.SERVER, () -> on.client.send(new ReProvisionRequest().certificate(certificate)));
            assertEquals(Operation.RE_PROVISION, on.sent.get(0).find(Tag.OPERATION).enumerationValue());
            assertEquals(certificate, on.sent.get(0).find(Tag.CERTIFICATE));
        }
    }

    @Test
    void commonHelpersTakeAReference() {
        byte[] wrappingKey = unhex(rows("helpers_take_a_reference").get(0)[0]);
        Id key = Id.reference("k1");
        Envelope envelope = new Envelope(key);
        assertEquals(key, envelope.key());
        Item reason = Structures.revocationReason(RevocationReasonCode.SUPERSEDED);
        List<Consumer<Client>> helpers = List.of(client -> client.retire(key, reason).send(),
            client -> Byok.wrap(client, key, Cloud.AWS, wrappingKey, null),
            client -> JwsKey.read(client, key),
            client -> envelope.seal(client, new byte[] {1}, new byte[] {2}));
        for (Consumer<Client> helper : helpers) {
            try (InMemory on = new InMemory(KmipVersion.V3_0)) {
                fails(ErrorKind.SERVER, () -> helper.accept(on.client));
                assertEquals(Item.reference(Tag.UNIQUE_IDENTIFIER, "k1"), on.sent.get(0).find(Tag.UNIQUE_IDENTIFIER));
            }
        }
        envelope.close();
    }

    @Test
    void commonAttributeReferenceOfATag() {
        byte[] bytes = unhex(rows("attribute_reference_of_a_tag").get(0)[0]);
        assertArrayEquals(bytes, Structures.attributeReference(Tag.STATE).encode(Encoding.TTLV));
        Item tier = Structures.attributeReference(new VendorAttributeName("example", "tier"));
        assertArrayEquals(unhex(rows("attribute_reference_of_a_tag").get(1)[0]), tier.encode(Encoding.TTLV));
        fails(ErrorKind.INVALID_ARGUMENT, () -> Structures.attributeReference(0x12));
    }

    @Test
    void commonLinkToAName() {
        int type = LinkType.REPLACEMENT_OBJECT_LINK;
        Item named = Item.link(type, Id.name("new-key"), KmipVersion.V3_0);
        assertArrayEquals(unhex(rows("link_to_a_name").get(0)[0]), named.encode(Encoding.TTLV));
        assertEquals(Id.name("new-key"), named.linkedId().orElseThrow());
        assertEquals("new-key", named.asLink().orElseThrow().linkedObject());
        Item plain = Item.link(type, "new-key", KmipVersion.V2_1);
        assertEquals(Id.of("new-key"), plain.linkedId().orElseThrow());
        assertTrue(Structures.name("new-key").linkedId().isEmpty());
        fails(ErrorKind.INVALID_ARGUMENT, () -> Item.link(type, Id.name("new-key"), KmipVersion.V2_1));
    }

    @Test
    void commonObjectTypeOfAnItem() {
        Item key = Structures.symmetricKey(new KeyBlock().keyFormatType(KeyFormatType.RAW)
            .keyMaterial(new byte[] {1}).item());
        assertEquals(ObjectType.SYMMETRIC_KEY, key.objectType().orElseThrow());
        assertTrue(Structures.name("a-key").objectType().isEmpty());
    }

    @Test
    void commonHeaderFieldsOverOthers() {
        HeaderFields first = new HeaderFields().maximumResponseSize(4096).timeStamp(TimeStamp.NOW);
        HeaderFields others = new HeaderFields().maximumResponseSize(512).attestationCapable(true)
            .attestationType(AttestationType.TPM_QUOTE).serverCorrelationValue("srv-1")
            .timeStampAt(Instant.ofEpochSecond(7));
        HeaderFields both = first.or(others);
        assertEquals(4096, both.maximumResponseSize());
        assertEquals(true, both.attestationCapable());
        assertEquals(List.of(AttestationType.TPM_QUOTE), both.attestationTypes());
        assertEquals("srv-1", both.serverCorrelationValue());
        assertEquals(TimeStamp.NOW, both.timeStamp());
        assertNull(both.timeStampAt());
        assertEquals(Instant.ofEpochSecond(7), others.timeStampAt());
        HeaderFields same = new HeaderFields().or(first);
        assertEquals(first, same);
        assertEquals(first.hashCode(), same.hashCode());
        assertNotEquals(first, both);
    }

    @Test
    void commonStructureWithAZero() {
        for (Integer length : new Integer[] {0, null}) {
            Item block = new KeyBlock().keyFormatType(KeyFormatType.RAW).keyMaterial(new byte[] {1})
                .cryptographicLength(length).item();
            assertEquals(length == null, block.child(Tag.CRYPTOGRAPHIC_LENGTH) == null);
            assertEquals(length, KeyBlock.of(block).cryptographicLength());
            Item domain = new CryptographicDomainParameters().qlength(length).item();
            assertEquals(length == null, domain.child(Tag.QLENGTH) == null);
            assertEquals(length, CryptographicDomainParameters.of(domain).qlength());
        }
    }

    @Test
    void commonRequestWithAZeroInAText() {
        try (InMemory on = new InMemory()) {
            String text = "a\0b";
            fails(ErrorKind.INVALID_ARGUMENT, () -> on.client.destroy(text).send());
            fails(ErrorKind.INVALID_ARGUMENT, () -> on.client.send(
                new DestroyRequest().uniqueIdentifier("a-key"), new Call().clientCorrelationValue(text)));
            fails(ErrorKind.INVALID_ARGUMENT,
                () -> Item.link(LinkType.REPLACEMENT_OBJECT_LINK, text, KmipVersion.V2_1));
            assertEquals(List.of(), on.sent);
        }
    }

    @Test
    void commonSecretsAreNotShown() {
        byte[] secret = "hunter2".getBytes(StandardCharsets.UTF_8);
        CredentialUsernameAndPassword password =
            new CredentialUsernameAndPassword().username("ana").password("hunter2");
        Item object = Structures.secretData(SecretDataType.PASSWORD,
            Structures.keyBlock(KeyFormatType.OPAQUE, secret));
        RegisterRequest request = new RegisterRequest().objectType(ObjectType.SECRET_DATA).object(object);
        ClientOptions options = new ClientOptions().host("localhost").port(1).credential(password.item());
        try (InMemory on = new InMemory()) {
            on.client.addCredential(password.item());
            for (Object each : List.of(on.client.previewRequest(request), password, password.item(), object,
                    request, options, on.client)) {
                String text = each.toString().toLowerCase(Locale.ROOT);
                for (String shown : List.of("hunter2", HexFormat.of().formatHex(secret),
                        Base64.getEncoder().withoutPadding().encodeToString(secret), Arrays.toString(secret))) {
                    assertFalse(text.contains(shown.toLowerCase(Locale.ROOT)), text);
                }
            }
        }
    }

    /** What a line asks for: its parameters in TTLV, or the value of its algorithm. */
    private static String readyToUse(String name, String[] args) {
        java.util.function.IntPredicate yes = at -> Boolean.parseBoolean(args[at]);
        java.util.function.IntUnaryOperator number = at -> Integer.parseInt(args[at]);
        CryptographicParameters made = switch (name) {
            case "aes_gcm" -> Parameters.aesGcm(yes.test(0));
            case "aes_ccm" -> Parameters.aesCcm(
                Long.parseLong(args[0]), number.applyAsInt(1), number.applyAsInt(2), yes.test(3));
            case "aes_cbc_pkcs5" -> Parameters.aesCbcPkcs5(yes.test(0));
            case "aes_ctr" -> Parameters.aesCtr(
                number.applyAsInt(0), args[1].equals("-") ? null : Integer.valueOf(args[1]), yes.test(2));
            case "aes_key_wrap" -> Parameters.aesKeyWrap(yes.test(0));
            case "chacha20_poly1305" -> Parameters.chacha20Poly1305(yes.test(0));
            case "rsa_oaep" -> Parameters.rsaOaep(
                number.applyAsInt(0), number.applyAsInt(1), args[2].equals("-") ? null : unhex(args[2]));
            case "rsa_pss" -> Parameters.rsaPss(number.applyAsInt(0), number.applyAsInt(1));
            case "rsa_pkcs1_v15" -> Parameters.rsaPkcs1V15(number.applyAsInt(0));
            case "ecdsa" -> Parameters.ecdsa(number.applyAsInt(0));
            case "hmac" -> Parameters.hmac(number.applyAsInt(0));
            case "cmac" -> Parameters.cmac(number.applyAsInt(0));
            case "ml_dsa" -> Parameters.mlDsa(number.applyAsInt(0), unhex(args[1]), yes.test(2));
            case "hash_ml_dsa" -> Parameters.hashMlDsa(number.applyAsInt(0), unhex(args[1]), yes.test(2));
            case "slh_dsa" -> Parameters.slhDsa(number.applyAsInt(0), unhex(args[1]), yes.test(2));
            case "ml_kem_algorithm", "ml_dsa_algorithm", "slh_dsa_algorithm" -> null;
            default -> throw new IllegalArgumentException(name);
        };
        if (made != null) {
            return HexFormat.of().formatHex(made.item().encode(Encoding.TTLV));
        }
        return Integer.toString(switch (name) {
            case "ml_kem_algorithm" -> Parameters.mlKemAlgorithm(number.applyAsInt(0));
            case "ml_dsa_algorithm" -> Parameters.mlDsaAlgorithm(number.applyAsInt(0), yes.test(1));
            default -> Parameters.slhDsaAlgorithm(
                number.applyAsInt(0), yes.test(1), yes.test(2), yes.test(3));
        });
    }

    @Test
    void commonParametersReadyToUse() {
        for (String[] row : rows("parameters_ready_to_use")) {
            String[] args = Arrays.copyOfRange(row, 1, row.length - 1);
            String expected = row[row.length - 1];
            if (expected.equals("refused")) {
                fails(ErrorKind.INVALID_REQUEST, () -> readyToUse(row[0], args));
            } else {
                assertEquals(expected, readyToUse(row[0], args), String.join(" ", row));
            }
        }
        assertThrows(IllegalArgumentException.class, () -> Parameters.aesCcm(-1, 96, 16, true));
        fails(ErrorKind.INVALID_ARGUMENT, () -> Parameters.hmac(0));
    }

    @Test
    void commonParametersInARequest() {
        for (String[] row : rows("parameters_in_a_request")) {
            KmipVersion version = KmipVersion.valueOf("V" + row[0].replace('.', '_'));
            try (InMemory on = new InMemory(version)) {
                Client client = on.client;
                byte[] data = {1};
                byte[] context = row[1].equals("ml_dsa") ? "payments".getBytes(StandardCharsets.UTF_8) : null;
                // The first is the example of the class.
                Executable send = row[1].equals("aes_gcm")
                    ? () -> client.encrypt("key-1", data).parameters(Parameters.aesGcm(true).item()).send()
                    : () -> client.sign("key-1", data).parameters(Parameters.mlDsa(CryptographicAlgorithm.ML_DSA_65,
                        context, false).item()).send();
                KmipException failed = assertThrows(KmipException.class, send);
                boolean refused = row[2].equals("refused");
                assertEquals(refused, failed.kind() == ErrorKind.INVALID_REQUEST, failed.toString());
                assertEquals(refused ? 0 : 1, on.sent.size(), String.join(" ", row));
                for (Item message : on.sent) {
                    Item payload = message.child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD);
                    Item parameters = payload.child(Tag.CRYPTOGRAPHIC_PARAMETERS);
                    assertEquals(row[2], HexFormat.of().formatHex(parameters.encode(Encoding.TTLV)));
                }
            }
        }
    }

    private static Shortcut<?, ?, ?> keyOf(Client client, String kind, String[] args) {
        int first = args[0].equals("-") ? 0 : Integer.parseUnsignedInt(args[0]);
        KeyPurpose purpose = args.length > 1 && !kind.equals("hmac_key")
            ? KeyPurpose.values()[Integer.parseInt(args[args.length - 1]) - 1] : null;
        return switch (kind) {
            case "aes_key" -> client.createAesKey(first, purpose).active();
            case "symmetric_key" -> client.createSymmetricKey(first, Integer.parseInt(args[1]), purpose).active();
            case "algorithm" -> client.createKeyPair(first, Integer.parseInt(args[1]), purpose).active();
            case "hmac_key" -> client.createHmacKey(first, Integer.parseInt(args[1])).active();
            case "rsa" -> client.createRsaKeyPair(first, purpose).active();
            case "ec" -> client.createEcKeyPair(first, purpose).active();
            case "algorithm_of" -> client.createKeyPairOf(first).active();
            default -> client.register(Structures.symmetricKey(Structures.keyBlock(
                KeyFormatType.RAW, new byte[16], CryptographicAlgorithm.AES, 128))).active();
        };
    }

    /** The payload, with its Activation Date, which has to be of one hour ago, as 0. */
    private static String withoutItsDate(byte[] payload) {
        String written = HexFormat.of().formatHex(payload);
        int at = written.indexOf("4200010900000008") + 16;
        long ago = System.currentTimeMillis() / 1000 - Long.parseLong(written.substring(at, at + 16), 16);
        assertTrue(ago >= 3599 && ago < 3660, ago + " seconds ago");
        return written.substring(0, at) + "0".repeat(16) + written.substring(at + 16);
    }

    @Test
    void commonKeysMadeForOneThing() {
        for (String[] row : rows("keys_made_for_one_thing")) {
            String line = String.join(" ", row);
            String expected = row[row.length - 1];
            String[] args = Arrays.copyOfRange(row, 2, row.length - 1);
            try (InMemory on = new InMemory(KmipVersion.valueOf("V" + row[0].replace('.', '_')))) {
                KmipException failed = assertThrows(
                    KmipException.class, () -> keyOf(on.client, row[1], args).send(), line);
                boolean refused = expected.equals("refused");
                assertEquals(refused, failed.kind() == ErrorKind.INVALID_REQUEST, line + failed);
                assertEquals(refused ? 0 : 1, on.sent.size(), line);
                for (Item message : on.sent) {
                    Item payload = message.child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD);
                    assertEquals(expected, withoutItsDate(payload.encode(Encoding.TTLV)), line);
                }
            }
        }
    }

    /** The call of a line of {@code keys_and_certificates_registered}. */
    private static Shortcut<?, ?, ?> fileOf(Client client, String[] row) {
        int usage = Integer.parseInt(row[2]);
        byte[] data = unhex(row[4]);
        return switch (row[0]) {
            case "symmetric_key" -> client.registerSymmetricKey(Integer.parseInt(row[1]), data, usage);
            case "private_key" -> client.registerPrivateKey(data, usage,
                row[3].equals("-") ? null : new String(unhex(row[3]), StandardCharsets.UTF_8));
            case "public_key" -> client.registerPublicKey(data, usage);
            default -> client.registerCertificate(data, usage);
        };
    }

    @Test
    void commonKeysAndCertificatesRegistered() {
        for (String[] row : rows("keys_and_certificates_registered")) {
            String line = String.join(" ", row);
            try (InMemory on = new InMemory()) {
                KmipException failed = assertThrows(KmipException.class, () -> fileOf(on.client, row).send(), line);
                assertFalse(failed.toString().contains("another"), line);
                switch (row[5]) {
                    case "unreadable" -> assertEquals(ErrorKind.CONFIGURATION, failed.kind(), line);
                    case "refused" -> assertEquals(ErrorKind.INVALID_REQUEST, failed.kind(), line);
                    default -> {
                        Item payload = on.sent.getFirst().child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD);
                        assertEquals(row[5], HexFormat.of().formatHex(payload.encode(Encoding.TTLV)), line);
                        continue;
                    }
                }
                assertTrue(on.sent.isEmpty(), line);
            }
        }
    }

    @Test
    void commonObjectsAsFiles() {
        for (String[] row : rows("objects_as_files")) {
            Item object = Item.decode(Encoding.TTLV, unhex(row[0]));
            if (row[1].equals("unreadable")) {
                for (Executable read : List.<Executable>of(object::toDer, object::toPem)) {
                    KmipException failed = assertThrows(KmipException.class, read);
                    assertEquals(ErrorKind.CONFIGURATION, failed.kind());
                    assertTrue(failed.getMessage().contains(row[2]), failed.getMessage());
                }
            } else {
                assertArrayEquals(unhex(row[1]), object.toDer());
                assertEquals(new String(unhex(row[2]), StandardCharsets.US_ASCII), object.toPem());
            }
        }
    }

    @Test
    void commonUsageAndDateSaidAgain() {
        try (InMemory on = new InMemory()) {
            int encrypt = CryptographicUsageMask.ENCRYPT;
            int signs = CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN;
            for (Shortcut<?, ?, ?> call : List.of(
                on.client.createAesKey(256, KeyPurpose.ENCRYPT).active().usage(encrypt)
                    .attribute(Item.dateTime(Tag.ACTIVATION_DATE, 1000)),
                on.client.createRsaKeyPair(3072, KeyPurpose.SIGN).usage(signs, CryptographicUsageMask.VERIFY),
                on.client.locate().attribute(Item.dateTime(Tag.ACTIVATION_DATE, 1000))
                    .attribute(Item.dateTime(Tag.ACTIVATION_DATE, 2000)))) {
                assertThrows(KmipException.class, call::send);
            }
            try (Batch batch = on.client.batch()) {
                int both = CryptographicUsageMask.SIGN | CryptographicUsageMask.VERIFY;
                batch.add(on.client.createRsaKeyPair(3072, KeyPurpose.SIGN)
                    .attribute(Item.integer(Tag.CRYPTOGRAPHIC_USAGE_MASK, both)).request());
                batch.send();
            }
            List<Item> sent = on.sent.stream()
                .map(message -> message.child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD)).toList();
            Item key = sent.get(0).child(Tag.ATTRIBUTES);
            assertEquals(List.of(4), key.childrenWith(Tag.CRYPTOGRAPHIC_USAGE_MASK).stream().map(Item::integerValue).toList());
            assertEquals(List.of(1000L), key.childrenWith(Tag.ACTIVATION_DATE).stream().map(Item::dateTimeValue).toList());
            assertEquals(List.of(4097), sent.get(1).child(Tag.PRIVATE_KEY_ATTRIBUTES)
                .childrenWith(Tag.CRYPTOGRAPHIC_USAGE_MASK).stream().map(Item::integerValue).toList());
            assertEquals(List.of(2), sent.get(1).child(Tag.PUBLIC_KEY_ATTRIBUTES)
                .childrenWith(Tag.CRYPTOGRAPHIC_USAGE_MASK).stream().map(Item::integerValue).toList());
            assertEquals(List.of(1000L, 2000L), sent.get(2).child(Tag.ATTRIBUTES)
                .childrenWith(Tag.ACTIVATION_DATE).stream().map(Item::dateTimeValue).toList());
            assertEquals(List.of(3), sent.get(3).child(Tag.COMMON_ATTRIBUTES)
                .childrenWith(Tag.CRYPTOGRAPHIC_USAGE_MASK).stream().map(Item::integerValue).toList());
            assertNull(sent.get(3).child(Tag.PRIVATE_KEY_ATTRIBUTES));
            assertNull(sent.get(3).child(Tag.PUBLIC_KEY_ATTRIBUTES));
        }
    }

    // Functions of the program.

    @Test
    void commonHookThatThrows() {
        try (InMemory on = new InMemory()) {
            on.client.setRequestHook(message -> {
                throw new IllegalStateException("the hook fails");
            });
            fails(ErrorKind.REFUSED, () -> on.client.destroy("a-key").send());
            assertEquals(List.of(), on.sent);
        }
    }

    @Test
    void commonTraceThatThrows() {
        try (InMemory on = new InMemory()) {
            on.client.setTrace(event -> {
                throw new IllegalStateException("the trace fails");
            });
            on.client.send(new DiscoverVersionsRequest());
            assertEquals(1, on.sent.size());
        }
    }

    @Test
    void commonTransportThatThrows() {
        try (Client client = Client.over(request -> {
            throw new IllegalStateException("the tunnel is gone");
        }, KmipVersion.V2_1)) {
            KmipException failed =
                fails(ErrorKind.CONNECTION, () -> client.send(new DiscoverVersionsRequest()));
            StringWriter all = new StringWriter();
            failed.printStackTrace(new PrintWriter(all));
            assertTrue(all.toString().contains("the tunnel is gone"), all.toString());
        }
    }

    @Test
    void commonTransportThatSaysItsError() {
        String said = "the tunnel is gone";
        for (String[] row : rows("transport_that_says_its_error")) {
            ErrorKind kind = ErrorKind.valueOf(row[0].toUpperCase(Locale.ROOT));
            List<Exception> failures = row.length > 1 && row[1].equals("platform")
                ? List.of(new SocketTimeoutException(said), new TimeoutException(said),
                    new HttpTimeoutException(said), new HttpConnectTimeoutException(said))
                : List.of(new KmipException(kind, said));
            for (Exception failure : failures) {
                try (Client client = Client.over(request -> {
                        throw failure;
                    }, KmipVersion.V2_1);
                     AsyncPool pool = AsyncPool.over(request -> CompletableFuture.failedFuture(failure),
                         KmipVersion.V2_1)) {
                    KmipException failed = fails(kind, () -> client.send(new DiscoverVersionsRequest()));
                    CompletionException other = assertThrows(CompletionException.class,
                        () -> pool.send(new DiscoverVersionsRequest()).join());
                    KmipException failedToo = (KmipException) other.getCause();
                    assertEquals(kind, failedToo.kind(), failure.toString());
                    for (KmipException each : List.of(failed, failedToo)) {
                        assertTrue((each.getMessage() + each.detail()).contains(said), each.toString());
                    }
                }
            }
        }
    }

    @Test
    void commonAnswersOfAHandler() {
        for (String[] row : rows("answers_of_a_handler")) {
            String word = row[0];
            AtomicInteger calls = new AtomicInteger();
            List<Item> tagOfKmip = List.of(Item.text(Tag.APPLICATION_NAMESPACE, "ns"));
            Runnable refuses = () -> {
                if (calls.incrementAndGet() > 1 && word.equals("once") || word.equals("refuses")) {
                    throw new KmipRefusal(ResultReason.PERMISSION_DENIED, "not now");
                }
            };
            Handler handler = new Handler()
                .onPut(put -> calls.incrementAndGet())
                .onQuery((request, version, answer) -> {
                    refuses.run();
                    return switch (word) {
                        case "other" -> answer.withVendorIdentification("Example");
                        case "namespaces" -> answer.withApplicationNamespaces(List.of("ns"));
                        case "defaults" ->
                            answer.withDefaultsInformation(Item.structure(Tag.DEFAULTS_INFORMATION, List.of()));
                        case "masks" -> answer.withProtectionStorageMasks(List.of(1));
                        case "credentials" -> answer.withCredentialInformation(Item.structure(
                            Tag.CREDENTIAL_INFORMATION, Item.enumeration(Tag.CREDENTIAL_TYPE, 1)));
                        case "kmip-tag" -> new QueryResponse(null, null, null, null, null, null, null, null, null, null,
                            null, null, null, null, null, null, null, null, tagOfKmip, null, null);
                        default -> null;
                    };
                })
                .onDiscoverVersions((request, version, answer) -> {
                    refuses.run();
                    return switch (word) {
                        case "other" -> answer.withProtocolVersions(answer.protocolVersions().subList(1, 2));
                        case "stranger" -> answer.withProtocolVersions(List.of(Item.structure(Tag.PROTOCOL_VERSION,
                            Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 3), Item.integer(Tag.PROTOCOL_VERSION_MINOR, 0))));
                        case "kmip-tag" -> new DiscoverVersionsResponse(
                            answer.protocolVersions(), null, null, null, tagOfKmip, null, null);
                        default -> answer;
                    };
                })
                .onSetEndpointRole((request, version, answer) -> {
                    refuses.run();
                    return switch (word) {
                        case "other" -> answer.withEndpointRole(EndpointRole.SERVER);
                        case "unknown" -> answer.withEndpointRole(0x80000001);
                        case "kmip-tag" -> new SetEndpointRoleResponse(
                            answer.endpointRole(), null, null, null, tagOfKmip, null, null);
                        default -> answer;
                    };
                });
            Kmip.Reply reply = Kmip.respond(handler, unhex(row[1]), Instant.ofEpochSecond(1_700_000_000), 0, 0);
            assertArrayEquals(unhex(row[2]), reply.reply(), word);
            assertEquals(row[3].equals("client") ? EndpointRole.CLIENT : EndpointRole.SERVER, reply.role(), word);
            assertEquals(Integer.parseInt(row[4]), calls.get(), word);
        }
    }

    @Test
    void commonRespondToSoManyItems() {
        for (String[] row : rows("respond_to_so_many_items")) {
            for (int most : new int[] {2, 0}) {
                byte[] answer = Kmip.respond(new Handler(), unhex(row[0]), null, 0, 0, most).reply();
                String text = Item.decode(Encoding.TTLV, answer).toString();
                assertEquals(most == 2, text.contains("item limit"), text);
                assertEquals(most == 2, text.contains("Operation Failed"), text);
            }
        }
    }

    @Test
    void commonProbeWithAConnectionForEachRequest() {
        ClientOptions connection = new ClientOptions().host("127.0.0.1").connection(ConnectionMode.PER_REQUEST);
        ProbeOptions options = new ProbeOptions().connection(connection).tlsPort(1).httpsPort(1);
        assertEquals(ProbeExit.FAILED, Probe.run(options).exit());
        connection.maskNames(MaskNames.NUMBER);
        KmipException refused = fails(ErrorKind.INVALID_ARGUMENT, () -> Probe.run(options));
        assertTrue(refused.getMessage().contains("mask_names"), refused.getMessage());
    }

    @Test
    void commonRetryWithoutAWait() {
        AtomicInteger retries = new AtomicInteger();
        Retry retry = new Retry(3, Duration.ofMinutes(1), 2, Duration.ZERO, List.of());
        ClientOptions options = new ClientOptions().host("127.0.0.1").port(1).connectRetry(retry).trace(event -> {
            if (event.kind() == EventKind.RETRYING) {
                retries.incrementAndGet();
            }
        });
        Instant started = Instant.now();
        fails(ErrorKind.CONNECTION, () -> Client.connect(options));
        assertEquals(3, retries.get());
        assertTrue(Duration.between(started, Instant.now()).toSeconds() < 30);
        options.connectRetry(new Retry(0, Duration.ZERO, 2, Duration.ofSeconds(30), List.of()));
        fails(ErrorKind.CONNECTION, () -> Client.connect(options));
        assertEquals(3, retries.get());
    }

    @Test
    void commonTlsSuiteThatOpensslDoesNotHave() {
        String good = "TLS_AES_256_GCM_SHA384";
        KmipException refused = fails(ErrorKind.CONFIGURATION,
            () -> new ClientOptions().cipherSuites(good + ":TLS_AES_256_GCM_SHA348").checkTls());
        assertEquals("cipher_suites", refused.values().orElseThrow().setting());
        assertTrue(refused.getMessage().contains("TLS_AES_256_GCM_SHA348"), refused.getMessage());
        new ClientOptions().cipherSuites(good).checkTls();
    }

    @Test
    void commonNobodyListens() {
        assertTrue(fails(ErrorKind.CONNECTION,
            () -> Client.connect(new ClientOptions().host("127.0.0.1").port(1))).nothingWasSent());
    }

    @Test
    void commonUnreadAnswerSaysItsEncoding() {
        Transport json = new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                return "{}".getBytes(StandardCharsets.UTF_8);
            }

            @Override
            public Encoding encoding() {
                return Encoding.JSON;
            }
        };
        try (Client client = Client.over(json, KmipVersion.V2_1)) {
            for (int kept : new int[] {0, 1}) {
                KmipException unread = fails(ErrorKind.INVALID_RESPONSE,
                    () -> client.send(new DiscoverVersionsRequest(), new Call().keepUnreadAnswer(kept)));
                assertEquals(Encoding.JSON, unread.unreadEncoding().orElseThrow());
                assertEquals(kept > 0, unread.unreadAnswer().isPresent());
            }
            for (int kept : new int[] {1, 0}) {
                client.setSettings(new Settings().keepUnreadAnswer(kept));
                Settings settings = client.settings();
                assertEquals(kept, settings.keepUnreadAnswer());
                client.setSettings(settings);
            }
        }
        assertTrue(fails(ErrorKind.CONNECTION,
            () -> Client.connect(new ClientOptions().host("127.0.0.1").port(1))).unreadEncoding().isEmpty());
    }

    @Test
    void commonTlsDetailsOfOneConnection() {
        List<TlsDetails> of = List.of(new TlsDetails("TLSv1.2", Optional.of("one"), Optional.of("one")),
            new TlsDetails("TLSv1.3", Optional.of("two"), Optional.of("two")));
        Iterator<TlsDetails> asked = of.iterator();
        Transport renewed = new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                throw new IllegalStateException("nothing is sent");
            }

            @Override
            public Optional<TlsDetails> tlsDetails() {
                return Optional.of(asked.next());
            }
        };
        try (Client client = Client.over(renewed, KmipVersion.V2_1)) {
            of.forEach(expected -> assertEquals(expected, client.tlsDetails().orElseThrow()));
        }
    }

    @Test
    void commonRefusalSaysHowItWasSent() {
        Transport json = new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                return unhex(rows("refusal_says_how_it_was_sent").get(0)[0]);
            }

            @Override
            public Encoding encoding() {
                return Encoding.JSON;
            }
        };
        try (Client client = Client.over(json, KmipVersion.V2_1)) {
            Sent sent = fails(ErrorKind.SERVER, () -> client.send(
                new GetRequest().uniqueIdentifier("nothing"), new Call().maskNames(MaskNames.NUMBER)))
                .sent().orElseThrow();
            assertEquals(new Sent(Operation.GET, Optional.of(Encoding.JSON), new Settings().maskNames(MaskNames.NUMBER),
                Optional.empty()), sent);
        }
        assertTrue(fails(ErrorKind.CONNECTION,
            () -> Client.connect(new ClientOptions().host("127.0.0.1").port(1))).sent().isEmpty());
    }

    @Test
    void commonErrorWithALongIdentifier() {
        for (String[] row : rows("error_with_a_long_identifier")) {
            String whole = "k".repeat(Integer.parseInt(row[0]));
            try (Client client = Client.over(request -> unhex(row[1]), KmipVersion.V2_1)) {
                KmipException failed = fails(ErrorKind.INVALID_RESPONSE,
                    () -> client.send(new DestroyRequest().uniqueIdentifier("key")));
                assertEquals(whole, failed.values().orElseThrow().answeredIdentifier());
                String said = failed.getMessage();
                assertTrue(said.contains("k".repeat(128)), said);
                assertFalse(said.contains("k".repeat(129)), said);
                assertEquals(whole.length() > 128, said.contains("of 300 characters"), said);
            }
        }
    }

    // Batches.

    private static byte[] operation(int type) {
        return new byte[] {0x42, 0, 0x5c, (byte) type, 0, 0, 0, 4, 0, 0, 0, Operation.DISCOVER_VERSIONS};
    }

    @Test
    void commonBatchAnswerThatCannotBeRead() {
        Transport changes = request -> {
            byte[] reply = Kmip.respond(new Handler(), request).reply();
            HexFormat hex = HexFormat.of();
            // Each Operation of the answer of Query comes after the two of the batch items.
            return hex.parseHex(hex.formatHex(reply)
                .replaceFirst(hex.formatHex(operation(5)), hex.formatHex(operation(2))));
        };
        try (Client client = Client.over(changes, KmipVersion.V2_1); Batch batch = client.batch()) {
            Receipt<QueryResponse> asked =
                batch.add(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            Receipt<DiscoverVersionsResponse> versions = batch.add(new DiscoverVersionsRequest());
            BatchResults results = batch.send();
            fails(ErrorKind.INVALID_RESPONSE, () -> results.get(asked));
            assertNotNull(results.payload(asked).child(Tag.OPERATION));
            results.get(versions);
        }
    }

    @Test
    void commonBatchWithTheRequestAsItWasAdded() {
        try (InMemory on = new InMemory(); Batch batch = on.client.batch()) {
            DestroyRequest request = new DestroyRequest().uniqueIdentifier("first");
            batch.add(request);
            batch.add(request.uniqueIdentifier("second"));
            batch.send();
            assertEquals(List.of("first", "second"), on.identifiers());
        }
    }

    @Test
    void commonBatchWithTheReceiptOfAnother() {
        try (InMemory on = new InMemory(); Batch one = on.client.batch(); Batch other = on.client.batch()) {
            Receipt<DiscoverVersionsResponse> receipt = one.add(new DiscoverVersionsRequest());
            other.add(new DiscoverVersionsRequest());
            one.send();
            BatchResults results = other.send();
            assertThrows(IllegalArgumentException.class, () -> results.get(receipt));
        }
    }

    @Test
    void commonBatchIsSentOnce() {
        try (InMemory on = new InMemory(); Batch batch = on.client.batch()) {
            Receipt<DiscoverVersionsResponse> receipt = batch.add(new DiscoverVersionsRequest());
            batch.send();
            assertThrows(RuntimeException.class, batch::send);
            assertThrows(RuntimeException.class, () -> batch.extensions(receipt, List.of()));
            assertEquals(1, on.sent.size());
        }
    }

    @Test
    void commonBatchSettingTakenBack() {
        try (InMemory on = new InMemory(); Batch batch = on.client.batch()) {
            batch.onError(BatchErrorContinuationOption.CONTINUE).clientCorrelationValue("first").anyOrder();
            batch.add(new DestroyRequest().uniqueIdentifier("a-key"));
            on.client.setRequestHook(message -> Verdict.refuse("not now"));
            assertTrue(fails(ErrorKind.REFUSED, batch::send).nothingWasSent());
            assertEquals(List.of(), on.sent);
            on.client.setRequestHook(null);
            batch.clearSettings().send();
            Item header = on.sent.get(0).child(Tag.REQUEST_HEADER);
            assertNull(header.child(Tag.CLIENT_CORRELATION_VALUE));
            assertNull(header.child(Tag.BATCH_ERROR_CONTINUATION_OPTION));
            assertNull(header.child(Tag.BATCH_ORDER_OPTION));
        }
    }

    @Test
    void commonBatchThatIsEmpty() {
        try (InMemory on = new InMemory(); Batch batch = on.client.batch()) {
            assertThrows(RuntimeException.class, batch::send);
            assertEquals(List.of(), on.sent);
        }
    }

    // Pools.

    private static ClientOptions nobody() {
        return new ClientOptions().host("127.0.0.1").port(1).version(KmipVersion.V2_1);
    }

    @Test
    void commonPoolOfSizeZero() {
        assertThrows(RuntimeException.class, () -> Pool.open(nobody(), 0));
        assertThrows(RuntimeException.class, () -> AsyncPool.open(nobody(), 0));
    }

    @Test
    void commonPoolCountsAfterClosing() {
        Pool pool = Pool.open(nobody(), 3);
        AsyncPool other = AsyncPool.over(
            request -> CompletableFuture.failedFuture(new IllegalStateException("nothing is asked")), KmipVersion.V2_1);
        assertEquals(List.of(3, 1), List.of(pool.size(), other.size()));
        pool.close();
        other.close();
        assertEquals(List.of(3, 0, 0), List.of(pool.size(), pool.idle(), pool.inUse()));
        assertEquals(List.of(1, 0, 0, 0), List.of(other.size(), other.idle(), other.inUse(), other.inFlight()));
    }

    @Test
    void commonCredentialsInTheirOrder() {
        Item device = new CredentialDevice().deviceSerialNumber("serial-1").item();
        try (Pool pool = Pool.open(nobody().credential("ana", null).credential(device), 1)) {
            String shown = pool.previewRequest(new GetRequest().uniqueIdentifier("a-key"));
            int user = shown.indexOf("UsernameAndPassword");
            assertTrue(user >= 0 && user < shown.indexOf("Device"), shown);
        }
    }

    @Test
    void commonPoolChecksWithoutAConnection() {
        try (Pool pool = Pool.open(nobody(), 1)) {
            GetRequest request = new GetRequest().uniqueIdentifier("a-key");
            pool.validateRequest(request);
            assertTrue(pool.previewRequest(request).contains("a-key"));
            assertEquals(0, pool.inUse() + pool.idle());
        }
    }

    @Test
    void commonAsyncPoolSaysItsVersion() {
        List<byte[]> asked = new ArrayList<>();
        try (AsyncPool pool = AsyncPool.over(request -> {
            asked.add(request);
            return CompletableFuture.failedFuture(new IllegalStateException("nothing is asked"));
        }, KmipVersion.V2_0)) {
            assertEquals(KmipVersion.V2_0, pool.version());
        }
        assertEquals(List.of(), asked);
    }

    @Test
    void commonShortcutOfEachOperation() {
        for (String[] row : rows("shortcut_of_each_operation")) {
            Item payload = Item.decode(Encoding.TTLV, unhex(row[1]));
            try (InMemory on = new InMemory(KmipVersion.V3_0)) {
                Client client = on.client;
                Shortcut<?, ?, ?> start = switch (row[0]) {
                    case "hash" -> client.hash(payload.child(Tag.CRYPTOGRAPHIC_PARAMETERS),
                        "abc".getBytes(StandardCharsets.UTF_8));
                    case "check" -> client.check("k");
                    case "encapsulate" -> client.encapsulate("k");
                    case "derive_key" -> client.deriveKey(ObjectType.SECRET_DATA, "k", DerivationMethod.HMAC,
                        payload.child(Tag.DERIVATION_PARAMETERS));
                    case "import" -> client.import_("k", payload.child(Tag.CERTIFICATE));
                    case "put" -> client.put("k", payload.child(Tag.CERTIFICATE));
                    case "create_split_key" -> client.createSplitKey(3, 2, SplitKeyMethod.XOR);
                    case "query" -> client.query(List.of(QueryFunction.QUERY_OPERATIONS));
                    case "adjust_attribute" ->
                        client.adjustAttribute("k", Tag.USAGE_LIMITS_COUNT, AdjustmentType.INCREMENT);
                    case "interop" -> client.interop(InteropFunction.BEGIN, "m1");
                    case "get_usage_allocation" -> client.getUsageAllocation("k", 5);
                    case "ping" -> client.ping();
                    default -> throw new AssertionError(row[0]);
                };
                try {
                    start.send();
                } catch (KmipServerException refused) {
                    // What is sent is what matters.
                }
                Item sent = on.sent.get(0).child(Tag.BATCH_ITEM).child(Tag.REQUEST_PAYLOAD);
                assertArrayEquals(unhex(row[1]), sent.encode(Encoding.TTLV), row[0]);
            }
        }
    }

    /** A transport of the program that answers when it is told to. */
    private static final class Told implements AsyncTransport {
        final Semaphore asked = new Semaphore(0);
        final CompletableFuture<Void> answers = new CompletableFuture<>();
        Duration limit;
        Duration wait;

        @Override
        public Duration poolWait() {
            return wait;
        }

        @Override
        public CompletionStage<byte[]> exchange(byte[] request) {
            byte[] answer = Kmip.respond(new Handler(), request).reply();
            asked.release();
            return answers.thenApply(told -> answer);
        }

        @Override
        public Duration exchangeTimeout() {
            return limit;
        }
    }

    @Test
    void commonAsyncPoolClosedAtOnce() throws Exception {
        for (boolean waits : new boolean[] {false, true}) {
            Told told = new Told();
            AsyncPool pool = AsyncPool.over(told, KmipVersion.V2_1);
            CompletableFuture<DiscoverVersionsResponse> first = pool.send(new DiscoverVersionsRequest());
            told.asked.acquire();
            CompletableFuture<DiscoverVersionsResponse> second = pool.send(new DiscoverVersionsRequest());
            CompletableFuture<Void> closed = CompletableFuture.completedFuture(null);
            if (waits) {
                closed = CompletableFuture.runAsync(pool::close);
                while (!pool.isClosed()) {
                    Thread.sleep(1);
                }
            } else {
                pool.closeNow();
                KmipException refused =
                    (KmipException) assertThrows(CompletionException.class, second::join).getCause();
                assertEquals(ErrorKind.CONFIGURATION, refused.kind());
                assertTrue(refused.nothingWasSent());
            }
            assertTrue(pool.isClosed());
            CompletionException late = assertThrows(CompletionException.class,
                () -> pool.send(new DiscoverVersionsRequest()).join());
            assertTrue(late.getCause() instanceof IllegalStateException, late.toString());
            Thread.sleep(50);
            assertFalse(first.isDone());
            assertEquals(!waits, closed.isDone());
            told.answers.complete(null);
            first.get(30, TimeUnit.SECONDS);
            if (waits) {
                second.get(30, TimeUnit.SECONDS);
            }
            closed.get(30, TimeUnit.SECONDS);
            pool.close();
        }
        AsyncPool pool = AsyncPool.over(new Told(), KmipVersion.V2_1);
        AsyncClient client = pool.acquire().get(30, TimeUnit.SECONDS);
        pool.closeNow();
        assertTrue(client.isClosed());
        CompletionException late = assertThrows(CompletionException.class,
            () -> client.send(new DiscoverVersionsRequest()).join());
        assertTrue(late.getCause() instanceof IllegalStateException, late.toString());
        pool.close();
    }

    @Test
    void commonAsyncPoolClosedByItsHook() throws Exception {
        AsyncPool own = AsyncPool.over(new Told(), KmipVersion.V2_1);
        own.setRequestHook(message -> {
            own.closeNow();
            return Verdict.send();
        });
        own.validateRequest(new DiscoverVersionsRequest());
        assertTrue(own.isClosed());
        own.close();
        for (boolean lent : new boolean[] {false, true}) {
            AsyncPool pool = AsyncPool.over(new Told(), KmipVersion.V2_1);
            AsyncPool on = lent ? pool.acquire().get(30, TimeUnit.SECONDS) : pool;
            CompletableFuture<Void> asked = new CompletableFuture<>();
            CompletableFuture<Void> told = new CompletableFuture<>();
            on.setRequestHook(message -> {
                asked.complete(null);
                told.join();
                return Verdict.send();
            });
            CompletableFuture<Void> check =
                CompletableFuture.runAsync(() -> on.validateRequest(new DiscoverVersionsRequest()));
            asked.get(30, TimeUnit.SECONDS);
            CompletableFuture.runAsync(pool::closeNow).get(20, TimeUnit.SECONDS);
            assertTrue(pool.isClosed() && on.isClosed() && !check.isDone());
            told.complete(null);
            check.get(30, TimeUnit.SECONDS);
            pool.close();
        }
    }

    @Test
    void commonAsyncPoolOpeningThatIsEnded() throws Exception {
        try (ServerSocket silent = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            Duration minute = Duration.ofMinutes(1);
            ClientOptions options = new ClientOptions().host("127.0.0.1").port(silent.getLocalPort())
                .timeout(minute).connectTimeout(minute);
            Set<Thread> before = Thread.getAllStackTraces().keySet();
            CompletableFuture<AsyncPool> opening = AsyncPool.openAsync(options, 1);
            assertThrows(TimeoutException.class, () -> opening.get(200, TimeUnit.MILLISECONDS));
            assertTrue(opening.cancel(false));
            assertThrows(CancellationException.class, opening::join);
            // The thread that was opening it ends too, long before the minute.
            for (Thread each : Thread.getAllStackTraces().keySet()) {
                if (each.getName().equals("kmipkit-open") && !before.contains(each)) {
                    assertTrue(each.join(Duration.ofSeconds(20)));
                }
            }
        }
    }

    @Test
    void anEncodingThatIsNotKnown() {
        assertEquals(Optional.empty(), Encoding.known(0xFFFFFFFF));
        assertEquals(Optional.of(Encoding.TTLV), Encoding.known(0));
    }

    @Test
    void commonAsyncTransportWithATimeOfItsOwn() {
        Told told = new Told();
        told.limit = Duration.ofMillis(50);
        try (AsyncPool pool = AsyncPool.over(told, KmipVersion.V2_1)) {
            Instant started = Instant.now();
            CompletionException failed = assertThrows(CompletionException.class,
                () -> pool.send(new DiscoverVersionsRequest()).join());
            assertEquals(ErrorKind.TIMEOUT, ((KmipException) failed.getCause()).kind());
            assertTrue(Duration.between(started, Instant.now()).toSeconds() < 20);
        }
    }

    @Test
    void commonAsyncTransportWithAWaitOfItsOwn() throws Exception {
        Told told = new Told();
        told.wait = Duration.ofMillis(50);
        try (AsyncPool pool = AsyncPool.over(told, KmipVersion.V2_1)) {
            CompletableFuture<?> first = pool.send(new DiscoverVersionsRequest());
            told.asked.acquire();
            Instant started = Instant.now();
            CompletionException failed = assertThrows(CompletionException.class,
                () -> pool.send(new DiscoverVersionsRequest()).join());
            assertEquals(ErrorKind.POOL_TIMEOUT, ((KmipException) failed.getCause()).kind());
            assertTrue(Duration.between(started, Instant.now()).toSeconds() < 20);
            told.answers.complete(null);
            first.join();
        }
    }

    /** The same as {@link #commonRefusalInAnotherVersion}, with the pool and a client taken from it. */
    @Test
    void aRefusalInAnotherVersionThroughTheAsyncPool() {
        DestroyRequest destroy = new DestroyRequest().uniqueIdentifier("key");
        for (String[] row : rows("refusal_in_another_version")) {
            AsyncTransport always = request -> CompletableFuture.completedFuture(unhex(row[1]));
            try (AsyncPool pool = AsyncPool.over(always, KmipVersion.V2_1)) {
                for (boolean taken : new boolean[] {false, true}) {
                    // The one connection of the pool: nothing else is asked of the pool while it is out.
                    AsyncPool one = taken ? pool.acquire().join() : pool;
                    try (Batch batch = one.batch()) {
                        batch.add(destroy);
                        for (CompletableFuture<?> asked : List.of(one.send(destroy), batch.sendAsync())) {
                            KmipException refused =
                                (KmipException) assertThrows(CompletionException.class, asked::join).getCause();
                            if (row[0].equals("done")) {
                                assertEquals(ErrorKind.INVALID_RESPONSE, refused.kind());
                                continue;
                            }
                            assertEquals(ErrorKind.SERVER, refused.kind());
                            assertEquals(ResultReason.INVALID_MESSAGE, refused.resultReason());
                            assertEquals("it cannot be read", refused.resultMessage());
                            assertTrue(refused.getMessage().contains("KMIP 1.4"), refused.getMessage());
                        }
                    }
                }
            }
        }
    }

    @Test
    void commonTraceOfACancelledCall() throws Exception {
        Told told = new Told();
        List<Object> unsent = Collections.synchronizedList(new ArrayList<>());
        try (AsyncPool pool = AsyncPool.over(told, KmipVersion.V2_1)) {
            pool.setTrace(event -> {
                if (event.kind() == EventKind.CALL) {
                    unsent.add(event.errorKind() == ErrorKind.CANCELLED ? event.nothingWasSent() : event);
                }
            });
            CompletableFuture<CompletableFuture<?>> given = new CompletableFuture<>();
            pool.setRequestHook(message -> {
                given.join().cancel(false);
                return Verdict.send();
            });
            CompletableFuture<?> judged = pool.send(new DiscoverVersionsRequest());
            given.complete(judged);
            assertThrows(CancellationException.class, judged::join);
            while (pool.inFlight() > 0) {
                Thread.sleep(1);
            }
            pool.setRequestHook(null);
            CompletableFuture<?> underWay = pool.send(new DiscoverVersionsRequest());
            told.asked.acquire();
            assertTrue(underWay.cancel(false));
        }
        assertEquals(List.of(true, false), unsent);
    }

    // The envelope.

    @Test
    void commonEnvelopeTimeThatIsNegative() {
        try (Envelope envelope = new Envelope("a-key")) {
            for (Duration time : List.of(Duration.ofSeconds(-1), Duration.ofNanos(-1))) {
                assertThrows(IllegalArgumentException.class, () -> envelope.reuseDataKey(1, time));
                assertThrows(IllegalArgumentException.class, () -> envelope.cacheDataKeys(1, time));
            }
        }
    }

    @Test
    void commonEnvelopeLimits() throws ReflectiveOperationException {
        for (String[] row : rows("envelope_limits")) {
            Object limit = Envelope.class.getField(row[0].toUpperCase(Locale.ROOT)).get(null);
            assertEquals(row[1], limit.toString(), row[0]);
        }
        try (Envelope envelope = new Envelope("a-key")) {
            assertEquals(Id.of("a-key"), envelope.key());
        }
    }

    // The attributes of the keys of tapes.

    /** The Application Specific Information of a line. */
    private static Item keyOf(String[] row) {
        return Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION,
            Item.text(Tag.APPLICATION_NAMESPACE, row[4]), Item.text(Tag.APPLICATION_DATA, row[5]));
    }

    @Test
    void commonTapeKeyAttributes() {
        for (String[] row : rows("tape_key_attributes")) {
            TapeFormat format = TapeFormat.valueOf(row[0].toUpperCase(Locale.ROOT));
            byte[] u = unhex(row[1]);
            byte[] a = unhex(row[2]);
            Item name = Item.structure(Tag.ALTERNATIVE_NAME,
                Item.text(Tag.ALTERNATIVE_NAME_VALUE, utf8(row[3])),
                Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING));
            assertEquals(row[5], Tape.keyIdentifier(format, u, a));
            assertEquals(List.of(keyOf(row)), Tape.attributesToLocate(format, u, a).items());
            Attributes created = Tape.attributesToCreate(format, u, a, utf8(row[3]));
            assertEquals(List.of(name, keyOf(row)), created.items());
            // The program goes on with the list.
            assertEquals(3, created.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256).items().size());
        }
    }

    @Test
    void commonTapeKeyRefused() {
        for (String[] row : rows("tape_key_refused")) {
            TapeFormat format = TapeFormat.valueOf(row[0].toUpperCase(Locale.ROOT));
            byte[] u = new byte[Integer.parseInt(row[1])];
            byte[] a = new byte[Integer.parseInt(row[2])];
            Arrays.fill(u, (byte) 171);
            Arrays.fill(a, (byte) 171);
            if (row[3].matches("[0-9]+")) {
                assertEquals(Integer.parseInt(row[3]), Tape.keyIdentifier(format, u, a).length());
                assertEquals(2, Tape.attributesToCreate(format, u, a, "XXA012A1").size());
                assertEquals(1, Tape.attributesToLocate(format, u, a).size());
                continue;
            }
            String words = row[3].replace('_', ' ');
            for (KmipException refused : List.of(
                    fails(ErrorKind.INVALID_ARGUMENT, () -> Tape.keyIdentifier(format, u, a)),
                    fails(ErrorKind.INVALID_ARGUMENT, () -> Tape.attributesToCreate(format, u, a, "XXA012A1")),
                    fails(ErrorKind.INVALID_ARGUMENT, () -> Tape.attributesToLocate(format, u, a)))) {
                assertTrue(refused.getMessage().contains(words), refused.getMessage());
            }
        }
        byte[] one = {1};
        KmipException empty = fails(ErrorKind.INVALID_ARGUMENT,
            () -> Tape.attributesToCreate(TapeFormat.LTO4, one, one, ""));
        assertTrue(empty.getMessage().contains("the barcode of the tape is empty"), empty.getMessage());
    }
}
