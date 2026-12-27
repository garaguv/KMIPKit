package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AttestationType;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.types.CredentialUsernameAndPassword;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** An operation of a vendor, alone and in a batch, and the fields of the header a program says. */
class VendorOperationTest {
    /** The one of a vendor the server of the tests has: it answers its payload. */
    private static final int VENDOR_OPERATION = 0x80000001;
    private static final int UNKNOWN = 0x80000002;
    private static final List<Item> HELLO = List.of(Item.text(Tag.COMMENT, "hello"));

    @Test
    void theFieldsOfTheHeaderAProgramSaysArrive() {
        List<Item> sent = new ArrayList<>();
        Transport keeping = request -> {
            sent.add(Item.decode(Encoding.TTLV, request).child(Tag.REQUEST_HEADER));
            return Kmip.respond(new Handler(), request).reply();
        };
        QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        HeaderFields fields = new HeaderFields()
            .maximumResponseSize(4096)
            .attestationCapable(false)
            .attestationType(AttestationType.TPM_QUOTE)
            .serverCorrelationValue("answer-1")
            .timeStampAt(Instant.ofEpochSecond(7));
        try (Client client = Client.over(keeping, KmipVersion.V2_1)) {
            client.send(query);
            client.send(query, new Call().headerFields(fields));
            try (Batch batch = client.batch()) {
                batch.headerFields(fields).anyOrder().add(query);
                batch.send();
            }
        }
        assertNull(sent.get(0).child(Tag.MAXIMUM_RESPONSE_SIZE));
        assertNull(sent.get(0).child(Tag.TIME_STAMP));
        for (Item header : sent.subList(1, 3)) {
            assertEquals(4096, header.child(Tag.MAXIMUM_RESPONSE_SIZE).integerValue());
            assertEquals(false, header.child(Tag.ATTESTATION_CAPABLE_INDICATOR).booleanValue());
            assertEquals(AttestationType.TPM_QUOTE, header.child(Tag.ATTESTATION_TYPE).enumerationValue());
            assertEquals("answer-1", header.child(Tag.SERVER_CORRELATION_VALUE).textValue());
            assertEquals(7, header.child(Tag.TIME_STAMP).dateTimeValue());
        }
        assertNull(sent.get(1).child(Tag.BATCH_ORDER_OPTION));
        assertEquals(false, sent.get(2).child(Tag.BATCH_ORDER_OPTION).booleanValue());
        assertThrows(IllegalArgumentException.class, () -> new HeaderFields().maximumResponseSize(0));

        // KMIP 3.0 has no Batch Order Option.
        try (Client client = Client.over(keeping, KmipVersion.V3_0); Batch batch = client.batch()) {
            batch.anyOrder().add(query);
            assertEquals(ErrorKind.INVALID_REQUEST, assertThrows(KmipException.class, batch::send).kind());
        }
        assertEquals(3, sent.size());
    }

    /** ML-KEM is of KMIP 3.0. */
    @Test
    void aBatchSendsTheValuesOfALaterVersionAsGivenWhenAsked() {
        List<Item> sent = new ArrayList<>();
        Transport keeping = request -> {
            sent.add(Item.decode(Encoding.TTLV, request));
            return Kmip.respond(new Handler(), request).reply();
        };
        LocateRequest later = new LocateRequest().attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768));
        try (Client client = Client.over(keeping, KmipVersion.V2_1); Batch batch = client.batch()) {
            assertTrue(assertThrows(KmipException.class, () -> batch.add(later)).isNotInVersion());
            assertEquals(0, sent.size());
            batch.valuesAsGiven().add(later);
            batch.send();
        }
        assertEquals(CryptographicAlgorithm.ML_KEM_768, sent.get(0).child(Tag.BATCH_ITEM)
            .child(Tag.REQUEST_PAYLOAD).child(Tag.ATTRIBUTES).child(Tag.CRYPTOGRAPHIC_ALGORITHM)
            .enumerationValue());
    }

    @Test
    void aBatchIsSentOnceAndStaysAsItWasIfNothingWasSent() {
        List<Item> sent = new ArrayList<>();
        Transport keeping = request -> {
            sent.add(Item.decode(Encoding.TTLV, request).child(Tag.REQUEST_HEADER));
            return Kmip.respond(new Handler(), request).reply();
        };
        QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        DeactivateRequest later = new DeactivateRequest().uniqueIdentifier("any");
        try (Client client = Client.over(keeping, KmipVersion.V2_1); Batch batch = client.batch()) {
            KmipException empty = assertThrows(KmipException.class, batch::send);
            assertEquals(ErrorKind.INVALID_REQUEST, empty.kind());
            Receipt<?> first = batch.add(query);
            KmipException refused = assertThrows(KmipException.class, () -> batch.add(later));
            assertTrue(refused.isNotInVersion() && refused.nothingWasSent());
            Receipt<?> second = batch.addOperation(Operation.QUERY, List.of());
            assertEquals(1, second.number());
            BatchResults results = batch.send();
            assertEquals(2, results.size());
            results.payload(second);
            assertNotNull(results.get(first));

            for (Executable again : List.<Executable>of(batch::send, () -> batch.add(query),
                    () -> batch.ephemeral(first), batch::anyOrder)) {
                KmipException spent = assertThrows(KmipException.class, again);
                assertEquals(ErrorKind.INVALID_REQUEST, spent.kind());
                assertTrue(spent.nothingWasSent() && spent.getMessage().contains("sent already"));
            }
        }
        assertEquals(1, sent.size());
    }

    private static Item field(int value) {
        return Item.integer(0x54FFFF, value);
    }

    @Test
    void theFieldsOfAVendorGoInOneRequestOfABatch() {
        List<Item> sent = new ArrayList<>();
        Handler handler = new Handler().onQuery((query, version, answer) -> new QueryResponse(
            answer.operations(), null, null, null, null, null, null, null, null, null, null, null, null, null, null,
            null, null, null, List.of(field(9)), null, null));
        Transport keeping = request -> {
            sent.add(Item.decode(Encoding.TTLV, request));
            return Kmip.respond(handler, request).reply();
        };
        QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        try (Client client = Client.over(keeping, KmipVersion.V2_1);
                Batch batch = client.batch();
                Batch other = client.batch()) {
            Receipt<QueryResponse> first = batch.add(query);
            Receipt<QueryResponse> second = batch.add(query);
            Receipt<?> asked = batch.addOperation(VENDOR_OPERATION, HELLO);
            // The second time, added after those of before.
            batch.extensions(second, List.of(field(1), field(2))).extensions(second, List.of(field(3)));
            batch.extensions(asked, List.of(field(4))).ephemeral(asked);
            Receipt<QueryResponse> stray = other.add(query);
            assertThrows(IllegalArgumentException.class, () -> batch.extensions(stray, List.of(field(5))));
            assertThrows(NullPointerException.class, () -> batch.extensions(first, null));
            BatchResults results = batch.send();
            // Those of a response are read there too.
            assertEquals(9, results.get(first).extensions().get(0).integerValue());
            assertThrows(KmipException.class, () -> batch.extensions(first, List.of(field(6))));
        }
        List<Item> items = sent.get(0).childrenWith(Tag.BATCH_ITEM);
        List<List<Integer>> fields = items.stream()
            .map(item -> item.child(Tag.REQUEST_PAYLOAD).childrenWith(0x54FFFF).stream()
                .map(Item::integerValue).toList())
            .toList();
        assertEquals(List.of(List.of(), List.of(1, 2, 3), List.of(4)), fields);
        assertEquals(List.of(Tag.COMMENT, 0x54FFFF),
            items.get(2).child(Tag.REQUEST_PAYLOAD).children().stream().map(Item::tag).toList());
        assertTrue(items.get(2).child(Tag.EPHEMERAL) != null);
    }

    @Test
    void thePayloadOfAResponseThatCannotBeRead() {
        byte[] operation = {0x42, 0, 0x5c, 5, 0, 0, 0, 4, 0, 0, 0, Operation.DISCOVER_VERSIONS};
        // An Operation in the answer of a Query is an Integer.
        Transport wrong = request -> {
            byte[] reply = Kmip.respond(new Handler(), request).reply();
            int at = 0;
            while (!Arrays.equals(reply, at, at + operation.length, operation, 0, operation.length)) {
                at++;
            }
            reply[at + 3] = 2;
            return reply;
        };
        try (Client client = Client.over(wrong, KmipVersion.V2_1); Batch batch = client.batch()) {
            Receipt<?> query = batch.add(
                new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            Receipt<?> read = batch.add(new DiscoverVersionsRequest());
            BatchResults results = batch.send();
            assertEquals(ErrorKind.INVALID_RESPONSE,
                assertThrows(KmipException.class, () -> results.get(query)).kind());
            assertFalse(results.payload(query).childrenWith(Tag.OPERATION).isEmpty());
            assertTrue(results.succeeded(read));
            assertEquals(ErrorKind.INVALID_RESPONSE, results.error(query).kind());
            assertNull(results.error(read));
            assertThrows(IllegalArgumentException.class, () -> results.error(client.batch().add(new DiscoverVersionsRequest())));
            assertThrows(IllegalArgumentException.class, () -> results.payload(read));
        }
    }

    @Test
    void aPayloadOfTheProgramForAnOperationOfKmip() {
        TestServer server = TestServer.get();
        List<Item> versions = List.of();
        try (Client client = Client.connect(server.options());
                AsyncPool pool = AsyncPool.open(server.options(), 1)) {
            for (Item answer : List.of(client.sendOperation(Operation.DISCOVER_VERSIONS, versions),
                    pool.sendOperation(Operation.DISCOVER_VERSIONS, versions).join())) {
                assertFalse(answer.childrenWith(Tag.PROTOCOL_VERSION).isEmpty());
            }
            try (Batch batch = client.batch()) {
                Receipt<?> asked = batch.addOperation(Operation.DISCOVER_VERSIONS, versions);
                // One the version of the connection does not have.
                assertTrue(assertThrows(KmipException.class,
                    () -> batch.addOperation(Operation.DEACTIVATE, List.of())).isNotInVersion());
                BatchResults results = batch.send();
                assertFalse(results.payload(asked).childrenWith(Tag.PROTOCOL_VERSION).isEmpty());
            }
        }
    }

    @Test
    void thePayloadOfEveryAnswerWhenAsked() {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1);
                Batch keeping = pool.batch().keepPayloads(true);
                Batch batch = pool.batch()) {
            Receipt<DiscoverVersionsResponse> kept = keeping.add(new DiscoverVersionsRequest());
            BatchResults all = keeping.sendAsync().join();
            // Sent or closed, it does not change.
            assertThrows(KmipException.class, () -> keeping.keepPayloads(false));
            Batch closed = pool.batch();
            closed.close();
            assertThrows(IllegalStateException.class, () -> closed.keepPayloads(true));
            assertEquals(all.get(kept).protocolVersions().size(),
                all.payload(kept).childrenWith(Tag.PROTOCOL_VERSION).size());
            Receipt<?> asked = batch.add(new DiscoverVersionsRequest());
            BatchResults results = batch.sendAsync().join();
            assertTrue(assertThrows(IllegalArgumentException.class, () -> results.payload(asked))
                .getMessage().contains("keepPayloads"));
        }
    }

    @Test
    void aMessageAlreadyEncoded() {
        byte[] query = Item.structure(Tag.REQUEST_MESSAGE, List.of(
            Item.structure(Tag.REQUEST_HEADER, List.of(
                Item.structure(Tag.PROTOCOL_VERSION, List.of(
                    Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2), Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1))),
                Item.integer(Tag.BATCH_COUNT, 1))),
            Item.structure(Tag.BATCH_ITEM, List.of(
                Item.enumeration(Tag.OPERATION, Operation.QUERY),
                Item.structure(Tag.REQUEST_PAYLOAD, List.of()))))).encode(Encoding.TTLV);
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options());
                AsyncPool pool = AsyncPool.open(server.options(), 1)) {
            Call call = new Call().exchangeTimeout(java.time.Duration.ofSeconds(30));
            for (byte[] answer : List.of(client.exchange(query), client.exchange(query, call),
                    pool.exchange(query).join())) {
                assertEquals(Tag.RESPONSE_MESSAGE, Item.decode(Encoding.TTLV, answer).tag());
            }
            assertThrows(NullPointerException.class, () -> client.exchange(null));
            assertEquals(ErrorKind.INVALID_REQUEST, assertThrows(KmipException.class,
                () -> client.exchange(query, new Call().clientCorrelationValue("order-1"))).kind());
            client.setRequestHook(message -> Verdict.refuse("nothing leaves"));
            assertEquals(ErrorKind.REFUSED,
                assertThrows(KmipException.class, () -> client.exchange(query)).kind());
        }

        // As it is, without the credentials of the connection.
        List<byte[]> sent = new ArrayList<>();
        try (Client client = Client.over(request -> {
            sent.add(request.clone());
            return Kmip.respond(new Handler(), request).reply();
        }, KmipVersion.V2_1)) {
            client.addCredential(new CredentialUsernameAndPassword().username("eva").password("hunter2").item());
            client.exchange(query);
        }
        assertTrue(Arrays.equals(query, sent.get(0)));
    }

    @Test
    void anOperationOfAVendor() {
        TestServer server = TestServer.get();
        HeaderFields small = new HeaderFields().maximumResponseSize(64);
        try (Client client = Client.connect(server.options())) {
            Item answer = client.sendOperation(VENDOR_OPERATION, HELLO);
            assertEquals(Tag.RESPONSE_PAYLOAD, answer.tag());
            assertEquals("hello", answer.child(Tag.COMMENT).textValue());
            assertEquals(ErrorKind.INVALID_REQUEST, assertThrows(KmipException.class,
                () -> client.sendOperation(0x7FFFFFFF, List.of())).kind());
            // What is missing is refused, and what is empty is sent.
            assertThrows(NullPointerException.class, () -> client.sendOperation(VENDOR_OPERATION, null));
            assertEquals(ResultReason.OPERATION_NOT_SUPPORTED, assertThrows(KmipServerException.class,
                () -> client.sendOperation(UNKNOWN, List.of())).resultReason());
            assertEquals(ResultReason.RESPONSE_TOO_LARGE, assertThrows(KmipServerException.class,
                () -> client.sendOperation(VENDOR_OPERATION, HELLO, new Call().headerFields(small))).resultReason());

            try (Batch batch = client.batch()) {
                batch.onError(BatchErrorContinuationOption.CONTINUE);
                Receipt<?> first = batch.addOperation(VENDOR_OPERATION, HELLO);
                Receipt<?> unknown = batch.addOperation(UNKNOWN, List.of());
                Receipt<QueryResponse> query = batch.add(
                    new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
                BatchResults results = batch.send();
                assertTrue(results.succeeded(first));
                assertEquals("hello", results.payload(first).child(Tag.COMMENT).textValue());
                assertFalse(results.succeeded(unknown));
                assertThrows(KmipServerException.class, () -> results.payload(unknown));
                assertFalse(results.get(query).operations().isEmpty());
                assertThrows(IllegalArgumentException.class, () -> results.payload(query));
                try (Batch another = client.batch()) {
                    Receipt<?> foreign = another.addOperation(VENDOR_OPERATION, HELLO);
                    assertThrows(IllegalArgumentException.class, () -> results.payload(foreign));
                }
                assertThrows(IllegalArgumentException.class, () -> results.get(first));
            }
        }

        // What the connection says, a call says over it.
        try (Client client = Client.connect(server.options().headerFields(small))) {
            assertThrows(KmipServerException.class, () -> client.sendOperation(VENDOR_OPERATION, HELLO));
            Call large = new Call().headerFields(new HeaderFields().maximumResponseSize(100_000));
            client.sendOperation(VENDOR_OPERATION, HELLO, large);
        }

        try (AsyncPool pool = AsyncPool.open(server.options(), 2)) {
            Item answer = pool.sendOperation(VENDOR_OPERATION, HELLO).join();
            assertEquals("hello", answer.child(Tag.COMMENT).textValue());
            CompletionException refused = assertThrows(CompletionException.class,
                () -> pool.sendOperation(UNKNOWN, List.of()).join());
            assertTrue(refused.getCause() instanceof KmipServerException, refused.toString());
        }
    }
}
