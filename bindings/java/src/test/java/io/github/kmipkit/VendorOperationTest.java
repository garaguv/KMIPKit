package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AttestationType;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.Tag;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletionException;
import org.junit.jupiter.api.Test;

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

    @Test
    void anOperationOfAVendor() {
        TestServer server = TestServer.get();
        HeaderFields small = new HeaderFields().maximumResponseSize(64);
        try (Client client = Client.connect(server.options())) {
            Item answer = client.sendOperation(VENDOR_OPERATION, HELLO);
            assertEquals(Tag.RESPONSE_PAYLOAD, answer.tag());
            assertEquals("hello", answer.child(Tag.COMMENT).textValue());
            assertEquals(ErrorKind.INVALID_REQUEST, assertThrows(KmipException.class,
                () -> client.sendOperation(Operation.GET, List.of())).kind());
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
