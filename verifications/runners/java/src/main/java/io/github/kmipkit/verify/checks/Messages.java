package io.github.kmipkit.verify.checks;

import io.github.kmipkit.ActivateRequest;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Call;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.HeaderFields;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipServerException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.Request;
import io.github.kmipkit.Response;
import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.ResultStatus;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UniqueIdentifier;
import io.github.kmipkit.types.MessageExtension;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Session;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * What a message can ask for beyond one operation: batches, the ID
 * Placeholder, what to do when a request of a batch fails, and the
 * Asynchronous Indicator.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/messages.rs (and of
 * verifications/runners/c/checks_messages.c, whose report text this one matches).
 *
 * <p>These checks talk to the batch of the binding themselves, so they do not
 * use {@link Session#go}: each request of a batch has its own answer, and a
 * check often wants to look at an answer that is a failure without failing.
 */
public final class Messages {
    private Messages() {}

    private static final Area AREA = Area.MESSAGE;

    /** An identifier no object has. */
    private static final String NO_SUCH_OBJECT = "kmipkit-interop-no-such-object";

    public static void run(Session s) {
        batches(s);
        asynchronous(s);
        // [messages/maximum-response-size]
        // An answer that does not fit in 64 bytes is refused with Response Too Large, and is not
        // sent.
        // KMIP: Maximum Response Size (9.12 in 2.0 and 2.1, 9.10 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <MaximumResponseSize type="Integer" value="64"/>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryOperations"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Maximum Response Size", "on a Query",
            "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "
                + "it must be refused with Response Too Large",
            Messages::maximumResponseSize);
        // The server logs it, which nobody sees from here: what is tried is that it is no obstacle.
        // [messages/client-correlation-value]
        // A request with a Client Correlation Value, which the server may write in its log, is
        // answered as one without it.
        // KMIP: Correlation Value (Client) (9.9 in 2.0 and 2.1, 9.7 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <ClientCorrelationValue type="TextString" value="kmipkit-interop"/>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryOperations"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Client Correlation Value", "on a Query",
            "Query (Query Operations) with a Client Correlation Value", x -> {
                QueryResponse answer = x.go("Query",
                    new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)),
                    new Call().clientCorrelationValue("kmipkit-interop"));
                Session.ensure(answer.operations() != null && !answer.operations().isEmpty(),
                    "the answer has no operations");
            });
        // [messages/message-extension]
        // An extension that no server knows: if it is critical the message has to be refused; if it
        // is not, the Query is answered, and the report says what the server did.
        // It makes 2 checks: not critical | critical.
        // KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
        // It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryOperations"/>
        //       </RequestPayload>
        //       <MessageExtension>
        //         <VendorIdentification type="TextString" value="kmipkit.interop"/>
        //         <CriticalityIndicator type="Boolean" value="false"/>
        //         <VendorExtension>
        //           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
        //         </VendorExtension>
        //       </MessageExtension>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Message Extension", "not critical",
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is "
                + "not critical: the server may pass over it",
            x -> messageExtension(x, false));
        // [messages/message-extension]
        // An extension that no server knows: if it is critical the message has to be refused; if it
        // is not, the Query is answered, and the report says what the server did.
        // It makes 2 checks: not critical | critical.
        // KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
        // It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryOperations"/>
        //       </RequestPayload>
        //       <MessageExtension>
        //         <VendorIdentification type="TextString" value="kmipkit.interop"/>
        //         <CriticalityIndicator type="Boolean" value="false"/>
        //         <VendorExtension>
        //           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
        //         </VendorExtension>
        //       </MessageExtension>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Message Extension", "critical",
            "Query (Query Operations) with a Message Extension of an unknown vendor, which is "
                + "critical: the server must refuse the message",
            x -> messageExtension(x, true));
    }

    /**
     * A Message Extension of a vendor that no server knows. If it is critical
     * the server has to reject the whole message; if it is not, KMIP says that
     * it may go on as if it were not there, and does not oblige it (2.1, 9.13).
     */
    private static void messageExtension(Session s, boolean critical) throws Fail {
        MessageExtension extension = new MessageExtension().vendorIdentification("kmipkit.interop")
            .criticalityIndicator(critical)
            .vendorExtension(List.of(Item.text(0x54F001, "kmipkit-interop")));
        QueryRequest request = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        try {
            s.client().send(request, new Call().messageExtension(extension));
        } catch (KmipServerException e) {
            s.note("the server refused the message: " + (e.resultReason() == 0
                ? "no Result Reason" : Kit.enumName(Tag.RESULT_REASON, e.resultReason())));
            return;
        } catch (KmipException e) {
            if (e.isConnectionFailure()) {
                s.reconnect();
            }
            throw failAnswer("Query", new Answer(null, e));
        }
        Session.ensure(!critical,
            "the server did what was asked, and did not refuse a critical extension that it does not know");
        s.note("the server passed over the extension");
    }

    // ---- The answer to one request of a batch

    /** How one request of a batch ended: a response, or the error (never both). */
    private record Answer(Response response, KmipException error) {
        boolean answered() {
            return error == null;
        }

        /** Whether the server answered the request with a failure of its own. */
        boolean refused() {
            return error != null && error.kind() == ErrorKind.SERVER;
        }

        <R extends Response> R as(Class<R> type) {
            return type.cast(response);
        }
    }

    private static Answer answerOf(BatchResults results, Receipt<?> receipt) {
        try {
            return new Answer(results.get(receipt), null);
        } catch (KmipException e) {
            return new Answer(null, e);
        }
    }

    /** Fails the check with what the answer to {@code step} means, classified as the harness does. */
    private static Fail failAnswer(String step, Answer a) {
        return Session.fail(step, a.error());
    }

    /** An answer in a few words, for notes and messages. */
    private static String describe(Answer a) {
        if (a.answered()) {
            return "Success";
        }
        KmipException e = a.error();
        switch (e.kind()) {
            case SERVER: {
                StringBuilder line = new StringBuilder(Kit.enumName(Tag.RESULT_STATUS, e.resultStatus()));
                if (e.resultReason() != 0) {
                    line.append(", ").append(Kit.enumName(Tag.RESULT_REASON, e.resultReason()));
                }
                if (e.resultMessage() != null) {
                    line.append(": ").append(e.resultMessage());
                }
                return line.toString();
            }
            case NOT_PERFORMED:
                return "no answer (not performed)";
            case PENDING:
                return "Operation Pending";
            default:
                return e.getMessage() != null ? e.getMessage() : "no details";
        }
    }

    // ---- Building and sending a batch

    /** Adds a request; a request the library refuses fails the check at "Batch". */
    private static <R extends Response> Receipt<R> add(Batch batch, Request<R> request) throws Fail {
        try {
            return batch.add(request);
        } catch (KmipException e) {
            throw Session.fail("Batch", e);
        }
    }

    /** Create of an AES key with a Name and a Cryptographic Usage Mask. */
    private static CreateRequest create(int bits, String name, int usage) {
        Attributes attributes = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, bits).addName(name)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage);
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes);
    }

    /** Says what the server does with the rest of the batch when a request fails. */
    private static void onError(Batch batch, int option) throws Fail {
        try {
            batch.onError(option);
        } catch (KmipException e) {
            throw Session.fail("Batch", e);
        }
    }

    /** Sends the batch. {@code step} names the exchange if it fails. */
    private static BatchResults send(Session s, String step, Batch batch) throws Fail {
        try {
            return batch.send();
        } catch (KmipException e) {
            if (e.isConnectionFailure()) {
                s.reconnect();
            }
            throw Session.fail(step, e);
        }
    }

    /**
     * Whether the object exists, by asking for its attributes. Only a server
     * that says that it does not have it tells that it does not: another failure
     * says nothing of the object, and is that of the check.
     */
    private static boolean exists(Session s, String id) throws Fail {
        try {
            Kit.attributes(s, id);
            return true;
        } catch (Fail standard) {
            // The library may not be able to read them: by hand, then.
        }
        try {
            Kit.allAttributes(s, id);
            return true;
        } catch (Fail tolerant) {
            if (!Kit.isGone(tolerant)) {
                throw tolerant;
            }
            return false;
        }
    }

    // ---- Batches

    private static void severalOperations(Session s) throws Fail {
        String firstName = s.name();
        String secondName = s.name();
        try (Batch batch = s.client().batch()) {
            Receipt<CreateResponse> firstReceipt = add(batch, create(256, firstName, Kit.CIPHER_USAGE));
            Receipt<CreateResponse> secondReceipt = add(batch, create(128, secondName, Kit.CIPHER_USAGE));
            Receipt<QueryResponse> queryReceipt =
                add(batch, new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            BatchResults results = send(s, "Batch", batch);
            int count = results.size();
            Session.ensure(count == 3, () -> count + " answers for 3 requests");
            Answer first = answerOf(results, firstReceipt);
            Answer second = answerOf(results, secondReceipt);
            for (Answer created : List.of(first, second)) {
                if (created.answered()) {
                    s.track(created.as(CreateResponse.class).uniqueIdentifier());
                }
            }
            if (!first.answered()) {
                throw failAnswer("Create (1st)", first);
            }
            if (!second.answered()) {
                throw failAnswer("Create (2nd)", second);
            }
            Answer queried = answerOf(results, queryReceipt);
            if (!queried.answered()) {
                throw failAnswer("Query", queried);
            }
            String firstId = Kit.text(first.as(CreateResponse.class).uniqueIdentifier());
            String secondId = Kit.text(second.as(CreateResponse.class).uniqueIdentifier());
            List<Integer> operations = queried.as(QueryResponse.class).operations();
            Session.ensure(operations != null && !operations.isEmpty(), "Query returned no operations");
            byte[] key = Kit.getBytes(s, firstId);
            Session.ensure(key.length == 32, () -> "the first key has " + key.length + " bytes");
            byte[] other = Kit.getBytes(s, secondId);
            Session.ensure(other.length == 16, () -> "the second key has " + other.length + " bytes");
        }
    }

    /** The whole response message of a batch as JSON; null if it cannot be had. */
    private static String responseAsJson(BatchResults results) {
        byte[] json = results.rawJson();
        if (json != null && json.length > 0) {
            return new String(json, StandardCharsets.UTF_8);
        }
        boolean xml = results.rawXml() != null && results.rawXml().length > 0;
        byte[] raw = xml ? results.rawXml() : results.rawTtlv();
        if (raw == null || raw.length == 0) {
            return null;
        }
        try {
            return new String(Item.decode(xml ? Encoding.XML : Encoding.TTLV, raw).encode(Encoding.JSON), StandardCharsets.UTF_8);
        } catch (KmipException e) {
            return null;
        }
    }

    /**
     * Create, then Activate and Get on the ID Placeholder: written as the
     * enumeration value, or ({@code omitted}) by leaving the Unique Identifier
     * out.
     */
    private static void idPlaceholder(Session s, boolean omitted) throws Fail {
        // 2.x reads a request without it as the ID Placeholder; in 3.0 the
        // placeholder is always written.
        if (omitted && s.version() == KmipVersion.V3_0) {
            throw new Fail(Outcome.notInVersion("KMIP 3.0 requires the Unique Identifier"));
        }
        String name = s.name();
        try (Batch batch = s.client().batch()) {
            Id placeholder = omitted ? null : Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER);
            Receipt<CreateResponse> createdReceipt = add(batch, create(256, name, Kit.CIPHER_USAGE));
            Receipt<?> activatedReceipt = add(batch, new ActivateRequest().uniqueIdentifier(placeholder));
            Receipt<GetResponse> gotReceipt = add(batch, new GetRequest().uniqueIdentifier(placeholder));
            BatchResults results = send(s, "Batch", batch);
            Answer created = answerOf(results, createdReceipt);
            if (!created.answered()) {
                throw failAnswer("Create", created);
            }
            String id = Kit.text(created.as(CreateResponse.class).uniqueIdentifier());
            s.track(id);

            Answer activated = answerOf(results, activatedReceipt);
            if (!activated.answered()) {
                String message = responseAsJson(results);
                if (message != null) {
                    s.note("the response message: `" + message + "`");
                }
                throw failAnswer("Activate", activated);
            }

            Answer got = answerOf(results, gotReceipt);
            if (!got.answered()) {
                throw failAnswer("Get", got);
            }
            GetResponse key = got.as(GetResponse.class);
            String returned = key.uniqueIdentifier() != null && key.uniqueIdentifier().text() != null
                ? key.uniqueIdentifier().text() : "";
            Session.ensure(returned.equals(id), () -> "Get returned " + returned + " after creating " + id);
            byte[] bytes = Kit.keyBytes(s, key.object());
            Session.ensure(bytes != null && bytes.length == 32, () -> "Get returned " + Kit.describe(key.object()));
            Kit.expectState(s, id, State.ACTIVE);
        }
    }

    /**
     * The three requests of the checks of the Batch Error Continuation
     * Option: Create, Get of an object that does not exist, and Create with
     * the Name {@code lastName}.
     */
    private record WithAFailure(Answer first, Answer failed, Answer last, String lastName) {
        String firstId() {
            return Kit.text(first.as(CreateResponse.class).uniqueIdentifier());
        }

        String lastId() {
            return Kit.text(last.as(CreateResponse.class).uniqueIdentifier());
        }
    }

    /** Sends them, with {@code option} (0: none) in the header. */
    private static WithAFailure sendWithAFailure(Session s, int option) throws Fail {
        String firstName = s.name();
        String secondName = s.name();
        try (Batch batch = s.client().batch()) {
            if (option != 0) {
                onError(batch, option);
            }
            Receipt<CreateResponse> firstReceipt = add(batch, create(256, firstName, Kit.CIPHER_USAGE));
            Receipt<GetResponse> missingReceipt = add(batch, new GetRequest().uniqueIdentifier(NO_SUCH_OBJECT));
            Receipt<CreateResponse> lastReceipt = add(batch, create(256, secondName, Kit.CIPHER_USAGE));
            BatchResults results = send(s, "Batch", batch);
            return new WithAFailure(answerOf(results, firstReceipt), answerOf(results, missingReceipt),
                answerOf(results, lastReceipt), secondName);
        }
    }

    /** {@code option}: the Batch Error Continuation Option (0 for none, which means Stop too). */
    private static void stop(Session s, int option) throws Fail {
        WithAFailure sent = sendWithAFailure(s, option);
        if (!sent.first().answered()) {
            throw failAnswer("Create (1st)", sent.first());
        }
        s.track(sent.firstId());
        if (sent.last().answered()) {
            s.track(sent.lastId());
        }
        Session.ensure(sent.failed().refused(),
            () -> "Get of an object that does not exist: " + describe(sent.failed()));
        s.note("the request after the failure: " + describe(sent.last()));
        Session.ensure(sent.last().refused()
                || sent.last().error() != null && sent.last().error().kind() == ErrorKind.NOT_PERFORMED,
            "the server did not stop at the request that failed");
        List<Id> found = Operations.locate(s, new Attributes().addName(sent.lastName()));
        Kit.trackNamed(s, found, sent.lastName());
        Session.ensure(found.isEmpty(), "the server performed the request after the one that failed");
        Session.ensure(exists(s, sent.firstId()), "the object created before the failure does not exist");
    }

    private static void continueAfterAFailure(Session s) throws Fail {
        WithAFailure sent = sendWithAFailure(s, BatchErrorContinuationOption.CONTINUE);
        if (sent.first().answered()) {
            s.track(sent.firstId());
        }
        if (sent.last().answered()) {
            s.track(sent.lastId());
        }
        Session.ensure(sent.failed().refused(),
            () -> "Get of an object that does not exist: " + describe(sent.failed()));
        if (!sent.first().answered()) {
            throw failAnswer("Create (1st)", sent.first());
        }
        if (!sent.last().answered()) {
            throw failAnswer("Create (after the failure)", sent.last());
        }
        Session.ensure(!sent.firstId().equals(sent.lastId()), "both Create answer with the same Unique Identifier");
        for (String id : List.of(sent.firstId(), sent.lastId())) {
            Session.ensure(exists(s, id), () -> id + " was created and does not exist");
        }
    }

    private static void undo(Session s) throws Fail {
        String name = s.name();
        Answer created;
        Answer failed;
        try (Batch batch = s.client().batch()) {
            onError(batch, BatchErrorContinuationOption.UNDO);
            Receipt<CreateResponse> createdReceipt = add(batch, create(256, name, Kit.CIPHER_USAGE));
            Receipt<GetResponse> missingReceipt = add(batch, new GetRequest().uniqueIdentifier(NO_SUCH_OBJECT));
            BatchResults results = send(s, "Batch", batch);
            created = answerOf(results, createdReceipt);
            failed = answerOf(results, missingReceipt);
        }
        if (created.answered()) {
            s.track(created.as(CreateResponse.class).uniqueIdentifier());
        }
        s.note("the Create that was undone: " + describe(created));
        Session.ensure(failed.refused(), () -> "Get of an object that does not exist: " + describe(failed));
        boolean undone = created.refused() && created.error().resultStatus() == ResultStatus.OPERATION_UNDONE;
        Session.ensure(undone, () -> "the Create before the failure is answered with " + describe(created));
        LocateResponse found = s.go("Locate", new LocateRequest().attributes(new Attributes().addName(name)));
        Session.ensure(found.uniqueIdentifiers() == null || found.uniqueIdentifiers().isEmpty(),
            "the object of the undone Create still exists");
    }

    private static void batches(Session s) {
        // [messages/batch-several-operations-in-one-message]
        // Three requests in one message have three answers, in their order: two keys, of 32 and of
        // 16 bytes, and the operations that the server has.
        // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0
        // and 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="128"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_1"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryOperations"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch: several operations in one message", "Create, Create and Query",
            "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); "
                + "then Get of each key",
            Messages::severalOperations);

        // [messages/id-placeholder]
        // The requests after a Create, in the same message, are about the key it made though they
        // do not have its identifier: the Get gives that key, and it is Active at the end.
        // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
        // leaving the Unique Identifier out.
        // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0,
        // 11.58 in 2.1, 11.60 in 3.0).
        // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID
        // Placeholder (in the others change UniqueIdentifier):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Activate"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch: ID Placeholder", "written as the Unique Identifier Enumeration value ID Placeholder",
            "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes "
                + "(State)",
            x -> idPlaceholder(x, false));
        // [messages/id-placeholder]
        // The requests after a Create, in the same message, are about the key it made though they
        // do not have its identifier: the Get gives that key, and it is Active at the end.
        // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
        // leaving the Unique Identifier out.
        // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0,
        // 11.58 in 2.1, 11.60 in 3.0).
        // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID
        // Placeholder (in the others change UniqueIdentifier):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Activate"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch: ID Placeholder", "by leaving the Unique Identifier out",
            "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; then Get Attributes "
                + "(State)",
            x -> idPlaceholder(x, true));

        String stopped = "One message with Create, Get of an object that does not exist, and Create; then Get Attributes "
            + "of the first key and Locate (the Name of the second, which must find nothing)";
        // [messages/batch-stop]
        // When the second of three requests fails, the third is not done: the first key exists, and
        // nobody finds one with the name of the third.
        // It makes 2 checks: no Batch Error Continuation Option | Stop.
        // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
        // It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
        // BatchErrorContinuationOption):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_1"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch Error Continuation Option: Stop (and the default)", "no Batch Error Continuation Option",
            stopped, x -> stop(x, 0));
        // [messages/batch-stop]
        // When the second of three requests fails, the third is not done: the first key exists, and
        // nobody finds one with the name of the third.
        // It makes 2 checks: no Batch Error Continuation Option | Stop.
        // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
        // It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
        // BatchErrorContinuationOption):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_1"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch Error Continuation Option: Stop (and the default)", "Stop",
            stopped, x -> stop(x, BatchErrorContinuationOption.STOP));

        // [messages/batch-error-continuation-option-continue]
        // With Continue, the request after the one that failed is done too: both keys exist.
        // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
        //       <BatchCount type="Integer" value="3"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_1"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch Error Continuation Option: Continue", "a failure in the middle",
            "One message (Continue) with Create, Get of an object that does not exist, and Create; then Get "
                + "Attributes of both keys",
            Messages::continueAfterAFailure);

        // [messages/batch-error-continuation-option-undo]
        // With Undo, what was done before the failure is undone: the Create is not a Success, and
        // nobody finds a key with its name.
        // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchErrorContinuationOption type="Enumeration" value="Undo"/>
        //       <BatchCount type="Integer" value="2"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(AREA, "Batch Error Continuation Option: Undo", "a failure after a Create",
            "One message (Undo) with Create and Get of an object that does not exist; then Locate "
                + "(the Name of the key)",
            Messages::undo);
    }

    // ---- The size of the answer

    private static void maximumResponseSize(Session s) throws Fail {
        QueryRequest request = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        try {
            s.client().send(request, new Call().headerFields(new HeaderFields().maximumResponseSize(64)));
        } catch (KmipServerException e) {
            if (e.resultReason() == ResultReason.RESPONSE_TOO_LARGE) {
                return;
            }
            throw failAnswer("Query", new Answer(null, e));
        } catch (KmipException e) {
            if (e.isConnectionFailure()) {
                s.reconnect();
            }
            throw failAnswer("Query", new Answer(null, e));
        }
        throw Fail.wrong("the server answered with more bytes than the Maximum Response Size of the request");
    }

    // ---- The Asynchronous Indicator

    /** Create with {@code indicator} as the Asynchronous Indicator. */
    private static void asynchronousCreate(Session s, int indicator) throws Fail {
        String name = s.name();
        CreateRequest request = create(256, name, Kit.CIPHER_USAGE);
        // Whatever goes wrong here is the answer to the Create, which the check
        // looks at itself: it does not go through go().
        Answer answer;
        try {
            answer = new Answer(s.client().send(request, new Call().asynchronous(indicator)), null);
        } catch (KmipException e) {
            if (e.isConnectionFailure()) {
                s.reconnect();
            }
            answer = new Answer(null, e);
        }
        if (answer.answered()) {
            s.track(answer.as(CreateResponse.class).uniqueIdentifier());
        }
        s.note("the server's answer: " + describe(answer));
        if (answer.answered()) {
            if (indicator == AsynchronousIndicator.MANDATORY) {
                throw Fail.wrong(
                    "the server performed the request synchronously, with no Asynchronous Correlation Value");
            }
            return;
        }
        if (answer.error().kind() == ErrorKind.PENDING) {
            // The key must not be left behind.
            Fail failure = null;
            try {
                Versions.finish(s, new Versions.Pending(name, answer.error().correlationValue()));
            } catch (Fail f) {
                failure = f;
            }
            if (indicator == AsynchronousIndicator.PROHIBITED) {
                throw Fail.wrong("the server answered Operation Pending to a request that prohibits it");
            }
            if (failure != null) {
                throw failure;
            }
            return;
        }
        throw failAnswer("Create", answer);
    }

    private static void asynchronous(Session s) {
        record Indicator(String row, int indicator) {}
        for (Indicator i : List.of(new Indicator("Asynchronous Indicator: Prohibited", AsynchronousIndicator.PROHIBITED),
                new Indicator("Asynchronous Indicator: Optional", AsynchronousIndicator.OPTIONAL),
                new Indicator("Asynchronous Indicator: Mandatory", AsynchronousIndicator.MANDATORY))) {
            // [messages/asynchronous-indicator]
            // Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
            // either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
            // gives the answer of the Create.
            // It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator:
            // Optional | Asynchronous Indicator: Mandatory.
            // KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
            // 3.0).
            // It sends, in KMIP 2.1, for Asynchronous Indicator: Prohibited (in the others change
            // AsynchronousIndicator):
            //   <RequestMessage>
            //     <RequestHeader>
            //       <ProtocolVersion>
            //         <ProtocolVersionMajor type="Integer" value="2"/>
            //         <ProtocolVersionMinor type="Integer" value="1"/>
            //       </ProtocolVersion>
            //       <AsynchronousIndicator type="Enumeration" value="Prohibited"/>
            //       <BatchCount type="Integer" value="1"/>
            //     </RequestHeader>
            //     <BatchItem>
            //       <Operation type="Enumeration" value="Create"/>
            //       <RequestPayload>
            //         <ObjectType type="Enumeration" value="SymmetricKey"/>
            //         <Attributes>
            //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //           <CryptographicLength type="Integer" value="256"/>
            //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //           <Name>
            //             <NameValue type="TextString" value="$NAME_0"/>
            //             <NameType type="Enumeration" value="UninterpretedTextString"/>
            //           </Name>
            //         </Attributes>
            //       </RequestPayload>
            //     </BatchItem>
            //   </RequestMessage>
            s.check(AREA, i.row(), "on a Create",
                "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is Operation Pending, "
                    + "Poll, whose answer must be that of the Create, and Locate (the Name)",
                x -> asynchronousCreate(x, i.indicator()));
        }
    }
}
