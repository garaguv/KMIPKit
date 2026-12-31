package io.github.kmipkit.verify.checks;

import io.github.kmipkit.AsyncClient;
import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.DestroyRequest;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.DiscoverVersionsResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Event;
import io.github.kmipkit.EventKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Handler;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Listener;
import io.github.kmipkit.ListenerOptions;
import io.github.kmipkit.Pool;
import io.github.kmipkit.Profile;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.ResultStatus;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Transport;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.IntFunction;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * What the library does between the program and the server, against a real one:
 * pools, cancelling, batches, what is sent again, hooks, the log and the errors
 * (docs/decisions/0082, suite client). Nothing here is of KMIP: a failure is of
 * the library, or says what a program meets with this server.
 *
 * <p>The counterpart of verifications/rust/src/checks/client.rs.
 */
public final class Clients {
    private Clients() {}

    /** What making a key, reading it and destroying it needs. */
    private static final List<String> KEYS = List.of("Create", "Get", "Destroy");

    /** An object no server has. */
    private static final String NO_SUCH = "kmipkit-no-such-object";

    /** How many threads, or calls at once. */
    private static int concurrency() {
        return (int) Transport.numberOption("concurrency", 8, Options.MAX_CONCURRENCY, "a number");
    }

    public static void run(Session s) {
        // The common case pool_shared_by_threads.
        // [client-pool/shared-by-threads]
        // More threads than connections take turns: each makes, reads and destroys its keys, and at
        // the end no connection is in use.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.POOL, "Pool: shared by threads", "--concurrency threads over 2 connections, 3 keys each",
            "Create; Get; Destroy (each thread, 3 times)", KEYS, Clients::poolShared);
        // The common case pool_closed_with_a_client_lent.
        // [client-pool/closed-with-a-client-lent]
        // A pool that is closed while a client of it is lent refuses to lend another, and that
        // client cannot send either.
        // No message here: nothing may be sent.
        s.check(Area.POOL, "Pool: closed with a client lent", "a pool of 2 connections",
            "Discover Versions, which must not be sent", Clients::poolClosedWithAClientLent);

        // The common case async_pool_with_many_at_once.
        // [client-async/many-calls-at-once]
        // Many calls at once over two connections: each has the answer to its own request.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.ASYNC, "Asynchronous pool: many calls at once", "--concurrency calls over 2 connections",
            "Create (all at once); Get (all at once); Destroy (all at once)", KEYS, Clients::asyncManyAtOnce);
        // [client-async/one-client-kept-for-several-calls]
        // A client that is kept makes several calls in order, and its connection goes back to the
        // pool.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.ASYNC, "Asynchronous pool: one client kept for several calls",
            "a key made, read and destroyed", "Create; Get; Destroy", KEYS, Clients::asyncOneClient);
        // The common case async_pool_after_a_cancel. It only reads: what is
        // cancelled may have been done.
        // [client-cancel/the-pool-goes-on-after-it]
        // Of six requests at once, three are cancelled: the others have their answers, and the pool
        // still works.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DiscoverVersions"/>
        //   <RequestPayload/>
        s.check(Area.CANCEL, "Cancel: the pool goes on after it", "3 of 6 requests over 1 connection",
            "Discover Versions (6 at once, 3 of them cancelled); Discover Versions", Clients::cancelAndGoOn);

        // The common case batch_each_request_has_its_answer.
        // [client-batches/each-request-has-its-answer]
        // Three requests in one message: the second one fails, and its error is that of the server,
        // while the first and the third have their keys.
        // KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation
        // Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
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
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Get"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="128"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.checkIf(Area.BATCHES, "Batch: each request has its answer",
            "two keys of other lengths and, between them, an object that is not there",
            "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation Option: Continue); "
                + "Get (each key)",
            KEYS, Clients::batchEachItsAnswer);

        // [client-retry/a-connection-that-was-closed-is-opened]
        // The other end closes the connection between two requests. The library opens another by
        // itself, and the second is answered.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.RETRY, "Retry: a connection that was closed is opened again",
            "closed by the other end between two requests", "Create; Get, over a new connection", KEYS,
            s1 -> throughRelay(s1, (relay, id) -> {
                relay.closeAll();
                Kit.get(s1, id);
                relay.had(2);
            }));
        // [client-retry/a-get-whose-answer-was-lost-is-sent]
        // The answer to a Get is lost. The library sends it again, because reading twice changes
        // nothing.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.RETRY, "Retry: a Get whose answer was lost is sent again", "closed once the server has answered",
            "Create; Get (twice: the first answer is lost)", KEYS, s1 -> throughRelay(s1, (relay, id) -> {
                relay.next.set(Cut.ANSWER);
                Kit.get(s1, id);
                relay.had(2);
            }));
        // [client-retry/a-create-that-may-have-arrived-is-not]
        // The connection is lost when a Create is sent. The library does not send it again, because
        // there could be two keys: the error says that it may have arrived.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.RETRY, "Retry: a Create that may have arrived is not sent again",
            "closed when it is sent, before the server has it", "Create; Create, which is lost; Get (the first key)",
            KEYS, s1 -> throughRelay(s1, (relay, id) -> notACreate(s1, relay, id)));

        // The common case hook_refuses.
        // [client-hooks/refuses-a-request]
        // A function of the program refuses a Destroy: it is never sent, and the error has the
        // reason that the program gave.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.HOOKS, "Hook: refuses a request", "every Destroy",
            "Create; Destroy, which is refused here; Destroy", KEYS, Clients::hookRefuses);
        // [client-hooks/fills-a-field]
        // A function of the program writes a Name in every Create that has none, and the key has
        // it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.HOOKS, "Hook: fills a field", "a Name in every Create",
            "Create, without a Name; Get Attributes (Name)", List.of("Create", "Get Attributes", "Destroy"),
            Clients::hookFills);
        // [client-hooks/an-event-for-each-call]
        // The program is told of each of four calls, with its operation, and which one failed.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.HOOKS, "Telemetry: an event for each call", "4 calls, one of them refused",
            "Create; Get; Destroy; Get, which fails", KEYS, Clients::telemetryOfEachCall);
        // [client-hooks/no-secret-in-it]
        // With everything logged, a password that is registered and read is in no line.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SecretData"/>
        //     <Attributes>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SecretData>
        //       <SecretDataType type="Enumeration" value="Password"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(23 bytes)"/>
        //         </KeyValue>
        //       </KeyBlock>
        //     </SecretData>
        //   </RequestPayload>
        s.checkIf(Area.HOOKS, "Log: no secret in it", "a password registered and read, with everything logged",
            "Register (Secret Data); Get; Destroy", List.of("Register", "Get", "Destroy"),
            Clients::logWithoutSecrets);

        // The common case error_of_the_server.
        // [client-errors/what-the-server-refuses]
        // The error of a Get of an object that is not there says that the server refused it, with
        // its status and its reason.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1,
        // 9.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
        //   </RequestPayload>
        s.checkIf(Area.ERRORS, "Error: what the server refuses", "an object that is not there", "Get",
            List.of("Get"), Clients::errorOfTheServer);
        // The common case closed_says_so.
        // [client-errors/what-was-closed]
        // A client, a pool or an envelope that the program closed refuses to do more, with an error
        // that says so, and closing it again is no error. Rust has none of this: what is closed
        // there cannot be named.
        // No message here: nothing may be sent.
        s.check(Area.ERRORS, "Error: what was closed",
            "a client, a pool, an asynchronous pool and an envelope, closed twice", "nothing",
            Clients::errorOfWhatWasClosed);

        // [client-calls/what-is-shown-is-what-is-sent]
        // The library shows a Create as text without sending it, and the message that is sent then
        // is that one.
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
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
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.checkIf(Area.CALLS, "Call: what is shown is what is sent", "a Create", "Create; Destroy", KEYS,
            Clients::shownIsSent);
        // [client-calls/a-message-already-encoded]
        // The library sends the bytes of a message that the program wrote, and reads the answer.
        // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="DiscoverVersions"/>
        //       <RequestPayload/>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(Area.CALLS, "Call: a message already encoded", "written by the program in TTLV", "Discover Versions",
            Clients::alreadyEncoded);
        // [client-calls/the-answer-as-the-server-wrote-it]
        // The library gives the payload of an answer as the items that the server wrote, without
        // reading them.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //   </RequestPayload>
        s.checkIf(Area.CALLS, "Call: the answer as the server wrote it", "the payload of a Get Attributes",
            "Create; Get Attributes (State), which the answer has to have", List.of("Create", "Get Attributes", "Destroy"), s1 -> {
                String id = Kit.createAes(s1, 256, Kit.CIPHER_USAGE);
                Item payload = s1.goRaw("Get Attributes", new GetAttributesRequest().uniqueIdentifier(id)
                    .attributeReferences(List.of(Kit.makeReference(Tag.STATE))), null);
                Session.ensure(payload.child(Tag.UNIQUE_IDENTIFIER) != null, "the payload has no Unique Identifier");
                Item attributes = payload.child(Tag.ATTRIBUTES);
                Session.ensure(attributes != null && attributes.child(Tag.STATE) != null,
                    "the payload has no State");
            });
        // [client-calls/an-object-retired]
        // One call takes an Active key out of use and destroys it, with the operations that the
        // version of KMIP has for it.
        // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
        // Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Destroy"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.CALLS, "Call: an object retired", "an Active key",
            "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy",
            List.of("Create", "Activate", "Get Attributes", "Destroy"), Clients::retire);

        // [client-listener/a-notify-or-a-put-of-the-server]
        // A server that is set to do it tells the program, at --listen, that a key changed. Without
        // that option the check is not run.
        // KMIP: Notify (6.2.2); Put (6.2.3).
        // No message here: the message of this check is the one of the server.
        s.checkIf(Area.LISTENER, "Listener: a Notify or a Put of the server",
            "at --listen, 30 seconds after a key changes",
            "Create; Activate; Revoke; Destroy, and the server sends Notify or Put",
            List.of("--listen", "--cert", "--key", "--ca"), Clients::listenerIsTold);

        // [client-profile/the-one-that-fits]
        // The library says which of its profiles is of this server, by the name and the version
        // that the server gives. One it has no profile for is not run.
        // No message here: the message is a Query of the Server Information.
        s.check(Area.PROFILE, "Profile: the one that fits", "by what the server says it is",
            "Query (Query Server Information)", Clients::profileOfTheServer);
        // [client-profile/a-key-with-it]
        // With that profile, a key is made, read and destroyed.
        // No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
        // Create, a Get and a Destroy.
        s.checkIf(Area.PROFILE, "Profile: a key with it", "a key made, read and destroyed",
            "Query (Query Server Information); Create; Get; Destroy", KEYS, s1 -> {
                Profile profile = profileOfTheServer(s1);
                try (Client client =
                        s1.step("connect with the profile", () -> Client.connect(s1.options().profile(profile)))) {
                    keyWith(s1, client);
                }
            });
    }

    // ---- Pools

    private static void poolShared(Session s) throws Fail {
        int threads = concurrency();
        // Destroyed by its thread, and by the check if that failed.
        List<String> made = Collections.synchronizedList(new ArrayList<>());
        try (Pool pool = Pool.open(s.options(), 2)) {
            List<CompletableFuture<Void>> ended = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                CompletableFuture<Void> end = new CompletableFuture<>();
                ended.add(end);
                Thread.ofPlatform().start(() -> {
                    try {
                        for (int key = 0; key < 3; key++) {
                            keyOfTheThread(pool, made);
                        }
                        end.complete(null);
                    } catch (Throwable e) {
                        end.completeExceptionally(e);
                    }
                });
            }
            ended.forEach(end -> end.handle((nothing, error) -> error).join());
            made.forEach(s::track);
            for (CompletableFuture<Void> end : ended) {
                s.await("a thread of the pool", end);
            }
            allOther(made, threads * 3);
            Session.ensure(pool.inUse() == 0 && pool.idle() <= 2,
                () -> pool.inUse() + " connections in use and " + pool.idle() + " idle");
        }
    }

    private static void keyOfTheThread(Pool pool, List<String> made) {
        try (Client client = pool.acquire()) {
            String id = Kit.text(client.create(aes(256)).uniqueIdentifier());
            made.add(id);
            // The client compares: an answer of another thread is an error.
            client.get(new GetRequest().uniqueIdentifier(id));
            client.destroy(new DestroyRequest().uniqueIdentifier(id));
        }
    }

    private static void poolClosedWithAClientLent(Session s) throws Fail {
        try (Pool pool = Pool.open(s.options(), 2)) {
            Client client = s.step("connect", pool::acquire);
            s.run("close the pool", pool::close);
            saysClosed("a request of the client that was lent",
                () -> client.discoverVersions(new DiscoverVersionsRequest()));
            saysClosed("asking the pool for another", pool::acquire);
        }
    }

    private static void saysClosed(String what, Runnable call) throws Fail {
        try {
            call.run();
        } catch (RuntimeException e) {
            Throwable said = e instanceof CompletionException ? e.getCause() : e;
            Session.ensure(said instanceof IllegalStateException && said.getMessage().contains(" is closed"),
                () -> what + " says \"" + said + "\", and not that it is closed");
            return;
        }
        throw Fail.wrong(what + " works with it closed");
    }

    private static void allOther(List<String> ids, int expected) throws Fail {
        int other = new HashSet<>(ids).size();
        Session.ensure(other == expected, () -> other + " other keys, not " + expected);
    }

    /** An AES key to encrypt with, without a name, for the clients that are not the one of the session. */
    private static CreateRequest aes(int bits) {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(Kit.keyAttributes(CryptographicAlgorithm.AES, bits, Kit.CIPHER_USAGE));
    }

    // ---- The asynchronous pool

    /** Waits for nothing in use: a connection that was abandoned is closed on the thread of the pool. */
    private static void atRest(AsyncPool pool) throws Fail {
        for (int i = 0; i < 3000; i++) {
            if (pool.inUse() == 0) {
                return;
            }
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                throw Fail.wrong("the check was interrupted");
            }
        }
        throw Fail.wrong(pool.inUse() + " connections in use, 30 seconds later");
    }

    /** What each of {@code many} calls gives, all sent at once; each is waited for before one fails. */
    private static <T> List<CompletableFuture<T>> all(int many, IntFunction<CompletableFuture<T>> call) {
        List<CompletableFuture<T>> started = new ArrayList<>();
        for (int i = 0; i < many; i++) {
            started.add(call.apply(i));
        }
        started.forEach(one -> one.handle((answer, error) -> error).join());
        return started;
    }

    private static void asyncManyAtOnce(Session s) throws Fail {
        int many = concurrency();
        try (AsyncPool pool = s.step("connect", () -> AsyncPool.open(s.options(), 2))) {
            List<CompletableFuture<CreateResponse>> created = all(many, i -> pool.create(aes(256)));
            // Every one that was made, before the first failure ends it.
            for (CompletableFuture<CreateResponse> one : created) {
                if (!one.isCompletedExceptionally()) {
                    s.track(one.join().uniqueIdentifier());
                }
            }
            List<String> made = new ArrayList<>();
            for (CompletableFuture<CreateResponse> one : created) {
                made.add(Kit.text(s.await("Create", one).uniqueIdentifier()));
            }
            List<CompletableFuture<GetResponse>> got =
                all(many, i -> pool.get(new GetRequest().uniqueIdentifier(made.get(i))));
            for (int i = 0; i < many; i++) {
                Session.ensure(made.get(i).equals(Kit.text(s.await("Get", got.get(i)).uniqueIdentifier())),
                    "a Get has the key that another asked for");
            }
            for (CompletableFuture<?> one : all(many,
                    i -> pool.destroy(new DestroyRequest().uniqueIdentifier(made.get(i))))) {
                s.await("Destroy", one);
            }
            atRest(pool);
            Session.ensure(pool.idle() <= 2, () -> pool.idle() + " idle connections");
            allOther(made, many);
        }
    }

    private static void asyncOneClient(Session s) throws Fail {
        try (AsyncPool pool = s.step("connect", () -> AsyncPool.open(s.options(), 2))) {
            try (AsyncClient client = s.await("connect", pool.acquire())) {
                String id = Kit.text(s.await("Create", client.create(aes(256))).uniqueIdentifier());
                s.track(id);
                s.await("Get", client.get(new GetRequest().uniqueIdentifier(id)));
                Session.ensure(pool.inUse() == 1 && pool.idle() == 0,
                    () -> pool.inUse() + " connections in use and " + pool.idle() + " idle");
                s.await("Destroy", client.destroy(new DestroyRequest().uniqueIdentifier(id)));
            }
            atRest(pool);
        }
    }

    private static void cancelAndGoOn(Session s) throws Fail {
        try (AsyncPool pool = s.step("connect", () -> AsyncPool.open(s.options(), 1))) {
            List<CompletableFuture<DiscoverVersionsResponse>> started = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                started.add(pool.discoverVersions(new DiscoverVersionsRequest()));
            }
            for (int i = 0; i < 6; i += 2) {
                started.get(i).cancel(true);
            }
            for (CompletableFuture<DiscoverVersionsResponse> one : started) {
                // One that was cancelled may have ended before.
                if (!one.isCancelled()) {
                    s.await("Discover Versions", one);
                }
            }
            s.await("Discover Versions after the cancelled ones",
                pool.discoverVersions(new DiscoverVersionsRequest()));
            atRest(pool);
        }
    }

    // ---- Batches

    private static void batchEachItsAnswer(Session s) throws Fail {
        try (Batch batch = s.client().batch().onError(BatchErrorContinuationOption.CONTINUE)) {
            Receipt<CreateResponse> first = batch.add(aes(256));
            Receipt<GetResponse> none = batch.add(new GetRequest().uniqueIdentifier(NO_SUCH));
            Receipt<CreateResponse> last = batch.add(aes(128));
            BatchResults results = s.step("send the batch", batch::send);
            for (Receipt<CreateResponse> one : List.of(first, last)) {
                if (results.succeeded(one)) {
                    s.track(results.get(one).uniqueIdentifier());
                }
            }
            try {
                results.get(none);
                throw Fail.wrong("a Get of what is not there has an object");
            } catch (KmipException e) {
                if (e.kind() != ErrorKind.SERVER) {
                    throw Session.fail("the Get between them", e);
                }
            }
            keyOfTheBatch(s, results, first, 256);
            keyOfTheBatch(s, results, last, 128);
        }
    }

    private static void keyOfTheBatch(Session s, BatchResults results, Receipt<CreateResponse> receipt, int bits)
            throws Fail {
        String id = Kit.text(s.step("Create in the batch", () -> results.get(receipt)).uniqueIdentifier());
        int has = Kit.getBytes(s, id).length * 8;
        Session.ensure(has == bits, () -> "the key of " + bits + " bits has " + has);
    }

    // ---- Connections that are lost

    /** What a relay does with the next bytes. */
    private enum Cut {
        NOTHING,
        /** Closes the connection when the client sends, and the server gets nothing. */
        REQUEST,
        /** Closes it when the server answers, and the client gets nothing. */
        ANSWER
    }

    /**
     * A relay of this program, on its own machine, between the client and the
     * server: it passes the bytes as they are, and closes the connection when a
     * check says. No server is asked to misbehave, and a Create is cut before
     * the server has it, so that no key is left that nobody knows of.
     */
    private static final class Relay implements AutoCloseable {
        private final ServerSocket listener;
        final AtomicReference<Cut> next = new AtomicReference<>(Cut.NOTHING);
        private final AtomicInteger connections = new AtomicInteger();
        private final List<Socket> open = new ArrayList<>();

        Relay(String host, int port) throws IOException {
            listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread.ofPlatform().daemon().start(() -> {
                while (true) {
                    Socket client;
                    try {
                        client = listener.accept();
                    } catch (IOException e) {
                        return; // It was closed.
                    }
                    try {
                        Socket server = new Socket(host, port);
                        connections.incrementAndGet();
                        synchronized (open) {
                            open.addAll(List.of(client, server));
                        }
                        Thread.ofPlatform().daemon().start(() -> pass(client, server, Cut.REQUEST));
                        Thread.ofPlatform().daemon().start(() -> pass(server, client, Cut.ANSWER));
                    } catch (IOException e) {
                        shut(client);
                    }
                }
            });
        }

        /** Passes bytes from one end to the other, until it is told to cut. */
        private void pass(Socket from, Socket to, Cut cut) {
            byte[] data = new byte[1 << 14];
            try {
                for (int read = from.getInputStream().read(data); read >= 0
                        && !next.compareAndSet(cut, Cut.NOTHING); read = from.getInputStream().read(data)) {
                    to.getOutputStream().write(data, 0, read);
                }
            } catch (IOException e) {
                // One of the ends is closed: so is the other.
            }
            shut(from);
            shut(to);
        }

        private static void shut(Socket socket) {
            try {
                socket.close();
            } catch (IOException e) {
                // Closed already.
            }
        }

        /** Closes every connection it has now. */
        void closeAll() {
            synchronized (open) {
                open.forEach(Relay::shut);
                open.clear();
            }
        }

        /** Fails unless the client has opened so many connections. */
        void had(int expected) throws Fail {
            int had = connections.get();
            Session.ensure(had == expected, () -> "the client opened " + had + " connections, not " + expected);
        }

        @Override
        public void close() {
            try {
                listener.close();
            } catch (IOException e) {
                // Closed already.
            }
            closeAll();
        }
    }

    /** What is done through a relay, with a key made through it. */
    @FunctionalInterface
    private interface Relayed {
        void run(Relay relay, String id) throws Fail;
    }

    private static void throughRelay(Session s, Relayed body) throws Fail {
        // A connection for each request has none to lose between two.
        if ("per-request".equals(Options.option("connection"))) {
            throw Fail.notRun("needs --connection persistent");
        }
        try (Relay relay = new Relay(Options.option("host"), s.config().transport().port())) {
            s.reach(new Reach(null, null, "127.0.0.1", relay.listener.getLocalPort(), false, null));
            String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
            Kit.get(s, id);
            if (relay.connections.get() != 1) {
                throw Fail.notRun("the server closes the connection after each answer");
            }
            body.run(relay, id);
        } catch (IOException e) {
            throw Fail.wrong("the relay of this program: " + e.getMessage());
        }
    }

    private static void notACreate(Session s, Relay relay, String id) throws Fail {
        // Not through go(), which would open another connection.
        Client client = s.client();
        relay.next.set(Cut.REQUEST);
        try {
            s.track(client.create(aes(256)).uniqueIdentifier());
            throw Fail.wrong("the Create was sent again");
        } catch (KmipException e) {
            Session.ensure(e.isConnectionFailure(),
                () -> "it is not told as a connection that was lost: " + e.getMessage());
            Session.ensure(!e.nothingWasSent(), "the error says that nothing was sent");
        }
        relay.had(1);
        // The client is as good as before.
        Kit.get(s, id);
        relay.had(2);
    }

    // ---- Hooks, events and the log

    /** Runs {@code call} with a request hook on the client of the session. */
    private static void withHook(Session s, RequestHook hook, Consumer<Client> call) throws Fail {
        Client client = s.client();
        client.setRequestHook(hook);
        try {
            call.accept(client);
        } finally {
            client.setRequestHook(null);
        }
    }

    private static void hookRefuses(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        DestroyRequest destroy = new DestroyRequest().uniqueIdentifier(id);
        try {
            withHook(s, message -> message.childrenWith(Tag.BATCH_ITEM).stream()
                .anyMatch(item -> Kit.childEnumeration(item, Tag.OPERATION) == Operation.DESTROY)
                    ? Verdict.refuse("not on a friday") : Verdict.send(),
                client -> client.destroy(destroy));
            throw Fail.wrong("the Destroy was sent");
        } catch (KmipException e) {
            Session.ensure(e.kind() == ErrorKind.REFUSED && e.getMessage().contains("not on a friday"),
                () -> "the error is not of the hook: " + e.getMessage());
            Session.ensure(e.nothingWasSent(), "the error does not say that nothing was sent");
        }
        s.go("Destroy", destroy);
    }

    private static void hookFills(Session s) throws Fail {
        String name = s.name();
        // What a hook adds is sent as it is: see Kit.nameText.
        Item given = s.version() == KmipVersion.V3_0 ? Item.text(Tag.NAME, name) : Kit.makeName(name);
        List<String> made = new ArrayList<>();
        try {
            withHook(s, message -> Verdict.fill(Item.structure(message.tag(), message.children().stream()
                .map(item -> Kit.childEnumeration(item, Tag.OPERATION) == Operation.CREATE ? withName(item, given) : item)
                .toList())), client -> made.add(Kit.text(client.create(aes(256)).uniqueIdentifier())));
        } catch (KmipException e) {
            throw Session.fail("Create", s.keep(e));
        }
        s.track(made.get(0));
        Item has = Kit.attribute(s, made.get(0), Tag.NAME);
        Session.ensure(has != null && name.equals(Kit.nameText(has)), () -> "the key has the name "
            + (has == null ? "nothing" : Kit.itemLine(has)) + ", and not the one of the hook");
    }

    /** The batch item of a Create with the name in its Attributes: an item cannot change. */
    private static Item withName(Item item, Item name) {
        return Item.structure(item.tag(), item.children().stream().map(child -> switch (child.tag()) {
            case Tag.REQUEST_PAYLOAD -> withName(child, name);
            case Tag.ATTRIBUTES -> child.with(name);
            default -> child;
        }).toList());
    }

    private static void telemetryOfEachCall(Session s) throws Fail {
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        try (Client client = s.step("connect", () -> Client.connect(s.options()))) {
            // Those of the connection itself are not of the program.
            client.setTrace(event -> {
                if (event.kind() == EventKind.CALL) {
                    events.add(event.operation() + " " + (event.errorKind() == null));
                }
            });
            keyWith(s, client);
            try {
                client.get(new GetRequest().uniqueIdentifier(NO_SUCH));
                throw Fail.wrong("a Get of what is not there works");
            } catch (KmipException e) {
                // As it must.
            }
            Session.ensure(events.equals(List.of("Create true", "Get true", "Destroy true", "Get false")),
                () -> "the events are " + events);
        }
    }

    /** Makes a key with a client that is not the one of the session, reads it and destroys it. */
    private static void keyWith(Session s, Client client) throws Fail {
        String id = Kit.text(s.step("Create", () -> client.create(aes(256))).uniqueIdentifier());
        s.track(id);
        s.step("Get", () -> client.get(new GetRequest().uniqueIdentifier(id)));
        s.step("Destroy", () -> client.destroy(new DestroyRequest().uniqueIdentifier(id)));
    }

    private static final String LOGGED_PASSWORD = "kmipkit-hunter2-hunter2";

    private static void logWithoutSecrets(Session s) throws Fail {
        if (Kmip.loggingLevel() != System.Logger.Level.OFF) {
            throw Fail.notRun("the log of this run goes where KMIPKIT_LOG says");
        }
        List<String> lines = Collections.synchronizedList(new ArrayList<>());
        // What System.Logger writes to unless the program brings another.
        Logger logger = Logger.getLogger("io.github.kmipkit");
        java.util.logging.Handler keeps = new java.util.logging.Handler() {
            @Override
            public void publish(LogRecord line) {
                lines.add(line.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.setLevel(Level.ALL);
        logger.setUseParentHandlers(false);
        logger.addHandler(keeps);
        Kmip.enableLogging(System.Logger.Level.TRACE);
        try {
            byte[] password = Kit.text(LOGGED_PASSWORD);
            String id = Kit.register(s, Objects.passwordObject(KeyFormatType.RAW, password),
                new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY));
            Session.ensure(Arrays.equals(Kit.bytesOf(s, id, ObjectType.SECRET_DATA), password),
                "the password read is not the one registered");
            s.go("Destroy", new DestroyRequest().uniqueIdentifier(id));
        } finally {
            Kmip.disableLogging(); // No line is on its way when it returns.
            logger.removeHandler(keeps);
        }
        Session.ensure(!lines.isEmpty(), "the library logged nothing");
        String hexadecimal = HexFormat.of().formatHex(Kit.text(LOGGED_PASSWORD));
        // Not which: the report must not show it either.
        Session.ensure(lines.stream().noneMatch(line -> line.contains(LOGGED_PASSWORD)
            || line.toLowerCase(Locale.ROOT).contains(hexadecimal)), "a line of the log has the password");
    }

    // ---- Errors

    private static void errorOfTheServer(Session s) throws Fail {
        Client client = s.client();
        try {
            client.get(new GetRequest().uniqueIdentifier(NO_SUCH));
        } catch (KmipException e) {
            Session.ensure(!e.nothingWasSent(), "the error says that nothing was sent");
            if (e.kind() != ErrorKind.SERVER) {
                throw Session.fail("Get", s.keep(e));
            }
            Session.ensure(e.resultStatus() == ResultStatus.OPERATION_FAILED,
                () -> "the Result Status is " + Kit.enumName(Tag.RESULT_STATUS, e.resultStatus()));
            Session.ensure(e.resultReason() != 0, "the error has no Result Reason");
            // KMIP lets a server leave it out.
            if (e.resultMessage() == null || e.resultMessage().isEmpty()) {
                s.note("the server gives no Result Message");
            }
            return;
        }
        throw Fail.wrong("a Get of what is not there works");
    }

    private static void errorOfWhatWasClosed(Session s) throws Fail {
        try (Client client = s.step("connect", () -> Client.connect(s.options()));
                Pool pool = Pool.open(s.options(), 1); AsyncPool async = AsyncPool.open(s.options(), 1);
                Envelope envelope = new Envelope("a-key")) {
            for (int i = 0; i < 2; i++) {
                for (Runnable close : List.<Runnable>of(client::close, pool::close, async::close, envelope::close)) {
                    s.run("close one that may be closed", close);
                }
            }
            DiscoverVersionsRequest ask = new DiscoverVersionsRequest();
            saysClosed("a request of a client", () -> client.discoverVersions(ask));
            saysClosed("asking a pool for a client", pool::acquire);
            saysClosed("a request of an asynchronous pool", () -> async.discoverVersions(ask).join());
            saysClosed("a setting of an envelope", () -> envelope.accept("another"));
        }
    }

    // ---- Calls written by the program

    private static void shownIsSent(Session s) throws Fail {
        List<String> sent = Collections.synchronizedList(new ArrayList<>());
        try (Client client = s.step("connect", () -> Client.connect(s.options()))) {
            client.setTrace((Event event) -> {
                if (event.kind() == EventKind.REQUEST) {
                    sent.add(event.message());
                }
            });
            CreateRequest request = aes(256);
            s.run("validate the request", () -> client.validateRequest(request));
            String shown = s.step("show the request", () -> client.previewRequest(request));
            Session.ensure(sent.isEmpty(), "showing it sent it");
            s.track(s.step("Create", () -> client.create(request)).uniqueIdentifier());
            Session.ensure(sent.equals(List.of(shown)),
                () -> "what was shown is not what was sent: " + shown + " / " + sent);
        }
    }

    private static void alreadyEncoded(Session s) throws Fail {
        KmipVersion version = s.version();
        Item header = Item.structure(Tag.REQUEST_HEADER, Item.structure(Tag.PROTOCOL_VERSION,
            Item.integer(Tag.PROTOCOL_VERSION_MAJOR, version.major()),
            Item.integer(Tag.PROTOCOL_VERSION_MINOR, version.minor())));
        if (Kmip.tagInVersion(Tag.BATCH_COUNT, version)) {
            header = header.with(Item.integer(Tag.BATCH_COUNT, 1));
        }
        byte[] message = Item.structure(Tag.REQUEST_MESSAGE, header, Item.structure(Tag.BATCH_ITEM,
            Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS), Item.structure(Tag.REQUEST_PAYLOAD)))
            .encode(Encoding.TTLV);
        Client client = s.client();
        byte[] answer = s.step("send the message", () -> client.exchange(message));
        List<Item> items = Item.decode(Encoding.TTLV, answer).childrenWith(Tag.BATCH_ITEM);
        Session.ensure(items.size() == 1 && items.get(0).child(Tag.RESULT_STATUS) != null
                && Kit.childEnumeration(items.get(0), Tag.RESULT_STATUS) == ResultStatus.SUCCESS,
            () -> "the answer is not one Success: " + Kit.itemsLine(items));
    }

    private static void retire(Session s) throws Fail {
        String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        Client client = s.client();
        s.step("retire the key", () -> client.retire(id, Item.structure(Tag.REVOCATION_REASON,
            Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.CESSATION_OF_OPERATION))).send());
        int state;
        try {
            state = Kit.state(s, id);
        } catch (Fail e) {
            // Gone, or known only as destroyed.
            if (Kit.isGone(e)) {
                return;
            }
            throw e;
        }
        Session.ensure(state == State.DESTROYED || state == State.DESTROYED_COMPROMISED,
            () -> "the key that was retired is " + Kit.enumName(Tag.STATE, state));
    }

    // ---- What the server sends

    /** How long the server has to send something. */
    private static final Duration LISTEN = Duration.ofSeconds(30);

    private static void listenerIsTold(Session s) throws Fail {
        // A server may keep its connection open after what it said.
        ListenerOptions options = new ListenerOptions(Options.option("listen"))
            .certificateFile(Path.of(Options.option("cert"))).keyFile(Path.of(Options.option("key")))
            .caFile(Path.of(Options.option("ca"))).acceptTimeout(Duration.ofSeconds(1))
            .timeout(Duration.ofSeconds(5));
        Listener bound;
        try {
            bound = Listener.bind(options);
        } catch (KmipException e) {
            throw Fail.wrong("the listener of this program: " + e.getMessage());
        }
        try (Listener listener = bound) {
            String id = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
            try {
                Kit.revoke(s, id, RevocationReasonCode.CESSATION_OF_OPERATION);
            } catch (Fail e) {
                // The Destroy says it too.
            }
            s.go("Destroy", new DestroyRequest().uniqueIdentifier(id));
            List<String> heard = new ArrayList<>();
            Handler handler = new Handler()
                .onPut(put -> heard.add("Put of " + Kit.text(put.uniqueIdentifier())))
                .onNotify(told -> heard.add("Notify of " + Kit.text(told.uniqueIdentifier())));
            String last = null;
            for (long until = System.nanoTime() + LISTEN.toNanos(); heard.isEmpty() && System.nanoTime() < until;) {
                io.github.kmipkit.Connection connection;
                try {
                    connection = listener.accept();
                } catch (KmipException e) {
                    if (e.kind() != ErrorKind.TIMEOUT) {
                        last = "the last connection failed: " + e.getMessage();
                    }
                    continue;
                }
                try (connection) {
                    connection.serve(handler);
                } catch (KmipException e) {
                    last = "the last connection ended so: " + e.getMessage();
                }
            }
            heard.forEach(s::note);
            if (heard.isEmpty()) {
                String nothing = "the server sent nothing in " + LISTEN.toSeconds() + " seconds";
                // KMIP does not say when a server tells: one that was silent did
                // nothing wrong. One that came and could not be served did.
                throw last != null ? Fail.wrong(nothing + "; " + last) : Fail.notRun(nothing);
            }
        }
    }

    // ---- The profile of the server

    /** The profile there is for this server; if there is none, the check is not run. */
    private static Profile profileOfTheServer(Session s) throws Fail {
        Client client = s.client();
        Profile.Detected detected = s.step("Query", client::detectProfile);
        s.note(detected.toString());
        if (detected.profile() == null) {
            throw Fail.notRun(detected.product() != null
                ? "KMIPKit has no profile for that version of this server"
                : "KMIPKit has no profile of its own for this server");
        }
        return detected.profile();
    }
}
