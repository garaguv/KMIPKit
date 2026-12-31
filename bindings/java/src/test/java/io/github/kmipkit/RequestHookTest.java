package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

/** The request hook ({@link ClientOptions#requestHook}) against the fake server. */
class RequestHookTest {
    @AfterAll
    static void everythingCreatedWasDestroyed() {
        assertEquals(0, TestServer.get().stored());
    }

    static List<Integer> operationsOf(Item message) {
        List<Integer> found = new ArrayList<>();
        for (Item item : message.childrenWith(Tag.BATCH_ITEM)) {
            found.add(item.child(Tag.OPERATION).enumerationValue());
        }
        return found;
    }

    static final RequestHook NO_DESTROY = message -> operationsOf(message).contains(Operation.DESTROY)
        ? Verdict.refuse("this program never destroys keys")
        : Verdict.send();

    /** A copy of {@code item} with an Object Group added to every Attributes in it. */
    static Item withGroup(Item item) {
        if (item.type() != ItemType.STRUCTURE) {
            return item;
        }
        List<Item> children = new ArrayList<>();
        for (Item child : item.children()) {
            children.add(withGroup(child));
        }
        Item copy = Item.structure(item.tag(), children);
        return item.tag() == Tag.ATTRIBUTES ? copy.with(Item.text(Tag.OBJECT_GROUP, "by-policy")) : copy;
    }

    /** A copy of {@code item} asking for keys of 128 bits: a value the program wrote, changed. */
    static Item shorter(Item item) {
        if (item.tag() == Tag.CRYPTOGRAPHIC_LENGTH) {
            return Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128);
        }
        if (item.type() != ItemType.STRUCTURE) {
            return item;
        }
        List<Item> children = new ArrayList<>();
        for (Item child : item.children()) {
            children.add(shorter(child));
        }
        return Item.structure(item.tag(), children);
    }

    static CreateRequest aes() {
        return new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256));
    }

    @Test
    void theHookSeesEachRequestWithoutCredentials() {
        List<Item> seen = new ArrayList<>();
        ClientOptions options = TestServer.get().options()
            .credential("ana", "secret")
            .requestHook(message -> {
                seen.add(message);
                return Verdict.send();
            });
        try (Client client = Client.connect(options)) {
            String id = client.create(aes()).uniqueIdentifier().text();
            client.destroy(id).send();
        }
        assertEquals(2, seen.size());
        assertEquals(List.of(Operation.CREATE), operationsOf(seen.get(0)));
        assertEquals(List.of(Operation.DESTROY), operationsOf(seen.get(1)));
        for (Item message : seen) {
            assertNull(message.child(Tag.REQUEST_HEADER).find(Tag.CREDENTIAL));
        }
    }

    @Test
    void aRefusedRequestThrowsAndIsNotSent() {
        try (Client client = Client.connect(TestServer.get().options().requestHook(NO_DESTROY))) {
            String id = client.create(aes()).uniqueIdentifier().text();
            KmipException refused = assertThrows(KmipException.class, () -> client.destroy(id).send());
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused instanceof KmipLibraryException);
            assertTrue(refused.nothingWasSent());
            assertTrue(refused.getMessage().startsWith("KMIPKit: "), refused.getMessage());
            assertTrue(refused.getMessage().contains("never destroys keys"), refused.getMessage());
            // Not sent: the key is still there.
            client.get(new GetRequest().uniqueIdentifier(id));
            client.setRequestHook(null);
            client.destroy(id).send();
        }
    }

    @Test
    void aFilledRequestIsSentAndPreviewedWithWhatWasAdded() {
        RequestHook grouped = message -> Verdict.fill(withGroup(message));
        try (Client client = Client.connect(TestServer.get().options().requestHook(grouped))) {
            assertTrue(client.previewRequest(aes()).contains("by-policy"));
            String id = client.create(aes()).uniqueIdentifier().text();
            client.setRequestHook(null);
            assertFalse(client.previewRequest(aes()).contains("by-policy"));
            client.destroy(id).send();
        }
    }

    @Test
    void aHookThatChangesWhatWasWrittenOrFailsRefuses() {
        RequestHook changes = message -> Verdict.fill(shorter(message));
        RequestHook notAMessage = message -> Verdict.fill(Item.structure(message.tag(), message.children().subList(0, 1)));
        RequestHook fails = message -> {
            throw new IllegalStateException("the policy is not loaded");
        };
        RequestHook answersNull = message -> null;
        try (Client client = Client.connect(TestServer.get().options())) {
            for (Object[] pair : new Object[][] {
                {changes, "changes what the program wrote"},
                {notAMessage, "not a KMIP request message"},
                {fails, "the policy is not loaded"},
                {answersNull, "not a Verdict"},
            }) {
                client.setRequestHook((RequestHook) pair[0]);
                KmipException refused = assertThrows(KmipException.class, () -> client.create(aes()));
                assertEquals(ErrorKind.REFUSED, refused.kind());
                assertTrue(refused.getMessage().contains((String) pair[1]), refused.getMessage());
            }
        }
    }

    /** Not even a failure that cannot say why lets the request go. */
    @Test
    void aHookWhoseFailureHasNoReadableMessageRefuses() throws Exception {
        RequestHook fails = message -> {
            throw new IllegalStateException() {
                @Override
                public String getMessage() {
                    throw new IllegalStateException("not even a message");
                }
            };
        };
        AtomicInteger sent = new AtomicInteger();
        try (Client client = Client.over(request -> {
            sent.incrementAndGet();
            return Kmip.respond(new Handler(), request).reply();
        }, KmipVersion.V2_1)) {
            client.setRequestHook(fails);
            assertEquals(ErrorKind.REFUSED,
                assertThrows(KmipException.class, () -> client.query(new QueryRequest())).kind());
        }
        try (AsyncPool pool = AsyncPool.over(request -> {
            sent.incrementAndGet();
            return CompletableFuture.completedFuture(Kmip.respond(new Handler(), request).reply());
        }, KmipVersion.V2_1)) {
            pool.setRequestHook(fails);
            CompletionException failed =
                assertThrows(CompletionException.class, () -> pool.query(new QueryRequest()).join());
            assertEquals(ErrorKind.REFUSED, ((KmipException) failed.getCause()).kind());
        }
        assertEquals(0, sent.get());
    }

    @Test
    void everyClientOfAPoolAsksTheHook() throws Exception {
        ExecutorService threads = Executors.newFixedThreadPool(4);
        try (Pool pool = Pool.open(TestServer.get().options().requestHook(NO_DESTROY), 2)) {
            List<Future<?>> done = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                done.add(threads.submit(() -> {
                    try (Client client = pool.acquire()) {
                        String id = client.create(aes()).uniqueIdentifier().text();
                        KmipException refused = assertThrows(KmipException.class, () -> client.destroy(id).send());
                        assertEquals(ErrorKind.REFUSED, refused.kind());
                        // Until the client is given back to the pool.
                        client.setRequestHook(null);
                        client.destroy(id).send();
                    }
                    return null;
                }));
            }
            for (Future<?> one : done) {
                one.get();
            }
        } finally {
            threads.shutdown();
        }
    }

    @Test
    void theAsynchronousPoolAsksItToo() {
        String id;
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options().requestHook(NO_DESTROY), 1)) {
            id = pool.createAesKey(256, KeyPurpose.ENCRYPT).send().join().uniqueIdentifier().text();
            CompletionException failed = assertThrows(CompletionException.class, () -> pool.destroy(id).send().join());
            assertEquals(ErrorKind.REFUSED, ((KmipException) failed.getCause()).kind());
        }
        try (Client client = Client.connect(TestServer.get().options())) {
            client.destroy(id).send();
        }
    }
}
