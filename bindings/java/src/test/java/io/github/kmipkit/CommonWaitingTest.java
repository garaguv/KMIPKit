package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import java.io.IOException;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * The common tests ({@link CommonCasesTest}) of the calls of several requests: waiting for a deferred answer, and what
 * is left when one stops half way.
 */
class CommonWaitingTest {
    /** The port of a new server that fails as {@code script} says. */
    private static int script(String script) {
        return Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
    }

    private static ClientOptions to(int port) {
        return TestServer.get().options().port(port).version(KmipVersion.V2_1);
    }

    /** What a wait ended in: its answer or its error, and how many <em>Poll</em>s the server was sent. */
    private record Ended(PollResponse polled, KmipException error, int polls) {}

    /** The value of a key asked for that the server answers later. */
    private static byte[] asked(Client client) {
        return assertThrows(KmipException.class,
            () -> client.createAesKey(256, KeyPurpose.ENCRYPT).asynchronous(AsynchronousIndicator.OPTIONAL).send()).correlationValue();
    }

    private static PollResponse joined(CompletableFuture<PollResponse> future) {
        try {
            return future.join();
        } catch (CompletionException failed) {
            throw (KmipException) failed.getCause();
        }
    }

    /** What waiting ends in with a client, a pool and an asynchronous pool, each with a server of its own. */
    private static List<Ended> waited(String script, Duration upTo) {
        Duration often = Duration.ofMillis(5);
        List<Ended> ends = new ArrayList<>();
        for (int way = 0; way < 3; way++) {
            int port = script(script);
            ClientOptions options = to(port).retry(new Retry(2, Duration.ZERO, 1, Duration.ZERO,
                List.of(Operation.POLL)));
            try (Client client = Client.connect(options); Pool pool = Pool.open(options, 1);
                 AsyncPool later = AsyncPool.open(options, 1)) {
                byte[] value = asked(client);
                PollResponse polled = null;
                KmipException error = null;
                try {
                    polled = switch (way) {
                        case 0 -> client.waitFor(value, upTo).every(often).send();
                        case 1 -> pool.waitFor(value, upTo).every(often).send();
                        default -> joined(later.waitFor(value, upTo).every(often).send());
                    };
                } catch (KmipException failed) {
                    error = failed;
                }
                ends.add(new Ended(polled, error, sent(port, "Poll")));
            }
        }
        return ends;
    }

    @Test
    void commonWaitGivesTheAnswer() {
        for (String[] row : rows("wait_gives_the_answer")) {
            for (Ended ended : waited(row[0], Duration.ofSeconds(5))) {
                assertNotNull(CreateResponse.fromPoll(ended.polled(), KmipVersion.V2_1).uniqueIdentifier());
                assertEquals(Integer.parseInt(row[1]), ended.polls());
            }
        }
    }

    @Test
    void commonWaitEndsWithTheValue() {
        for (String[] row : rows("wait_ends_with_the_value")) {
            List<Ended> ends = waited(row[0], Duration.ofMillis(500));
            // A machine that stops while the last Poll is under way makes it one whose answer may be lost.
            for (int tries = 0; tries < 4 && !ends.stream()
                    .allMatch(ended -> ended.error() != null && ended.error().kind() == ErrorKind.PENDING); tries++) {
                ends = waited(row[0], Duration.ofMillis(500));
            }
            for (Ended ended : ends) {
                assertEquals(ErrorKind.PENDING, ended.error().kind());
                assertArrayEquals(unhex(row[1]), ended.error().correlationValue());
            }
        }
    }

    @Test
    void commonWaitSaysALostAnswer() {
        for (String[] row : rows("wait_says_a_lost_answer")) {
            for (Ended ended : waited(row[0], Duration.ofSeconds(5))) {
                assertArrayEquals(unhex(row[1]), ended.error().correlationValue());
                assertEquals(Integer.parseInt(row[2]), ended.polls());
                ErrorValues values = ended.error().values().orElseThrow();
                assertTrue(values.interrupted() && !values.mayRepeat());
                assertEquals(Operation.POLL, values.during());
                assertEquals(List.of(new Done(Operation.POLL, null, false)), values.done());
                assertEquals(List.of(), values.left());
            }
        }
    }

    @Test
    void commonWaitOfZero() {
        for (String[] row : rows("wait_of_zero")) {
            for (Ended ended : waited(row[0], Duration.ZERO)) {
                assertEquals(row[1].equals("answer"), ended.polled() != null);
                assertTrue(ended.polled() != null || ended.error().kind() == ErrorKind.PENDING);
                assertEquals(1, ended.polls());
            }
        }
        int port = script("Create:Defers:0");
        byte[] value = {1};
        try (Client client = Client.connect(to(port))) {
            KmipException ended = assertThrows(KmipException.class,
                () -> client.waitFor(value, Duration.ofNanos(-1)).send());
            assertEquals(ErrorKind.PENDING, ended.kind());
            assertArrayEquals(value, ended.correlationValue());
            WaitCall<PollResponse> wait = client.waitFor(value, null);
            assertThrows(IllegalArgumentException.class, () -> wait.every(Duration.ZERO));
            assertThrows(IllegalArgumentException.class, () -> wait.silence(Duration.ZERO));
        }
        assertEquals(0, sent(port, "Poll"));
    }

    @Test
    void commonWaitStoppedKeepsTheValue() throws InterruptedException {
        for (String[] row : rows("wait_stopped_keeps_the_value")) {
            ClientOptions options = to(script(row[0]));
            Duration often = Duration.ofMillis(10);
            try (Client client = Client.connect(options); Pool pool = Pool.open(options, 1);
                 AsyncPool later = AsyncPool.open(options, 1)) {
                byte[] value = asked(client);
                for (WaitCall<PollResponse> wait : List.of(client.waitFor(value, null), pool.waitFor(value, null))) {
                    AtomicReference<KmipException> error = new AtomicReference<>();
                    AtomicBoolean still = new AtomicBoolean();
                    Thread waiting = new Thread(() -> {
                        error.set(assertThrows(KmipException.class, () -> wait.every(often).send()));
                        still.set(Thread.currentThread().isInterrupted());
                    });
                    waiting.start();
                    Thread.sleep(30);
                    waiting.interrupt();
                    waiting.join(5000);
                    assertEquals(ErrorKind.CANCELLED, error.get().kind());
                    assertArrayEquals(unhex(row[1]), error.get().correlationValue());
                    assertTrue(error.get().values().orElseThrow().interrupted() && still.get());
                }
                // To close the pool stops its waits.
                Pool closing = Pool.open(options, 1);
                CompletableFuture<Throwable> ended = CompletableFuture.supplyAsync(() -> assertThrows(
                    KmipException.class, () -> closing.waitFor(value, null).every(often).send()));
                Thread.sleep(30);
                closing.close();
                assertInstanceOf(KmipException.class, ended.join());
                CompletableFuture<PollResponse> future = later.waitFor(value, null).every(often).send();
                Thread.sleep(30);
                assertTrue(future.cancel(true));
                KmipException stopped = Cases.cancelled(future);
                assertArrayEquals(unhex(row[1]), stopped.correlationValue());
                assertTrue(stopped.values().orElseThrow().interrupted());
                assertEquals(ErrorKind.PENDING, assertThrows(KmipException.class,
                    () -> pool.waitFor(value, Duration.ZERO).send()).kind());
            }
        }
    }

    @Test
    void commonInterruptedSaysWhatIsLeft() throws IOException {
        for (String[] row : rows("interrupted_says_what_is_left")) {
            try (Client client = Client.connect(to(script(row[0])))) {
                byte[] wrappingKey = Files.readAllBytes(TestServer.get().file("wrapping-key.pem"));
                String key = client.createAesKey(256, KeyPurpose.ENCRYPT).send().uniqueIdentifier().text();
                ErrorValues values = assertThrows(KmipException.class,
                    () -> Byok.wrap(client, key, Cloud.AWS, wrappingKey)).values().orElseThrow();
                assertTrue(values.interrupted() && !values.mayRepeat());
                assertEquals(Integer.valueOf(row[1]), values.during());
                assertEquals(List.of(), values.done());
                assertEquals(1, values.left().size());
                Left left = values.left().get(0);
                boolean sure = row[2].equals("yes");
                assertEquals(sure, left.sure());
                assertEquals(sure, left.object() != null);
                assertEquals(ObjectType.PUBLIC_KEY, left.objectType());
                assertTrue(left.name().startsWith("kmipkit-byok-"), left.name());
                assertFalse(left.why().isEmpty());
            }
        }
    }

    private static int sent(int port, String operation) {
        return Integer.parseInt(TestServer.get().ask("sent " + port + " " + operation).substring("sent ".length()));
    }

    @Test
    void whatIsMarkedAsOnceIsNotSentAgain() {
        int port = script("Locate:LostAfter,Locate:LostAfter,Locate:LostAfter");
        try (AsyncPool pool = AsyncPool.open(to(port).retry(Retry.of(2, Duration.ZERO)), 1)) {
            LocateRequest locate = new LocateRequest();
            assertThrows(CompletionException.class, () -> pool.send(locate, new Call().sendOnce()).join());
            try (Batch batch = pool.batch().sendOnce()) {
                batch.add(locate);
                assertThrows(CompletionException.class, () -> batch.sendAsync().join());
            }
            assertEquals(2, sent(port, "Locate"));
            pool.send(locate).join();
            assertEquals(4, sent(port, "Locate"));
        }
    }
}
