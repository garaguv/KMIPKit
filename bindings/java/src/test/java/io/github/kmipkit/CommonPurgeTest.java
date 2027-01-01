package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.State;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The common tests ({@link CommonCasesTest}) of destroying an object and all trace of it: a plan, and a purge that
 * does what it says.
 */
class CommonPurgeTest {
    /** A key named {@code purged}, <em>Active</em>, on a server of its own, and what purges it: the client, or a pool. */
    private record Way(Client client, AsyncPool pool, Id key) {
        PurgePlan plan() {
            return pool == null ? client.planPurge(key, null, null) : joined(pool.planPurge(key, null, null));
        }

        Purged purge(PurgePlan plan) {
            return pool == null ? client.purge(plan) : joined(pool.purge(plan));
        }

        /** Looked at with a plan, which changes nothing. */
        int state() {
            return client.planPurge(key, null, null).state();
        }
    }

    private static <T> T joined(CompletableFuture<T> future) {
        try {
            return future.join();
        } catch (CompletionException failed) {
            throw (KmipException) failed.getCause();
        }
    }

    private static void ways(String script, Consumer<Way> test) {
        for (boolean asynchronous : new boolean[] {false, true}) {
            int port = Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
            ClientOptions options = TestServer.get().options().port(port).version(KmipVersion.V3_0);
            try (Client client = Client.connect(options);
                 AsyncPool pool = asynchronous ? AsyncPool.open(options, 1) : null) {
                Id key = client.createAesKey(256, KeyPurpose.ENCRYPT).name("purged").send().uniqueIdentifier();
                client.activate(key).send();
                test.accept(new Way(client, pool, key));
            }
        }
    }

    private static String numbers(List<Integer> steps) {
        return steps.stream().map(String::valueOf).collect(Collectors.joining(","));
    }

    private static String said(ErrorValues values) {
        return values.done().stream()
            .map(one -> one.operation() + (one.sure() ? ":yes" : ":no")).collect(Collectors.joining(","));
    }

    private static void changed(Way way, PurgePlan plan, String said) {
        KmipException error = assertThrows(KmipException.class, () -> way.purge(plan));
        assertEquals(ErrorKind.PLAN_CHANGED, error.kind());
        assertTrue(error.getMessage().contains(said), error.getMessage());
    }

    @Test
    void commonPurgeDoesWhatThePlanSays() {
        for (String[] row : rows("purge_does_what_the_plan_says")) {
            ways(row[0], way -> {
                PurgePlan plan = way.plan();
                assertEquals("3.0", plan.kmipVersion());
                assertEquals(State.ACTIVE, plan.state());
                assertEquals(List.of("purged"), plan.names());
                assertTrue(plan.text().contains(way.key.text()), plan.text());
                assertEquals(row[1], numbers(plan.steps()));
                assertEquals(State.ACTIVE, way.state());
                Purged purged = way.purge(plan);
                assertTrue(purged.confirmed());
                assertEquals(way.key, purged.uniqueIdentifier());
                assertEquals(row[1], numbers(purged.done().stream().map(Done::operation).toList()));
                purged.done().forEach(done -> assertEquals(new Done(done.operation(), way.key, true), done));
                assertEquals(ErrorKind.SERVER, assertThrows(KmipException.class, way::state).kind());
            });
        }
    }

    @Test
    void commonPurgeRefusesAChangedObject() {
        for (String[] row : rows("purge_refuses_a_changed_object")) {
            ways(row[0], way -> {
                PurgePlan old = way.plan();
                way.client.deactivate(way.key).send();
                changed(way, old, "Deactivated");
                assertEquals(State.DEACTIVATED, way.state());
                PurgePlan plan = way.plan();
                assertEquals(row[1], numbers(plan.steps()));
                assertTrue(way.purge(plan).confirmed());
                changed(way, plan, "not found");
            });
        }
    }

    @Test
    void commonPurgeOfAKeyWithANewNameRefused() {
        for (String[] row : rows("purge_of_a_key_with_a_new_name_refused")) {
            ways(row[0], way -> {
                PurgePlan plan = way.plan();
                way.client.addAttribute(way.key, Structures.name("in-use-again")).send();
                changed(way, plan, "in-use-again");
                assertEquals(State.ACTIVE, way.state());
            });
        }
    }

    @Test
    void commonPurgeSaysWhatWasDone() {
        for (String[] row : rows("purge_says_what_was_done")) {
            ways(row[0], way -> {
                PurgePlan plan = way.plan();
                ErrorValues values = assertThrows(KmipException.class, () -> way.purge(plan)).values().orElseThrow();
                assertTrue(values.interrupted() && !values.mayRepeat() && values.left().isEmpty());
                assertEquals(Integer.valueOf(row[1]), values.during());
                String done = said(values);
                assertEquals(row[2], done.isEmpty() ? "-" : done);
                assertEquals(row[0].contains("Obliterate:Refuses"),
                    values.step().startsWith("the object is destroyed; its record stays"), values.step());
            });
        }
    }

    @Test
    void commonPurgeCancelledSaysWhatWasDone() {
        for (String[] row : rows("purge_cancelled_says_what_was_done")) {
            ways(row[0], way -> {
                if (way.pool == null) {
                    return;
                }
                CompletableFuture<Purged> purged = way.pool.purge(way.plan());
                for (int left = 1000; way.state() != State.DESTROYED && left > 0; left--) {
                    LockSupport.parkNanos(5_000_000);
                }
                assertTrue(purged.cancel(true));
                KmipException error = Cases.cancelled(purged);
                assertEquals(row[1], said(error.values().orElseThrow()));
                assertFalse(error.getMessage().contains("before it was sent"), error.getMessage());
                PurgePlan left = way.plan();
                assertEquals(State.DESTROYED, left.state());
                assertEquals(row[2], numbers(left.steps()));
            });
        }
    }

    @Test
    void commonPurgeRefusedByAnOlderVersion() {
        ClientOptions options = TestServer.get().options().version(KmipVersion.V2_1);
        try (Client client = Client.connect(options); AsyncPool pool = AsyncPool.open(options, 1)) {
            for (KmipException error : List.of(
                    assertThrows(KmipException.class, () -> client.planPurge("none")),
                    assertThrows(KmipException.class, () -> joined(pool.planPurge("none"))))) {
                assertEquals(ErrorKind.INVALID_REQUEST, error.kind());
                assertTrue(error.nothingWasSent() && error.getMessage().contains("Obliterate"), error.getMessage());
                assertTrue(error.hint().contains("`Client.retire`"), error.toString());
            }
        }
    }

    @Test
    void aReasonThatIsACompromiseIsRevoked() {
        ways("3.0", way -> {
            Item reason = Structures.revocationReason(RevocationReasonCode.KEY_COMPROMISE);
            PurgePlan plan = way.client.planPurge(way.key, reason, new Call());
            assertEquals(Operation.REVOKE, plan.steps().get(0));
            assertEquals(RevocationReasonCode.KEY_COMPROMISE, plan.reasonCode());
            assertFalse(plan.toString().isEmpty());
            assertTrue(way.purge(plan).confirmed());
            assertThrows(NullPointerException.class, () -> way.purge(null));
        });
    }
}
