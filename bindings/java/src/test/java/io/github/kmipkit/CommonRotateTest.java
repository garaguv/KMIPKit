package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** The common tests ({@link CommonCasesTest}) of rotating a key or a pair in one call. */
class CommonRotateTest {
    /** A server of its own, and what rotates its keys: the client, or a pool. */
    private record Way(Client client, AsyncPool pool, int port) {
        RotatedKey rotate(Id key) {
            if (pool == null) {
                return client.rotateKey(key);
            }
            try {
                return pool.rotateKey(key).join();
            } catch (CompletionException failed) {
                throw (KmipException) failed.getCause();
            }
        }

        Id key(boolean active) {
            CreateCall<CreateResponse> call = client.createAesKey(256, KeyPurpose.ENCRYPT).name("rotated");
            return (active ? call.active() : call).send().uniqueIdentifier();
        }

        CreateKeyPairResponse pair() {
            return client.createEcKeyPair(RecommendedCurve.P_256, KeyPurpose.SIGN)
                .name("rotated", "rotated-public").active().send();
        }

        /** The key that a line rotates, or the private one of its pair. */
        Id old(String script) {
            return how(script).equals("ReKey") ? key(true) : pair().privateKeyUniqueIdentifier();
        }

        /** How many requests of {@code operation} the server was sent. */
        String sent(String operation) {
            return TestServer.get().ask("sent " + port + " " + operation).substring("sent ".length());
        }
    }

    private static void ways(String script, Consumer<Way> test) {
        for (boolean asynchronous : new boolean[] {false, true}) {
            int port = Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
            ClientOptions options = TestServer.get().options().port(port)
                .version(script.startsWith("rotates-3.0") ? KmipVersion.V3_0 : KmipVersion.V2_1);
            try (Client client = Client.connect(options);
                 AsyncPool pool = asynchronous ? AsyncPool.open(options, 1) : null) {
                test.accept(new Way(client, pool, port));
            }
        }
    }

    private static String how(String script) {
        return script.contains("ReKeyKeyPair") ? "ReKeyKeyPair" : "ReKey";
    }

    /** What is left is the new key, or both of a pair, with the names of the old ones. */
    private static void areLeft(ErrorValues values, String operation) {
        List<String> left = values.left().stream().map(one -> one.objectType() + " " + one.name()).toList();
        assertEquals(operation.equals("ReKey") ? List.of(ObjectType.SYMMETRIC_KEY + " rotated")
            : List.of(ObjectType.PRIVATE_KEY + " rotated", ObjectType.PUBLIC_KEY + " rotated-public"), left);
    }

    private static String sure(boolean sure) {
        return sure ? "yes" : "no";
    }

    private static String said(ErrorValues values) {
        return values.done().stream()
            .map(one -> one.operation() + ":" + sure(one.sure())).collect(Collectors.joining(","));
    }

    @Test
    void commonRotateKeyTakesThePlaceOfTheOld() {
        for (String[] row : rows("rotate_key_takes_the_place_of_the_old")) {
            ways(row[0], way -> {
                Id old = way.key(true);
                RotatedKey first = way.rotate(old);
                assertEquals(old.text(), first.replaced().text());
                assertNotEquals(old.text(), first.uniqueIdentifier().text());
                RotatedKey second = way.rotate(Id.name("rotated"));
                assertEquals(first.uniqueIdentifier().text(), second.replaced().text());
                for (RotatedKey rotated : List.of(first, second)) {
                    assertEquals(List.of(), rotated.problems());
                    assertEquals(State.ACTIVE, rotated.state());
                    assertEquals(State.ACTIVE, rotated.replacedState());
                    assertNull(rotated.publicKey());
                    assertNull(rotated.replacedPublicKey());
                }
            });
        }
    }

    @Test
    void commonRotateKeyOfAPair() {
        for (String[] row : rows("rotate_key_of_a_pair")) {
            ways(row[0], way -> {
                CreateKeyPairResponse pair = way.pair();
                RotatedKey rotated = way.rotate(pair.privateKeyUniqueIdentifier());
                assertEquals(List.of(), rotated.problems());
                assertEquals(pair.privateKeyUniqueIdentifier().text(), rotated.replaced().text());
                assertEquals(pair.publicKeyUniqueIdentifier().text(), rotated.replacedPublicKey().text());
                // Of four others: `Set.of` refuses two that are the same.
                Set.of(rotated.replaced().text(), rotated.replacedPublicKey().text(),
                    rotated.uniqueIdentifier().text(), rotated.publicKey().text());
                assertEquals(List.of(State.ACTIVE, State.ACTIVE, State.ACTIVE, State.ACTIVE),
                    List.of(rotated.state(), rotated.publicState(), rotated.replacedState(),
                        rotated.replacedPublicState()));
            });
        }
    }

    @Test
    void commonRotateKeySaysTheProblems() {
        for (String[] row : rows("rotate_key_says_the_problems")) {
            ways(row[0], way -> {
                Id old = way.key(true);
                RotatedKey rotated = way.rotate(old);
                String kinds = rotated.problems().stream()
                    .map(one -> String.valueOf(one.kind().number())).collect(Collectors.joining(","));
                assertEquals(row[1], kinds.isEmpty() ? "-" : kinds);
                assertEquals(row[2], rotated.state() == 0 ? "-" : String.valueOf(rotated.state()));
                for (KeyProblem problem : rotated.problems()) {
                    assertTrue(problem.message().contains(old.text())
                        || problem.message().contains(rotated.uniqueIdentifier().text()), problem.message());
                }
            });
        }
    }

    @Test
    void commonRotateKeyRefusedBefore() {
        for (String[] row : rows("rotate_key_refused_before")) {
            ways("rotates", way -> {
                Id key = switch (row[0]) {
                    case "pre-active" -> way.key(false);
                    case "stopped" -> {
                        Id stopped = way.key(true);
                        way.client.addAttribute(stopped, Item.dateTime(Tag.PROTECT_STOP_DATE, 1)).send();
                        yield stopped;
                    }
                    case "public" -> way.pair().publicKeyUniqueIdentifier();
                    case "several" -> {
                        way.key(true);
                        way.key(true);
                        yield Id.name("rotated");
                    }
                    case "replaced" -> way.key(true);
                    default -> Id.name("nothing");
                };
                boolean again = row[0].equals("replaced");
                String words = row[1].replace('_', ' ')
                    + (again ? " " + way.rotate(key).uniqueIdentifier().text() : "");
                KmipException error = assertThrows(KmipException.class, () -> way.rotate(key));
                assertEquals(ErrorKind.REFUSED, error.kind(), error.getMessage());
                assertTrue(error.getMessage().contains(words), error.getMessage());
                assertFalse(error.values().map(ErrorValues::interrupted).orElse(false));
                assertEquals(again ? "1" : "0", way.sent("ReKey"));
            });
        }
    }

    @Test
    void commonRotateKeyWithoutAnAnswer() {
        for (String[] row : rows("rotate_key_without_an_answer")) {
            ways(row[0], way -> {
                String operation = how(row[0]);
                Id old = way.old(row[0]);
                ErrorValues values = assertThrows(KmipException.class, () -> way.rotate(old)).values().orElseThrow();
                assertTrue(values.interrupted() && !values.mayRepeat());
                assertEquals(Integer.valueOf(row[1]), values.during());
                assertEquals(row[2], said(values));
                assertEquals(old.text(), values.done().get(0).object().text());
                areLeft(values, operation);
                for (Left left : values.left()) {
                    assertEquals(row[3], sure(left.sure()));
                    assertEquals(row[4], sure(left.object() != null));
                }
                assertEquals("1", way.sent(operation));
            });
        }
    }

    @Test
    void commonRotateKeyCancelledSaysWhatWasDone() {
        for (String[] row : rows("rotate_key_cancelled_says_what_was_done")) {
            ways(row[0], way -> {
                if (way.pool == null) {
                    return;
                }
                CompletableFuture<RotatedKey> rotated = way.pool.rotateKey(way.old(row[0]));
                for (int left = 1000; !way.sent(how(row[0])).equals("1") && left > 0; left--) {
                    LockSupport.parkNanos(5_000_000);
                }
                assertTrue(rotated.cancel(true));
                KmipException error = Cases.cancelled(rotated);
                ErrorValues values = error.values().orElseThrow();
                assertEquals(row[1], said(values));
                areLeft(values, how(row[0]));
                assertTrue(values.left().stream().noneMatch(Left::sure));
                assertFalse(error.getMessage().contains("before it was sent"), error.getMessage());
            });
        }
    }
}
