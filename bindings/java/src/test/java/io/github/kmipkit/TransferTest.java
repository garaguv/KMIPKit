package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The objects of a server moved to another (docs/transfer.md), between two of the test server. */
class TransferTest {
    private static final TransferOptions ALL = new TransferOptions().everything(true);

    /** The ports of a source and a target that have {@code how} (docs/testing.md). */
    static String[] servers(String how) {
        String[] words = TestServer.get().ask("transfer " + how).split(" ");
        return new String[] {words[1], words[2]};
    }

    static int holds(String port) {
        return Integer.parseInt(TestServer.get().ask("holds " + port).split(" ")[1]);
    }

    private static Client connect(String port) {
        return Client.connect(TestServer.get().options().port(Integer.parseInt(port)));
    }

    private static TransferredObject of(TransferReport report, String id) {
        return report.objects().stream().filter(it -> it.sourceId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void theObjectsAreMovedBothWays(@TempDir Path folder) throws IOException {
        for (String how : List.of("import", "register")) {
            TransferWay way = how.equals("import") ? TransferWay.IMPORT : TransferWay.REGISTER;
            String[] ports = servers(how);
            Path journal = folder.resolve(how);
            try (Client source = connect(ports[0]); Client target = connect(ports[1])) {
                TransferOptions options = new TransferOptions().everything(true).wrappingKey("kek-source", "kek-target");
                TransferReport rehearsal = Transfer.run(source, target, "old", journal, options.dryRun(true));
                assertTrue(rehearsal.dryRun());
                assertEquals(TransferOutcome.WOULD_MOVE, of(rehearsal, "aes").outcome());
                assertEquals(1, holds(ports[1]));
                assertFalse(Files.exists(journal));

                TransferReport report = Transfer.run(source, target, "old", journal, options.dryRun(false));
                assertEquals("old", report.source());
                assertNull(report.stopped());
                assertFalse(report.complete());
                TransferredObject aes = of(report, "aes");
                assertEquals(TransferOutcome.MOVED, aes.outcome());
                assertEquals(way, aes.way());
                assertEquals(TransferMaterial.WRAPPED, aes.material());
                assertEquals("Symmetric Key", aes.objectType());
                assertTrue(aes.compared().contains("State"), aes.toString());
                assertEquals(TransferMaterial.PUBLIC, of(report, "rsa-public").material());
                TransferredObject hsm = of(report, "hsm-only");
                assertEquals(TransferOutcome.NOT_MOVED, hsm.outcome());
                assertNull(hsm.targetId());
                assertTrue(hsm.reason() != null && report.text().contains(hsm.reason()));
                assertTrue(report.csv().contains("\r\naes," + aes.targetId() + ",Symmetric Key,"), report.csv());
                assertTrue(report.json().contains("\"outcome\": \"moved\""));

                int held = holds(ports[1]);
                options.everything(false);
                TransferReport again = Transfer.run(source, target, "old", journal, options.only(List.of("aes")));
                assertTrue(again.complete());
                assertEquals(TransferOutcome.ALREADY_THERE, of(again, "aes").outcome());
                assertEquals(held, holds(ports[1]));
                assertEquals(List.of(),
                    Transfer.run(source, target, "old", journal, options.only(List.of())).objects());
            }
        }
    }

    /** Two at once, each in one direction, do not wait for each other. */
    @Test
    void transfersInOppositeDirections(@TempDir Path folder) throws InterruptedException {
        String[] ports = servers("import");
        Client a = connect(ports[0]);
        Client b = connect(ports[1]);
        List<Thread> threads = Stream.of(List.of(a, b), List.of(b, a)).map(clients -> new Thread(() -> {
            for (int time = 0; time < 5000; time++) {
                // A name that is refused, before anything is asked.
                assertThrows(KmipException.class,
                    () -> Transfer.run(clients.get(0), clients.get(1), "a b", folder.resolve("journal"), ALL));
            }
        })).toList();
        for (Thread thread : threads) {
            thread.setDaemon(true);
            thread.start();
        }
        for (Thread thread : threads) {
            thread.join(60_000);
            // Before they are closed, which would wait too.
            assertFalse(thread.isAlive(), "the transfers wait for each other");
        }
        a.close();
        b.close();
    }

    /** It is refused at once, and does not wait for the other client, whichever is the first. */
    @Test
    void aTransferInACallbackOfAClientDoesNotWaitForTheOther(@TempDir Path folder) throws Exception {
        Path journal = folder.resolve("journal");
        Runnable[] calls = new Runnable[2];
        Client[] clients = new Client[2];
        for (int n : new int[] {0, 1}) {
            clients[n] = Client.over(request -> {
                calls[n].run();
                return Kmip.respond(new Handler(), request).reply();
            }, KmipVersion.V2_1);
        }
        for (int in : new int[] {0, 1}) {
            CountDownLatch held = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(1);
            CompletableFuture<Boolean> inTime = new CompletableFuture<>();
            calls[1 - in] = () -> {
                held.countDown();
                try {
                    inTime.complete(done.await(10, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    inTime.completeExceptionally(interrupted);
                }
            };
            List<Throwable> refused = new ArrayList<>();
            calls[in] = () -> {
                for (int from : new int[] {0, 1}) {
                    refused.add(assertThrows(RuntimeException.class,
                        () -> Transfer.run(clients[from], clients[1 - from], "old", journal, ALL)));
                }
                done.countDown();
            };
            Thread other = new Thread(() -> {
                try {
                    clients[1 - in].send(new QueryRequest());
                } finally {
                    held.countDown();
                }
            });
            other.start();
            held.await();
            clients[in].send(new QueryRequest());
            other.join();
            assertTrue(inTime.getNow(false));
            assertEquals(2, refused.size());
            refused.forEach(one -> assertEquals(IllegalStateException.class, one.getClass()));
        }
        clients[0].close();
        clients[1].close();
    }

    @Test
    void whatNoObjectCanGoWithoutIsAnError(@TempDir Path folder) {
        String[] ports = servers("import");
        Path journal = folder.resolve("journal");
        try (Client source = connect(ports[0]); Client target = connect(ports[1])) {
            KmipException name = assertThrows(KmipException.class,
                () -> Transfer.run(source, target, "a b", journal, ALL));
            assertEquals(ErrorKind.CONFIGURATION, name.kind());
            KmipException same = assertThrows(KmipException.class,
                () -> Transfer.run(source, source, "old", journal, ALL));
            assertEquals(ErrorKind.INVALID_ARGUMENT, same.kind());
            KmipException key = assertThrows(KmipException.class, () -> Transfer.run(source, target, "old", journal,
                new TransferOptions().everything(true).wrappingKey("aes", "kek-target")));
            assertEquals(ErrorKind.CONFIGURATION, key.kind());
        }
    }
}
