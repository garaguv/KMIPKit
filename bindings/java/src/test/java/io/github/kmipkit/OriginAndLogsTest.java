package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.RevocationReasonCode;
import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Where an error comes from (the two subclasses, the prefixes of the
 * messages, the detail), and the library's logs: off by default, turned on
 * from code, from the environment and from a system property, and never with
 * a secret in them.
 */
class OriginAndLogsTest {
    private static final String PASSWORD = "a-password-that-must-not-leak";
    private static final byte[] PLAINTEXT = "PLAINTEXT-THAT-MUST-NOT-LEAK".getBytes(StandardCharsets.UTF_8);

    /** What {@code io.github.kmipkit} and the loggers under it received. */
    private static final class Records extends Handler implements AutoCloseable {
        final List<LogRecord> all = new CopyOnWriteArrayList<>();
        private final Logger logger = Logger.getLogger(Logs.LOGGER);

        Records() {
            setLevel(Level.ALL);
            logger.setLevel(Level.ALL);
            logger.setUseParentHandlers(false);
            logger.addHandler(this);
        }

        @Override
        public void publish(LogRecord record) {
            all.add(record);
        }

        @Override
        public void flush() {}

        @Override
        public void close() {
            Kmip.disableLogging();
            logger.removeHandler(this);
            logger.setUseParentHandlers(true);
            logger.setLevel(null);
        }

        List<String> at(Level level) {
            return all.stream().filter(r -> r.getLevel() == level).map(LogRecord::getMessage).toList();
        }
    }

    /** A key's whole life, and a Get the server refuses; gives the key's bytes. */
    private static byte[] lifecycle(Client client) {
        Id key = client.createAesKey(256, KeyPurpose.ENCRYPT)
            .send().uniqueIdentifier();
        client.activate(key).send();
        client.encrypt(key, PLAINTEXT).send();
        byte[] material = client.keyBytes(client.get(key).send().object());
        assertThrows(KmipServerException.class, () -> client.get("no-such-object").send());
        client.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)).send();
        return material;
    }

    @Test
    void everyKindHasTheOriginTheLibrarySays() {
        for (ErrorKind kind : ErrorKind.values()) {
            assertEquals(Native.kmip_status_origin(kind.number()), Origin.of(kind).number(), kind.name());
            assertEquals(Origin.of(kind), new KmipException(kind, "made by a program").origin());
        }
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.SERVER));
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.PENDING));
        assertEquals(Origin.SERVER, Origin.of(ErrorKind.NOT_PERFORMED));
        assertEquals(Origin.LIBRARY, Origin.of(ErrorKind.TIMEOUT));
        assertThrows(IllegalArgumentException.class, () -> new KmipLibraryException(ErrorKind.SERVER, "x"));
        assertThrows(IllegalArgumentException.class, () -> new KmipServerException(ErrorKind.TLS, "x"));
        assertEquals("as given", new KmipServerException(ErrorKind.SERVER, "as given").getMessage());
    }

    @Test
    void twoCatchesTellTheOriginsApart() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options())) {
            try {
                client.get("no-such-object").send();
                throw new AssertionError("the server has no such object");
            } catch (KmipServerException refused) {
                assertTrue(refused.isServer());
                assertFalse(refused.isLibrary());
                assertEquals(ResultReason.ITEM_NOT_FOUND, refused.resultReason());
                assertEquals(
                    "KMIP server: Get refused (Item Not Found): \"no object no-such-object\"",
                    refused.getMessage());
            } catch (KmipLibraryException failed) {
                throw new AssertionError("not the library's", failed);
            }
        }
        try {
            Client.connect(server.options().port(1)).close();
            throw new AssertionError("nothing listens on port 1");
        } catch (KmipServerException refused) {
            throw new AssertionError("not the server's", refused);
        } catch (KmipLibraryException failed) {
            assertEquals(ErrorKind.CONNECTION, failed.kind());
            assertEquals(Origin.LIBRARY, failed.origin());
            assertTrue(failed.getMessage().startsWith("KMIPKit: could not connect to localhost:1"), failed.getMessage());
            assertNotNull(failed.detail());
            assertFalse(failed.getMessage().contains("os error"), failed.getMessage());
        }
    }

    @Test
    void whatTheBindingRefusesIsTheLibrarys() {
        KmipLibraryException host = assertInstanceOf(KmipLibraryException.class,
            assertThrows(KmipException.class, () -> Client.connect(new ClientOptions())));
        assertEquals("KMIPKit: the options do not name the host", host.getMessage());
        assertEquals(ErrorKind.INVALID_ARGUMENT, host.kind());
        assertNull(host.detail());
    }

    @Test
    void theLogsAreOffUntilTurnedOnAndCarryNoSecret() throws InterruptedException {
        TestServer server = TestServer.get();
        ClientOptions options = server.options().credential("logs", PASSWORD);
        try (Records records = new Records()) {
            assertEquals(System.Logger.Level.OFF, Kmip.loggingLevel());
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertEquals(List.of(), records.all, "nothing is logged until asked for");

            // Everything, from several threads.
            Kmip.enableLogging(System.Logger.Level.TRACE);
            assertEquals(System.Logger.Level.TRACE, Kmip.loggingLevel());
            List<byte[]> keys = new CopyOnWriteArrayList<>();
            List<Throwable> failures = new CopyOnWriteArrayList<>();
            try (Pool pool = Pool.open(options, 2)) {
                List<Thread> threads = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    threads.add(Thread.ofPlatform().start(() -> {
                        try (Client client = pool.acquire()) {
                            keys.add(lifecycle(client));
                        } catch (Throwable failure) {
                            failures.add(failure);
                        }
                    }));
                }
                for (Thread thread : threads) {
                    thread.join();
                }
            }
            assertEquals(List.of(), failures);
            assertEquals(4, keys.size());
            for (LogRecord record : records.all) {
                assertTrue(record.getLoggerName().startsWith(Logs.LOGGER + "."), record.getLoggerName());
                assertTrue(record.getMessage().startsWith("conn="), record.getMessage());
            }
            for (Level level : new Level[] {Level.SEVERE, Level.INFO, Level.FINE, Level.FINER}) {
                assertFalse(records.at(level).isEmpty(), "no line at " + level);
            }
            List<String> refusals = records.at(Level.SEVERE).stream()
                .filter(line -> line.contains("KMIP server: Get refused")).toList();
            assertEquals(4, refusals.size());
            // The hint names what Java knows, not C.
            assertFalse(refusals.get(0).contains("kmip_"), refusals.get(0));

            String text = String.join("\n", records.all.stream().map(LogRecord::getMessage).toList());
            List<byte[]> secrets = new ArrayList<>(keys);
            secrets.add(PASSWORD.getBytes(StandardCharsets.UTF_8));
            secrets.add(PLAINTEXT);
            String lower = text.toLowerCase(Locale.ROOT);
            for (byte[] secret : secrets) {
                assertFalse(text.contains(new String(secret, StandardCharsets.ISO_8859_1)), "a secret as text");
                assertFalse(lower.contains(HexFormat.of().formatHex(secret)), "a secret in hexadecimal");
                assertFalse(text.contains(Base64.getEncoder().withoutPadding().encodeToString(secret)),
                    "a secret in base64");
            }

            // A level leaves out what is more detailed.
            records.all.clear();
            Kmip.enableLogging(System.Logger.Level.INFO);
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertFalse(records.at(Level.INFO).isEmpty());
            assertEquals(List.of(), records.at(Level.FINE));
            assertEquals(List.of(), records.at(Level.FINER));

            // And off again.
            Kmip.disableLogging();
            assertEquals(System.Logger.Level.OFF, Kmip.loggingLevel());
            records.all.clear();
            try (Client client = Client.connect(options)) {
                lifecycle(client);
            }
            assertEquals(List.of(), records.all);
        }
        assertEquals(0, server.stored());
    }

    @Test
    void aLoggerThatThrowsHarmsNothing() {
        try (Records records = new Records()) {
            Handler broken = new Handler() {
                @Override
                public void publish(LogRecord record) {
                    throw new IllegalStateException("the logger broke");
                }

                @Override
                public void flush() {}

                @Override
                public void close() {}
            };
            Logger logger = Logger.getLogger(Logs.LOGGER);
            logger.addHandler(broken);
            try {
                Kmip.enableLogging(System.Logger.Level.TRACE);
                try (Client client = Client.connect(TestServer.get().options())) {
                    lifecycle(client);
                }
            } finally {
                logger.removeHandler(broken);
            }
            assertFalse(records.all.isEmpty());
        }
    }

    @Test
    void anErrorOfWhichOnlyTheStatusIsKnownSaysWhereItComesFrom() {
        KmipException refused = KmipException.lent(ErrorKind.SERVER.number(), MemorySegment.NULL);
        assertEquals("KMIP server: SERVER", refused.getMessage());
        assertTrue(refused instanceof KmipServerException);
        assertEquals("KMIPKit: TIMEOUT",
            KmipException.lent(ErrorKind.TIMEOUT.number(), MemorySegment.NULL).getMessage());
    }

    @Test
    void everyLoggerIsUnderThatOfTheLibrary() {
        assertEquals("io.github.kmipkit.client", Logs.loggerName("kmipkit::client"));
        assertEquals("io.github.kmipkit", Logs.loggerName("kmipkit"));
        assertEquals("io.github.kmipkit", Logs.loggerName("kmipkit_probe::run"));
        assertEquals("io.github.kmipkit", Logs.loggerName(null));
        assertEquals(System.Logger.Level.TRACE, Logs.level(9), "a level of a newer library");
    }

    @Test
    void onlyTheHintOfAFailureIsInTheNamesOfJava() {
        assertEquals("failed: \"kmip_locate\"; hint: `Client.locate`; hint: `Client.get`",
            Logs.inJava(Abi.LOG_ERROR, "failed: \"kmip_locate\"; hint: `kmip_locate`; hint: `kmip_get`"));
        String other = "loaded the profile \"a; hint: kmip_locate\"";
        assertEquals(other, Logs.inJava(Abi.LOG_INFO, other));
    }

    /** Fails to connect: lines of the logs without a server. */
    private static void connect() {
        try {
            Client.connect(new ClientOptions().host("localhost").port(1)).close();
        } catch (KmipLibraryException expected) {
            // Nothing listens on port 1.
        }
    }

    /** java.util.logging holds a logger weakly: without this, its handler may go with it. */
    private static Logger kept;

    /** A handler of java.util.logging for one line, and no more. */
    private static void onTheFirstLine(Runnable what) {
        Logger logger = Logger.getLogger(Logs.LOGGER);
        kept = logger;
        logger.setLevel(Level.ALL);
        logger.setUseParentHandlers(false);
        AtomicBoolean done = new AtomicBoolean();
        logger.addHandler(new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (done.compareAndSet(false, true)) {
                    what.run();
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        });
    }

    /** A logger turns the logs off in a line, while another thread does too. */
    public static final class TurnsOff {
        private TurnsOff() {}

        public static void main(String[] arguments) throws InterruptedException {
            CountDownLatch entered = new CountDownLatch(1);
            onTheFirstLine(() -> {
                entered.countDown();
                pause(300);
                Kmip.disableLogging();
            });
            Kmip.enableLogging(System.Logger.Level.TRACE);
            Thread working = Thread.ofPlatform().start(() -> {
                try {
                    connect();
                } finally {
                    entered.countDown();
                }
            });
            entered.await();
            Kmip.disableLogging();
            working.join();
            System.out.println(Kmip.loggingLevel());
        }
    }

    /** Turns the logs on again once the JVM has begun to end. */
    public static final class TurnsOnLate {
        private TurnsOnLate() {}

        public static void main(String[] arguments) {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                pause(500);
                Kmip.enableLogging(System.Logger.Level.TRACE);
                System.out.println(Kmip.loggingLevel());
            }));
            Kmip.enableLogging(System.Logger.Level.TRACE);
            System.out.println(Kmip.loggingLevel());
        }
    }

    /** Turns the logs on for the first time once the JVM has begun to end. */
    public static final class TurnsOnLast {
        private TurnsOnLast() {}

        public static void main(String[] arguments) {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                Kmip.enableLogging(System.Logger.Level.TRACE);
                Kmip.enableLogging(System.Logger.Level.INFO);
                System.out.println(Kmip.loggingLevel());
            }));
        }
    }

    /** A logger ends the JVM in the middle of a line. */
    public static final class Exits {
        private Exits() {}

        public static void main(String[] arguments) {
            onTheFirstLine(() -> System.exit(0));
            Kmip.enableLogging(System.Logger.Level.TRACE);
            connect();
            System.out.println("not reached");
        }
    }

    private static void pause(long milliseconds) {
        try {
            Thread.sleep(milliseconds);
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void aLoggerTurnsThemOffWhileAnotherThreadDoes(@TempDir Path directory) throws Exception {
        assertEquals(List.of("OFF"), java(TurnsOff.class, null, Map.of(), directory).out().lines().toList());
    }

    @Test
    void theyAreNotTurnedOnOnceTheJvmEnds(@TempDir Path directory) throws Exception {
        assertEquals(List.of("TRACE", "OFF"),
            java(TurnsOnLate.class, null, Map.of(), directory).out().lines().toList());
        assertEquals(List.of("OFF"), java(TurnsOnLast.class, null, Map.of(), directory).out().lines().toList());
    }

    @Test
    void aLoggerThatEndsTheJvmDoesNotWaitForItself(@TempDir Path directory) throws Exception {
        assertEquals("", java(Exits.class, null, Map.of(), directory).out());
    }

    /** A Java of its own, for what is read once: prints the level, then fails to connect. */
    public static final class Probe {
        private Probe() {}

        public static void main(String[] arguments) {
            System.out.println("level " + Kmip.loggingLevel());
            try {
                Client.connect(new ClientOptions().host("localhost").port(1)).close();
            } catch (KmipLibraryException expected) {
                System.out.println(expected.kind());
            }
        }
    }

    private record Printed(String out, String err) {}

    private static Printed probe(String property, Map<String, String> environment, Path directory)
            throws IOException, InterruptedException {
        return java(Probe.class, property, environment, directory);
    }

    private static Printed java(
            Class<?> program, String property, Map<String, String> environment, Path directory)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED"));
        String library = System.getProperty(Library.PROPERTY);
        if (library != null) {
            command.add("-D" + Library.PROPERTY + "=" + library);
        }
        if (property != null) {
            command.add("-D" + Logs.PROPERTY + "=" + property);
        }
        command.addAll(List.of("-classpath", System.getProperty("java.class.path"), program.getName()));
        Path out = directory.resolve("out.txt");
        Path err = directory.resolve("err.txt");
        ProcessBuilder builder = new ProcessBuilder(command)
            .redirectOutput(out.toFile()).redirectError(err.toFile());
        builder.environment().remove("KMIPKIT_LOG");
        builder.environment().remove("KMIPKIT_LOG_FILE");
        builder.environment().putAll(environment);
        Process process = builder.start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail(program.getSimpleName() + " does not end: " + read(out) + read(err));
        }
        assertEquals(0, process.exitValue(), () -> read(err));
        return new Printed(read(out), read(err));
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException failure) {
            throw new IllegalStateException(failure);
        }
    }

    @Test
    void theEnvironmentAndTheSystemPropertyTurnThemOn(@TempDir Path directory) throws Exception {
        Printed off = probe(null, Map.of(), directory);
        assertEquals(List.of("level OFF", "CONNECTION"), off.out().lines().toList());
        assertFalse(off.err().contains("kmipkit::"), off.err());

        Printed environment = probe(null, Map.of("KMIPKIT_LOG", "debug"), directory);
        assertTrue(environment.out().startsWith("level DEBUG"), environment.out());
        assertTrue(environment.err().contains("ERROR kmipkit::client: conn="), environment.err());
        assertTrue(environment.err().contains("KMIPKit: could not connect to localhost:1"), environment.err());

        Path file = directory.resolve("kmipkit.log");
        Printed toFile = probe(null,
            Map.of("KMIPKIT_LOG", "error", "KMIPKIT_LOG_FILE", file.toString()), directory);
        assertTrue(toFile.out().startsWith("level ERROR"), toFile.out());
        assertFalse(toFile.err().contains("kmipkit::"), toFile.err());
        assertTrue(read(file).contains("KMIPKit: could not connect to localhost:1"), read(file));

        // The property wins over the environment.
        Printed property = probe("info", Map.of("KMIPKIT_LOG", "trace"), directory);
        assertTrue(property.out().startsWith("level INFO"), property.out());
        assertTrue(property.err().contains("ERROR kmipkit::client: conn="), property.err());

        // What is not a level is one line, and changes nothing.
        for (Printed wrong : List.of(
                probe("loud", Map.of(), directory), probe(null, Map.of("KMIPKIT_LOG", "loud"), directory))) {
            assertTrue(wrong.out().startsWith("level OFF"), wrong.out());
            assertEquals(1, wrong.err().lines().filter(line -> line.contains("is not a level")).count(), wrong.err());
        }
    }
}
