package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.RevocationReasonCode;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/**
 * Envelope encryption through the C library, against the server of the test
 * server that authenticates its Encrypt and Decrypt (it says it is Acme KMS).
 */
class EnvelopeTest {
    private static final byte[] CONTEXT = "table=users;column=iban".getBytes(StandardCharsets.UTF_8);

    static ClientOptions options() {
        TestServer test = TestServer.get();
        return test.options().port(test.identityPorts.get(TestServer.IDENTITIES.indexOf("acme|Acme KMS|1.0.0")));
    }

    static String kmsKey(Client client) {
        String key = client.createAesKey(256)
            .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier().text();
        client.activate(key).send();
        return key;
    }

    private static byte[] bytes(int size) {
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++) {
            data[i] = (byte) i;
        }
        return data;
    }

    @Test
    void everySizeOpensAndEveryChangeIsRefused() {
        try (Client client = Client.connect(options());
             Envelope envelope = new Envelope(kmsKey(client)).segmentSize(16)) {
            for (int size : new int[] {0, 1, 15, 16, 17, 33, 100}) {
                byte[] sealed = envelope.seal(client, bytes(size), CONTEXT);
                assertArrayEquals(bytes(size), envelope.open(client, sealed, CONTEXT));
                SealedInfo info = Envelope.info(sealed);
                assertEquals(size, info.plaintextSize());
                assertEquals(16, info.segmentSize());
                assertEquals(sealed.length, info.sealedSize());
            }
            byte[] sealed = envelope.seal(client, bytes(17), CONTEXT);
            for (int bit = 0; bit < sealed.length * 8; bit++) {
                sealed[bit / 8] ^= (byte) (1 << (bit % 8));
                KmipException refused = assertThrows(KmipException.class, () -> envelope.open(client, sealed, CONTEXT));
                assertTrue(refused.kind() == ErrorKind.INTEGRITY || refused.kind() == ErrorKind.CONFIGURATION,
                    refused::toString);
                sealed[bit / 8] ^= (byte) (1 << (bit % 8));
            }
            KmipException other = assertThrows(KmipException.class,
                () -> envelope.open(client, sealed, "elsewhere".getBytes(StandardCharsets.UTF_8)));
            assertEquals(ErrorKind.INTEGRITY, other.kind());
            assertTrue(other.getMessage().contains("it was changed, or the context or the key"), other::getMessage);
        }
    }

    @Test
    void anotherKeyIsAcceptedOnlyWhenSaidAndRewrapMovesTheData() {
        try (Client client = Client.connect(options())) {
            String old = kmsKey(client);
            String rotated = kmsKey(client);
            byte[] sealed;
            try (Envelope first = new Envelope(old)) {
                sealed = first.seal(client, bytes(40), CONTEXT);
            }
            try (Envelope strict = new Envelope(rotated);
                 Envelope accepting = new Envelope(rotated).accept(old);
                 Envelope any = new Envelope(rotated).acceptAnyKey()) {
                assertEquals(ErrorKind.CONFIGURATION,
                    assertThrows(KmipException.class, () -> strict.open(client, sealed, CONTEXT)).kind());
                assertArrayEquals(bytes(40), accepting.open(client, sealed, CONTEXT));
                assertArrayEquals(bytes(40), any.open(client, sealed, CONTEXT));
                byte[] rewrapped = accepting.rewrap(client, sealed, rotated);
                assertEquals(rotated, Envelope.info(rewrapped).key());
                assertArrayEquals(bytes(40), strict.open(client, rewrapped, CONTEXT));
            }
        }
    }

    @Test
    void commonEnvelopeStreamFailsWithAnotherCall() {
        for (boolean keeps : new boolean[] {false, true}) {
            try (Client client = Client.connect(options()); Envelope envelope = new Envelope(kmsKey(client))) {
                if (keeps) {
                    envelope.reuseDataKey(100, Duration.ofHours(1)).seal(client, bytes(5), CONTEXT);
                }
                KmipException failure = new KmipException(ErrorKind.INVALID_ARGUMENT, "of another call");
                OutputStream fails = new OutputStream() {
                    @Override
                    public void write(int b) {
                        throw failure;
                    }
                };
                KmipException whole = assertThrows(KmipException.class,
                    () -> envelope.sealStream(client, new ByteArrayInputStream(bytes(10)), fails, CONTEXT));
                assertSame(failure, whole.getCause());
                assertEquals(keeps, whole.nothingWasSent());
                assertTrue(failure.nothingWasSent());
            }
        }
    }

    @Test
    void streamsAndFiles(@TempDir Path directory) throws IOException {
        try (Client client = Client.connect(options());
             Envelope envelope = new Envelope(kmsKey(client)).segmentSize(64)) {
            byte[] data = bytes(1000);
            ByteArrayOutputStream sealed = new ByteArrayOutputStream();
            envelope.sealStream(client, new ByteArrayInputStream(data), sealed, CONTEXT);
            ByteArrayOutputStream opened = new ByteArrayOutputStream();
            envelope.openStream(client, new ByteArrayInputStream(sealed.toByteArray()), opened, CONTEXT);
            assertArrayEquals(data, opened.toByteArray());
            // What the stream throws is what the call throws.
            OutputStream broken = new OutputStream() {
                @Override
                public void write(int b) throws IOException {
                    throw new IOException("disk full");
                }
            };
            IOException failed = assertThrows(IOException.class, () -> envelope.openStream(client,
                new ByteArrayInputStream(sealed.toByteArray()), broken, CONTEXT));
            assertEquals("disk full", failed.getMessage());
            // An unchecked one too, not a failure of the library without its cause.
            InputStream wrong = new InputStream() {
                @Override
                public int read() {
                    throw new IllegalStateException("closed by the caller");
                }
            };
            IllegalStateException unchecked = assertThrows(IllegalStateException.class,
                () -> envelope.sealStream(client, wrong, new ByteArrayOutputStream(), CONTEXT));
            assertEquals("closed by the caller", unchecked.getMessage());

            Path plain = directory.resolve("plain");
            Path file = directory.resolve("sealed");
            Path target = directory.resolve("opened");
            Files.write(plain, data);
            envelope.sealFile(client, plain, file, CONTEXT);
            envelope.openFile(client, file, target, CONTEXT);
            assertArrayEquals(data, Files.readAllBytes(target));
            assertEquals(1000, Envelope.info(file).plaintextSize());
            Files.writeString(target, "before");
            assertEquals(ErrorKind.INTEGRITY, assertThrows(KmipException.class,
                () -> envelope.openFile(client, file, target, "x".getBytes(StandardCharsets.UTF_8))).kind());
            assertEquals("before", Files.readString(target));
            try (var left = Files.list(directory)) {
                assertEquals(3, left.count(), "no file is left behind");
            }
        }
    }

    @Test
    void whatACallCallsCannotChangeNorCloseItsEnvelope() throws Exception {
        Client client = Client.connect(options());
        Envelope envelope = new Envelope(kmsKey(client));
        AtomicInteger refused = new AtomicInteger();
        List<Executable> changes = List.of(() -> envelope.accept("another"), envelope::acceptAnyKey,
            () -> envelope.segmentSize(64), () -> envelope.reuseDataKey(5, Duration.ofMinutes(1)),
            () -> envelope.reuseDataKeyBytes(5), () -> envelope.cacheDataKeys(5, Duration.ofMinutes(1)),
            envelope::close);
        Runnable tries = () -> {
            for (Executable change : changes) {
                assertTrue(assertThrows(IllegalStateException.class, change).getMessage().contains("in a call"));
                refused.incrementAndGet();
            }
        };
        InputStream stream = new InputStream() {
            @Override
            public int read() {
                tries.run();
                return -1;
            }
        };
        FutureTask<Void> sealing = new FutureTask<>(() -> {
            envelope.sealStream(client, stream, OutputStream.nullOutputStream(), CONTEXT);
            client.setTrace(event -> tries.run());
            envelope.seal(client, bytes(10), CONTEXT);
            client.setTrace(null);
            return null;
        });
        // A thread that does not hold up the end: without the refusal it waits for ever.
        Thread.ofPlatform().daemon().start(sealing);
        sealing.get(30, TimeUnit.SECONDS);
        // The stream, and at least one event of the trace.
        assertTrue(refused.get() >= 2 * changes.size(), refused::toString);
        // Nothing was closed, and once the call ends the settings change again.
        assertEquals(64, Envelope.info(envelope.segmentSize(64).seal(client, bytes(10), CONTEXT)).segmentSize());
        envelope.close();
        client.close();
    }

    /** Whoever wrote the data chose the key it names. */
    @Test
    void theInfoOfSealedDataIsOneLine() {
        assertEquals("SealedInfo[key=k\\nkey: \\u{2028}x, segmentSize=1, headerSize=2, sealedSize=3, plaintextSize=4]",
            new SealedInfo("k\nkey: " + (char) 0x2028 + "x", 1, 2, 3, 4).toString());
        assertEquals("SealedInfo[key=null, segmentSize=1, headerSize=2, sealedSize=3, plaintextSize=4]",
            new SealedInfo(null, 1, 2, 3, 4).toString());
    }

    @Test
    void theSettingsTheLimitsAndTheKey() {
        try (Envelope envelope = new Envelope("a-key")) {
            assertEquals(Id.of("a-key"), envelope.key());
            Duration negative = Duration.ofNanos(-1);
            for (Executable wrong : List.<Executable>of(() -> envelope.segmentSize(-1),
                    () -> envelope.reuseDataKey(1, negative), () -> envelope.cacheDataKeys(1, negative))) {
                assertThrows(IllegalArgumentException.class, wrong);
            }
        }
        assertEquals(List.of(0L, 1L, 1500L), Stream.of(Duration.ZERO, Duration.ofNanos(500), Duration.ofMillis(1500))
            .map(Envelope::millis).toList());
        assertEquals(List.of(65536, 16, 16 << 20),
            List.of(Envelope.SEGMENT_SIZE, Envelope.MIN_SEGMENT_SIZE, Envelope.MAX_SEGMENT_SIZE));
        assertEquals(List.of(1L << 30, 1L << 32, 1L << 40),
            List.of(Envelope.REUSE_BYTES, Envelope.MAX_REUSE_MESSAGES, Envelope.MAX_REUSE_BYTES));
    }

    @Test
    void filesMoveToTheNewKeyAndAStoppedRunGoesOn(@TempDir Path directory) throws IOException {
        try (Client client = Client.connect(options())) {
            String old = kmsKey(client);
            String rotated = kmsKey(client);
            List<Path> files = new ArrayList<>();
            try (Envelope first = new Envelope(old)) {
                for (int n = 0; n < 3; n++) {
                    Path file = directory.resolve("file" + n);
                    Files.write(file, first.seal(client, bytes(40), CONTEXT));
                    files.add(file);
                }
            }
            Path broken = directory.resolve("broken");
            Files.writeString(broken, "not sealed data");
            try (Envelope envelope = new Envelope(rotated).accept(old)) {
                assertEquals(1, envelope.rewrapFiles(client, files.subList(0, 1)).rewrapped());
                List<Path> all = new ArrayList<>(files);
                all.add(1, broken);
                // One given twice is done, and reported, once.
                all.addAll(List.of(broken, files.get(0)));
                RewrapReport report = envelope.rewrapFiles(client, all);
                assertEquals(2, report.rewrapped());
                assertEquals(1, report.already());
                assertEquals(List.of(broken), List.copyOf(report.failed().keySet()));
                assertEquals(ErrorKind.INTEGRITY, report.failed().get(broken).kind());
                for (Path file : files) {
                    assertEquals(rotated, Envelope.info(file).key());
                    assertArrayEquals(bytes(40), envelope.open(client, Files.readAllBytes(file), CONTEXT));
                }
            }
        }
    }

    @Test
    void commonEnvelopeVectors() throws IOException {
        Path vectors = TestServer.repository().resolve("docs/envelope/vectors");
        int checked = 0;
        for (String line : Files.readAllLines(vectors.resolve("vectors.txt"))) {
            if (line.startsWith("#") || line.isBlank()) {
                continue;
            }
            String[] fields = line.split(" ");
            Path file = vectors.resolve(fields[1]);
            if (fields[0].equals("invalid")) {
                assertEquals(ErrorKind.INTEGRITY,
                    assertThrows(KmipException.class, () -> Envelope.info(Files.readAllBytes(file))).kind(), line);
            } else {
                SealedInfo info = Envelope.info(file);
                assertEquals("vector-kms-key", info.key());
                assertEquals(Long.parseLong(fields[2]), info.segmentSize());
                assertEquals(fields[6].equals("-") ? 0 : fields[6].length() / 2, info.plaintextSize(), line);
            }
            checked++;
        }
        assertTrue(checked >= 17);
    }

    @Test
    void aSuiteIsWrittenWhenSetAndReadWithoutSaying() {
        try (Client client = Client.connect(options())) {
            String key = kmsKey(client);
            String other = kmsKey(client);
            try (Envelope plain = new Envelope(key); Envelope second = new Envelope(key).suite(2).segmentSize(16);
                 Envelope ofOther = new Envelope(other)) {
                assertEquals(1, plain.seal(client, bytes(40), CONTEXT)[5]);
                byte[] sealed = second.seal(client, bytes(40), CONTEXT);
                assertEquals(2, sealed[5]);
                SealedInfo info = Envelope.info(sealed);
                assertEquals(40, info.plaintextSize());
                assertEquals(40 + 3 * 28, info.sealedSize() - info.headerSize());
                assertArrayEquals(bytes(40), plain.open(client, sealed, CONTEXT));
                byte[] moved = plain.rewrap(client, sealed, other);
                assertEquals(2, moved[5]);
                assertArrayEquals(bytes(40), ofOther.open(client, moved, CONTEXT));
                second.suite(3);
                assertEquals(ErrorKind.CONFIGURATION,
                    assertThrows(KmipException.class, () -> second.seal(client, bytes(1), CONTEXT)).kind());
            }
        }
    }

    @Test
    void theVectorsOfSuite2OpenThroughAKms() throws IOException {
        TestServer test = TestServer.get();
        int port = Integer.parseInt(test.ask("envelope").split(" ")[1]);
        Path vectors = TestServer.repository().resolve("docs/envelope/vectors/suite-2");
        int opened = 0;
        int refused = 0;
        try (Client client = Client.connect(test.options().port(port));
             Envelope envelope = new Envelope("vector-kms-key")) {
            for (String line : Files.readAllLines(vectors.resolve("vectors.txt"))) {
                if (line.startsWith("#") || line.startsWith("kms-key ") || line.isBlank()) {
                    continue;
                }
                String[] fields = line.split(" ");
                byte[] sealed = Files.readAllBytes(vectors.resolve(fields[1]));
                if (fields[0].equals("valid")) {
                    assertArrayEquals(fromHex(fields[6]), envelope.open(client, sealed, fromHex(fields[5])), line);
                    opened++;
                } else {
                    byte[] context = fromHex(fields[2]);
                    assertEquals(ErrorKind.INTEGRITY,
                        assertThrows(KmipException.class, () -> envelope.open(client, sealed, context)).kind(), line);
                    refused++;
                }
            }
        }
        assertEquals(List.of(11, 19), List.of(opened, refused));
    }

    /** {@code -} or hexadecimal digits, as bytes. */
    private static byte[] fromHex(String digits) {
        return digits.equals("-") ? new byte[0] : HexFormat.of().parseHex(digits);
    }

    /** The same bytes in two sealed values when they share a data key. */
    private static byte[] keyPart(byte[] sealed) {
        return Arrays.copyOfRange(sealed, 76, (int) Envelope.info(sealed).headerSize());
    }

    @Test
    void dataKeysAreKeptUpToTheirBytesAndUntilCleared() {
        try (Client client = Client.connect(options())) {
            String key = kmsKey(client);
            try (Envelope envelope = new Envelope(key).reuseDataKey(100, Duration.ofHours(1))
                     .reuseDataKeyBytes(20).cacheDataKeys(100, Duration.ofHours(1))) {
                byte[] first = envelope.seal(client, bytes(10), CONTEXT);
                byte[] second = envelope.seal(client, bytes(10), CONTEXT);
                byte[] third = envelope.seal(client, bytes(10), CONTEXT);
                assertArrayEquals(keyPart(first), keyPart(second));
                assertFalse(Arrays.equals(keyPart(first), keyPart(third)));
                envelope.open(client, first, CONTEXT);
                var reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
                client.retire(key, reason).send();
                // The window docs/envelope.md warns of: until it is cleared.
                assertArrayEquals(bytes(10), envelope.open(client, second, CONTEXT));
                envelope.clearDataKeys();
                assertEquals(ErrorKind.SERVER,
                    assertThrows(KmipException.class, () -> envelope.open(client, second, CONTEXT)).kind());
            }
        }
    }

    @Test
    void commonEnvelopeTimeUnderAMillisecond() {
        try (Client client = Client.connect(options());
             Envelope envelope = new Envelope(kmsKey(client)).reuseDataKey(200, Duration.ofNanos(900_000))) {
            Set<String> keys = new HashSet<>();
            long start = System.nanoTime();
            while (keys.add(Arrays.toString(keyPart(envelope.seal(client, new byte[0], new byte[0]))))) {
                assertTrue(System.nanoTime() - start < 10_000_000_000L, "no data key was used twice");
            }
        }
    }

    /** What it read before it failed does not stay in memory. */
    @Test
    void whatAStreamGaveBeforeItFailedIsErased() {
        byte[][] given = new byte[1][];
        InputStream cut = new InputStream() {
            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] into, int from, int length) throws IOException {
                given[0] = into;
                Arrays.fill(into, from, from + 10, (byte) 7);
                throw new IOException("the line was cut");
            }
        };
        try (Client client = Client.connect(options()); Envelope envelope = new Envelope(kmsKey(client))) {
            assertThrows(IOException.class,
                () -> envelope.sealStream(client, cut, OutputStream.nullOutputStream(), CONTEXT));
        }
        assertArrayEquals(new byte[given[0].length], given[0]);
    }

    @Test
    void commonEnvelopeClearedWhileCallsRun() throws Exception {
        String key;
        try (Client client = Client.connect(options())) {
            key = kmsKey(client);
        }
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch cleared = new CountDownLatch(1);
        AtomicBoolean inTime = new AtomicBoolean();
        AtomicBoolean done = new AtomicBoolean();
        // Data that comes when the data keys are cleared, or after 10 seconds.
        InputStream late = new InputStream() {
            @Override
            public int read() throws IOException {
                reading.countDown();
                try {
                    inTime.set(cleared.await(10, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    throw new IOException(interrupted);
                }
                return -1;
            }
        };
        ExecutorService threads = Executors.newFixedThreadPool(6);
        try (Pool pool = Pool.open(options(), 5);
             Envelope envelope = new Envelope(key).reuseDataKey(100, Duration.ofHours(1))) {
            List<Future<?>> calls = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                calls.add(threads.submit(() -> {
                    try (Client client = pool.acquire()) {
                        while (!done.get()) {
                            envelope.seal(client, bytes(10), CONTEXT);
                        }
                    }
                }));
            }
            calls.add(threads.submit(() -> {
                try (Client client = pool.acquire()) {
                    envelope.sealStream(client, late, OutputStream.nullOutputStream(), CONTEXT);
                } finally {
                    done.set(true);
                    reading.countDown();
                }
                return null;
            }));
            reading.await();
            // It waits for the calls running.
            calls.add(threads.submit(() -> envelope.segmentSize(1024)));
            Thread.sleep(200);
            envelope.clearDataKeys();
            cleared.countDown();
            for (Future<?> call : calls) {
                call.get();
            }
        } finally {
            threads.shutdownNow();
        }
        assertTrue(inTime.get(), "clearDataKeys waited for the calls running or for the setting");
    }

    @Test
    void threadsShareAnEnvelopeAndAPool() throws Exception {
        String key;
        try (Client client = Client.connect(options())) {
            key = kmsKey(client);
        }
        ExecutorService threads = Executors.newFixedThreadPool(6);
        try (Pool pool = Pool.open(options(), 3);
             Envelope envelope = new Envelope(key).reuseDataKey(5, Duration.ofMinutes(1))
                 .cacheDataKeys(5, Duration.ofMinutes(1))) {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < 6; t++) {
                done.add(threads.submit(() -> {
                    for (int i = 0; i < 10; i++) {
                        try (Client client = pool.acquire()) {
                            byte[] sealed = envelope.seal(client, bytes(i), CONTEXT);
                            assertArrayEquals(bytes(i), envelope.open(client, sealed, CONTEXT));
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> each : done) {
                each.get();
            }
        } finally {
            threads.shutdown();
        }
    }
}
