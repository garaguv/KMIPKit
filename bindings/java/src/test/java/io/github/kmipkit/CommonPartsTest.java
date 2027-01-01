package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.DigitalSignatureAlgorithm;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.ValidityIndicator;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/** The common tests ({@link CommonCasesTest}) of data in parts. */
class CommonPartsTest {
    private static final CryptographicParameters GCM =
        new CryptographicParameters().blockCipherMode(BlockCipherMode.GCM).tagLength(16);
    private static final CryptographicParameters SHA256 =
        new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256);
    private static final CryptographicParameters RSA = new CryptographicParameters()
        .paddingMethod(PaddingMethod.PKCS1_V1_5).hashingAlgorithm(HashingAlgorithm.SHA_256)
        .digitalSignatureAlgorithm(DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION);
    private static final byte[] IV = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};

    private static int script(String script) {
        return Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
    }

    private static ClientOptions to(int port) {
        return TestServer.get().options().port(port).version(KmipVersion.V2_1);
    }

    private static ClientOptions to(String script) {
        return to(script(script));
    }

    private static int hashes(int port) {
        return Integer.parseInt(TestServer.get().ask("sent " + port + " Hash").substring("sent ".length()));
    }

    private static List<byte[]> cut(byte[] data, int pieces) {
        int size = Math.ceilDiv(data.length, pieces);
        List<byte[]> cut = new ArrayList<>();
        for (int at = 0; at < data.length; at += size) {
            cut.add(Arrays.copyOfRange(data, at, Math.min(at + size, data.length)));
        }
        return cut;
    }

    private static EncryptRequest encrypt(Id key) {
        return new EncryptRequest().uniqueIdentifier(key).cryptographicParameters(GCM).ivCounterNonce(IV);
    }

    private static DecryptRequest decrypt(Id key, byte[] tag) {
        return new DecryptRequest().uniqueIdentifier(key).cryptographicParameters(GCM).ivCounterNonce(IV)
            .authenticatedEncryptionTag(tag);
    }

    /** One of the two clients. */
    private interface Way {
        byte[] encrypted(EncryptRequest request, List<byte[]> pieces, byte[] tag);

        byte[] decrypted(DecryptRequest request, List<byte[]> pieces);

        <R extends Response> R ended(Request<R> request, List<byte[]> pieces);
    }

    private record Blocking(Client client) implements Way {
        @Override
        public byte[] encrypted(EncryptRequest request, List<byte[]> pieces, byte[] tag) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try (EncryptParts parts = client.encryptParts(request)) {
                pieces.forEach(piece -> all.writeBytes(parts.add(piece)));
                return whole(all, parts.finish(), tag);
            }
        }

        @Override
        public byte[] decrypted(DecryptRequest request, List<byte[]> pieces) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try (DecryptParts parts = client.decryptParts(request)) {
                pieces.forEach(piece -> all.writeBytes(parts.add(piece).unverifiedBytes()));
                return whole(all, parts.finish().data());
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public <R extends Response> R ended(Request<R> request, List<byte[]> pieces) {
            try (Parts<R> parts = (Parts<R>) switch (request) {
                case HashRequest hash -> client.hashParts(hash);
                case MacRequest mac -> client.macParts(mac);
                case MacVerifyRequest verify -> client.macVerifyParts(verify);
                case SignRequest sign -> client.signParts(sign);
                case SignatureVerifyRequest verify -> client.signatureVerifyParts(verify);
                default -> throw new AssertionError(request);
            }) {
                pieces.forEach(parts::add);
                return parts.finish();
            }
        }
    }

    private record Later(AsyncClient client) implements Way {
        @Override
        public byte[] encrypted(EncryptRequest request, List<byte[]> pieces, byte[] tag) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try (AsyncEncryptParts parts = client.encryptParts(request)) {
                pieces.forEach(piece -> all.writeBytes(parts.add(piece).join()));
                return whole(all, parts.finish().join(), tag);
            }
        }

        @Override
        public byte[] decrypted(DecryptRequest request, List<byte[]> pieces) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            try (AsyncDecryptParts parts = client.decryptParts(request)) {
                pieces.forEach(piece -> all.writeBytes(parts.add(piece).join().unverifiedBytes()));
                return whole(all, parts.finish().join().data());
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public <R extends Response> R ended(Request<R> request, List<byte[]> pieces) {
            try (AsyncParts<R> parts = (AsyncParts<R>) switch (request) {
                case HashRequest hash -> client.hashParts(hash);
                case MacRequest mac -> client.macParts(mac);
                case MacVerifyRequest verify -> client.macVerifyParts(verify);
                case SignRequest sign -> client.signParts(sign);
                case SignatureVerifyRequest verify -> client.signatureVerifyParts(verify);
                default -> throw new AssertionError(request);
            }) {
                pieces.forEach(piece -> parts.add(piece).join());
                return parts.finish().join();
            }
        }
    }

    private static byte[] whole(ByteArrayOutputStream all, EncryptResponse end, byte[] tag) {
        assertArrayEquals(tag, end.authenticatedEncryptionTag());
        return whole(all, end.data());
    }

    private static byte[] whole(ByteArrayOutputStream all, byte[] end) {
        if (end != null) {
            all.writeBytes(end);
        }
        return all.toByteArray();
    }

    private static Id active(Client client, Id id) {
        client.activate(id).send();
        return id;
    }

    private static void givesWhatOneRequestGives(Way way, Client client, byte[] data, int count) {
        List<byte[]> pieces = cut(data, count);
        Id key = active(client, client.createAesKey(256, KeyPurpose.ENCRYPT).send().uniqueIdentifier());
        Id macKey = active(client, client.createHmacKey(HashingAlgorithm.SHA_256, 256).send().uniqueIdentifier());
        CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN).send();
        Id secret = active(client, pair.privateKeyUniqueIdentifier());
        Id shared = active(client, pair.publicKeyUniqueIdentifier());
        EncryptResponse once = client.send(encrypt(key).data(data));
        byte[] tag = once.authenticatedEncryptionTag();
        assertArrayEquals(once.data(), way.encrypted(encrypt(key), pieces, tag));
        assertArrayEquals(data, way.decrypted(decrypt(key, tag), cut(once.data(), count)));
        HashRequest hash = new HashRequest().cryptographicParameters(SHA256);
        byte[] digest = client.send(new HashRequest().cryptographicParameters(SHA256).data(data)).data();
        assertArrayEquals(digest, way.ended(hash, pieces).data());
        byte[] mac = client.send(new MacRequest().uniqueIdentifier(macKey).data(data)).macData();
        assertArrayEquals(mac, way.ended(new MacRequest().uniqueIdentifier(macKey), pieces).macData());
        assertEquals(ValidityIndicator.VALID, way.ended(
            new MacVerifyRequest().uniqueIdentifier(macKey).macData(mac), pieces).validityIndicator());
        byte[] signature = way.ended(new SignRequest().uniqueIdentifier(secret).cryptographicParameters(RSA), pieces)
            .signatureData();
        assertEquals(ValidityIndicator.VALID, way.ended(new SignatureVerifyRequest().uniqueIdentifier(shared)
            .cryptographicParameters(RSA).signatureData(signature), pieces).validityIndicator());
    }

    @Test
    void commonPartsGiveWhatOneRequestGives() {
        for (String[] row : rows("parts_give_what_one_request_gives")) {
            ClientOptions options = to(row[0]);
            try (Client client = Client.connect(options); AsyncPool pool = AsyncPool.open(options, 1);
                 AsyncClient later = pool.acquire().join()) {
                for (Way way : List.of(new Blocking(client), new Later(later))) {
                    givesWhatOneRequestGives(way, client, unhex(row[2]), Integer.parseInt(row[1]));
                }
            }
        }
    }

    @Test
    void commonPartsOfNothing() {
        for (String[] row : rows("parts_of_nothing")) {
            for (List<byte[]> pieces : List.of(List.<byte[]>of(), List.of(new byte[0]))) {
                int port = script(row[0]);
                try (Client client = Client.connect(to(port))) {
                    HashRequest hash = new HashRequest().cryptographicParameters(SHA256);
                    assertArrayEquals(unhex(row[1]), new Blocking(client).ended(hash, pieces).data());
                }
                assertEquals(1, hashes(port));
            }
        }
    }

    @Test
    void commonPartsClosedByAnError() {
        for (String[] row : rows("parts_closed_by_an_error")) {
            int port = script(row[0]);
            ClientOptions options = to(port).retry(new Retry(2, Duration.ZERO, 1, Duration.ZERO,
                List.of(Operation.HASH)));
            try (Client client = Client.connect(options);
                 Parts<HashResponse> parts = client.hashParts(new HashRequest().cryptographicParameters(SHA256))) {
                parts.add(new byte[] {1});
                ErrorValues of = assertThrows(KmipException.class, () -> parts.add(new byte[] {2})).values()
                    .orElseThrow();
                assertTrue(of.interrupted() && of.left().isEmpty() && of.mayRepeat());
                assertEquals(Operation.HASH, of.during());
                assertTrue(assertThrows(KmipException.class, () -> parts.add(new byte[] {3})).nothingWasSent());
                assertTrue(assertThrows(KmipException.class, parts::finish).nothingWasSent());
            }
            assertEquals(Integer.parseInt(row[1]), hashes(port));
        }
    }

    @Test
    void commonPartsDecryptedAreUnverified() {
        for (String[] row : rows("parts_decrypted_are_unverified")) {
            try (Client client = Client.connect(to(row[0]))) {
                Id key = active(client, client.createAesKey(256, KeyPurpose.ENCRYPT).send().uniqueIdentifier());
                byte[] ciphertext = client.send(encrypt(key).data(unhex(row[1]))).data();
                try (DecryptParts parts = client.decryptParts(decrypt(key, new byte[16]))) {
                    for (byte[] piece : cut(ciphertext, 2)) {
                        Unverified given = parts.add(piece);
                        assertEquals("<unverified>", given.toString());
                    }
                    assertThrows(KmipException.class, parts::finish);
                }
            }
        }
    }

    @Test
    void commonPartsSayAMissingResult() {
        for (String[] row : rows("parts_say_a_missing_result")) {
            try (Client client = Client.connect(to(row[0]))) {
                Id key = active(client, client.createHmacKey(HashingAlgorithm.SHA_256, 256).send().uniqueIdentifier());
                try (Parts<MacResponse> parts = client.macParts(new MacRequest().uniqueIdentifier(key))) {
                    parts.add(new byte[] {1});
                    KmipException missing = assertThrows(KmipException.class, parts::finish);
                    assertTrue(missing.values().orElseThrow().interrupted());
                    String says = new String(unhex(row[1]), StandardCharsets.UTF_8);
                    assertTrue(missing.getMessage().contains(says), missing.getMessage());
                }
            }
        }
    }

    @Test
    void commonPartsRefuseTheClientMeanwhile() {
        for (String[] row : rows("parts_refuse_the_client_meanwhile")) {
            Client client = Client.connect(to(row[0]));
            Parts<HashResponse> parts = client.hashParts(new HashRequest().cryptographicParameters(SHA256));
            parts.add(new byte[] {1});
            KmipException refused = assertThrows(KmipException.class, () -> client.send(new QueryRequest()));
            assertEquals(ErrorKind.INVALID_ARGUMENT, refused.kind());
            assertTrue(refused.nothingWasSent());
            parts.close();
            client.send(new QueryRequest());
            Parts<HashResponse> others = client.hashParts(new HashRequest().cryptographicParameters(SHA256));
            client.close();
            assertThrows(RuntimeException.class, () -> others.add(new byte[] {1}));
            others.close();
            others.close();
        }
    }

    /** They are closed: nothing is sent. */
    private static void areClosed(Parts<HashResponse> parts) {
        assertTrue(assertThrows(KmipException.class, () -> parts.add(new byte[] {9})).nothingWasSent());
        assertTrue(assertThrows(KmipException.class, parts::finish).nothingWasSent());
        parts.close();
    }

    private static void areClosed(AsyncParts<HashResponse> parts) {
        List<Supplier<CompletableFuture<?>>> more = List.of(() -> parts.add(new byte[] {9}), parts::finish);
        for (Supplier<CompletableFuture<?>> each : more) {
            CompletionException failed = assertThrows(CompletionException.class, () -> each.get().join());
            assertTrue(((KmipException) failed.getCause()).nothingWasSent());
        }
        parts.close();
    }

    private static AsyncParts<HashResponse> begun(AsyncClient client) {
        AsyncParts<HashResponse> parts = client.hashParts(new HashRequest().cryptographicParameters(SHA256));
        parts.add(new byte[] {1}).join();
        return parts;
    }

    @Test
    void commonPartsClosedByACancellation() throws Exception {
        for (String[] row : rows("parts_closed_by_a_cancellation")) {
            int port = script(row[0]);
            try (AsyncPool pool = AsyncPool.open(to(port), 1); AsyncClient client = pool.acquire().join()) {
                AsyncParts<HashResponse> parts = begun(client);
                parts.add(new byte[] {2}).join();
                CompletableFuture<QueryResponse> asked = client.send(new QueryRequest());
                CompletableFuture<Void> lost = parts.add(new byte[] {3});
                Thread.sleep(50);
                assertTrue(lost.cancel(true));
                assertTrue(Cases.cancelled(lost).values().orElseThrow().interrupted());
                asked.join();
                areClosed(parts);
            }
            assertEquals(Integer.parseInt(row[1]), hashes(port));
        }
    }

    @Test
    void commonPartsClosedByWhatWasNotAdded() {
        for (String[] row : rows("parts_closed_by_what_was_not_added")) {
            int port = script(row[0]);
            try (Client client = Client.connect(to(port)); AsyncPool pool = AsyncPool.open(to(port), 1);
                 AsyncClient later = pool.acquire().join()) {
                List<Consumer<Parts<HashResponse>>> wrong = List.of(
                    parts -> parts.file(Path.of("there-is-none")), parts -> parts.file(Path.of("there-is-none"), -1),
                    parts -> parts.file(null), parts -> parts.add(null));
                for (Consumer<Parts<HashResponse>> what : wrong) {
                    Parts<HashResponse> parts =
                        client.hashParts(new HashRequest().cryptographicParameters(SHA256));
                    parts.add(new byte[] {1});
                    assertThrows(RuntimeException.class, () -> what.accept(parts));
                    areClosed(parts);
                }
                List<Function<AsyncParts<HashResponse>, CompletableFuture<?>>> late = List.of(
                    parts -> parts.file(Path.of("there-is-none")), parts -> parts.file(Path.of("there-is-none"), -1),
                    parts -> parts.file(null), parts -> parts.add(null));
                for (Function<AsyncParts<HashResponse>, CompletableFuture<?>> what : late) {
                    AsyncParts<HashResponse> parts = begun(later);
                    assertThrows(RuntimeException.class, () -> what.apply(parts).join());
                    areClosed(parts);
                }
            }
            assertEquals(Integer.parseInt(row[1]), hashes(port));
        }
    }

    @Test
    void commonAsyncPoolClosedWithPartsKept() throws Exception {
        for (String[] row : Cases.rows("async_pool_closed_with_parts_kept")) {
            AsyncPool pool = AsyncPool.open(to(row[0]), 1);
            AsyncParts<HashResponse> parts = begun(pool.acquire().join());
            CompletableFuture<QueryResponse> waiting = pool.send(new QueryRequest());
            CompletableFuture.runAsync(pool::close).get(20, TimeUnit.SECONDS);
            KmipException refused = (KmipException) assertThrows(CompletionException.class, waiting::join).getCause();
            assertTrue(refused.kind() == ErrorKind.CONFIGURATION && refused.nothingWasSent());
            parts.close();
        }
    }

    /**
     * The library had the part and the program is told that it was cancelled: adding it
     * again would put it twice. And to cancel a file cancels what is under way.
     */
    @Test
    void aPartCancelledOnceItWasAnswered() throws Exception {
        try (AsyncPool pool = AsyncPool.open(to("Streams"), 1); AsyncClient client = pool.acquire().join()) {
            for (int turn = 0; turn < 60; turn++) {
                AsyncParts<HashResponse> parts = begun(client);
                CompletableFuture<?> lost = turn % 3 == 0
                    ? parts.file(Path.of("pom.xml"), 16)
                    : parts.add(new byte[] {2});
                Thread.sleep(0, turn * 9_000);
                if (lost.cancel(true)) {
                    areClosed(parts);
                }
            }
        }
    }

    /** With its request in the server, also of a whole file: what was done is told, and not sure. */
    @Test
    void whatIsCancelledOnItsWayIsTold() throws Exception {
        for (boolean file : new boolean[] {false, true}) {
            try (AsyncPool pool = AsyncPool.open(to(script("Streams,Hash:Silent")), 1);
                 AsyncClient client = pool.acquire().join()) {
                AsyncParts<HashResponse> parts = begun(client);
                CompletableFuture<?> lost = file ? parts.file(Path.of("pom.xml"), 16) : parts.add(new byte[] {2});
                Thread.sleep(1000);
                assertTrue(lost.cancel(true));
                List<Done> done = Cases.cancelled(lost).values().orElseThrow().done();
                assertEquals(1, done.size());
                assertFalse(done.get(0).sure());
                areClosed(parts);
            }
        }
    }

    /** Who sees that it was cancelled, on whichever thread, sees the parts closed. */
    @Test
    void thePartsAreClosedBeforeTheCancellationIsSeen() {
        try (AsyncPool pool = AsyncPool.open(to("Streams"), 1); AsyncClient client = pool.acquire().join()) {
            for (boolean file : new boolean[] {false, true}) {
                AsyncParts<HashResponse> parts = begun(client);
                CompletableFuture<?> lost = file ? parts.file(Path.of("pom.xml"), 16) : parts.add(new byte[] {2});
                List<Throwable> seen = new ArrayList<>();
                // What was chained last runs first.
                lost.whenComplete((given, failure) -> {
                    try {
                        parts.add(new byte[] {3}).join();
                    } catch (RuntimeException refused) {
                        seen.add(refused.getCause() == null ? refused : refused.getCause());
                    }
                });
                if (lost.cancel(true)) {
                    assertEquals(1, seen.size());
                    // Closed, and not only that the one before is still under way.
                    assertTrue(seen.get(0).getMessage().contains("ended before"), seen.get(0)::getMessage);
                    areClosed(parts);
                }
            }
        }
    }

    /** Whichever goes first, the connection is back, and the next one can use it. */
    @Test
    void partsAndClientBothLeftToTheCollector() throws Exception {
        ClientOptions options = to("Streams");
        try (Pool pool = Pool.open(options, 1); AsyncPool later = AsyncPool.open(options, 1)) {
            for (int turn = 0; turn < 5; turn++) {
                lose(pool);
                lose(later);
                for (int i = 0; i < 500 && (pool.idle() < 1 || later.idle() < 1); i++) {
                    System.gc();
                    Thread.sleep(10);
                }
                assertEquals(1, pool.idle());
                assertEquals(1, later.idle());
            }
        }
    }

    private static void lose(Pool pool) {
        Parts<HashResponse> parts = pool.acquire().hashParts(new HashRequest().cryptographicParameters(SHA256));
        parts.add(new byte[] {1});
        parts.add(new byte[] {2});
    }

    private static void lose(AsyncPool pool) {
        AsyncParts<HashResponse> parts =
            pool.acquire().join().hashParts(new HashRequest().cryptographicParameters(SHA256));
        parts.add(new byte[] {1}).join();
        parts.add(new byte[] {2}).join();
    }
}
