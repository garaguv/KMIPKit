package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** What a transport of the program says of itself, and the requests of the server over it. */
class TransportTest {
    private static final QueryRequest QUERY =
        new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION));
    private static final TlsDetails TLS =
        new TlsDetails("TLSv1.3", Optional.empty(), Optional.of("X25519MLKEM768"));

    /** Over a handler in memory, in an encoding. */
    private static class Carried implements Transport {
        final Encoding encoding;
        byte[] last;

        Carried(Encoding encoding) {
            this.encoding = encoding;
        }

        @Override
        public Encoding encoding() {
            return encoding;
        }

        @Override
        public Optional<TlsDetails> tlsDetails() {
            return Optional.of(TLS);
        }

        @Override
        public byte[] exchange(byte[] request) {
            last = request.clone();
            byte[] answer = Kmip.respond(new Handler(), rewritten(encoding, request, Encoding.TTLV)).reply();
            return rewritten(Encoding.TTLV, answer, encoding);
        }
    }

    /** The same, which can do the rest too. */
    private static final class Whole extends Carried implements Responder {
        Duration limit;
        int toCome;
        int replies;
        long most;
        String broken;

        Whole(Encoding encoding) {
            super(encoding);
        }

        @Override
        public boolean limitNextExchange(Duration timeout) {
            limit = timeout;
            return true;
        }

        @Override
        public long maxMessageSize() {
            return most;
        }

        /** What the client sent last, as if the server sent it; then, the end. */
        @Override
        public byte[] receive() {
            return toCome-- > 0 ? last : null;
        }

        @Override
        public void reply(byte[] response) {
            if (broken != null) {
                throw new IllegalStateException(broken);
            }
            Item.decode(encoding, response);
            replies++;
        }
    }

    /** What a transport throws before it has sent anything keeps it. */
    @Test
    void aTransportThatSentNothingIsKept() throws Exception {
        AtomicBoolean down = new AtomicBoolean(true);
        Carried carried = new Carried(Encoding.TTLV);
        AtomicInteger closed = new AtomicInteger();
        KmipException nothing = new KmipException(ErrorKind.CONFIGURATION, "the tunnel is not up yet");
        try (Client client = Client.over(new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                if (down.get()) {
                    throw nothing;
                }
                return carried.exchange(request);
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        }, KmipVersion.V2_1)) {
            KmipException failure = assertThrows(KmipException.class, () -> client.send(QUERY));
            assertEquals(ErrorKind.CONFIGURATION, failure.kind());
            assertTrue(failure.nothingWasSent());
            assertTrue(failure.getMessage().contains("the tunnel is not up yet"), failure.getMessage());
            assertEquals(0, closed.get());
            down.set(false);
            client.send(QUERY);
        }
        down.set(true);
        AtomicReference<TlsDetails> agreed = new AtomicReference<>();
        AtomicReference<Duration> limit = new AtomicReference<>();
        try (AsyncPool pool = AsyncPool.over(new AsyncTransport() {
            @Override
            public CompletionStage<byte[]> exchange(byte[] request) {
                return down.get() ? CompletableFuture.failedFuture(nothing)
                    : CompletableFuture.completedFuture(carried.exchange(request));
            }

            @Override
            public Optional<TlsDetails> tlsDetails() {
                return Optional.ofNullable(agreed.get());
            }

            @Override
            public void limitNextExchange(Duration timeout) {
                limit.set(timeout);
            }
        }, KmipVersion.V2_1)) {
            KmipException failure = KmipException.from(assertThrows(java.util.concurrent.ExecutionException.class,
                () -> pool.send(QUERY).get())).orElseThrow();
            assertEquals(ErrorKind.CONFIGURATION, failure.kind());
            assertTrue(failure.nothingWasSent());
            down.set(false);
            // Asked each time what TLS agreed on, and told the limit of a call.
            assertEquals(Optional.empty(), pool.tlsDetails());
            agreed.set(TLS);
            assertEquals(Optional.of(TLS), pool.tlsDetails());
            assertEquals(null, limit.get());
            pool.send(QUERY, new Call().exchangeTimeout(Duration.ofMillis(1500))).get();
            assertEquals(Duration.ofMillis(1500), limit.get());
        }
    }

    /** An asynchronous transport that never answers is ended by the limit of the call. */
    @Test
    void theLimitOfACallEndsAnAsynchronousExchange() {
        try (AsyncPool pool = AsyncPool.over(request -> new CompletableFuture<>(), KmipVersion.V2_1)) {
            KmipException late = KmipException.from(assertThrows(java.util.concurrent.ExecutionException.class,
                () -> pool.send(QUERY, new Call().exchangeTimeout(Duration.ofMillis(50))).get())).orElseThrow();
            assertEquals(ErrorKind.TIMEOUT, late.kind());
        }
    }

    private static byte[] rewritten(Encoding from, byte[] message, Encoding to) {
        return Item.decode(from, message).encode(to);
    }

    private static ErrorKind failure(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(KmipException.class, call).kind();
    }

    @ParameterizedTest
    @EnumSource
    void aTransportInAnEncoding(Encoding encoding) {
        Carried carried = new Carried(encoding);
        try (Client client = Client.over(carried, KmipVersion.V2_1)) {
            client.send(QUERY);
            assertEquals(encoding == Encoding.TTLV ? 0x42 : encoding == Encoding.JSON ? '{' : '<', carried.last[0]);
            assertEquals(Optional.of(TLS), client.tlsDetails());
            // One that says no more can do neither.
            assertEquals(ErrorKind.CONFIGURATION,
                failure(() -> client.send(QUERY, new Call().exchangeTimeout(Duration.ofSeconds(1)))));
            assertEquals(ErrorKind.CONFIGURATION, failure(() -> client.serve(new Handler())));
        }
    }

    @ParameterizedTest
    @EnumSource
    void aLimitAndTheRequestsOfTheServer(Encoding encoding) {
        Whole whole = new Whole(encoding);
        try (Client client = Client.over(whole, KmipVersion.V2_1)) {
            client.send(QUERY, new Call().exchangeTimeout(Duration.ofMillis(1500)));
            assertEquals(Duration.ofMillis(1500), whole.limit);
            client.send(QUERY, new Call().exchangeTimeout(Duration.ofMillis(-1)));
            assertTrue(whole.limit.isNegative());
            whole.toCome = 2;
            assertEquals(ServeEnd.CLOSED, client.serve(new Handler()));
            assertEquals(2, whole.replies);
        }
        Whole small = new Whole(encoding);
        small.most = 40;
        small.toCome = 1;
        try (Client client = Client.over(small, KmipVersion.V2_1)) {
            client.send(QUERY);
            assertThrows(KmipException.class, () -> client.serve(new Handler()));
            assertEquals(0, small.replies);
        }
        Whole broken = new Whole(encoding);
        broken.broken = "the tunnel is down";
        broken.toCome = 1;
        try (Client client = Client.over(broken, KmipVersion.V2_1)) {
            KmipException down = assertThrows(KmipException.class, () -> client.serve(new Handler()));
            assertEquals(ErrorKind.CONNECTION, down.kind());
            assertTrue(down.toString().contains("the tunnel is down"), down.toString());
        }
    }

    @ParameterizedTest
    @EnumSource
    void anAsynchronousTransportInAnEncoding(Encoding encoding) throws Exception {
        Carried carried = new Carried(encoding);
        AsyncTransport transport = new AsyncTransport() {
            @Override
            public Encoding encoding() {
                return encoding;
            }

            @Override
            public Optional<TlsDetails> tlsDetails() {
                return Optional.of(TLS);
            }

            @Override
            public CompletionStage<byte[]> exchange(byte[] request) {
                return CompletableFuture.completedFuture(carried.exchange(request));
            }
        };
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            pool.send(QUERY).get();
            assertEquals(Optional.of(TLS), pool.tlsDetails());
        }
        assertFalse(carried.last.length == 0);
    }

    @Test
    void messageLength() {
        byte[] header = {0x42, 0x00, 0x7b, 0x01, 0, 0, 0, 0x10, 0x42};
        assertEquals(24, Kmip.messageLength(header));
        assertEquals(24, Kmip.messageLength(header, 24));
        assertThrows(KmipException.class, () -> Kmip.messageLength(header, 23));
        assertThrows(KmipException.class, () -> Kmip.messageLength(new byte[7]));
        header[3] = 2; // no structure
        assertThrows(KmipException.class, () -> Kmip.messageLength(header));
    }
}
