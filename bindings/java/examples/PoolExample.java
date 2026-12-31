import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.Retry;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Use the server from several threads with a pool of connections.
 *
 * <p>A client is one connection and serves one request at a time. A pool
 * opens connections as they are needed, up to a limit, and lends them to
 * whichever thread asks. This is what a web service does: one pool for the
 * process, a client per request being handled.
 */
public final class PoolExample {
    private static final int THREADS = 8;
    private static final int CONNECTIONS = 3;
    private static final int MESSAGES = 10;

    private PoolExample() {}

    static void work(Pool pool, Id key, int number) {
        Item parameters = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .randomIv(true) // the server makes the IV
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .item();
        for (int message = 0; message < MESSAGES; message++) {
            // The pool takes a connection for one request and has it back at
            // the end: get() is for several in a row. Waits here if the three
            // connections are in use.
            byte[] data = ("message " + message + " of worker " + number).getBytes(StandardCharsets.UTF_8);
            pool.send(new EncryptRequest().uniqueIdentifier(key).cryptographicParameters(parameters).data(data));
        }
    }

    static void example() throws InterruptedException {
        // Nothing is opened yet: connections are made when first needed.
        //
        // How the program reaches the server is said here, once, in the
        // options: retries, the pool, and connection(ConnectionMode.PER_REQUEST)
        // to open and close a connection for each request instead of keeping
        // them open.
        //
        // Every client of the pool opens a new connection by itself if its own
        // is lost, and sends again a request that only reads. The retry says
        // how many times and how long to wait: here three, after 100, 200 and
        // 400 ms.
        ClientOptions options = Common.options().retry(Retry.of(3, Duration.ofMillis(100)));
        try (Pool pool = Pool.open(options, CONNECTIONS)) {
            Id key = null;
            try {
                try (Client client = pool.acquire()) {
                    key = Common.createAesKey(client, Common.uniqueName("pool"),
                        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
                    client.activate(key).send();
                }

                long started = System.nanoTime();
                // The pool is the one thing of the library threads may share.
                // The first failure of a thread is thrown here, once the rest
                // have ended: leaving the try waits for them, and the key is
                // removed below.
                try (ExecutorService threads = Executors.newFixedThreadPool(THREADS)) {
                    List<Future<?>> done = new ArrayList<>();
                    for (int i = 0; i < THREADS; i++) {
                        int number = i;
                        Id shared = key;
                        done.add(threads.submit(() -> work(pool, shared, number)));
                    }
                    for (Future<?> future : done) {
                        future.get();
                    }
                } catch (ExecutionException failure) {
                    if (failure.getCause() instanceof KmipException error) {
                        throw error;
                    }
                    throw new IllegalStateException(failure.getCause());
                }
                System.out.printf("%d messages encrypted by %d threads over %d connections in %.3f ms%n",
                    THREADS * MESSAGES, THREADS, pool.idle(), (System.nanoTime() - started) / 1e6);
            } finally {
                // Remove the key, whatever happened.
                if (key != null) {
                    try (Client client = pool.acquire()) {
                        Common.retire(client, key);
                    }
                }
            }
        }
        // The clients a pool lent are closed with it.
    }

    public static void main(String[] arguments) throws InterruptedException {
        try {
            example();
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
