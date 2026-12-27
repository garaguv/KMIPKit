package io.github.kmipkit.spring;

import io.github.kmipkit.Client;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.FipsState;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.Pool;
import io.github.kmipkit.ProtocolVersion;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;

/**
 * Up when the server answers a Discover Versions within the time; its
 * details are the versions, or why not, never a secret.
 */
public class KmipKitHealthIndicator implements HealthIndicator {
    private final Pool pool;
    private final Duration timeout;
    /** What OpenSSL says of its FIPS module, which does not change while the program runs. */
    private final FipsState fips = Kmip.fipsState();
    private CompletableFuture<String> running;

    /**
     * An indicator of the server of {@code pool}.
     *
     * @param pool the pool it takes a connection of
     * @param timeout the time the check may take
     */
    public KmipKitHealthIndicator(Pool pool, Duration timeout) {
        this.pool = pool;
        this.timeout = timeout;
    }

    @Override
    public Health health() {
        CompletableFuture<String> check = running();
        try {
            return Health.up().withDetail("versions", check.get(timeout.toMillis(), TimeUnit.MILLISECONDS))
                .withDetail("openssl", fips.openSslVersion()).withDetail("fips", fips.inUse()).build();
        } catch (TimeoutException failure) {
            return Health.down().withDetail("error", "no answer in " + timeout).build();
        } catch (ExecutionException failure) {
            return Health.down().withDetail("error", failure.getCause().toString()).build();
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            return Health.down().withDetail("error", "interrupted").build();
        }
    }

    /**
     * The check under way, or a new one if none is: a server that does not
     * answer is waited for by one check, not by one more each time.
     */
    private synchronized CompletableFuture<String> running() {
        if (running == null || running.isDone()) {
            running = CompletableFuture.supplyAsync(() -> {
                try (Client client = pool.get()) {
                    return ProtocolVersion.all(client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions())
                        .toString();
                }
            });
        }
        return running;
    }
}
