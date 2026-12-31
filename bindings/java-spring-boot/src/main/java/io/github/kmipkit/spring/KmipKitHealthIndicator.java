package io.github.kmipkit.spring;

import io.github.kmipkit.Client;
import io.github.kmipkit.FipsState;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipServerException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.Tag;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;

/**
 * Up when the server answers this client a Query within the time, also if it
 * does not have it or denies it to this client: it has taken who the client is.
 * Its details are the version, or why not, never a secret.
 */
public class KmipKitHealthIndicator implements HealthIndicator {
    private final Pool pool;
    private final Duration timeout;
    /** What OpenSSL says of its FIPS module, which does not change while the program runs. */
    private final FipsState fips = Kmip.fipsState();
    private CompletableFuture<Answer> running;

    /** The version the client speaks and why the server refused the Query, or null. */
    private record Answer(String version, String refused) {
    }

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
        CompletableFuture<Answer> check = running();
        try {
            Answer answer = check.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            Health.Builder up = Health.up().withDetail("version", answer.version())
                .withDetail("openssl", fips.openSslVersion()).withDetail("fips", fips.inUse());
            return (answer.refused() == null ? up : up.withDetail("query", answer.refused())).build();
        } catch (TimeoutException failure) {
            return Health.down().withDetail("error", "no answer in " + timeout).build();
        } catch (ExecutionException failure) {
            return Health.down().withDetail("error", said(failure.getCause())).build();
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            return Health.down().withDetail("error", "interrupted").build();
        }
    }

    /** Why the check failed, without the words of the server, which may repeat what it was given. */
    static String said(Throwable failure) {
        if (!(failure instanceof KmipServerException refused)) {
            return failure.toString();
        }
        int reason = refused.resultReason();
        return reason == ResultReason.AUTHENTICATION_NOT_SUCCESSFUL
            ? "the server refused who the client is: look at its certificate, user name, password or device"
            : "the server answered with an error: " + Kmip.valueName(Tag.RESULT_REASON, reason);
    }

    /**
     * The check under way, or a new one if none is: a server that does not
     * answer is waited for by one check, not by one more each time.
     */
    private synchronized CompletableFuture<Answer> running() {
        if (running == null || running.isDone()) {
            running = CompletableFuture.supplyAsync(() -> {
                try (Client client = pool.acquire()) {
                    return ask(client);
                }
            });
        }
        return running;
    }

    /** A Discover Versions would not do: some servers answer it to anybody. */
    private static Answer ask(Client client) {
        String version = client.version().toString();
        try {
            client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            return new Answer(version, null);
        } catch (KmipServerException failure) {
            return switch (failure.resultReason()) {
                case ResultReason.PERMISSION_DENIED -> new Answer(version, "Permission Denied");
                case ResultReason.OPERATION_NOT_SUPPORTED -> new Answer(version, "Operation Not Supported");
                default -> throw failure;
            };
        }
    }
}
