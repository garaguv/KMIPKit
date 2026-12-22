package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.telemetry.Telemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/** The starter in a context of Spring, against the fake server. */
class KmipKitAutoConfigurationTest {
    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(TestServer.get().properties().toArray(String[]::new));
    }

    static String aesKey(Pool pool) {
        try (Client client = pool.get()) {
            String key = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier().text();
            client.activate(key).send();
            return key;
        }
    }

    @Test
    void theContextStartsWithTheProperties() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(ClientOptions.class).hasSingleBean(Pool.class)
                .doesNotHaveBean(Envelope.class).doesNotHaveBean(Guard.class);
            try (Client client = context.getBean(Pool.class).get()) {
                assertThat(client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions()).isNotEmpty();
            }
        });
    }

    @Test
    void theProgramsOwnBeansAndCustomizersWin() {
        ClientOptions mine = new ClientOptions().host("localhost").port(TestServer.get().port);
        runner().withBean(ClientOptions.class, () -> mine).run(context ->
            assertThat(context.getBean(ClientOptions.class)).isSameAs(mine));
        runner().withBean(KmipKitOptionsCustomizer.class, () -> options -> options.serverName("from-code"))
            .run(context -> assertThat(context.getBean(ClientOptions.class).toString()).contains("from-code"));
    }

    @Test
    void thePoolIsClosedWithTheContext() {
        Pool[] pool = new Pool[1];
        runner().run(context -> pool[0] = context.getBean(Pool.class));
        assertThatThrownBy(pool[0]::get).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void health() {
        runner().withPropertyValues("kmipkit.username=someone", "kmipkit.password=very-secret").run(context -> {
            Health health = context.getBean(KmipKitHealthIndicator.class).health();
            assertThat(health.getStatus()).isEqualTo(Status.UP);
        });
        // Down: nothing listens there; and the password is nowhere.
        runner().withPropertyValues("kmipkit.port=1", "kmipkit.password=very-secret", "kmipkit.username=someone")
            .run(context -> {
                Health health = context.getBean(KmipKitHealthIndicator.class).health();
                assertThat(health.getStatus()).isEqualTo(Status.DOWN);
                assertThat(health.toString()).doesNotContain("very-secret");
                assertThat(context.getBean(KmipKitProperties.class).toString()).doesNotContain("very-secret");
            });
        runner().withPropertyValues("management.health.kmipkit.enabled=false").run(context ->
            assertThat(context).doesNotHaveBean(KmipKitHealthIndicator.class));
    }

    @Test
    void aServerThatDoesNotAnswerIsWaitedForByOneCheck() throws Exception {
        // It takes connections and says nothing: the TLS handshake waits.
        try (java.net.ServerSocket silent = new java.net.ServerSocket(0)) {
            java.util.concurrent.atomic.AtomicInteger taken = new java.util.concurrent.atomic.AtomicInteger();
            java.util.List<java.net.Socket> held = new java.util.concurrent.CopyOnWriteArrayList<>();
            Thread accepting = new Thread(() -> {
                try {
                    while (true) {
                        held.add(silent.accept());
                        taken.incrementAndGet();
                    }
                } catch (java.io.IOException closed) {
                    // the test is over
                }
            });
            accepting.setDaemon(true);
            accepting.start();
            runner().withPropertyValues("kmipkit.port=" + silent.getLocalPort(), "kmipkit.timeout=5s",
                    "kmipkit.health.timeout=200ms")
                .run(context -> {
                    KmipKitHealthIndicator indicator = context.getBean(KmipKitHealthIndicator.class);
                    for (int check = 0; check < 3; check++) {
                        assertThat(indicator.health().getStatus()).isEqualTo(Status.DOWN);
                    }
                    assertThat(taken.get()).isEqualTo(1);
                });
            for (java.net.Socket socket : held) {
                socket.close();
            }
        }
    }

    @Test
    void wrongSettingsSayWhich() {
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .run(context -> assertThat(context).getFailure().hasStackTraceContaining("kmipkit.host: not set"));
        runner().withPropertyValues("kmipkit.transport=carrier-pigeon").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.transport: carrier-pigeon"));
        runner().withPropertyValues("kmipkit.kmip-version=1.4").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.kmip-version: 1.4"));
        runner().withPropertyValues("kmipkit.profile=Nobody KMS 1.0.0").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.profile:"));
        runner().withPropertyValues("kmipkit.key=").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.key: not set"));
        runner().withPropertyValues("kmipkit.pool.size=0").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.pool.size"));
        runner().withPropertyValues("kmipkit.port=1", "kmipkit.pool.connect-at-start=true").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.pool.connect-at-start: cannot connect"));
        runner().withPropertyValues("kmipkit.pool.connect-at-start=true").run(context ->
            assertThat(context).hasNotFailed());
    }

    @Test
    void theEnvelope() {
        String[] key = new String[1];
        runner().run(context -> key[0] = aesKey(context.getBean(Pool.class)));
        byte[] context = "table=users".getBytes(StandardCharsets.UTF_8);
        runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring -> {
            Envelope envelope = spring.getBean(Envelope.class);
            try (Client client = spring.getBean(Pool.class).get()) {
                byte[] sealed = envelope.seal(client, "hello".getBytes(StandardCharsets.UTF_8), context);
                assertThat(new String(envelope.open(client, sealed, context), StandardCharsets.UTF_8)).isEqualTo("hello");
            }
        });
    }

    /** Whether a request for a DES key is refused by the policy no-des. */
    private static void refusesDes(Pool pool, boolean refused) {
        CreateRequest des = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.DES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 64));
        try (Client client = pool.get()) {
            if (refused) {
                assertThatThrownBy(() -> client.create(des)).isInstanceOf(KmipException.class).hasMessageContaining("no-des");
            } else {
                client.create(des);
            }
        }
    }

    @Test
    void theCallsAndThePoolAreMeasuredIfAsked() {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
            .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build()).build();
        // Not closed with a context: the next ones, and the last check, need it.
        ApplicationContextRunner with = runner().withBean(OpenTelemetry.class, () -> sdk,
            bean -> bean.setDestroyMethodName(""));
        // Off unless asked for, and without OpenTelemetry on the class path.
        with.run(context -> assertThat(context).doesNotHaveBean(Telemetry.class));
        runner().withPropertyValues("kmipkit.telemetry=true")
            .withClassLoader(new FilteredClassLoader("io.opentelemetry"))
            .run(context -> assertThat(context).hasNotFailed().hasSingleBean(Pool.class)
                .doesNotHaveBean("kmipKitTelemetry"));
        ApplicationContextRunner on = with.withPropertyValues("kmipkit.telemetry=true");
        on.run(context -> {
            try (Client client = context.getBean(Pool.class).get()) {
                client.discoverVersions(new DiscoverVersionsRequest());
                assertThat(reader.collectAllMetrics()).extracting(MetricData::getName).contains(
                    "rpc.client.call.duration", "kmip.client.connection.count", "kmip.client.connection.max");
            }
        });
        // The pool is no longer reported once the context is closed; the calls,
        // which the same SDK keeps, are.
        assertThat(reader.collectAllMetrics()).extracting(MetricData::getName)
            .contains("rpc.client.call.duration").doesNotContain("kmip.client.connection.count");
        // A trace of the application's own wins.
        AtomicInteger events = new AtomicInteger();
        on.withBean(KmipKitOptionsCustomizer.class, () -> options -> options.trace(event -> events.incrementAndGet()))
            .run(context -> {
                try (Client client = context.getBean(Pool.class).get()) {
                    client.discoverVersions(new DiscoverVersionsRequest());
                }
            });
        assertThat(events.get()).isPositive();
    }

    @Test
    void agility(@TempDir Path folder) throws Exception {
        Path policy = Files.writeString(folder.resolve("payments.yaml"), "format: 1\nname: payments\nserial: 1\n"
            + "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [DES]\n");
        runner().withPropertyValues("kmipkit.agility.policy=" + policy).run(context -> {
            assertThat(context).hasSingleBean(Guard.class);
            refusesDes(context.getBean(Pool.class), true);
        });
        // The application's own guard is hooked too; without any, nothing is refused.
        runner().withBean(Guard.class, () -> Guard.of(Policy.fromFile(policy), Mode.ENFORCE))
            .run(context -> refusesDes(context.getBean(Pool.class), true));
        runner().run(context -> refusesDes(context.getBean(Pool.class), false));
        runner().withPropertyValues("kmipkit.agility.policy=" + policy, "kmipkit.agility.mode=loud").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.agility.mode: loud"));
        runner().withPropertyValues("kmipkit.agility.policy=" + folder.resolve("none.yaml")).run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.agility.policy:"));
    }
}
