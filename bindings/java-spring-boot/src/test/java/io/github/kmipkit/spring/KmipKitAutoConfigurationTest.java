package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipServerException;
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
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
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
        try (Client client = pool.acquire()) {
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
            try (Client client = context.getBean(Pool.class).acquire()) {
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
        assertThatThrownBy(pool[0]::acquire).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void health() {
        runner().withPropertyValues("kmipkit.username=someone", "kmipkit.password=very-secret").run(context -> {
            Health health = context.getBean(KmipKitHealthIndicator.class).health();
            assertThat(health.getStatus()).isEqualTo(Status.UP);
            assertThat(health.getDetails()).containsEntry("fips", Kmip.fipsState().inUse())
                .containsEntry("openssl", Kmip.openSslVersion()).containsKey("version").doesNotContainKey("query");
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
    void upIsThatTheServerTakesTheClient() throws Exception {
        for (String refused : List.of("", "Query")) {
            ApplicationContextRunner asked = runner().withPropertyValues("kmipkit.username=someone",
                "kmipkit.port=" + TestServer.get().asking("someone hunter2", refused));
            asked.withPropertyValues("kmipkit.password=hunter2").run(context -> {
                Health health = context.getBean(KmipKitHealthIndicator.class).health();
                assertThat(health.getStatus()).isEqualTo(Status.UP);
                assertThat(health.getDetails()).containsEntry("version", "2.1");
                assertThat(health.getDetails().get("query")).isEqualTo(refused.isEmpty() ? null : "Permission Denied");
            });
            asked.withPropertyValues("kmipkit.password=not-this-one").run(context -> {
                Health health = context.getBean(KmipKitHealthIndicator.class).health();
                assertThat(health.getStatus()).isEqualTo(Status.DOWN);
                // Neither the password nor the words of the server.
                assertThat(health.getDetails().get("error").toString()).startsWith("the server refused who the client is")
                    .doesNotContain("not-this-one", "who are you?");
            });
        }
    }

    /** Whatever the reason, the words of the server may repeat the password. */
    @Test
    void theHealthNeverHasTheWordsOfTheServer() {
        assertThat(KmipKitHealthIndicator.said(new KmipServerException(ErrorKind.SERVER, "no: hunter2")))
            .startsWith("the server answered with an error").doesNotContain("hunter2");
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

    /** Each setting of TLS as what the connection is: the server has a key of a curve and TLS 1.3 alone. */
    @Test
    void theSettingsOfTlsReachTheConnection() {
        runner().withPropertyValues("kmipkit.minimum-tls-version=1.3", "kmipkit.cipher-suites=TLS_AES_128_GCM_SHA256",
                "kmipkit.groups=secp384r1", "kmipkit.signature-algorithms=ecdsa_secp256r1_sha256",
                "kmipkit.crl-file=" + TestServer.get().file("ca.crl"))
            .run(context -> {
                try (Client client = context.getBean(Pool.class).acquire()) {
                    assertThat(client.tlsDetails().orElseThrow().cipherSuite()).contains("TLS_AES_128_GCM_SHA256");
                    assertThat(client.tlsDetails().orElseThrow().group()).contains("secp384r1");
                }
            });
        for (String refused : new String[] {"signature-algorithms=rsa_pss_rsae_sha256", "maximum-tls-version=1.2",
                "crl-file=" + TestServer.get().file("revoked.crl")}) {
            runner().withPropertyValues("kmipkit." + refused).run(context ->
                assertThatThrownBy(context.getBean(Pool.class)::acquire).as(refused).isInstanceOf(KmipException.class));
        }
        for (String wrong : new String[] {"minimum-tls-version=1.1", "maximum-tls-version=TLS1.3", "crl-file=no-such.crl",
                "ca=no-such.pem", "ca=pom.xml", "cipher-list=NO-SUCH-NAME", "cipher-suites=NO-SUCH-NAME",
                "groups=NO-SUCH-NAME", "signature-algorithms=NO-SUCH-NAME"}) {
            runner().withPropertyValues("kmipkit." + wrong).run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("kmipkit." + wrong.replaceFirst("=.*", ": ")));
        }
    }

    @Test
    void theNameOfTheServerIsNotTakenFromTheCommonNameUnlessToldSo() throws Exception {
        String port = TestServer.get().say("common-name").split(" ")[1];
        ApplicationContextRunner named = runner().withPropertyValues("kmipkit.port=" + port, "kmipkit.server-name=kms.example.com");
        named.run(context ->
            assertThatThrownBy(context.getBean(Pool.class)::acquire).hasMessageContaining("Subject Alternative Name"));
        named.withPropertyValues("kmipkit.allow-common-name=true").run(context ->
            context.getBean(Pool.class).acquire().close());
        named.withPropertyValues("kmipkit.require-subject-alt-name=false").run(context ->
            assertThat(context).getFailure().hasStackTraceContaining("kmipkit.allow-common-name=true"));
    }

    @Test
    void theTlsSessionsAreReusedUnlessToldOtherwise() throws Exception {
        TestServer server = TestServer.get();
        String port = server.say("resumes").split(" ")[1];
        for (boolean disabled : new boolean[] {true, false}) {
            runner().withPropertyValues("kmipkit.port=" + port, "kmipkit.connection=per-request",
                    "kmipkit.disable-tls-session-reuse=" + disabled)
                .run(context -> {
                    try (Client client = context.getBean(Pool.class).acquire()) {
                        client.discoverVersions(new DiscoverVersionsRequest());
                        client.discoverVersions(new DiscoverVersionsRequest());
                    }
                    assertThat(server.say("resumed " + port).endsWith(" 0")).isEqualTo(disabled);
                });
        }
    }

    /** An encrypted key and an archive, and what a server receives over HTTPS: the path and the device. */
    @Test
    void theRestOfTheConnectionReachesTheServer() throws Exception {
        TestServer server = TestServer.get();
        String phrase = "kmipkit test passphrase";
        runner().withPropertyValues("kmipkit.key=" + server.file("client-encrypted.key"), "kmipkit.key-passphrase=" + phrase,
                "kmipkit.connection=per-request", "kmipkit.pool.size=1", "kmipkit.pool.wait=50ms").run(context -> {
                    Pool pool = context.getBean(Pool.class);
                    try (Client client = pool.acquire()) {
                        client.discoverVersions(new DiscoverVersionsRequest());
                        assertThatThrownBy(pool::acquire).isInstanceOfSatisfying(KmipException.class,
                            failure -> assertThat(failure.kind()).isEqualTo(ErrorKind.POOL_TIMEOUT));
                    }
                });
        KeyStore archive = KeyStore.getInstance("PKCS12");
        try (InputStream file = Files.newInputStream(server.file("server.p12"))) {
            archive.load(file, phrase.toCharArray());
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(archive, phrase.toCharArray());
        TrustManagerFactory trusted = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        KeyStore authorities = KeyStore.getInstance(KeyStore.getDefaultType());
        authorities.load(null, null);
        try (InputStream file = Files.newInputStream(server.file("ca.pem"))) {
            authorities.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(file));
        }
        trusted.init(authorities);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(keys.getKeyManagers(), trusted.getTrustManagers(), null);
        HttpsServer https = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        https.setHttpsConfigurator(new HttpsConfigurator(tls) {
            @Override
            public void configure(HttpsParameters parameters) {
                SSLParameters wanted = tls.getDefaultSSLParameters();
                wanted.setNeedClientAuth(true);
                parameters.setSSLParameters(wanted);
            }
        });
        CompletableFuture<String> received = new CompletableFuture<>();
        https.createContext("/", exchange -> {
            received.complete(exchange.getRequestURI() + " " + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(418, -1);
            exchange.close();
        });
        https.start();
        try {
            new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class)).withPropertyValues(
                "kmipkit.host=localhost", "kmipkit.port=" + https.getAddress().getPort(), "kmipkit.ca=" + server.file("ca.pem"),
                "kmipkit.pkcs12=" + server.file("server.p12"), "kmipkit.pkcs12-password=" + phrase,
                "kmipkit.transport=json-https", "kmipkit.kmip-version=2.1", "kmipkit.https-path=/kms", "kmipkit.exchange-timeout=20s",
                "kmipkit.device-serial-number=serial-1", "kmipkit.device-password=hunter2", "kmipkit.device-identifier=device-1",
                "kmipkit.network-identifier=network-1", "kmipkit.machine-identifier=machine-1", "kmipkit.media-identifier=media-1")
                .run(context -> {
                    try (Client client = context.getBean(Pool.class).acquire()) {
                        assertThatThrownBy(() -> client.discoverVersions(new DiscoverVersionsRequest()))
                            .isInstanceOf(KmipException.class).hasMessageNotContaining("hunter2");
                    }
                });
            assertThat(received.get(20, TimeUnit.SECONDS)).startsWith("/kms ")
                .contains("serial-1", "hunter2", "device-1", "network-1", "machine-1", "media-1");
        } finally {
            https.stop(0);
        }
        for (String wrong : new String[] {"key-passphrase=x", "pkcs12-password=x", "pkcs12=no-such.p12", "https-path=/kms",
                "timeout=0s", "connect-timeout=0s", "exchange-timeout=0s", "connection=none", "device-password=x"}) {
            new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
                .withPropertyValues("kmipkit.host=localhost", "kmipkit." + wrong).run(context ->
                    assertThat(context).getFailure().hasStackTraceContaining("kmipkit." + wrong.substring(0, wrong.indexOf('=')) + ": "));
        }
    }

    @Test
    void theEnvelope() {
        String[] key = new String[1];
        runner().run(context -> key[0] = aesKey(context.getBean(Pool.class)));
        byte[] context = "table=users".getBytes(StandardCharsets.UTF_8);
        runner().withPropertyValues("kmipkit.envelope.key=" + key[0]).run(spring -> {
            Envelope envelope = spring.getBean(Envelope.class);
            try (Client client = spring.getBean(Pool.class).acquire()) {
                byte[] sealed = envelope.seal(client, "hello".getBytes(StandardCharsets.UTF_8), context);
                assertThat(new String(envelope.open(client, sealed, context), StandardCharsets.UTF_8)).isEqualTo("hello");
                assertThat(sealed[5]).isEqualTo((byte) 1);
            }
        });
        ApplicationContextRunner second = runner().withPropertyValues("kmipkit.envelope.key=" + key[0]);
        second.withPropertyValues("kmipkit.envelope.suite=2").run(spring -> {
            try (Client client = spring.getBean(Pool.class).acquire()) {
                byte[] sealed = spring.getBean(Envelope.class).seal(client, new byte[1], context);
                assertThat(sealed[5]).isEqualTo((byte) 2);
            }
        });
        second.withPropertyValues("kmipkit.envelope.suite=3").run(spring ->
            assertThat(spring).getFailure().hasStackTraceContaining("kmipkit.envelope.suite: 3"));
    }

    /** Whether a request for a DES key is refused by the policy no-des. */
    private static void refusesDes(Pool pool, boolean refused) {
        CreateRequest des = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.DES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 64));
        try (Client client = pool.acquire()) {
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
            try (Client client = context.getBean(Pool.class).acquire()) {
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
                try (Client client = context.getBean(Pool.class).acquire()) {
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
