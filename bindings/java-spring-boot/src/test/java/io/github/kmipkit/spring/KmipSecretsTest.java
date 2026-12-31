package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Id;
import io.github.kmipkit.ImportRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.Profile;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.Tag;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.actuate.context.properties.ConfigurationPropertiesReportEndpoint;
import org.springframework.boot.actuate.endpoint.SanitizingFunction;
import org.springframework.boot.actuate.endpoint.Show;
import org.springframework.boot.actuate.env.EnvironmentEndpoint;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.cloud.autoconfigure.ConfigurationPropertiesRebinderAutoConfiguration;
import org.springframework.cloud.autoconfigure.RefreshAutoConfiguration;
import org.springframework.cloud.context.refresh.ContextRefresher;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.MutablePropertySources;

/** Secrets of the KMS in the application.yml of a whole application, against the fake server. */
class KmipSecretsTest {
    /** What it reads its settings with; public, or /configprops could not show it. */
    @ConfigurationProperties("mail")
    public static class Mail {
        private String password;
        private char[] chars;
        private byte[] keyBytes;
        private String optional;
        private String embedded;
        private String indirect;
        private String indirectDefault;
        private String optionalZero;
        private String unrelatedZero;

        public String getPassword() { return password; }

        public void setPassword(String password) {
            this.password = password;
            this.keyBytes = password == null ? null : password.getBytes(StandardCharsets.UTF_8);
        }

        public char[] getChars() { return chars; }

        public void setChars(char[] chars) { this.chars = chars; }

        public byte[] getKeyBytes() { return keyBytes; }

        public void setKeyBytes(byte[] keyBytes) { this.keyBytes = keyBytes; }

        public String getOptional() { return optional; }

        public void setOptional(String optional) { this.optional = optional; }

        public String getEmbedded() { return embedded; }

        public void setEmbedded(String embedded) { this.embedded = embedded; }

        public String getIndirect() { return indirect; }

        public void setIndirect(String indirect) { this.indirect = indirect; }

        public String getIndirectDefault() { return indirectDefault; }

        public void setIndirectDefault(String indirectDefault) { this.indirectDefault = indirectDefault; }

        public String getOptionalZero() { return optionalZero; }

        public void setOptionalZero(String optionalZero) { this.optionalZero = optionalZero; }

        public String getUnrelatedZero() { return unrelatedZero; }

        public void setUnrelatedZero(String unrelatedZero) { this.unrelatedZero = unrelatedZero; }
    }

    @SpringBootConfiguration
    @EnableConfigurationProperties(Mail.class)
    @ImportAutoConfiguration(KmipKitAutoConfiguration.class)
    static class Application {}

    @SpringBootConfiguration
    @ImportAutoConfiguration({KmipKitAutoConfiguration.class, DataSourceAutoConfiguration.class})
    static class Database {}

    @SpringBootConfiguration
    @EnableConfigurationProperties(Mail.class)
    @ImportAutoConfiguration({KmipKitAutoConfiguration.class, RefreshAutoConfiguration.class,
        ConfigurationPropertiesRebinderAutoConfiguration.class})
    static class Refreshed {}

    /** A bean that takes the setting with an @Value. */
    @SpringBootConfiguration
    @EnableConfigurationProperties(Mail.class)
    @ImportAutoConfiguration(KmipKitAutoConfiguration.class)
    static class WithValue {
        @Value("${mail.password}")
        private String password;
    }

    /** The same, with the secret named in the code. */
    @SpringBootConfiguration
    @ImportAutoConfiguration(KmipKitAutoConfiguration.class)
    static class WithReference {
        @Value("${kmip@name=${mail.secret}}")
        private String password;
    }

    @TempDir
    private Path folder;

    /** The application, with {@code yaml} as its application.yml. */
    private ConfigurableApplicationContext start(Class<?> application, String yaml, String... more) throws Exception {
        Files.writeString(folder.resolve("application.yml"), yaml);
        List<String> settings = new ArrayList<>(TestServer.get().properties());
        settings.add("spring.config.location=" + folder.toUri());
        // The fake server answers Get Attributes as this one does.
        settings.add("kmipkit.profile=Cosmian KMS 5.30.0");
        // Those of the test win.
        Map<String, String> arguments = new LinkedHashMap<>();
        Stream.concat(settings.stream().map(setting -> "--" + setting), Stream.of(more))
            .forEach(argument -> arguments.put(argument.split("=", 2)[0], argument));
        return new SpringApplicationBuilder(application).web(WebApplicationType.NONE)
            .run(arguments.values().toArray(String[]::new));
    }

    private static Client client() {
        return client(TestServer.get().port);
    }

    private static Client client(int port) {
        return client(port, null);
    }

    private static Client client(int port, KmipVersion version) {
        TestServer server = TestServer.get();
        return Client.connect(new ClientOptions().host("localhost").port(port)
            .caFile(server.directory.resolve("ca.pem")).certificateFile(server.directory.resolve("client.pem"))
            .keyFile(server.directory.resolve("client.key")).profile(Profile.find("Cosmian KMS", "5.30.0")).version(version));
    }

    private static Item secretData(byte[] value) {
        return Structures.secretData(SecretDataType.PASSWORD, Structures.keyBlock(KeyFormatType.OPAQUE, value));
    }

    private static String register(String name, Item object) {
        try (Client client = client()) {
            return client.register(object).name(name).send().uniqueIdentifier().text();
        }
    }

    private static String register(String name, String value) {
        return register(name, secretData(value.getBytes(StandardCharsets.UTF_8)));
    }

    /** A name, and a value, that no other test has. */
    private static String unique(String what) {
        return what + "-" + UUID.randomUUID();
    }

    private static String mail(String reference) {
        return "mail:\n  password: '${" + reference + "}'\n";
    }

    private String password(String reference) throws Exception {
        try (ConfigurableApplicationContext context = start(Application.class, mail(reference))) {
            return context.getBean(Mail.class).getPassword();
        }
    }

    /** All that the failure of a start says, causes included. */
    private String failure(String reference, String... more) {
        StringWriter all = new StringWriter();
        assertThatThrownBy(() -> start(Application.class, mail(reference), more).close())
            .satisfies(failure -> failure.printStackTrace(new PrintWriter(all, true)));
        return all.toString();
    }

    @Test
    void theDataSourceTakesItsPasswordFromTheKms() throws Exception {
        String name = unique("database");
        String value = unique("pass");
        String url = "jdbc:h2:mem:" + name;
        register(name, value);
        // The database is there first, with that password: another one is refused.
        try (Connection first = DriverManager.getConnection(url, "app", value);
                ConfigurableApplicationContext context = start(Database.class, """
                    spring:
                      datasource:
                        url: %s
                        username: app
                        password: ${kmip@name=%s}
                    """.formatted(url, name));
                Connection connection = context.getBean(DataSource.class).getConnection()) {
            assertThat(first.isValid(1)).isTrue();
            assertThat(connection.getMetaData().getUserName()).isEqualToIgnoringCase("app");
        }
    }

    @Test
    void byNameOrByIdentifierAndAsItIs() throws Exception {
        String name = unique("a:name");
        // Nothing trimmed, and nothing Spring would take for its own.
        String value = " ${mail.host} \\${x}:y\u00e9\u20ac\n";
        String id = register(name, value);
        assertThat(password("kmip@name=" + name)).isEqualTo(value);
        assertThat(password("kmip@" + id)).isEqualTo(value);
        // Of a setting that is there, and with backslashes before it.
        String placeholders = "${kmipkit.host} \\${kmipkit.host} \\\\${kmipkit.host} \\\\\\${no:one} ${a:${kmipkit.host}} \\\\";
        String odd = unique("odd");
        register(odd, placeholders);
        assertThat(password("kmip@name=" + odd)).isEqualTo(placeholders);
        String opaque = unique("opaque");
        register(opaque, Item.structure(Tag.OPAQUE_OBJECT, Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, "token".getBytes(StandardCharsets.UTF_8))));
        assertThat(password("kmip@name=" + opaque)).isEqualTo("token");
    }

    /** Spring evaluates what an @Value gets; what the Binder gives is as it is in the KMS. */
    @Test
    void aSecretIsNeverAnExpression() throws Exception {
        String name = unique("expression");
        String value = "#{systemProperties.setProperty('" + name + "', 'evaluated')}";
        register(name, value);
        assertThat(password("kmip@name=" + name)).isEqualTo(value);
        for (Class<?> application : List.of(WithValue.class, WithReference.class)) {
            StringWriter said = new StringWriter();
            assertThatThrownBy(() -> start(application, mail("kmip@name=" + name) + "  secret: " + name + "\n").close())
                .satisfies(failure -> failure.printStackTrace(new PrintWriter(said, true)));
            assertThat(said.toString()).contains("kmip@name=" + name + ": its value has #{").doesNotContain("setProperty");
            assertThat(System.getProperty(name)).isNull();
        }
        try (ConfigurableApplicationContext context = start(Application.class, mail("kmip@name=" + name))) {
            assertThatThrownBy(() -> context.getEnvironment().getProperty("mail.password")).hasMessageContaining("its value has #{");
        }
        // Any other text goes there as it is.
        String plain = unique("plain");
        register(plain, "# { ${mail.secret} } $ {x}");
        for (Class<?> application : List.of(WithValue.class, WithReference.class)) {
            try (ConfigurableApplicationContext context = start(application, mail("kmip@name=" + plain) + "  secret: " + plain + "\n")) {
                Object bean = context.getBean(application);
                assertThat(bean instanceof WithValue with ? with.password : ((WithReference) bean).password)
                    .isEqualTo("# { ${mail.secret} } $ {x}");
            }
        }
    }

    @Test
    void aCertificateIsPem() throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate certificate;
        try (var in = Files.newInputStream(TestServer.get().directory.resolve("client.pem"))) {
            certificate = (X509Certificate) factory.generateCertificate(in);
        }
        String name = unique("certificate");
        register(name, Structures.certificate(CertificateType.X_509, certificate.getEncoded()));
        String pem = password("kmip@name=" + name);
        assertThat(factory.generateCertificate(new java.io.ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII))))
            .isEqualTo(certificate);
    }

    @Test
    void whatCannotBeASettingStopsTheStart() throws Exception {
        String missing = unique("missing");
        assertThat(failure("kmip@name=" + missing)).contains("kmip@name=" + missing + ": the KMS has no such object");
        assertThat(failure("kmip@no-such-id")).contains("kmip@no-such-id: the KMS has no such object");
        assertThat(failure("kmip@")).contains("it names no object");
        // A default does not make it optional: with the KMS down, the application would start with it.
        assertThat(failure("kmip@name=" + missing + ":changeme"))
            .contains(missing + ":changeme: the KMS has no such object");
        // Nor is it another object, whose name is what is before the colon.
        String part = unique("part");
        register(part, "of another");
        assertThat(failure("kmip@name=" + part + ":password")).contains(part + ":password: the KMS has no such object");

        String binary = unique("binary");
        String id = register(binary, secretData(new byte[] {'h', 'u', 'n', 't', 'e', 'r', (byte) 0xff}));
        assertThat(failure("kmip@name=" + binary)).contains(id + " is not text in UTF-8").doesNotContain("hunter");

        String twice = unique("twice");
        for (int repeats : List.of(TestServer.get().repeats, TestServer.get().firstAlone())) {
            try (Client client = client(repeats)) {
                client.register(secretData(new byte[] {1})).name(twice).send();
                client.register(secretData(new byte[] {2})).name(twice).send();
            }
            assertThat(failure("kmip@name=" + twice, "--kmipkit.port=" + repeats))
                .contains("2 objects of the KMS have that name");
        }
        // Two are enough to know it: the others are not asked about.
        String third;
        try (Client client = client(TestServer.get().repeats)) {
            third = client.register(secretData(new byte[] {3})).name(twice).send().uniqueIdentifier().text();
        }
        assertThat(failure("kmip@name=" + twice, "--kmipkit.port=" + TestServer.get().repeats))
            .contains("at least 2 objects of the KMS have that name: ").doesNotContain(third);

        String key = unique("key");
        register(key, Structures.symmetricKey(Structures.keyBlock(KeyFormatType.RAW, new byte[32],
            CryptographicAlgorithm.AES, 256)));
        assertThat(failure("kmip@name=" + key)).contains("a setting takes a Secret Data");

        String empty = unique("empty");
        id = register(empty, Structures.certificate(CertificateType.X_509, new byte[0]));
        assertThat(failure("kmip@name=" + empty)).contains(id + " is empty");
    }

    @Test
    void aRevokedOrDestroyedSecretIsRefused() {
        String name = unique("revoked");
        String id = register(name, "old");
        try (Client client = client()) {
            client.activate(id).send();
            client.revoke(id, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "")).send();
            assertThat(failure("kmip@name=" + name)).contains(id + " is Deactivated");
            assertThat(failure("kmip@" + id)).contains(id + " is Deactivated");
            client.destroy(id).send();
        }
        assertThat(failure("kmip@" + id)).contains("the KMS has no such object");
    }

    /** The profile of the server reads the answer without them. */
    @Test
    void aStateOrANameThatCannotBeReadIsRefused() throws Exception {
        String name = unique("garbled");
        String id = register(name, "value");
        String why = "does not write the State or the Name of " + id;
        try {
            for (String tag : List.of("State", "Name")) {
                TestServer.get().garbles(tag);
                assertThat(failure("kmip@name=" + name)).contains(why);
            }
            // Its Name is not needed to find it by its identifier.
            assertThat(password("kmip@" + id)).isEqualTo("value");
            TestServer.get().garbles("State");
            assertThat(failure("kmip-optional@" + id + ":none")).contains(why);
        } finally {
            TestServer.get().garbles("");
        }
        assertThat(password("kmip@" + id)).isEqualTo("value");
    }

    /** KMIP 3.0 may write an identifier as a Reference. */
    @Test
    void whatIsFoundByNameIsAnIdentifier() {
        assertThat(KmipSecrets.ofObject(Id.of("one"))).isEqualTo(Id.of("one"));
        for (Id other : List.of(Id.name("one"), Id.index(1), Id.placeholder(1))) {
            assertThatThrownBy(() -> KmipSecrets.ofObject(other)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not the identifier of an object");
        }
    }

    /** What a server calls its objects does not break the line of a message, nor fill a log. */
    @Test
    void anIdentifierInAMessageIsOnOneLine() throws Exception {
        String name = unique("lines");
        int port = TestServer.get().importing();
        try (Client client = client(port)) {
            client.import_(new ImportRequest().uniqueIdentifier(Id.of("one\nWARN two\u001b[2K\u2028" + "x".repeat(500)))
                .objectType(ObjectType.SECRET_DATA).attributes(new Attributes().addName(name))
                .object(secretData(new byte[] {(byte) 0xff})));
        }
        assertThat(failure("kmip@name=" + name, "--kmipkit.port=" + port))
            .containsPattern("one\\\\u\\{a}WARN two\\\\u\\{1b}\\[2K\\\\u\\{2028}x{50,120}\\.\\.\\. is not text in UTF-8");
    }

    /** They are all if the server says how many, or if it has no more after them; the same ones again say nothing. */
    @Test
    void theObjectsOfANameAreAllOfThem() {
        List<Id> two = List.of(Id.of("a"), Id.of("b"));
        assertThat(everyPage(two, 1, null, true)).containsExactlyElementsOf(two);
        assertThat(everyPage(two, 1, 2, true)).containsExactlyElementsOf(two);
        assertThat(everyPage(two, 2, 2, false)).containsExactlyElementsOf(two);
        assertThat(everyPage(List.of(), 1, null, true)).isEmpty();
        List<Id> twice = List.of(Id.of("a"), Id.of("a"), Id.of("b"), Id.of("b"));
        assertThat(everyPage(twice, 1, null, true)).containsExactlyElementsOf(two);
        assertThatThrownBy(() -> everyPage(two, 1, null, false)).hasMessageContaining("the same again");
        assertThatThrownBy(() -> everyPage(two, 1, 2, false)).hasMessageContaining("says that 2 objects");
        assertThatThrownBy(() -> everyPage(two, 1, 3, true)).hasMessageContaining("says that 3 objects");
    }

    /** Of a server that has {@code ids}, gives {@code size} at a time and looks at Offset Items or not. */
    private static Set<Id> everyPage(List<Id> ids, int size, Integer total, boolean looks) {
        return KmipSecrets.everyPage(received -> new LocateResponse(total,
            ids.stream().skip(looks ? received : 0).limit(size).toList(), null, null, null, null, null, null));
    }

    /** A server may name any number of objects, and answer each in time. */
    @Test
    void theObjectsOfANameAreLookedAtForSoLongAtMost() throws Exception {
        String name = unique("many");
        int port = TestServer.get().anyName(100);
        try (Client client = client(port)) {
            for (int each = 0; each < 30; each++) {
                client.register(secretData(new byte[] {1})).name(unique("another")).send();
            }
        }
        String[] settings = {"--kmipkit.port=" + port, "--kmipkit.exchange-timeout=1s"};
        assertThat(failure("kmip@name=" + name, settings)).contains(
            "the KMS gave 30 objects for that name, and to look at them took longer than kmipkit.exchange-timeout");
        // It counts as a KMS that does not answer.
        try (var context = start(Application.class, mail("kmip-optional@name=" + name + ":none"), settings)) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("none");
        }
        // Without a limit it goes through all of them.
        assertThat(failure("kmip@name=" + name, settings[0], "--kmipkit.exchange-timeout=-1s"))
            .contains("the KMS has no such object");
    }

    /** Nor is an answer taken that comes after the limit, though each comes before it. */
    @Test
    void theLastObjectOfANameIsLookedAtInTheTimeThatIsLeft() throws Exception {
        String name = unique("late");
        int port = TestServer.get().anyName(750);
        try (Client client = client(port)) {
            client.register(secretData(new byte[] {1})).name(unique("another")).send();
            client.register(secretData("value".getBytes(StandardCharsets.UTF_8))).name(name).send();
        }
        assertThat(failure("kmip@name=" + name, "--kmipkit.port=" + port, "--kmipkit.exchange-timeout=1s")).contains(
            "the KMS gave 2 objects for that name, and to look at them took longer than kmipkit.exchange-timeout");
        try (var context = start(Application.class, mail("kmip@name=" + name), "--kmipkit.port=" + port,
                "--kmipkit.exchange-timeout=10s")) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("value");
        }
    }

    /** A first read that ends later, and is told that the KMS does not answer, does not take away the value of another. */
    @Test
    void aFirstReadThatFailsDoesNotTakeAValueAway() throws Exception {
        String name = unique("raced");
        int port = TestServer.get().anyName(750);
        try (Client client = client(port)) {
            client.register(secretData(new byte[] {1})).name(unique("another")).send();
            client.register(secretData("value".getBytes(StandardCharsets.UTF_8))).name(name).send();
        }
        try (ConfigurableApplicationContext context = start(Application.class, "mail:\n  password: none\n",
                "--kmipkit.port=" + port, "--kmipkit.exchange-timeout=10s")) {
            ConfigurableEnvironment environment = context.getEnvironment();
            String asked = "${kmip-optional@name=" + name + ":none}";
            FutureTask<String> first = new FutureTask<>(() -> environment.resolvePlaceholders(asked));
            Thread.ofPlatform().start(first);
            Thread.sleep(900);
            environment.getPropertySources().addFirst(new MapPropertySource("less", Map.of("kmipkit.exchange-timeout", "1s")));
            // The value, unless this one ended before the other.
            assertThat(environment.resolvePlaceholders(asked)).isIn("value", "none");
            assertThat(first.get()).isEqualTo("value");
            assertThat(environment.resolvePlaceholders(asked)).isEqualTo("value");
        }
    }

    /** Spring asks this source for every property that no other has. */
    @Test
    void nobodyWaitsForARefresh() throws Exception {
        String name = unique("slow");
        int port = TestServer.get().anyName(2000);
        try (Client client = client(port)) {
            client.register(secretData("value".getBytes(StandardCharsets.UTF_8))).name(name).send();
        }
        try (ConfigurableApplicationContext context = start(Application.class, mail("kmip@name=" + name),
                "--kmipkit.port=" + port)) {
            KmipSecrets secrets = (KmipSecrets) context.getEnvironment().getPropertySources().get(KmipSecrets.NAME);
            Thread refresh = Thread.ofPlatform().start(secrets::refresh);
            Thread.sleep(500);
            assertThat(context.getEnvironment().getProperty("no.such.property")).isNull();
            assertThat(context.getEnvironment().getProperty("mail.password")).isEqualTo("value");
            assertThat(secrets.isIn("a value")).isTrue();
            assertThat(refresh.isAlive()).isTrue();
            refresh.join();
        }
    }

    /** A server of KMIP 3.0 that names every object by a Reference, and wants it back so. */
    @Test
    void aReferenceIsGivenBackAsAReference() throws Exception {
        String name = unique("referred");
        int port = TestServer.get().references();
        try (Client client = client(port, KmipVersion.V3_0)) {
            client.register(secretData("value".getBytes(StandardCharsets.UTF_8))).name(name).send();
        }
        try (ConfigurableApplicationContext context = start(Application.class, mail("kmip@name=" + name),
                "--kmipkit.port=" + port, "--kmipkit.kmip-version=3.0")) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("value");
        }
    }

    @Test
    void withTheKmsDown() throws Exception {
        assertThat(failure("kmip@name=any", "--kmipkit.port=1")).contains("kmip@name=any: ").contains("could not connect");
        assertThat(failure("kmip@name=any:changeme", "--kmipkit.port=1")).contains("could not connect");
        assertThat(failure("kmip@name=any", "--kmipkit.host=")).contains("kmipkit.host: not set");
        // Said to be optional: its default, or the start fails as with any setting that is missing.
        try (var context = start(Application.class, mail("kmip-optional@name=any:none"), "--kmipkit.port=1")) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("none");
        }
        assertThat(password("kmip-optional@name=" + unique("missing") + ":")).isEmpty();
        assertThat(failure("kmip-optional@name=any", "--kmipkit.port=1")).contains("it could not be read, and has no default");
        // An application that names no secret starts without the KMS.
        start(Application.class, "mail:\n  password: x\n", "--kmipkit.port=1").close();
    }

    @Test
    void theDefaultStartsAtTheFirstColonAndDoesNotLeaveTheProgram() throws Exception {
        String name = unique("short");
        register(name + ":of another", "another");
        assertThat(password("kmip-optional@name=" + name + ":of another")).isEqualTo("of another");
        assertThat(password("kmip-optional@name=" + name + ":of another:one")).isEqualTo("of another:one");
        register(name, "its own");
        assertThat(password("kmip-optional@name=" + name + ":of another")).isEqualTo("its own");

        PrintStream console = System.out;
        ByteArrayOutputStream logs = new ByteArrayOutputStream();
        System.setOut(new PrintStream(logs, true, StandardCharsets.UTF_8));
        try (var context = start(Application.class, mail("kmip-optional@name=any:devpassword"), "--kmipkit.port=1")) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("devpassword");
        } finally {
            System.setOut(console);
        }
        assertThat(logs.toString(StandardCharsets.UTF_8)).contains("kmip-optional@name=any: left out: ")
            .doesNotContain("devpassword");
    }

    @Test
    void theConnectionItselfCannotComeFromTheKms() {
        assertThat(failure("kmip@name=any", "--kmipkit.username=me", "--kmipkit.password=${kmip@name=kms}"))
            .contains("the settings kmipkit.* say how to reach the KMS, so none of them can come from it");
    }

    @Test
    void aRefreshReadsThemAgainAndAFailedOneChangesNothing() throws Exception {
        String name = unique("rotated");
        String old = register(name, "first");
        try (ConfigurableApplicationContext context = start(Refreshed.class, mail("kmip@name=" + name))) {
            Mail mail = context.getBean(Mail.class);
            assertThat(mail.getPassword()).isEqualTo("first");
            try (Client client = client()) {
                client.destroy(old).send();
            }
            // Between the old one and the new one.
            ContextRefresher refresher = context.getBean(ContextRefresher.class);
            assertThatThrownBy(refresher::refresh).hasMessageContaining("the KMS has no such object");
            assertThat(mail.getPassword()).isEqualTo("first");
            assertThat(context.getEnvironment().getProperty("mail.password")).isEqualTo("first");

            register(name, "second");
            assertThat(context.getEnvironment().getProperty("mail.password")).isEqualTo("first");
            refresher.refresh();
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("second");
            assertThat(context.getEnvironment().getProperty("mail.password")).isEqualTo("second");

            // Another secret in application.yml: the one before is no longer needed.
            try (Client client = client()) {
                client.destroy(client.locate().name(name).send().uniqueIdentifiers().get(0)).send();
            }
            String other = unique("other");
            register(other, "third");
            Files.writeString(folder.resolve("application.yml"), mail("kmip@name=" + other));
            refresher.refresh();
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("third");
        }
    }

    @Test
    void aRefreshWithTheKmsDownLeavesTheOptionalOnesAsTheyWere() throws Exception {
        String name = unique("optional");
        register(name, "first");
        String required = unique("required");
        register(required, "needed");
        for (boolean both : new boolean[] {false, true}) {
            String yaml = mail("kmip-optional@name=" + name + ":none") + (both ? "other: '${kmip@name=" + required + "}'\n" : "");
            try (ConfigurableApplicationContext context = start(Refreshed.class, yaml)) {
                assertThat(context.getEnvironment().getProperty("other")).isEqualTo(both ? "needed" : null);
                // From here on the KMS does not answer.
                context.getEnvironment().getPropertySources().addFirst(
                    new MapPropertySource("down", Map.of("kmipkit.port", "1")));
                KmipSecrets secrets = (KmipSecrets) context.getEnvironment().getPropertySources().get(KmipSecrets.NAME);
                if (both) {
                    assertThatThrownBy(secrets::refresh).hasMessageContaining("could not connect");
                } else {
                    secrets.refresh();
                }
                assertThat(context.getEnvironment().getProperty("mail.password")).isEqualTo("first");
            }
        }
    }

    /** Between the new sources of a refresh and its event, the one in the environment is another. */
    @Test
    void actuatorHidesThemAlsoDuringARefresh() throws Exception {
        String name = unique("during");
        String old = register(name, "needle one");
        for (String lazy : List.of("false", "true")) {
            try (ConfigurableApplicationContext context = start(Refreshed.class, mail("kmip@name=" + name),
                    "--spring.main.lazy-initialization=" + lazy)) {
                assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("needle one");
                MutablePropertySources sources = context.getEnvironment().getPropertySources();
                KmipSecrets original = (KmipSecrets) sources.get(KmipSecrets.NAME);
                sources.replace(KmipSecrets.NAME, new KmipSecrets(context.getEnvironment()));
                assertThat(shownBean(context)).containsEntry("password", "******");
                // What that other one gives is hidden too.
                try (Client client = client()) {
                    client.destroy(old).send();
                }
                old = register(name, "needle two");
                var env = new EnvironmentEndpoint(context.getEnvironment(), sanitizers(context), Show.ALWAYS);
                assertThat(env.environmentEntry("mail.password").getProperty().getValue()).isEqualTo("******");
                context.getBean(ContextRefresher.class).refresh();
                assertThat(sources.get(KmipSecrets.NAME)).isSameAs(original);
                assertThat(context.getBean(Mail.class).getPassword()).isEqualTo("needle two");
                assertThat(shownBean(context)).containsEntry("password", "******");
            }
            try (Client client = client()) {
                client.destroy(old).send();
            }
            old = register(name, "needle one");
        }
    }

    private static List<SanitizingFunction> sanitizers(ConfigurableApplicationContext context) {
        return context.getBeansOfType(SanitizingFunction.class).values().stream().toList();
    }

    /** What /configprops shows of {@link Mail}, also for an operator who asked Actuator to show the values. */
    private static Map<String, Object> shownBean(ConfigurableApplicationContext context) {
        var properties = new ConfigurationPropertiesReportEndpoint(sanitizers(context), Show.ALWAYS);
        properties.setApplicationContext(context);
        return properties.configurationProperties().getContexts().values().iterator().next().getBeans().values()
            .stream().filter(each -> each.getPrefix().equals("mail")).findFirst().orElseThrow().getProperties();
    }

    @Test
    void theValueIsNowhereItShouldNotBe() throws Exception {
        String name = unique("hidden");
        String value = unique("needle") + "${x}";
        register(name, value);
        PrintStream console = System.out;
        ByteArrayOutputStream logs = new ByteArrayOutputStream();
        System.setOut(new PrintStream(logs, true, StandardCharsets.UTF_8));
        try (ConfigurableApplicationContext context = start(Application.class, mail("kmip@name=" + name),
                "--logging.level.root=TRACE")) {
            assertThat(context.getBean(Mail.class).getPassword()).isEqualTo(value);
            List<SanitizingFunction> functions = context.getBeansOfType(SanitizingFunction.class).values().stream().toList();
            // Even for an operator who asked Actuator to show the values.
            EnvironmentEndpoint env = new EnvironmentEndpoint(context.getEnvironment(), functions, Show.ALWAYS);
            StringBuilder said = new StringBuilder();
            env.environment(null).getPropertySources().forEach(source -> source.getProperties()
                .forEach((key, each) -> said.append(source.getName()).append(key).append(each.getValue()).append('\n')));
            assertThat(said.toString()).contains("mail.password******").doesNotContain("needle");
            assertThat(env.environmentEntry("mail.password").getProperty().getValue()).isEqualTo("******");
            // Nor can it be asked for a secret by its name.
            assertThat(env.environmentEntry("kmip@name=" + name).getProperty()).isNull();
            ConfigurationPropertiesReportEndpoint properties =
                new ConfigurationPropertiesReportEndpoint(functions, Show.ALWAYS);
            properties.setApplicationContext(context);
            var bean = properties.configurationProperties().getContexts().values().iterator().next().getBeans().values()
                .stream().filter(each -> each.getPrefix().equals("mail")).findFirst().orElseThrow();
            assertThat(bean.getProperties()).containsEntry("password", "******");
            assertThat(bean.getInputs().toString()).doesNotContain("needle");
            assertThat(context.getEnvironment().toString()).doesNotContain("needle");
        } finally {
            System.setOut(console);
        }
        assertThat(logs.toString(StandardCharsets.UTF_8)).contains("TRACE").doesNotContain("needle");
    }

    @Test
    void actuatorHidesConnectionPasswordsArraysAndOptionalDefaults() throws Exception {
        String name = unique("arrays");
        String value = unique("secret-array");
        String encoded = java.util.Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
        register(name, value);
        String missing = unique("absent");
        String yaml = """
            mail:
              password: "${kmip@name=%s}"
              chars: "${kmip@name=%s}"
              optional: "${kmip-optional@name=%s:fallback-secret-one}"
              embedded: "https://user:${kmip-optional@name=%s:fallback-secret-two}@host"
              indirect: "${mail.raw-ref}"
              indirect-default: "${not.set:${mail.raw-ref}}"
              raw-ref: "${kmip-optional@name=%s:fallback-secret-three}"
              optional-zero: "${kmip-optional@name=%s:0}"
              unrelated-zero: "0"
            """.formatted(name, name, missing, missing, missing, missing);
        try (ConfigurableApplicationContext context = start(Application.class, yaml,
                "--kmipkit.username=testuser",
                "--kmipkit.password=master-kmip-pass",
                "--kmipkit.key-passphrase=master-key-pass",
                "--kmipkit.device-serial-number=dev-1",
                "--kmipkit.device-password=master-device-pass")) {
            Mail mail = context.getBean(Mail.class);
            assertThat(new String(mail.getChars())).isEqualTo(value);
            assertThat(new String(mail.getKeyBytes(), StandardCharsets.UTF_8)).isEqualTo(value);
            assertThat(mail.getOptional()).isEqualTo("fallback-secret-one");
            assertThat(mail.getEmbedded()).isEqualTo("https://user:fallback-secret-two@host");
            assertThat(mail.getIndirect()).isEqualTo("fallback-secret-three");
            assertThat(mail.getOptionalZero()).isEqualTo("0");
            assertThat(mail.getUnrelatedZero()).isEqualTo("0");

            List<SanitizingFunction> functions = sanitizers(context);
            EnvironmentEndpoint env = new EnvironmentEndpoint(context.getEnvironment(), functions, Show.ALWAYS);
            StringBuilder envText = new StringBuilder();
            env.environment(null).getPropertySources().forEach(source -> source.getProperties()
                .forEach((key, each) -> envText.append(key).append('=').append(each.getValue()).append('\n')));
            assertThat(envText.toString())
                .doesNotContain("master-kmip-pass")
                .doesNotContain("master-key-pass")
                .doesNotContain("master-device-pass")
                .doesNotContain("secret-array")
                .doesNotContain(encoded)
                .doesNotContain("fallback-secret-one")
                .doesNotContain("fallback-secret-two")
                .doesNotContain("fallback-secret-three");
            for (String key : List.of("kmipkit.password", "kmipkit.key-passphrase",
                    "kmipkit.device-password", "mail.optional", "mail.embedded", "mail.indirect", "mail.indirect-default", "mail.optional-zero")) {
                assertThat(env.environmentEntry(key).getProperty().getValue()).as(key).isEqualTo("******");
            }
            // An unrelated setting with the same short value as an optional default is not touched.
            assertThat(env.environmentEntry("mail.unrelated-zero").getProperty().getValue()).isEqualTo("0");

            var propsEndpoint = new ConfigurationPropertiesReportEndpoint(functions, Show.ALWAYS);
            propsEndpoint.setApplicationContext(context);
            var beans = propsEndpoint.configurationProperties().getContexts().values().iterator().next().getBeans().values();
            var kmipBean = beans.stream().filter(each -> each.getPrefix().equals("kmipkit")).findFirst().orElseThrow();
            assertThat(kmipBean.getProperties())
                .containsEntry("password", "******")
                .containsEntry("keyPassphrase", "******")
                .containsEntry("devicePassword", "******");
            assertThat(kmipBean.getInputs().toString())
                .doesNotContain("master-kmip-pass")
                .doesNotContain("master-key-pass")
                .doesNotContain("master-device-pass");

            var mailBean = beans.stream().filter(each -> each.getPrefix().equals("mail")).findFirst().orElseThrow();
            assertThat(mailBean.getProperties())
                .containsEntry("password", "******")
                .containsEntry("chars", "******")
                .containsEntry("keyBytes", "******")
                .containsEntry("optional", "******")
                .containsEntry("embedded", "******")
                .containsEntry("indirect", "******")
                .containsEntry("indirectDefault", "******")
                .containsEntry("optionalZero", "******")
                .containsEntry("unrelatedZero", "0");
            assertThat(mailBean.getInputs().toString())
                .doesNotContain("secret-array")
                .doesNotContain(encoded)
                .doesNotContain("fallback-secret-one")
                .doesNotContain("fallback-secret-two")
                .doesNotContain("fallback-secret-three");

            // Also kmipkit.pkcs12-password and raw char[]/byte[] values passed directly to the sanitizer.
            SanitizingFunction sanitizer = functions.getFirst();
            var pkcs12 = new org.springframework.boot.actuate.endpoint.SanitizableData(null, "kmipkit.pkcs12-password", "p12-pass");
            assertThat(sanitizer.apply(pkcs12).getValue()).isEqualTo("******");
            var rawChars = new org.springframework.boot.actuate.endpoint.SanitizableData(null, "other.chars", value.toCharArray());
            assertThat(sanitizer.apply(rawChars).getValue()).isEqualTo("******");
            var rawBytes = new org.springframework.boot.actuate.endpoint.SanitizableData(null, "other.bytes",
                value.getBytes(StandardCharsets.UTF_8));
            assertThat(sanitizer.apply(rawBytes).getValue()).isEqualTo("******");
        }
    }
}
