package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The examples (bindings/java-agility/examples) compile with every warning
 * an error, and run against the fake server, each in a Java of its own as a
 * reader would run it, printing what the C examples print.
 */
class ExamplesTest {
    private static Path classes;

    @BeforeAll
    static void compile() throws IOException {
        Path examples = TestServer.repository().resolve("bindings/java-agility/examples");
        List<String> arguments = new ArrayList<>(List.of("-Xlint:all", "-Werror", "-proc:none",
            "-cp", System.getProperty("java.class.path")));
        classes = Files.createTempDirectory("kmipkit-agility-examples");
        arguments.addAll(List.of("-d", classes.toString()));
        try (Stream<Path> files = Files.list(examples)) {
            files.filter(path -> path.toString().endsWith(".java")).sorted()
                .forEach(path -> arguments.add(path.toString()));
        }
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertEquals(0, javac.run(null, null, null, arguments.toArray(String[]::new)));
    }

    /** Runs the example {@code name} from the root of the repository: what it printed. */
    static List<String> run(String name, String... arguments) throws Exception {
        return runOn(TestServer.get().port, name, arguments);
    }

    /** The same, with the server at {@code port}. */
    private static List<String> runOn(int port, String name, String... arguments) throws Exception {
        TestServer server = TestServer.get();
        List<String> command = new ArrayList<>(List.of(
            ProcessHandle.current().info().command().orElse("java"),
            "--enable-native-access=ALL-UNNAMED",
            "-Dkmipkit.library.path=" + System.getProperty("kmipkit.library.path"),
            "-Dkmipkit.agility.library.path=" + System.getProperty("kmipkit.agility.library.path"),
            "-cp", classes + java.io.File.pathSeparator + System.getProperty("java.class.path"),
            name));
        command.addAll(List.of(arguments));
        ProcessBuilder builder = new ProcessBuilder(command).directory(TestServer.repository().toFile());
        builder.environment().put("KMIP_HOST", "localhost");
        builder.environment().put("KMIP_PORT", Integer.toString(port));
        builder.environment().put("KMIP_CA", server.file("ca.pem").toString());
        builder.environment().put("KMIP_CERT", server.file("client.pem").toString());
        builder.environment().put("KMIP_KEY", server.file("client.key").toString());
        builder.environment().put("CENTRAL_CERT", server.file("server.pem").toString());
        builder.environment().put("CENTRAL_KEY", server.file("server.key").toString());
        builder.environment().remove("KMIP_PROFILE");
        builder.environment().remove("KMIP_TRACE");
        // To files: a pipe nobody reads would stop it, and one read to its end, the time limit.
        Path output = Files.createTempFile("kmipkit-agility-example", ".out");
        Path errors = Files.createTempFile("kmipkit-agility-example", ".err");
        try {
            Process process = builder.redirectOutput(output.toFile()).redirectError(errors.toFile()).start();
            boolean ended = process.waitFor(120, TimeUnit.SECONDS);
            process.destroyForcibly().waitFor();
            String printed = Files.readString(output);
            String said = name + ":\n" + printed + Files.readString(errors);
            assertTrue(ended, () -> "it did not end: " + said);
            assertEquals(0, process.exitValue(), said);
            return printed.lines().toList();
        } finally {
            Files.delete(output);
            Files.delete(errors);
        }
    }

    @Test
    void thePolicy() throws Exception {
        List<String> lines = run("PolicyExample");
        assertEquals(2, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("made ") && lines.get(0).endsWith(" as the recipe payments-dek says"));
        assertTrue(lines.get(1).startsWith("refused, as the policy says: ") && lines.get(1).contains("no-des"));
    }

    @Test
    void theRollout() throws Exception {
        List<String> lines = run("PolicyRolloutExample");
        String refused = "Cryptographic Length 128 is not allowed (allowed: at least 256): "
            + "128-bit keys are being retired";
        assertEquals(6, lines.size(), lines.toString());
        assertEquals("policy strict, rule aes-256: refused (would be, once enforced): " + refused, lines.get(0));
        assertTrue(lines.get(1).startsWith("warn mode: made "), lines.toString());
        assertEquals("policy strict, rule aes-256: refused: " + refused, lines.get(2));
        assertTrue(lines.get(3).startsWith("enforced: refused: ")
            && lines.get(3).endsWith("policy \"strict\", rule \"aes-256\": " + refused), lines.toString());
        assertEquals("policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged",
            lines.get(4));
        assertTrue(lines.get(5).startsWith("policy relaxed: made "), lines.toString());
    }

    @Test
    void theSignedPolicies(@TempDir Path keys) throws Exception {
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        java.security.KeyPair pair = generator.generateKeyPair();
        Path signing = Files.writeString(
            keys.resolve("signing.pem"), AgilityTest.pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
        Path trusted = Files.writeString(
            keys.resolve("trusted.pem"), AgilityTest.pem("PUBLIC KEY", pair.getPublic().getEncoded()));
        List<String> lines = run("PolicySignedExample", signing.toString(), trusted.toString());
        assertEquals(5, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("made "), lines.toString());
        assertTrue(lines.get(1).startsWith("the store says: ") && lines.get(1).contains("signature"),
            lines.toString());
        assertEquals("AES-128 is still refused", lines.get(2));
        assertEquals("the store says of the new signed version: APPLIED", lines.get(3));
        assertTrue(lines.get(4).startsWith("the store says of the older signed version: ")
            && lines.get(4).contains("serial 1 is not above 2"), lines.toString());
    }

    @Test
    void theStore() throws Exception {
        List<String> lines = run("StoreExample");
        assertEquals(6, lines.size(), lines.toString());
        String applied = "the store put a new version of payments in force";
        assertEquals(applied, lines.get(0));
        assertTrue(lines.get(1).startsWith("made "), lines.toString());
        assertEquals(applied, lines.get(2));
        assertTrue(lines.get(3).startsWith("refused, as the new version says: ") && lines.get(3).contains("ChaCha20"));
        assertTrue(lines.get(4).startsWith("the store says of payments: "), lines.toString());
        assertTrue(lines.get(5).startsWith("made "), lines.toString());
    }

    @Test
    void theCertificates() throws Exception {
        int port = TestServer.get().certificates();
        List<String> lines = runOn(port, "CertificateExpiryExample");
        assertEquals(2, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("expires: fake-3, CN=web.example.com, O=Example, at "), lines.toString());
        assertTrue(lines.get(1).startsWith("not known: fake-5: "), lines.toString());
        lines = runOn(port, "CertificateExpiryExample", "fake-3");
        assertEquals(List.of("renewed: fake-6 replaces fake-3"), lines);
        assertEquals(1, runOn(port, "CertificateExpiryExample").size());
    }

    @Test
    void theCbom() throws Exception {
        String printed = String.join("\n", runOn(TestServer.get().certificates(), "KmsCbomExample"));
        assertTrue(printed.contains("\"specVersion\": \"1.6\""), printed);
        assertTrue(printed.contains("\"assetType\": \"certificate\""), printed);
        assertTrue(printed.contains("\"name\": \"web-key\""), printed);
    }

    @Test
    void theAsynchronousPool() throws Exception {
        List<String> lines = run("PolicyAsyncExample");
        assertEquals(2, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("made ") && lines.get(0).endsWith(" as the recipe payments-dek says"));
        assertTrue(lines.get(1).startsWith("refused: ") && lines.get(1).contains("no-des"), lines.toString());
    }

    @Test
    void theMark() throws Exception {
        List<String> lines = run("PolicyTagExample");
        assertEquals(3, lines.size(), lines.toString());
        assertTrue(lines.get(0).matches("policy \"payments\", version [0-9a-f]{16}, serial 1"), lines.toString());
        String version = lines.get(0).split(", ")[1].substring("version ".length());
        String[] made = lines.get(1).split(" was made under ", 2);
        assertTrue(made[1].contains(version) && made[1].contains("\"recipe\":\"payments-dek\""), lines.toString());
        // The server is shared by the tests: other keys may have the mark.
        assertTrue(lines.get(2).matches("a Locate by it finds [1-9][0-9]* key\\(s\\), " + made[0]
            + " among them: true"), lines.toString());
    }

    @Test
    void thePolicyOnTheKms() throws Exception {
        List<String> lines = run("PolicyFromKmipExample");
        assertEquals(4, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("the store read the policy from the object "), lines.toString());
        assertTrue(lines.get(1).startsWith("made "), lines.toString());
        assertEquals("the store says of the policy: APPLIED", lines.get(2));
        assertTrue(lines.get(3).startsWith("refused, as the new version says: ") && lines.get(3).contains("ChaCha20"));
    }

    @Test
    void theTargeting() throws Exception {
        List<String> lines = run("PolicyTargetingExample");
        assertEquals(5, lines.size(), lines.toString());
        assertEquals("given: [payments]", lines.get(0));
        assertTrue(lines.get(1).startsWith("the store: orders APPLIED: fingerprint orders-"), lines.toString());
        assertEquals("given: [orders, payments]", lines.get(2));
        assertEquals("the store: orders WITHDRAWN: no longer given; no longer applied", lines.get(3));
        assertEquals("given: [payments]", lines.get(4));
    }

    @Test
    void theDeprecatedPolicy() throws Exception {
        List<String> lines = run("PolicyDeprecateExample");
        assertTrue(lines.get(0).startsWith("made "), lines.toString());
        assertTrue(lines.get(1).endsWith("payments.yaml: deprecated"), lines.toString());
        assertEquals("the store: payments DEPRECATED", lines.get(2));
        assertTrue(lines.get(3).startsWith("refused: ") && lines.get(3).contains("payments-dek"), lines.toString());
        assertEquals("what the server knows:", lines.get(4));
        assertTrue(String.join("\n", lines).contains("\"state\": \"deprecated\""), lines.toString());
        assertEquals("the store: payments APPLIED", lines.get(lines.size() - 2));
        assertTrue(lines.get(lines.size() - 1).matches("made .* again"), lines.toString());
    }

    /** {@code folder}, with the sample policy given to every program. */
    private static String central(Path folder) throws IOException {
        Files.copy(TestServer.repository().resolve("docs/agility/samples/payments.yaml"),
            folder.resolve("payments.yaml"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n");
        return folder.toString();
    }

    @Test
    void theCheck(@TempDir Path folder) throws Exception {
        // The fake server does not say what it is: no recipe is a yes.
        List<String> lines = run("PolicyCheckExample", central(folder));
        assertEquals(12, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("next-dek: UNKNOWN, "), lines.toString());
        assertTrue(lines.get(2).startsWith("next-signing: NO, "), lines.toString());
        assertEquals("client: CHECKED", lines.get(3));
        assertEquals("  main: KMIP 2.1", lines.get(4));
        assertEquals("  backup: KMIP 2.1", lines.get(8));
    }

    @Test
    void theRotation() throws Exception {
        List<String> lines = run("PolicyRotateExample");
        assertEquals(List.of(
            "rotated because it was due: false",
            "rotated: the new key is Active, the old one Active",
            "the name leads to the new key: true",
            "the old order is read: true",
            "every page was read: true"), lines.subList(0, 5));
        assertEquals(List.of(
            "the new key, Active: made under IN_FORCE, allowed today, due: false",
            "the old key, Active: made under IN_FORCE, allowed today, due: false"),
            lines.subList(5, lines.size() - 1).stream().sorted().toList());
        assertEquals("the CBOM is CycloneDX 1.6: true", lines.get(lines.size() - 1));
    }

    @Test
    void theMigration() throws Exception {
        assertEquals(List.of(
            "migrated, with 0 problems",
            "there is nothing more to migrate: true",
            "the server needs the plaintext to come to the program",
            "the letter is read with the new key: true",
            "the two signatures: VALID, VALID",
            "with one altered, refused: INVALID, VALID",
            "if one is enough: INVALID, VALID"), runOn(TestServer.get().forgets, "PolicyMigrateExample"));
    }

    /** The helper of the examples: what they print of others cannot act on a terminal. */
    @Test
    void theTextOfOthersIsEscaped() throws Exception {
        try (URLClassLoader loader = new URLClassLoader(new URL[] {classes.toUri().toURL()})) {
            Method escaped = loader.loadClass("Common").getDeclaredMethod("escaped", String.class);
            escaped.setAccessible(true);
            assertEquals("\u00e1 \"b\" \\u{1b}[2J\\u{a}\\u{9b}\\u{202e}",
                escaped.invoke(null, "\u00e1 \"b\" \033[2J\n\u009b\u202e"));
        }
    }

    @Test
    void theCentralServer(@TempDir Path folder) throws Exception {
        List<String> lines = run("CentralExample", central(folder));
        assertTrue(lines.get(0).startsWith("the central server listens on 127.0.0.1:"), lines.toString());
        assertTrue(lines.get(1).startsWith("made ") && lines.get(1).endsWith(" as the recipe says"));
        // 0 if the server had already read it on its own.
        assertTrue(lines.get(2).matches("the server pushed [01] new version\\(s\\)"), lines.get(2));
        assertTrue(lines.get(3).startsWith("refused, as the new version says: ") && lines.get(3).contains("ChaCha20"));
        assertEquals("what the server knows:", lines.get(4));
        assertTrue(String.join("\n", lines).contains("\"payments\""), lines.toString());
    }
}
