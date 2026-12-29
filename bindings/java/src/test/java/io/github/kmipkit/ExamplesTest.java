package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.PutFunction;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The examples (bindings/java/examples) are Java this binding accepts, and
 * do what the guide says they do.
 *
 * <ul>
 *   <li>Every one is compiled, with every warning an error, so that none can
 *       show a method that does not exist or a field that was renamed.
 *   <li>Every one is in the table of their README, and nothing else is.
 *   <li>The ones the fake server of the tests can answer are run against it,
 *       each in a Java of its own as a reader would run it, and print what
 *       the guide shows after {@code <!-- output: Name -->}: the quickstart,
 *       the batch, the request hook, the profiles (with the HTTPS port of the same server as
 *       the second server) and the listener.
 * </ul>
 */
class ExamplesTest {
    private static final String EXAMPLES = "bindings/java/examples";

    private static List<Path> sources;
    private static Path classes;

    @BeforeAll
    static void compile() throws IOException {
        try (Stream<Path> files = Files.list(TestServer.repository().resolve(EXAMPLES))) {
            sources = files.filter(path -> path.toString().endsWith(".java")).sorted().toList();
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        classes = Files.createTempDirectory("kmipkit-examples");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        StringWriter messages = new StringWriter();
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            List<String> options = List.of(
                "-Xlint:all", "-Werror",
                "-classpath", System.getProperty("java.class.path"),
                "-d", classes.toString());
            boolean compiled = compiler.getTask(messages, files, diagnostics, options, null,
                files.getJavaFileObjectsFromPaths(sources)).call();
            StringBuilder report = new StringBuilder(messages.toString());
            diagnostics.getDiagnostics().forEach(diagnostic -> report.append(diagnostic).append('\n'));
            assertTrue(compiled, () -> "the examples do not compile:\n" + report);
        }
    }

    @AfterAll
    static void deleteTheClasses() {
        TestServer.deleteTree(classes);
    }

    @Test
    void theExamplesCompile() {
        // Common.java and the examples: the same as in C.
        assertEquals(26, sources.size(), sources::toString);
    }

    @Test
    void theReadmeListsEveryExample() throws IOException {
        String readme = Docs.read(EXAMPLES + "/README.md");
        List<String> listed = new ArrayList<>();
        java.util.regex.Matcher row = java.util.regex.Pattern
            .compile("(?m)^\\| \\[`(\\w+\\.java)`\\]\\(\\1\\) \\|").matcher(readme);
        while (row.find()) {
            listed.add(row.group(1));
        }
        List<String> examples = sources.stream().map(path -> path.getFileName().toString())
            .filter(name -> !name.equals("Common.java")).toList();
        assertEquals(examples, listed.stream().sorted().toList(), "the table of " + EXAMPLES + "/README.md");
    }

    /** The command that runs an example as a reader would, in a Java of its own. */
    private static ProcessBuilder java(String example, Map<String, String> variables) {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.add("--enable-native-access=ALL-UNNAMED");
        String library = System.getProperty(Library.PROPERTY);
        if (library != null) {
            command.add("-D" + Library.PROPERTY + "=" + Path.of(library).toAbsolutePath());
        }
        command.add("-classpath");
        command.add(System.getProperty("java.class.path") + File.pathSeparator + classes);
        command.add(example);
        ProcessBuilder builder = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT);
        builder.environment().keySet().removeIf(name -> name.startsWith("KMIP_"));
        builder.environment().putAll(variables);
        return builder;
    }

    private static Map<String, String> server(TestServer server) {
        return Map.of(
            "KMIP_HOST", "localhost",
            "KMIP_PORT", String.valueOf(server.port),
            "KMIP_CA", server.file("ca.pem").toString(),
            "KMIP_CERT", server.file("client.pem").toString(),
            "KMIP_KEY", server.file("client.key").toString());
    }

    /**
     * What differs from one run to the next made the same: the identifiers
     * the fake server gives and the ports the system does.
     */
    private static String steady(String output) {
        return output.replaceAll("fake-\\d+", "fake-N").replaceAll("127\\.0\\.0\\.1:\\d+", "127.0.0.1:PORT");
    }

    /** What {@code program} prints: to a file, for a pipe read to its end would have no time limit. */
    private static String output(String name, ProcessBuilder program) throws IOException, InterruptedException {
        Path file = Files.createTempFile("kmipkit-example", ".out");
        try {
            Process process = program.redirectOutput(file.toFile()).start();
            boolean ended = process.waitFor(60, TimeUnit.SECONDS);
            process.destroyForcibly().waitFor();
            String output = Files.readString(file).replace(System.lineSeparator(), "\n");
            assertTrue(ended, () -> name + " did not end:\n" + output);
            assertEquals(0, process.exitValue(), () -> name + " failed:\n" + output);
            return output;
        } finally {
            Files.delete(file);
        }
    }

    private static void runsAsShown(String example, String page) throws IOException, InterruptedException {
        runsAsShown(example, page, server(TestServer.get()));
    }

    private static void runsAsShown(String example, String page, Map<String, String> variables)
            throws IOException, InterruptedException {
        String output = output(example, java(example, variables));
        Docs.Block shown = Docs.marked(page, "output", example);
        assertEquals(steady(shown.text()), steady(output), () -> shown.where() + " is not what " + example + " prints");
    }

    @Test
    void theQuickstartPrintsWhatTheGuideShows() throws Exception {
        runsAsShown("Quickstart", "docs/java.md");
    }

    @Test
    void theBatchPrintsWhatTheGuideShows() throws Exception {
        runsAsShown("BatchExample", "docs/java/batches.md");
    }

    @Test
    void theReencryptionPrintsWhatTheGuideShows() throws Exception {
        runsAsShown("ReencryptExample", "docs/java/batches.md");
    }

    @Test
    void theRequestHookPrintsWhatTheGuideShows() throws Exception {
        runsAsShown("RequestHookExample", "docs/java/request-hook.md");
    }

    /** Against the server of the test server that does ML-DSA and ML-KEM for real, if its OpenSSL can. */
    @Test
    void thePostQuantumKeysPrintWhatThePageShows() throws Exception {
        TestServer test = TestServer.get();
        String port = test.ask("post-quantum").split(" ")[1];
        assumeTrue(!port.equals("0"), "the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)");
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", port);
        String page = Docs.read("docs/post-quantum.md").replace("\r\n", "\n");
        String shown = page.split("<!-- output: post_quantum -->\n```text\n")[1].split("```")[0];
        assertEquals(shown, output("PostQuantumExample", java("PostQuantumExample", variables)));
        assertEquals("post-quantum " + port + " 0", test.ask("post-quantum"), "it leaves nothing");
    }

    /** Against the server of the test server whose signatures are real. */
    @Test
    void theTokensPrintWhatThePageShows() throws Exception {
        TestServer test = TestServer.get();
        String[] before = test.ask("signing").split(" ");
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", before[1]);
        String page = Docs.read("docs/jwt.md").replace("\r\n", "\n");
        String shown = page.split("<!-- output: jwt -->\n```text\n")[1].split("```")[0];
        assertEquals(shown, output("JwtExample", java("JwtExample", variables)));
        assertEquals(String.join(" ", before), test.ask("signing"), "it leaves nothing");
    }

    /** A TLS server whose key is in the server whose signatures are real. */
    @Test
    void theTlsServerSignsWithTheKms() throws Exception {
        TestServer test = TestServer.get();
        String[] before = test.ask("signing").split(" ");
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", before[1]);
        String page = Docs.read("docs/platform-keys.md").replace("\r\n", "\n");
        String shown = page.split("<!-- output: tls_key -->\n```text\n")[1].split("```")[0];
        assertEquals(shown, output("TlsKeyExample", java("TlsKeyExample", variables)));
        assertEquals(String.join(" ", before), test.ask("signing"), "it leaves nothing");
    }

    /** Against a server that wraps for real, with the public key of a cloud. */
    @Test
    void theKeyIsWrappedForAws() throws Exception {
        TestServer test = TestServer.get();
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", String.valueOf(ByokTest.server("well")));
        variables.put("WRAPPING_KEY", test.file("wrapping-key.pem").toString());
        assertEquals("wrote 384 bytes for AWS KMS\n", output("ByokExample", java("ByokExample", variables)));
        assertEquals(384, Files.size(test.file("EncryptedKeyMaterial.bin")));
    }

    @Test
    void theKeyOfTheTapeIsFound() throws Exception {
        String said = output("TapeExample", java("TapeExample", server(TestServer.get())));
        assertTrue(said.contains("found the key of the tape: 256 bits"), said);
    }

    /** Between two servers of the test server that have <em>Export</em> and <em>Import</em>. */
    @Test
    void theKeyIsMovedToAnotherServer() throws Exception {
        String[] ports = TransferTest.servers("import");
        Map<String, String> variables = new java.util.HashMap<>(server(TestServer.get()));
        variables.put("KMIP_PORT", ports[0]);
        variables.put("KMIP_TARGET_PORT", ports[1]);
        variables.put("KMIP_WRAPPING_KEY", "kek-source");
        variables.put("KMIP_TARGET_WRAPPING_KEY", "kek-target");
        String output = output("TransferExample", java("TransferExample", variables));
        assertTrue(output.contains("1 would move") && output.contains("1 moved"), output);
        assertEquals(1, TransferTest.holds(ports[1]));
    }

    /** Against a server of the test server that authenticates its Encrypt (it says it is Acme KMS). */
    @Test
    void theEnvelopeOpensWhatItSealed() throws Exception {
        TestServer test = TestServer.get();
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", String.valueOf(test.identityPorts.get(TestServer.IDENTITIES.indexOf("acme|Acme KMS|1.0.0"))));
        String output = output("EnvelopeExample", java("EnvelopeExample", variables));
        assertTrue(output.contains("under the KMS key created here"), output);
        assertTrue(output.contains("opened: ES91 2100 0418 4502 0005 1332"), output);
        assertTrue(output.contains("with suite 2: 29 bytes open too"), output);
        assertTrue(output.contains("with another context: INTEGRITY"), output);
        assertTrue(output.contains("rewrap_files: 2 rewrapped, 0 failed"), output);
        assertTrue(output.contains("again: 0 rewrapped, 2 already done"), output);
        assertTrue(output.contains("100 values sealed and opened with 2 calls to the KMS"), output);
    }

    /** The test server answers <em>Get Attributes</em> as Cosmian KMS does. */
    @Test
    void theSecretOfTheSettingsIsRead() throws Exception {
        TestServer test = TestServer.get();
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT",
            String.valueOf(test.identityPorts.get(TestServer.IDENTITIES.indexOf("cosmian|Cosmian KMS|5.30.0"))));
        variables.put("KMIP_PROFILE", "Cosmian KMS 5.30.0");
        assertEquals("a password of 13 characters\nwithout the secret, the program would not start\n",
            output("ConfigSecret", java("ConfigSecret", variables)));
        // What cannot be read may be the state of a revoked secret: the profile sets it apart, instead of an error.
        test.ask("garbles State");
        try {
            Process process = java("ConfigSecret", variables).redirectErrorStream(true).start();
            String said = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            assertTrue(process.waitFor() != 0 && said.contains("its state cannot be read"), said);
        } finally {
            test.ask("garbles ");
        }
    }

    /** Two servers: the TLS port of the test server, and its HTTPS port with the profile of Cosmian KMS. */
    @Test
    void theProfilesPrintWhatTheGuideShows() throws Exception {
        TestServer test = TestServer.get();
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PROFILE_PORT", String.valueOf(test.httpsPort));
        variables.put("KMIP_PROFILE_HTTPS", "1");
        runsAsShown("Profiles", "docs/java/connecting.md", variables);
    }

    /** The probe example, in a directory of its own, where it writes its files. */
    @Test
    void theProbeLeavesNothing(@TempDir Path directory) throws Exception {
        TestServer test = TestServer.get();
        String[] ports = test.ask("probe cosmian").split(" ");
        Map<String, String> variables = new java.util.HashMap<>(server(test));
        variables.put("KMIP_PORT", ports[1]);
        variables.put("KMIP_HTTPS_PORT", ports[2]);
        String output = output("ProbeExample", java("ProbeExample", variables).directory(directory.toFile()));
        for (String line : List.of("Cosmian KMS 5.30.0", "  mask_names: number", "and destroyed it")) {
            assertTrue(output.contains(line), () -> line + " is not in:\n" + output);
        }
        Profile.validate(Files.readString(directory.resolve("profile.yaml")));
        assertTrue(Files.exists(directory.resolve("report.md")));
        assertTrue(Files.notExists(directory.resolve("kmipkit-probe.ledger")), "the ledger is gone");
        assertTrue(test.ask("state " + ports[1]).startsWith("state untouched 0 1 "));

        // That of an earlier run says what it left: a run that only reads does not delete it.
        Files.writeString(directory.resolve("kmipkit-probe.ledger"), "of another run");
        variables.put("KMIP_PROBE_READ_ONLY", "1");
        output("ProbeExample", java("ProbeExample", variables).directory(directory.toFile()));
        assertEquals("of another run", Files.readString(directory.resolve("kmipkit-probe.ledger")));
    }

    /** The listener example in a Java of its own; this test plays the server that pushes to it. */
    @Test
    void theListenerPrintsWhatTheGuideShows() throws Exception {
        TestServer test = TestServer.get();
        Process process = java("ListenerExample", Map.of(
            "KMIP_LISTEN", "127.0.0.1:0",
            "KMIP_CERT", test.file("server.pem").toString(),
            "KMIP_KEY", test.file("server.key").toString(),
            "KMIP_CA", test.file("ca.pem").toString())).start();
        try (BufferedReader out = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            List<String> lines = new ArrayList<>();
            String listening = out.readLine();
            assertNotNull(listening, "the listener printed nothing");
            lines.add(listening);
            int port = Integer.parseInt(listening.substring(listening.lastIndexOf(':') + 1));

            Item key = Item.structure(Tag.SYMMETRIC_KEY,
                Item.structure(Tag.KEY_BLOCK,
                    Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
                    Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, new byte[32])),
                    Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                    Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)));
            try (Client server = Client.connect(test.options().port(port).version(KmipVersion.V2_1))) {
                server.put(new PutRequest().uniqueIdentifier("key-1").putFunction(PutFunction.NEW).object(key));
                server.notify(new NotifyRequest().uniqueIdentifier("key-1")
                    .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE)));
            }
            // What it prints for one server that came and went: four lines more.
            for (int line = 0; line < 4; line++) {
                lines.add(out.readLine());
            }
            Docs.Block shown = Docs.marked("docs/java/server-requests.md", "output", "ListenerExample");
            assertEquals(steady(shown.text()), steady(String.join("\n", lines) + "\n"),
                () -> shown.where() + " is not what ListenerExample prints");
        } finally {
            process.destroy();
            process.waitFor(30, TimeUnit.SECONDS);
        }
    }
}
