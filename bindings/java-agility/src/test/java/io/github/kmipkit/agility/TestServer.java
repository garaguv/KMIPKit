package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.kmipkit.ClientOptions;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * The fake server of the Rust tests (crates/kmipkit-test-server), started
 * once for all the tests: KMIP 2.1 over TLS on the loopback interface, and
 * the certificates in its folder. The program is the one the environment
 * variable {@code KMIPKIT_TEST_SERVER} names, or else the one cargo builds;
 * the tests that need it are skipped when neither is there.
 */
final class TestServer {
    private static TestServer started;
    private static String unavailable;

    final int port;
    /** The port of another one, over HTTPS. */
    final int https;
    /** The port of another one, which makes key pairs, signs, and authenticates what it encrypts. */
    final int pairs;
    /**
     * The same, but it does not keep the output of one request for another
     * of its message, as Cosmian KMS.
     */
    final int forgets;
    final Path directory;
    private final BufferedReader out;
    private final Writer in;

    private TestServer(int port, int https, int pairs, int forgets, Path directory, BufferedReader out, Writer in) {
        this.port = port;
        this.https = https;
        this.pairs = pairs;
        this.forgets = forgets;
        this.directory = directory;
        this.out = out;
        this.in = in;
    }

    /** The port of a new one, which issues certificates and has some: "web" ends in 10 days. */
    int certificates() throws IOException {
        return another("certificates");
    }

    /** The port of a new one of {@code kind}. */
    int another(String kind) throws IOException {
        return Integer.parseInt(say(kind, kind));
    }

    /** What the server answers to {@code words}, after the word {@code answer}. */
    synchronized String say(String words, String answer) throws IOException {
        in.write(words + "\n");
        in.flush();
        String said = out.readLine();
        if (said == null || !said.startsWith(answer + " ")) {
            throw new IOException(words + " was answered with " + said);
        }
        return said.substring(answer.length() + 1);
    }

    static synchronized TestServer get() {
        if (started == null && unavailable == null) {
            try {
                started = start();
            } catch (IOException | InterruptedException failure) {
                unavailable = failure.getMessage();
            }
        }
        assumeTrue(started != null, () -> "no test server: " + unavailable);
        return started;
    }

    static Path repository() {
        return Path.of(System.getProperty("kmipkit.repository", "../..")).toAbsolutePath().normalize();
    }

    private static TestServer start() throws IOException, InterruptedException {
        String given = System.getenv("KMIPKIT_TEST_SERVER");
        Path program;
        if (given != null && !given.isEmpty()) {
            program = Path.of(given);
        } else {
            Process cargo = new ProcessBuilder("cargo", "build", "--quiet", "--locked", "-p", "kmipkit-test-server")
                .directory(repository().toFile()).redirectErrorStream(true).start();
            String output = new String(cargo.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (cargo.waitFor() != 0) {
                throw new IllegalStateException("the test server does not build:\n" + output);
            }
            program = repository().resolve("target/debug").resolve(
                "kmipkit-test-server" + (System.getProperty("os.name").startsWith("Windows") ? ".exe" : ""));
        }
        Path directory = Files.createTempDirectory("kmipkit-agility-java-test");
        Process process = new ProcessBuilder(program.toString(), directory.toString(), "--identity", "a vendor||",
                "--forgets-output")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        String ready = out.readLine();
        if (ready == null || !ready.startsWith("ready ")) {
            throw new IOException("the test server did not start: " + ready);
        }
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            process.destroy();
            try (Stream<Path> files = Files.walk(directory)) {
                process.waitFor(5, TimeUnit.SECONDS);
                // The keys of the server and of the client.
                files.sorted(Comparator.reverseOrder()).forEach(file -> file.toFile().delete());
            } catch (IOException | InterruptedException ignored) {
                // Left behind: nothing a test can do about it.
            }
        }));
        int pairs = Integer.parseInt(out.readLine().substring("identity ".length()));
        int forgets = Integer.parseInt(out.readLine().substring("forgets-output ".length()));
        String[] ports = ready.split(" ");
        return new TestServer(Integer.parseInt(ports[1]), Integer.parseInt(ports[2]), pairs, forgets, directory, out,
            process.outputWriter(StandardCharsets.UTF_8));
    }

    Path file(String name) {
        return directory.resolve(name);
    }

    /** A connection of a store to {@code port}, as the program "client". */
    Connection connection(int port) {
        return new Connection("localhost").port(port).caFile(file("ca.pem"))
            .identityFiles(file("client.pem"), file("client.key"));
    }

    /**
     * A central server of {@code folder}, with the policy payments given to
     * the program "client".
     */
    CentralServer central(Path folder) throws Exception {
        AgilityTest.write(folder, AgilityTest.version(1, "DES"));
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        // What changes is seen by refresh(), and not before.
        return CentralServer.builder(folder, file("server.pem"), file("server.key"), file("ca.pem"))
            .address("127.0.0.1:0").every(Duration.ofHours(1)).start();
    }

    /** Options for the TLS server, with the client's certificate. */
    ClientOptions options() {
        return new ClientOptions()
            .host("localhost")
            .port(port)
            .caFile(file("ca.pem"))
            .certificateFile(file("client.pem"))
            .keyFile(file("client.key"))
            .timeout(Duration.ofSeconds(10));
    }
}
