package io.github.kmipkit.spring;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * The fake server of the Rust tests (crates/kmipkit-test-server), as the
 * other Java packages start it: its server that authenticates what it
 * encrypts (the envelope needs it), and the certificates in its folder. The
 * program is the one KMIPKIT_TEST_SERVER names, or else the one cargo
 * builds; the tests that need it are skipped when neither is there.
 */
final class TestServer {
    private static TestServer started;
    private static String unavailable;

    final int port;
    /** The port of the server that takes a name that another object has. */
    final int repeats;
    final Path directory;

    private final Process process;
    private final BufferedReader out;

    private TestServer(int port, int repeats, Path directory, Process process, BufferedReader out) {
        this.port = port;
        this.repeats = repeats;
        this.directory = directory;
        this.process = process;
        this.out = out;
    }

    /** A file the server wrote: a certificate, a key or a revocation list. */
    Path file(String name) {
        return directory.resolve(name);
    }

    /** The port of the server whose key pairs and signatures are real. */
    int signingPort() throws IOException {
        return Integer.parseInt(say("signing").split(" ")[1]);
    }

    /** The port of a new server that asks for that user, and refuses those operations if any. */
    int asking(String userAndPassword, String refused) throws IOException {
        return Integer.parseInt(say(("asks " + userAndPassword + " " + refused).trim()).split(" ")[1]);
    }

    /** The port of a new server of KMIP 3.0 that names every object by a Reference. */
    int references() throws IOException {
        return Integer.parseInt(say("references").split(" ")[1]);
    }

    /** The port of a new server whose Locate gives one object at most, and says how many there are. */
    int firstAlone() throws IOException {
        return Integer.parseInt(say("first-alone").split(" ")[1]);
    }

    /** The port of a new server whose Locate gives every object for any name, and that takes so long to answer each Get Attributes. */
    int anyName(int milliseconds) throws IOException {
        return Integer.parseInt(say("any-name " + milliseconds).split(" ")[1]);
    }

    /** The port of a new server that has Import. */
    int importing() throws IOException {
        return Integer.parseInt(say("transfer import").split(" ")[2]);
    }

    /** Has it write those attributes with a value of another type; none for as they were. */
    void garbles(String tags) throws IOException {
        if (!"garbles".equals(say("garbles " + tags))) {
            throw new IOException("the test server does not know it");
        }
    }

    private synchronized String say(String order) throws IOException {
        process.getOutputStream().write((order + "\n").getBytes(StandardCharsets.UTF_8));
        process.getOutputStream().flush();
        return out.readLine();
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
        Path directory = Files.createTempDirectory("kmipkit-spring-test");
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
                files.sorted(Comparator.reverseOrder()).forEach(file -> file.toFile().delete());
            } catch (IOException | InterruptedException ignored) {
                // Left behind: nothing a test can do about it.
            }
        }));
        int identity = Integer.parseInt(out.readLine().substring("identity ".length()));
        int repeats = Integer.parseInt(out.readLine().substring("forgets-output ".length()));
        return new TestServer(identity, repeats, directory, process, out);
    }

    /** The properties of this server, as application.yml would give them. */
    List<String> properties() {
        return List.of("kmipkit.host=localhost", "kmipkit.port=" + port,
            "kmipkit.ca=" + directory.resolve("ca.pem"), "kmipkit.cert=" + directory.resolve("client.pem"),
            "kmipkit.key=" + directory.resolve("client.key"), "kmipkit.timeout=10s");
    }
}
