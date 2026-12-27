package io.github.kmipkit;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * The fake servers of the Rust tests (crates/kmipkit-test-server), started
 * once for all the tests: KMIP 2.1 over TLS and KMIP 3.0 over HTTPS on the
 * loopback interface, and (with {@code --echo}) the server that answers each
 * JSON or XML request with a failure whose message is the request as it
 * arrived, and (with {@code --unreadable}) the server that answers every
 * request with a message that cannot be read, and (with
 * {@code --other-identifier}) the server whose answers name another object
 * than the one the request named, and (with {@code --identity}) the servers
 * that say, in their answer to <em>Query</em>, that they are a given product
 * at a given version ({@link #IDENTITIES}). The program is the one the environment
 * variable {@code KMIPKIT_TEST_SERVER} names, or else the one cargo builds;
 * the tests that need it are skipped when neither is there.
 */
final class TestServer {
    private static TestServer started;
    private static String unavailable;

    final int port;
    final int httpsPort;
    /** The echo server: KMIP 2.1 only, JSON or XML straight over TLS. */
    final int echoPort;
    /**
     * The server whose answers cannot be read: KMIP 2.1 only, straight over
     * TLS, in the encoding of the request.
     */
    final int unreadablePort;
    /**
     * The server whose answers name another object: KMIP 2.1 only, straight
     * over TLS; a <em>Unique Identifier</em> {@code id} the request named
     * comes back as {@code id-other}, and Create and Register are answered as
     * they are.
     */
    final int otherIdentifierPort;
    /**
     * What the servers of {@link #identityPorts} say they are, in this order:
     * {@code VENDOR|NAME|VERSION}, the arguments of {@code --identity}. A known
     * product at a known version, the same at another version, a product no
     * profile identifies, and the product of the example profile
     * ({@code crates/kmipkit/tests/profile-files/example-kms.yaml}).
     */
    static final List<String> IDENTITIES = List.of(
        "cosmian|Cosmian KMS|5.30.0", "cosmian|Cosmian KMS|5.31.0", "acme|Acme KMS|1.0.0",
        "example|Example KMS|1.2.0");
    /** The servers that say who they are: KMIP 2.1 over TLS, as the first. */
    final List<Integer> identityPorts;
    final Path directory;
    private final Process process;
    private final BufferedReader out;
    private final Writer in;

    private TestServer(Process process, Path directory) throws IOException {
        this.process = process;
        this.directory = directory;
        this.out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        this.in = new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8);
        String ready = out.readLine();
        if (ready == null || !ready.startsWith("ready ")) {
            throw new IOException("the test server did not start: " + ready);
        }
        String[] ports = ready.split(" ");
        this.port = Integer.parseInt(ports[1]);
        this.httpsPort = Integer.parseInt(ports[2]);
        String echo = out.readLine();
        if (echo == null || !echo.startsWith("echo ")) {
            throw new IOException("the test server did not start its echo server: " + echo);
        }
        this.echoPort = Integer.parseInt(echo.substring("echo ".length()));
        String unreadable = out.readLine();
        if (unreadable == null || !unreadable.startsWith("unreadable ")) {
            throw new IOException("the test server did not start its unreadable server: " + unreadable);
        }
        this.unreadablePort = Integer.parseInt(unreadable.substring("unreadable ".length()));
        String other = out.readLine();
        if (other == null || !other.startsWith("other-identifier ")) {
            throw new IOException("the test server did not start its other-identifier server: " + other);
        }
        this.otherIdentifierPort = Integer.parseInt(other.substring("other-identifier ".length()));
        List<Integer> identities = new ArrayList<>();
        for (int index = 0; index < IDENTITIES.size(); index++) {
            String identity = out.readLine();
            if (identity == null || !identity.startsWith("identity ")) {
                throw new IOException("the test server did not start its servers that say who they are: " + identity);
            }
            identities.add(Integer.parseInt(identity.substring("identity ".length())));
        }
        this.identityPorts = List.copyOf(identities);
    }

    /**
     * Deletes {@code directory} and everything in it, for the files a test
     * leaves in the system's temporary directory; what cannot be deleted
     * stays.
     */
    static void deleteTree(Path directory) {
        if (directory == null || !Files.exists(directory)) {
            return;
        }
        try (java.util.stream.Stream<Path> paths = Files.walk(directory)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Left behind: nothing a test can do about it.
                }
            });
        } catch (IOException ignored) {
            // The same.
        }
    }

    static Path repository() {
        return Path.of(System.getProperty("kmipkit.repository", "../..")).toAbsolutePath().normalize();
    }

    /** The server, started on first use; the test is skipped without cargo. */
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

    private static TestServer start() throws IOException, InterruptedException {
        String given = System.getenv("KMIPKIT_TEST_SERVER");
        Path program = given != null && !given.isEmpty() ? Path.of(given) : build();
        Path directory = Files.createTempDirectory("kmipkit-java-test");
        List<String> command = new ArrayList<>(List.of(program.toString(),
            directory.toString(), "--echo", "--unreadable", "--other-identifier"));
        for (String identity : IDENTITIES) {
            command.add("--identity");
            command.add(identity);
        }
        Process process = new ProcessBuilder(command)
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start();
        TestServer server = new TestServer(process, directory);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            process.destroy();
            try {
                process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                // Exiting all the same.
            }
            deleteTree(directory);
        }));
        return server;
    }

    /** The test server built by cargo, in the shared target directory. */
    private static Path build() throws IOException, InterruptedException {
        Path repository = repository();
        // The shared target directory, where `cargo build -p kmipkit-ffi`
        // put the library the tests load.
        ProcessBuilder build = new ProcessBuilder("cargo", "build", "--quiet", "--locked",
            "-p", "kmipkit-test-server")
            .directory(repository.toFile())
            .redirectErrorStream(true);
        Process cargo;
        try {
            cargo = build.start();
        } catch (IOException missing) {
            throw new IOException("cargo cannot be run: " + missing.getMessage(), missing);
        }
        String output = new String(cargo.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (cargo.waitFor() != 0) {
            throw new IllegalStateException("the test server does not build:\n" + output);
        }
        String name = "kmipkit-test-server"
            + (System.getProperty("os.name").startsWith("Windows") ? ".exe" : "");
        return repository.resolve("target/debug").resolve(name);
    }

    /** Sends a line to the test server (docs/testing.md) and gives its answer. */
    synchronized String ask(String line) {
        try {
            in.write(line + "\n");
            in.flush();
            String answer = out.readLine();
            if (answer == null) {
                throw new IllegalStateException("the test server ended at: " + line);
            }
            return answer;
        } catch (IOException failure) {
            throw new IllegalStateException(failure);
        }
    }

    /** How many objects the TLS server holds. */
    int stored() {
        return Integer.parseInt(ask("stored?").substring("stored ".length()));
    }

    Path file(String name) {
        return directory.resolve(name);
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

    /**
     * Options for the echo server in {@code encoding}: one version, 2.1, since
     * it answers <em>Discover Versions</em> with a failure too.
     */
    ClientOptions echoOptions(Encoding encoding) {
        return options().port(echoPort).encoding(encoding).version(KmipVersion.V2_1);
    }

    /**
     * Options for the server whose answers cannot be read, in
     * {@code encoding}: one version, 2.1, so that connecting asks nothing.
     */
    ClientOptions unreadableOptions(Encoding encoding) {
        return options().port(unreadablePort).encoding(encoding).version(KmipVersion.V2_1);
    }

    /**
     * Options for the server whose answers name another object: one
     * version, 2.1, the one it speaks.
     */
    ClientOptions otherIdentifierOptions() {
        return options().port(otherIdentifierPort).version(KmipVersion.V2_1);
    }

    /**
     * Options for the server that says it is {@code identity}, one of
     * {@link #IDENTITIES}.
     */
    ClientOptions identityOptions(String identity) {
        int index = IDENTITIES.indexOf(identity);
        if (index < 0) {
            throw new IllegalArgumentException("no test server says it is " + identity);
        }
        return options().port(identityPorts.get(index));
    }

    boolean alive() {
        return process.isAlive();
    }
}
