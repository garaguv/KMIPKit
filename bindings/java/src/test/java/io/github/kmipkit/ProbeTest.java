package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

/**
 * The probe from Java, against the server of the Rust tests that departs from
 * KMIP: it finds what every language finds
 * ({@code crates/kmipkit-probe/tests/scenarios}), and the server is
 * afterwards as it was, however the run ended.
 */
class ProbeTest {
    private static final Path TESTS = TestServer.repository().resolve("crates/kmipkit-probe/tests");

    /**
     * A server that departs from KMIP as {@code words} say (the line
     * {@code server} of a scenario).
     */
    private record Server(TestServer test, int tlsPort, int httpsPort) {
        static Server start(String words) {
            TestServer test = TestServer.get();
            String[] ports = test.ask("probe " + words).split(" ");
            assertEquals("probe", ports[0]);
            return new Server(test, Integer.parseInt(ports[1]), Integer.parseInt(ports[2]));
        }

        ProbeOptions options() {
            return new ProbeOptions().tlsPort(tlsPort).httpsPort(httpsPort)
                .connection(new ClientOptions()
                    .host("127.0.0.1")
                    .serverName("localhost")
                    .caFile(test.file("ca.pem"))
                    .certificateFile(test.file("client.pem"))
                    .keyFile(test.file("client.key")));
        }

        /** The same, as arguments of the command. */
        List<String> arguments(Path out) {
            return new ArrayList<>(List.of("--host", "127.0.0.1", "--server-name", "localhost",
                "--tls-port", String.valueOf(tlsPort), "--https-port", String.valueOf(httpsPort),
                "--ca", test.file("ca.pem").toString(), "--cert", test.file("client.pem").toString(),
                "--key", test.file("client.key").toString(), "--out", out.toString()));
        }

        /**
         * What it holds: whether the objects of others are untouched, how
         * many of the probe's can be used, how many records of destroyed
         * ones there are, and what it was asked.
         */
        String state() {
            return test.ask("state " + tlsPort).substring("state ".length());
        }

        void stateIs(String start) {
            String state = state();
            assertTrue(state.startsWith(start), () -> "the server is " + state + ", not " + start);
        }
    }

    // -----------------------------------------------------------------------
    // The library
    // -----------------------------------------------------------------------

    private static String line(Object... parts) {
        return Arrays.stream(parts).map(part -> part == null ? "" : part.toString())
            .collect(Collectors.joining("\t", "", "\n"));
    }

    /** A result as the README of the scenarios writes it. */
    private static String canonical(ProbeResult result, String state) {
        StringBuilder out = new StringBuilder();
        out.append(line("exit", result.exit().number()))
            .append(line("stopped", result.stopped() ? "yes" : "no")).append(line("run", result.run()));
        result.problems().forEach(problem -> out.append(line("problem", problem)));
        out.append(line("identity", result.vendorIdentification(), result.serverName(),
            result.productName(), result.serverVersion()));
        for (ProbeFinding found : result.findings()) {
            out.append(line("finding", found.setting(), found.outcome().number(), found.value(), found.why(),
                found.text(), found.evidence().stream().map(String::valueOf).collect(Collectors.joining(",")),
                String.join(" / ", found.details())));
        }
        for (ProbeObservation seen : result.observations()) {
            out.append(line("observation", seen.subject(), seen.transport().number(), seen.version(),
                seen.verdict().number(),
                seen.evidence().stream().map(String::valueOf).collect(Collectors.joining(",")), seen.text()));
        }
        for (ProbeObject object : result.objects()) {
            out.append(line("object", object.uniqueIdentifier(), object.name(), object.kind(),
                object.remains().number(), object.remainsText(), object.destroyed()));
        }
        result.lost().forEach(lost -> out.append(line("lost", String.join(",", lost.names()), lost.why())));
        out.append(line("server", state));
        if (result.profile() != null) {
            out.append("profile\n").append(result.profile());
        }
        return out.toString().replaceAll("kmipkit-probe \\d+\\.\\d+\\.\\d+", "kmipkit-probe X.Y.Z");
    }

    @Test
    void commonProbeScenarios() throws IOException {
        List<Path> scenarios;
        try (Stream<Path> files = Files.list(TESTS.resolve("scenarios"))) {
            scenarios = files.filter(file -> file.toString().endsWith(".txt")).sorted().toList();
        }
        assertTrue(scenarios.size() >= 6, scenarios::toString);
        assertAll(scenarios.stream().map(file -> () -> scenario(file)));
    }

    private static void scenario(Path file) throws IOException {
        String text = Files.readString(file).replace("\r\n", "\n");
        int cut = text.indexOf("\nexpect\n");
        String[] lines = text.substring(0, cut).split("\n");
        Server server = Server.start(lines[0].substring("server ".length()));
        ProbeOptions options = server.options().run("ab12cd34").date(LocalDate.of(2026, 12, 10));
        boolean cleanup = false;
        Thread caller = Thread.currentThread();
        for (String line : Arrays.asList(lines).subList(1, lines.length)) {
            String[] parts = line.split(" ", 2);
            switch (parts[0]) {
                case "vendor" -> options.vendor(parts[1]);
                case "product" -> options.product(parts[1]);
                case "product-version" -> options.productVersion(parts[1]);
                case "product-vendor" -> options.productVendor(parts[1]);
                case "read-only" -> options.readOnly(true);
                case "transports" -> options.transports(Arrays.stream(parts[1].split(","))
                    .map(number -> ProbeTransport.of(Integer.parseInt(number))).toArray(ProbeTransport[]::new));
                case "stop" -> options.progress((number, what) -> {
                    if (what.startsWith(parts[1])) {
                        Thread.currentThread().interrupt();
                    }
                });
                case "cleanup" -> cleanup = true;
                default -> throw new IllegalArgumentException("not a line of a scenario: " + line);
            }
        }
        ProbeResult result = cleanup ? Probe.cleanup(options) : Probe.run(options);
        assertFalse(caller.isInterrupted(), "nobody interrupted the one that called");
        assertEquals(text.substring(cut + "\nexpect\n".length()), canonical(result, server.state()));
        assertTrue(result.report().startsWith("# "));
        assertNull(result.transcript());
        assertNull(result.replayMismatch());
    }

    @Test
    void whatItFoundHasNames() {
        Server server = Server.start("cosmian");
        long[] last = {0};
        ProbeResult result = Probe.run(server.options().record(true).progress((number, what) -> {
            assertTrue(number > last[0]);
            last[0] = number;
            if (number == 5) {
                // Dropped, and it stops nothing.
                throw new IllegalStateException("mine");
            }
        }));
        assertEquals(ProbeExit.DONE, result.exit(), () -> result.problems().toString());
        assertEquals(8, result.run().length());
        assertTrue(last[0] > 100, () -> last[0] + " requests");
        Map<String, ProbeOutcome> outcomes = result.findings().stream()
            .collect(Collectors.toMap(ProbeFinding::setting, ProbeFinding::outcome));
        assertEquals(ProbeOutcome.NEEDS, outcomes.get("mask_names"));
        assertEquals(ProbeOutcome.STANDARD_WORKS, outcomes.get("tag_names"));
        assertEquals(List.of(ProbeRemains.RECORD),
            result.objects().stream().map(ProbeObject::remains).toList());
        assertFalse(result.transcript().contains("PRIVATE KEY"));
        Profile.validate(result.profile());
        server.stateIs("untouched 0 1 ");
    }

    @Test
    void whatCannotBeIsRefused() {
        // Nothing listens there: it is refused before anything is sent.
        Map<String, Consumer<ProbeOptions>> refused = new HashMap<>();
        refused.put("ProbeOptions.connection is not set", options -> options.connection(null));
        refused.put("do not name the host", options -> options.connection(new ClientOptions()));
        refused.put("connection.port is not for a probe",
            options -> options.connection(new ClientOptions().host("127.0.0.1").port(5696)));
        refused.put("connection.mask_names is not for a probe",
            options -> options.connection(new ClientOptions().host("127.0.0.1").maskNames(MaskNames.NUMBER)));
        refused.put("connection.trace is not for a probe",
            options -> options.connection(new ClientOptions().host("127.0.0.1").trace(event -> {})));
        refused.put("connection.request_hook is not for a probe",
            options -> options.connection(new ClientOptions().host("127.0.0.1")
                .requestHook(message -> Verdict.send())));
        refused.put("vendor acme", options -> options.vendor("acme"));
        refused.put("run a/b: letters and digits", options -> options.run("a/b"));
        refused.put("not a transcript", options -> options.replay("not a transcript"));
        refused.put("ProbeOptions.product has a NUL", options -> options.product("a\0b"));
        int registered = Upcalls.registered();
        refused.forEach((said, change) -> {
            ProbeOptions options = nobody();
            change.accept(options);
            KmipException failure = assertThrows(KmipException.class, () -> Probe.run(options), said);
            assertEquals(ErrorKind.INVALID_ARGUMENT, failure.kind(), failure::getMessage);
            assertTrue(failure.getMessage().contains(said), () -> said + " is not in " + failure.getMessage());
        });
        KmipException nothing = assertThrows(KmipException.class, () -> Probe.cleanup(nobody()));
        assertTrue(nothing.getMessage().contains("neither a ledger"), nothing::getMessage);
        assertThrows(IllegalArgumentException.class, () -> new ProbeOptions().tlsPort(65536));
        // Fewer if what another test left is collected meanwhile.
        assertTrue(Upcalls.registered() <= registered, "nothing stays registered");
    }

    /** The largest message and the deepest nesting of the connection count. */
    @Test
    void theLimitsOfTheConnectionAreKept() {
        ProbeOptions options = nobody();
        options.connection(new ClientOptions().host("127.0.0.1").maxMessageSize(40).maxDepth(8));
        assertEquals(ProbeExit.FAILED, Probe.run(options).exit());
    }

    /** Options for a server that is not there. */
    private static ProbeOptions nobody() {
        return new ProbeOptions().connection(new ClientOptions().host("127.0.0.1")).tlsPort(1).httpsPort(1);
    }

    @Test
    void aServerThatIsNotThereIsAResult(@TempDir Path directory) {
        ProbeResult result = Probe.run(nobody());
        assertEquals(ProbeExit.FAILED, result.exit());
        assertFalse(result.problems().isEmpty());
        assertNull(result.profile());

        ProbeResult noLedger = Probe.run(nobody().ledger(directory.resolve("missing").resolve("ledger")));
        assertTrue(noLedger.problems().toString().contains("cannot write the ledger"),
            () -> noLedger.problems().toString());
    }

    /** Another thread interrupts the run: what it had made is destroyed before it returns. */
    @Test
    void anInterruptionCleansUp() throws InterruptedException {
        Server server = Server.start("cosmian");
        CountDownLatch measuring = new CountDownLatch(1);
        ProbeResult[] result = new ProbeResult[1];
        boolean[] interrupted = new boolean[1];
        Thread work = new Thread(() -> {
            result[0] = Probe.run(server.options().progress((number, what) -> {
                if (number == 40) {
                    measuring.countDown();
                }
            }));
            interrupted[0] = Thread.currentThread().isInterrupted();
        });
        work.start();
        assertTrue(measuring.await(60, TimeUnit.SECONDS));
        work.interrupt();
        assertTrue(work.join(Duration.ofSeconds(60)), "it ends");
        assertEquals(ProbeExit.FAILED, result[0].exit());
        assertTrue(result[0].problems().toString().contains("interrupted"), () -> result[0].problems().toString());
        assertEquals(1, result[0].objects().size());
        assertTrue(interrupted[0]);
        server.stateIs("untouched 0 1 Create,Destroy");
    }

    /**
     * Interrupted at any moment, with a server slow to accept a connection
     * and to make a key: nothing else is measured, nothing is left, and the
     * one that called learns it.
     */
    @TestFactory
    Stream<DynamicTest> aRunInterruptedAtAnyMoment() {
        return Stream.of("before", "connecting", "creating", "progress", "swallowed", "many").map(moment ->
            DynamicTest.dynamicTest(moment, () -> interruptedWhen(moment)));
    }

    private static void interruptedWhen(String moment) throws InterruptedException {
        Server server = Server.start("slow");
        List<String> told = new CopyOnWriteArrayList<>();
        CountDownLatch creating = new CountDownLatch(1);
        ProbeResult[] result = new ProbeResult[1];
        boolean[] interrupted = new boolean[1];
        Thread work = new Thread(() -> {
            Thread caller = Thread.currentThread();
            if (moment.equals("before")) {
                caller.interrupt();
            }
            result[0] = Probe.run(server.options().progress((number, what) -> {
                told.add(what);
                if (what.startsWith("Create")) {
                    creating.countDown();
                }
                if (moment.equals("progress")) {
                    caller.interrupt();
                } else if (moment.equals("swallowed") && number == 1) {
                    // It is told of the end, and says nothing of it.
                    caller.interrupt();
                    Thread.interrupted();
                }
            }));
            interrupted[0] = Thread.currentThread().isInterrupted();
        });
        work.start();
        boolean made = moment.equals("creating") || moment.equals("many");
        if (made) {
            assertTrue(creating.await(60, TimeUnit.SECONDS));
        }
        if (made || moment.equals("connecting")) {
            Thread.sleep(100);
            work.interrupt();
        }
        while (moment.equals("many") && work.isAlive()) {
            work.interrupt();
            Thread.sleep(5);
        }
        assertTrue(work.join(Duration.ofSeconds(60)), "it ends");
        assertTrue(result[0].stopped());
        assertEquals(ProbeExit.FAILED, result[0].exit());
        assertNull(result[0].profile());
        assertTrue(interrupted[0], "the thread stays interrupted");
        if (made) {
            assertEquals(1, result[0].objects().size());
            assertTrue(told.getLast().startsWith("Create"), told::toString);
            server.stateIs("untouched 0 1 Create,Destroy");
        } else {
            assertEquals(List.of(), result[0].objects());
            assertEquals(moment.equals("before") || moment.equals("connecting") ? 0 : 1, told.size(), told::toString);
            assertEquals("untouched 0 0", server.state().strip());
        }
    }

    /** What a newer native library of the same ABI may say. */
    @Test
    void aNumberThisJarDoesNotKnowIsKept() {
        assertEquals(77, ProbeExit.of(77).number());
        assertEquals(77, ProbeOutcome.of(77).number());
        assertEquals(77, ProbeRemains.of(77).number());
        assertEquals(ProbeOutcome.of(77), ProbeOutcome.of(77));
        assertSame(ProbeRemains.LEFT, ProbeRemains.of(ProbeRemains.LEFT.number()));
        assertEquals("NEEDS", ProbeOutcome.NEEDS.toString());
        assertEquals("ProbeExit 77", ProbeExit.of(77).toString());
    }

    @Test
    void nullGivesBackEveryDefault() {
        ProbeOptions options = nobody().transports(ProbeTransport.JSON_HTTPS).vendor("cosmian").run("ab")
            .product("x").productVersion("1").date(LocalDate.of(2026, 12, 11)).ledger(Path.of("x")).replay("x")
            .progress((number, what) -> {});
        options.transports((ProbeTransport[]) null).vendor(null).run(null).product(null).productVersion(null)
            .date(null).ledger(null).replay(null).progress(null);
        assertEquals(Probe.run(nobody()).problems(), Probe.run(options).problems());
    }

    // -----------------------------------------------------------------------
    // Programs: the command, and one that ends in the middle
    // -----------------------------------------------------------------------

    private static ProcessBuilder java(Path directory, String program, List<String> arguments) {
        List<String> command = new ArrayList<>(List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED",
            "-D" + Library.PROPERTY + "=" + Path.of(System.getProperty(Library.PROPERTY)).toAbsolutePath(),
            "-classpath", System.getProperty("java.class.path"), program));
        command.addAll(arguments);
        return new ProcessBuilder(command).directory(directory.toFile()).redirectErrorStream(true);
    }

    private static String output(Process process) throws IOException, InterruptedException {
        // One that never ends is ended: what it said, and its exit code, tell it.
        CompletableFuture.delayedExecutor(60, TimeUnit.SECONDS).execute(process::destroyForcibly);
        String said = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        return said;
    }

    /** Played back, the command writes byte for byte what the Rust library gives. */
    @Test
    void theCommandWritesTheFilesOfEveryLanguage(@TempDir Path expected, @TempDir Path directory)
            throws IOException, InterruptedException {
        assertEquals("replayed", TestServer.get().ask("replay " + expected));
        Process replay = java(directory, "io.github.kmipkit.Probe", List.of("--host", "localhost",
            "--vendor", "cosmian", "--run", "interop5300", "--date", "2026-12-16",
            "--replay", TESTS.resolve("transcripts/cosmian-kms-5.30.0.jsonl").toString())).start();
        String said = output(replay);
        assertEquals(0, replay.exitValue(), said);
        for (String name : List.of("profile.yaml", "report.md")) {
            assertArrayEquals(Files.readAllBytes(expected.resolve(name)),
                Files.readAllBytes(directory.resolve("cosmian-kms-5.30.0-" + name)), name);
        }

        Process help = java(directory, "io.github.kmipkit.Probe", List.of("--help")).start();
        assertTrue(output(help).contains("--read-only"));
        assertEquals(0, help.exitValue());
        Process nothing = java(directory, "io.github.kmipkit.Probe", List.of()).start();
        assertTrue(output(nothing).contains("--host"));
        assertEquals(1, nothing.exitValue());
    }

    /** Waits until the ledger in {@code directory} has the object of the run. */
    private static void waitForTheObject(Path directory, BooleanSupplier running) throws IOException, InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
        while (true) {
            try (Stream<Path> files = Files.list(directory)) {
                for (Path ledger : files.filter(file -> file.toString().endsWith(".ledger")).toList()) {
                    if (Files.readString(ledger).contains("fake-")) {
                        return;
                    }
                }
            }
            assertTrue(System.nanoTime() < end && running.getAsBoolean(), "it made nothing");
            Thread.sleep(5);
        }
    }

    private static void signal(Process process, String signal) throws IOException, InterruptedException {
        assertEquals(0, new ProcessBuilder("kill", "-" + signal, String.valueOf(process.pid())).start().waitFor());
    }

    private static void assumeSignals() {
        assumeFalse(System.getProperty("os.name").startsWith("Windows"), "Windows has no signals to send");
    }

    @Test
    void theCommandToldToEndCleansUp(@TempDir Path root) throws IOException, InterruptedException {
        assumeSignals();
        for (String signal : List.of("INT", "TERM")) {
            Server server = Server.start("cosmian");
            Path directory = Files.createDirectory(root.resolve(signal));
            ProcessBuilder probe = java(directory, "io.github.kmipkit.Probe", server.arguments(directory));
            // What a shell starts in the background ignores SIGINT, and so do its children.
            probe.command().addAll(0, List.of("perl", "-e", "$SIG{INT} = 'DEFAULT'; exec @ARGV"));
            Process command = probe.start();
            waitForTheObject(directory, command::isAlive);
            signal(command, signal);
            // As many times as wanted: the cleanup is not cut.
            for (int again = 0; again < 3 && command.isAlive(); again++) {
                new ProcessBuilder("kill", "-" + signal, String.valueOf(command.pid())).start().waitFor();
            }
            String said = output(command);
            assertEquals(1, command.exitValue(), said);
            assertTrue(said.contains("interrupted"), said);
            server.stateIs("untouched 0 1 ");
        }
    }

    @Test
    void theCommandFinishesWhatAKilledOneLeft(@TempDir Path directory) throws IOException, InterruptedException {
        assumeSignals();
        Server server = Server.start("cosmian");
        List<String> arguments = server.arguments(directory);
        Process command = java(directory, "io.github.kmipkit.Probe", arguments).start();
        waitForTheObject(directory, command::isAlive);
        signal(command, "KILL");
        output(command);
        server.stateIs("untouched 1 0 ");
        arguments.add("--cleanup");
        Process cleanup = java(directory, "io.github.kmipkit.Probe", arguments).start();
        String said = output(cleanup);
        assertEquals(0, cleanup.exitValue(), said);
        server.stateIs("untouched 0 1 ");
    }

    /** The command in a thread of a program, which interrupts it. */
    @Test
    void anInterruptedCommandCleansUp(@TempDir Path directory) throws IOException, InterruptedException {
        Server server = Server.start("cosmian");
        int[] code = {-1};
        boolean[] interrupted = {false};
        Thread work = new Thread(() -> {
            code[0] = Probe.command(server.arguments(directory).toArray(String[]::new));
            interrupted[0] = Thread.currentThread().isInterrupted();
        });
        work.start();
        waitForTheObject(directory, work::isAlive);
        work.interrupt();
        assertTrue(work.join(Duration.ofSeconds(60)), "it ends");
        assertEquals(1, code[0]);
        assertTrue(interrupted[0]);
        server.stateIs("untouched 0 1 ");
    }

    /** Interrupted before the command starts: nothing is sent. */
    @Test
    void aCommandInterruptedBefore(@TempDir Path directory) {
        for (int time = 0; time < 5; time++) {
            Server server = Server.start("slow");
            Thread.currentThread().interrupt();
            int code = Probe.command(server.arguments(directory).toArray(String[]::new));
            assertTrue(Thread.interrupted());
            assertEquals(1, code);
            assertEquals("untouched 0 0", server.state().strip());
        }
    }

    /** A program with a run of the probe under way that ends with System.exit in another thread. */
    public static final class Exits {
        private Exits() {}

        public static void main(String[] arguments) throws InterruptedException {
            boolean connecting = arguments[3].equals("connecting");
            CountDownLatch measuring = new CountDownLatch(connecting ? 0 : 1);
            AtomicBoolean created = new AtomicBoolean(connecting);
            ProbeOptions options = new ProbeOptions()
                .tlsPort(Integer.parseInt(arguments[0])).httpsPort(Integer.parseInt(arguments[1]))
                .connection(new ClientOptions().host("127.0.0.1").serverName("localhost")
                    .caFile(Path.of(arguments[2], "ca.pem"))
                    .certificateFile(Path.of(arguments[2], "client.pem"))
                    .keyFile(Path.of(arguments[2], "client.key")))
                .progress((number, what) -> {
                    if (what.startsWith("Create")) {
                        created.set(true);
                        measuring.countDown();
                    }
                });
            // Whatever ends it: who waits for a request that does not come would wait for ever.
            Thread work = new Thread(() -> {
                try {
                    System.out.println("the run ended by itself: " + Probe.run(options).exit());
                } finally {
                    measuring.countDown();
                }
            });
            work.setDaemon(true);
            work.start();
            measuring.await();
            Thread.sleep(connecting ? 300 : 100);
            System.exit(created.get() ? 7 : 1);
        }
    }

    @Test
    void theEndOfTheJvmCleansUp(@TempDir Path directory) throws IOException, InterruptedException {
        for (String moment : List.of("connecting", "creating")) {
            Server server = Server.start("slow");
            Process program = java(directory, Exits.class.getName(), List.of(String.valueOf(server.tlsPort()),
                String.valueOf(server.httpsPort()), server.test().directory.toString(), moment)).start();
            String said = output(program);
            assertEquals(7, program.exitValue(), said);
            server.stateIs(moment.equals("creating") ? "untouched 0 1 Create,Destroy" : "untouched 0 0");
        }
    }

    @Test
    void theNativeLibraryThatIsNotThereIsSaid(@TempDir Path directory) throws IOException, InterruptedException {
        ProcessBuilder builder = java(directory, "io.github.kmipkit.Probe", List.of("--help"));
        builder.command().replaceAll(argument -> argument.startsWith("-D" + Library.PROPERTY)
            ? "-D" + Library.PROPERTY + "=/nowhere/libkmipkit_c.so" : argument);
        Process command = builder.start();
        String said = output(command);
        assertEquals(1, command.exitValue(), said);
        assertTrue(said.startsWith("kmipkit-probe: "), said);
        assertFalse(said.contains("\tat "), said);
    }
}
