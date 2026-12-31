package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.FunctionDescriptor;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * How the library is loaded, and what a library that cannot be used makes
 * the binding throw: in a Java of its own, since a JVM loads it once.
 */
class LoadingTest {
    /** Uses the binding four times and prints what each use threw. */
    public static final class Probe {
        private Probe() {}

        public static void main(String[] arguments) {
            List<Runnable> uses = List.of(
                () -> Kmip.libraryVersion(),
                () -> Kmip.tagName(0x420094),
                () -> new ClientOptions().host("localhost").timeout(java.time.Duration.ofSeconds(1)),
                () -> Kmip.libraryPath());
            for (Runnable use : uses) {
                try {
                    use.run();
                    System.out.println("no error");
                } catch (Throwable thrown) {
                    System.out.println(thrown.getClass().getName() + ": " + thrown.getMessage());
                }
            }
            try {
                Client.connect(new ClientOptions().host("localhost"));
                System.out.println("no error");
            } catch (Throwable thrown) {
                System.out.println(thrown.getClass().getName() + ": " + thrown.getMessage());
            }
            // What gives the library a function of Java: each one that fails
            // leaves nothing registered.
            ClientOptions traced = new ClientOptions().host("localhost").trace(event -> { });
            List<Runnable> opens = List.of(
                () -> Client.connect(traced),
                () -> Pool.open(traced, 1),
                () -> AsyncPool.open(traced, 1),
                () -> Client.over(request -> request, KmipVersion.V2_1));
            int failed = 0;
            for (Runnable open : opens) {
                try {
                    open.run();
                } catch (Throwable thrown) {
                    failed++;
                }
            }
            System.out.println("failed " + failed + ", registered " + Upcalls.registered());
        }
    }

    /** Prints what the library says of the FIPS module. */
    public static final class Fips {
        private Fips() {}

        public static void main(String[] arguments) {
            System.out.println(Kmip.fipsState());
        }
    }

    /** Prints the file of the library, or why there is none. */
    public static final class Where {
        private Where() {}

        public static void main(String[] arguments) {
            try {
                System.out.println(Kmip.libraryPath());
            } catch (UnsatisfiedLinkError none) {
                System.out.println("none: " + none.getMessage());
            }
        }
    }

    private static List<String> probe(String library) throws IOException, InterruptedException {
        return run(Probe.class, library, Map.of());
    }

    private static List<String> run(Class<?> program, String library, Map<String, String> variables)
            throws IOException, InterruptedException {
        return run(program, Path.of("").toAbsolutePath(), System.getProperty("java.class.path"), variables,
            "-D" + Library.PROPERTY + "=" + library);
    }

    private static List<String> run(Class<?> program, Path directory, String classPath, Map<String, String> variables,
            String... properties) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.add("--enable-native-access=ALL-UNNAMED");
        command.addAll(List.of(properties));
        command.add("-classpath");
        command.add(classPath);
        command.add(program.getName());
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(false).directory(directory.toFile());
        builder.environment().remove(Library.VARIABLE);
        builder.environment().putAll(variables);
        Process process = builder.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        process.getErrorStream().readAllBytes();
        assertEquals(0, process.waitFor(), output);
        return output.lines().toList();
    }

    @Test
    void aFileThatIsNotALibraryFailsEveryUseTheSameClearWay(@TempDir Path directory)
            throws IOException, InterruptedException {
        Path file = Files.writeString(directory.resolve("libkmipkit_c.so"), "not a library\n");
        List<String> lines = probe(file.toString());
        String expected = "java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names "
            + file + ", which cannot be loaded as a library";
        assertEquals(6, lines.size(), String.join("\n", lines));
        assertEquals("failed 4, registered 0", lines.get(5));
        // The options are Java: they are built without the library.
        assertEquals("no error", lines.get(2), String.join("\n", lines));
        for (int n : new int[] {0, 1, 3, 4}) {
            assertTrue(lines.get(n).startsWith(expected), lines.get(n));
            assertTrue(lines.get(n).endsWith(
                " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)"), lines.get(n));
            assertEquals(lines.get(0), lines.get(n), "every use says the same");
        }
        // The system's loader says why, after the name of the file.
        assertTrue(lines.get(0).length() > (expected
            + " (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)").length(), lines.get(0));
    }

    @Test
    void aFileThatIsNotThereFailsEveryUseTheSameWay(@TempDir Path directory)
            throws IOException, InterruptedException {
        Path file = directory.resolve("nothing.so");
        List<String> lines = probe(file.toString());
        String expected = "java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names "
            + file + ", which is not a file";
        assertEquals(List.of(expected, expected, "no error", expected, expected, "failed 4, registered 0"), lines);
    }

    @Test
    void aLibraryInTheWorkingDirectoryIsNotLoaded() throws IOException, InterruptedException {
        Path directory = Path.of(Kmip.libraryPath()).toAbsolutePath().getParent();
        // The "." that Java has in that property on Windows and macOS, and an empty one.
        String here = "-Djava.library.path=." + File.pathSeparator + File.pathSeparator + "nothing";
        List<String> lines = run(Where.class, directory, System.getProperty("java.class.path"), Map.of(), here);
        assertEquals(1, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith("none: cannot find the KMIPKit library ("), lines.get(0));
    }

    @Test
    void theLibraryOfTheJarComesBeforeAnInstalledOne(@TempDir Path directory)
            throws IOException, InterruptedException {
        Path library = Path.of(Kmip.libraryPath()).toAbsolutePath().normalize();
        String classPath = System.getProperty("java.class.path");
        String installed = "-Djava.library.path=" + library.getParent();
        assertEquals(List.of(library.toString()),
            run(Where.class, directory, classPath, Map.of(), installed));
        // What a jar with the libraries has, in a directory of the class path.
        Path inside = Files.createDirectories(directory.resolve("jar").resolve("native").resolve(
            InternalNativeLibraries.platform(System.getProperty("os.name"), System.getProperty("os.arch"))));
        Path own = inside.resolve(System.mapLibraryName(Library.NAME + "-bundled"));
        if (File.separatorChar == '\\') {
            Files.copy(library, own); // A link needs a privilege there.
        } else {
            Files.createSymbolicLink(own, library);
        }
        Path copies = Files.createDirectory(directory.resolve("copies"));
        List<String> lines = run(Where.class, directory, directory.resolve("jar") + File.pathSeparator + classPath,
            Map.of(), installed, "-D" + InternalNativeLibraries.DIRECTORY_PROPERTY + "=" + copies);
        assertEquals(1, lines.size(), lines.toString());
        assertTrue(lines.get(0).startsWith(copies.toString()) && lines.get(0).endsWith(own.getFileName().toString()),
            lines.get(0));
    }

    @Test
    void aFunctionTheLibraryLacksThrowsANewExceptionEachCall() {
        MethodHandle handle = Library.missing("kmip_nothing", FunctionDescriptor.ofVoid());
        UnsupportedOperationException first =
            assertThrows(UnsupportedOperationException.class, () -> {
                handle.invokeExact();
            });
        UnsupportedOperationException second =
            assertThrows(UnsupportedOperationException.class, () -> {
                handle.invokeExact();
            });
        assertNotSame(first, second);
        assertTrue(first.getMessage().contains("kmip_nothing"), first.getMessage());
    }

    @Test
    void theStateOfTheFipsModuleIsWhatOpenSslSays(@TempDir Path directory) throws IOException, InterruptedException {
        FipsState state = Kmip.fipsState();
        assertEquals(state.fipsByDefault() && state.providerLoaded(), state.inUse());
        assertEquals(state.providerLoaded(), state.providerVersion().isPresent());
        // The properties alone are not the module.
        Path configuration = Files.writeString(directory.resolve("openssl.cnf"), "openssl_conf = init\n[init]\nalg_section = algorithms\n[algorithms]\ndefault_properties = fips=yes\n");
        assertEquals(List.of("FipsState[inUse=false, openSslVersion=" + Kmip.openSslVersion()
            + ", fipsByDefault=true, providerLoaded=false, providerName=Optional.empty,"
            + " providerVersion=Optional.empty]"),
            run(Fips.class, Kmip.libraryPath(), Map.of("OPENSSL_CONF", configuration.toString())));
    }

    @Test
    void theLibraryIsOfTheAbiOfTheJar() {
        assertEquals(Abi.ABI_VERSION, Kmip.abiVersion());
        assertFalse(java.lang.reflect.Modifier.isPublic(Abi.class.getModifiers()));
        assertTrue(Kmip.libraryVersion().matches("\\d+\\.\\d+\\.\\d+"), Kmip.libraryVersion());
        assertTrue(Kmip.openSslVersion().startsWith("OpenSSL "), Kmip.openSslVersion());
        assertTrue(java.nio.file.Path.of(Kmip.libraryPath()).getFileName().toString().contains("kmipkit_c"),
            Kmip.libraryPath());
        assertFalse(Kmip.libraryPath().contains("("), Kmip.libraryPath());
        assertNull(Library.abiProblem("libkmipkit_c.so", 1, 1));
        assertEquals("the KMIPKit library /opt/lib/libkmipkit_c.so.2 has ABI 2, and this jar needs "
                + "ABI 1: use a release of kmipkit_c with ABI 1 (docs/releases.md; "
                + "docs/java/troubleshooting.md#the-library-has-another-abi)",
            Library.abiProblem("/opt/lib/libkmipkit_c.so.2", 2, 1));
    }
}
