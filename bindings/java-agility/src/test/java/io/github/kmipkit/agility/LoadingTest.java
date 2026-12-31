package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Item;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.InternalNativeLibraries;
import io.github.kmipkit.Profile;
import io.github.kmipkit.spec.Tag;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** Where the library of the jar is looked for, in a Java of its own: it is loaded once in each. */
class LoadingTest {
    private static final Path LIBRARY =
        Path.of(System.getProperty(Native.PROPERTY)).toAbsolutePath().normalize();

    /** Uses the library, and prints why it cannot or, on Linux, the files of it that the system has loaded. */
    public static final class Where {
        private Where() {}

        public static void main(String[] arguments) throws IOException {
            if (Boolean.getBoolean("measured")) {
                measure();
                return;
            }
            try {
                Policy.fromYaml(AgilityTest.POLICY).close();
                Path maps = Path.of("/proc/self/maps");
                if (Files.exists(maps)) {
                    Files.readAllLines(maps).stream().filter(line -> line.contains("kmipkit_agility_c"))
                        .map(line -> line.substring(line.indexOf('/')).replace(" (deleted)", "")).distinct()
                        .forEach(System.out::println);
                }
            } catch (Throwable none) {
                System.out.println("none: " + none.getMessage());
            }
        }

        /** Loads a profile into the core once this library is loaded, without a connection of it. */
        private static void measure() {
            try (Policy policy = Policy.fromYaml(AgilityTest.POLICY)) {
                Profile.loadText("format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\n"
                    + "versions: [9.9.9]\nsource: by hand\nsettings: []\n");
                KmsReport report = policy.checkAnswer(Item.structure(Tag.RESPONSE_PAYLOAD,
                    Item.text(Tag.VENDOR_IDENTIFICATION, "acme")), KmipVersion.V2_1);
                System.out.println(report.measured() == null ? "none" : report.measured().product());
            }
        }
    }

    /** The product that a server is measured as, by a profile that a program of its own loads. */
    static String measured() throws IOException, InterruptedException {
        return run(Path.of("").toAbsolutePath(), System.getProperty("java.class.path"), "-Dmeasured=true",
            "-Dkmipkit.agility.library.path=" + LIBRARY);
    }

    private static String run(Path directory, String classPath, String... properties)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED",
            "-Dkmipkit.library.path=" + Path.of(System.getProperty("kmipkit.library.path")).toAbsolutePath()));
        command.addAll(List.of(properties));
        command.addAll(List.of("-classpath", classPath, Where.class.getName()));
        ProcessBuilder builder = new ProcessBuilder(command).directory(directory.toFile());
        builder.environment().remove(Native.VARIABLE);
        Process process = builder.redirectError(ProcessBuilder.Redirect.DISCARD).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
        return output.strip();
    }

    @Test
    void aLibraryInTheWorkingDirectoryIsNotLoaded() throws Exception {
        String said = run(LIBRARY.getParent(), System.getProperty("java.class.path"), "-Djava.library.path=.");
        assertTrue(said.startsWith("none: cannot find the kmipkit-agility library ("), said);
    }

    @Test
    @EnabledOnOs(OS.LINUX) // Which says the files a program has loaded.
    void theLibraryOfTheJarComesBeforeAnInstalledOne(@TempDir Path directory) throws Exception {
        String classPath = System.getProperty("java.class.path");
        String installed = "-Djava.library.path=" + LIBRARY.getParent();
        assertEquals(LIBRARY.toRealPath().toString(), run(directory, classPath, installed));
        // What a jar with the libraries has, in a directory of the class path.
        String platform = System.getProperty("os.arch").equals("aarch64") ? "linux-aarch64" : "linux-x86_64";
        Path inside = Files.createDirectories(directory.resolve("jar/native/" + platform));
        Files.createSymbolicLink(inside.resolve("libkmipkit_agility_c-bundled.so"), LIBRARY);
        String said = run(directory, directory.resolve("jar") + File.pathSeparator + classPath, installed,
            "-D" + InternalNativeLibraries.DIRECTORY_PROPERTY + "=" + directory);
        assertTrue(said.startsWith(directory.toString()) && said.endsWith("/libkmipkit_agility_c-bundled.so"), said);
    }
}
