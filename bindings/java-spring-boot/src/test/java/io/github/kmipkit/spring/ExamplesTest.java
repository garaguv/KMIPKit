package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.tools.ToolProvider;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/**
 * The example applications (bindings/java-spring-boot/examples) compile with
 * every warning an error, and each runs against the fake server in a Java of its
 * own, its settings on the command line as a reader gives them.
 */
class ExamplesTest {
    private static final Path EXAMPLES = TestServer.repository().resolve("bindings/java-spring-boot/examples");

    /** What the fragments of the page take as given. */
    private static final String IMPORTS = """
        import io.github.kmipkit.*;
        import io.github.kmipkit.spring.*;
        import org.springframework.boot.*;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.properties.ConfigurationProperties;
        import org.springframework.context.annotation.Bean;
        import org.springframework.beans.factory.annotation.Value;
        import org.springframework.http.*;
        import org.springframework.web.bind.annotation.*;
        import java.time.Duration;
        import java.util.List;
        """;

    @Test
    void theJavaOfThePageCompiles() throws Exception {
        String page = Files.readString(TestServer.repository().resolve("docs/java/spring-boot.md")).replace("\r\n", "\n");
        List<String> blocks = Pattern.compile("(?s)```java\n(.*?)```").matcher(page).results()
            .map(block -> block.group(1)).toList();
        assertThat(blocks).hasSizeGreaterThanOrEqualTo(2);
        Path sources = Files.createTempDirectory("kmipkit-spring-guide");
        List<String> arguments = new ArrayList<>(List.of(
            "-cp", System.getProperty("java.class.path"), "-d", sources.resolve("classes").toString()));
        for (int i = 0; i < blocks.size(); i++) {
            // Each in a package of its own: a whole class, or the methods of one.
            String block = blocks.get(i);
            boolean whole = block.contains("public class Application");
            Path file = Files.createDirectories(sources.resolve("page" + i)).resolve(whole ? "Application.java" : "Guide.java");
            Files.writeString(file, "package page" + i + ";\n" + IMPORTS + (whole ? block
                : "class Guide {\n    interface Log { void debug(String format, Object value); }\n    Log log;\n" + block + "}\n"));
            arguments.add(file.toString());
        }
        assertThat(ToolProvider.getSystemJavaCompiler().run(null, null, null, arguments.toArray(String[]::new))).isZero();
    }

    @Test
    void theExampleApplication() throws Exception {
        // The one that `mvn spring-boot:run` starts, as the page says.
        String main = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(EXAMPLES.resolve("pom.xml").toFile())
            .getElementsByTagName("mainClass").item(0).getTextContent();
        assertThat(run(main))
            .contains("the server speaks KMIP [").contains("bytes, opened: hello");
    }

    @Test
    void theJavaOfTheFieldEncryptionPageCompiles() throws Exception {
        String page = Files.readString(TestServer.repository().resolve("docs/java/field-encryption.md")).replace("\r\n", "\n");
        List<String> blocks = Pattern.compile("(?s)```java\n(.*?)```").matcher(page).results()
            .map(block -> block.group(1)).toList();
        assertThat(blocks).hasSizeGreaterThanOrEqualTo(5);
        Path sources = Files.createTempDirectory("kmipkit-fields-guide");
        // Each block is members of the class of the guide.
        Path file = sources.resolve("Guide.java");
        Files.writeString(file, """
            import io.github.kmipkit.*;
            import io.github.kmipkit.spring.jpa.*;
            import jakarta.persistence.*;
            import jakarta.persistence.Id;
            import java.sql.*;
            import java.sql.Connection;
            import java.nio.charset.StandardCharsets;
            import java.time.Duration;
            import java.util.ArrayList;
            import java.util.Base64;
            import java.util.List;
            import java.util.Locale;
            import org.hibernate.annotations.Immutable;
            import org.springframework.context.annotation.Bean;
            class Guide {
            """ + String.join("\n", blocks) + "}\n");
        assertThat(ToolProvider.getSystemJavaCompiler().run(null, null, null,
            "-cp", System.getProperty("java.class.path"), "-d", sources.resolve("classes").toString(), file.toString())).isZero();
    }

    @Test
    void theFieldEncryptionExample() throws Exception {
        assertThat(run("example.fields.FieldEncryptionExample"))
            .contains("found: ES91 2100 0418 4502 0005 1332").doesNotContain("stored: ES91");
    }

    @Test
    void theTokensExample() throws Exception {
        TestServer server = TestServer.get();
        String port = "kmipkit.port=" + server.signingPort();
        List<String> keys = new ArrayList<>();
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(server.properties().toArray(String[]::new)).withPropertyValues(port)
            .run(context -> {
                try (Client client = context.getBean(Pool.class).acquire()) {
                    for (int i = 0; i < 2; i++) {
                        CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.EC, 256)
                            .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY).send();
                        client.activate(pair.privateKeyUniqueIdentifier()).send();
                        keys.add(pair.privateKeyUniqueIdentifier().text());
                        keys.add(pair.publicKeyUniqueIdentifier().text());
                    }
                }
            });
        assertThat(run("example.tokens.TokensExample", "--" + port, "--server.port=0",
            "--tokens.private-key=" + keys.get(0), "--tokens.public-keys=" + keys.get(1) + "," + keys.get(3)))
            .contains("the receiver reads: ana");
    }

    /**
     * Compiles the examples and runs one against the fake server. All of them together, as Maven does: an
     * application takes for its own what is in the packages below its package.
     */
    private static String run(String main, String... arguments) throws Exception {
        Path classes = Files.createTempDirectory("kmipkit-spring-example");
        List<String> compiler = new ArrayList<>(List.of("-Xlint:all,-processing", "-Werror",
            "-cp", System.getProperty("java.class.path"), "-d", classes.toString()));
        try (Stream<Path> files = Files.walk(EXAMPLES.resolve("src/main/java"))) {
            files.map(Path::toString).filter(file -> file.endsWith(".java")).forEach(compiler::add);
        }
        assertThat(ToolProvider.getSystemJavaCompiler().run(null, null, null, compiler.toArray(String[]::new))).isZero();
        Files.copy(EXAMPLES.resolve("src/main/resources/application.yml"), classes.resolve("application.yml"));

        TestServer server = TestServer.get();
        String[] key = new String[1];
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(KmipKitAutoConfiguration.class))
            .withPropertyValues(server.properties().toArray(String[]::new))
            .run(context -> key[0] = KmipKitAutoConfigurationTest.aesKey(context.getBean(Pool.class)));
        List<String> command = new ArrayList<>(List.of(
            ProcessHandle.current().info().command().orElse("java"),
            "--enable-native-access=ALL-UNNAMED",
            "-Dkmipkit.library.path=" + System.getProperty("kmipkit.library.path"),
            "-cp", classes + File.pathSeparator + System.getProperty("java.class.path"),
            main, "--kmipkit.envelope.key=" + key[0]));
        // The last one given of the same name would be added to the first, not replace it.
        List<String> given = List.of(arguments);
        server.properties().stream().map(property -> "--" + property)
            .filter(property -> given.stream().noneMatch(other -> name(other).equals(name(property))))
            .forEach(command::add);
        command.addAll(given);
        // To a file: a pipe read to its end would have no time limit.
        Path file = Files.createTempFile("kmipkit-spring-example", ".out");
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(file.toFile()).start();
            boolean ended = process.waitFor(60, TimeUnit.SECONDS);
            process.destroyForcibly().waitFor();
            String output = Files.readString(file);
            assertThat(ended).as(output).isTrue();
            assertThat(process.exitValue()).as(output).isZero();
            return output;
        } finally {
            Files.delete(file);
        }
    }

    private static String name(String argument) {
        return argument.substring(0, argument.indexOf('='));
    }
}
