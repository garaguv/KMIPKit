package io.github.kmipkit.spring;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.kmipkit.Pool;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

/**
 * The example application (bindings/java-spring-boot/examples) compiles with
 * every warning an error, and runs against the fake server in a Java of its
 * own, its settings on the command line as a reader gives them.
 */
class ExamplesTest {
    /** What the fragments of the page take as given. */
    private static final String IMPORTS = """
        import io.github.kmipkit.*;
        import io.github.kmipkit.spring.*;
        import org.springframework.boot.*;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.context.annotation.Bean;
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
        assertThat(run("KmipKitExample.java", "example.KmipKitExample"))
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
        assertThat(run("fields/FieldEncryptionExample.java", "example.fields.FieldEncryptionExample"))
            .contains("found: ES91 2100 0418 4502 0005 1332").doesNotContain("stored: ES91");
    }

    /** Compiles an example of bindings/java-spring-boot/examples and runs it against the fake server. */
    private static String run(String source, String main) throws Exception {
        Path examples = TestServer.repository().resolve("bindings/java-spring-boot/examples/src/main");
        // The example's own pom, which this test does not run, can be read.
        javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(examples.resolve("../../pom.xml").normalize().toFile());
        Path classes = Files.createTempDirectory("kmipkit-spring-example");
        int compiled = ToolProvider.getSystemJavaCompiler().run(null, null, null, "-Xlint:all,-processing", "-Werror",
            "-cp", System.getProperty("java.class.path"), "-d", classes.toString(),
            examples.resolve("java/example").resolve(source).toString());
        assertThat(compiled).isZero();
        Files.copy(examples.resolve("resources/application.yml"), classes.resolve("application.yml"));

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
        server.properties().forEach(property -> command.add("--" + property));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(process.exitValue()).as(output).isZero();
        return output;
    }
}
