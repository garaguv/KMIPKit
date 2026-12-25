package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;

/**
 * What the guide (docs/java/agility.md) and the README of the package show
 * is what the package has: every block of Java compiles with every warning
 * an error; a block marked {@code <!-- java-example: path#part -->} is that
 * part of the example, to the letter (the lines between {@code // [part]}
 * and {@code // [/part]}, less their indent); every relative link leads to
 * a file that exists. The core's tests do the same for its pages.
 */
class GuideTest {
    static final List<String> PAGES = List.of("docs/java/agility.md", "bindings/java-agility/README.md");

    private static final Pattern BLOCK = Pattern.compile(
        "(?:^<!-- ([^\\n]*?) -->\\n)?^```([A-Za-z0-9]*)\\n(.*?)^```$", Pattern.DOTALL | Pattern.MULTILINE);

    /** What a fragment of the guide takes as given. */
    private static final String GIVEN = "Client client, Guard guard, AsyncPool pool";

    record Block(String mark, String language, String text) {}

    static List<Block> blocks(String page) throws IOException {
        String text = Files.readString(TestServer.repository().resolve(page)).replace("\r\n", "\n");
        List<Block> blocks = new ArrayList<>();
        Matcher found = BLOCK.matcher(text);
        while (found.find()) {
            blocks.add(new Block(found.group(1), found.group(2), found.group(3)));
        }
        return blocks;
    }

    /** The part {@code part} of the file {@code path}, less its indent. */
    static String part(String path, String part) throws IOException {
        List<String> lines = Files.readString(TestServer.repository().resolve(path)).replace("\r\n", "\n").lines().toList();
        int start = -1;
        int end = -1;
        for (int index = 0; index < lines.size(); index++) {
            String line = lines.get(index).strip();
            if (line.equals("// [" + part + "]")) {
                start = index + 1;
            } else if (line.equals("// [/" + part + "]")) {
                end = index;
            }
        }
        assertTrue(start >= 0 && end >= start, path + " has no part " + part);
        List<String> kept = lines.subList(start, end);
        int indent = kept.stream().filter(line -> !line.isBlank())
            .mapToInt(line -> line.length() - line.stripLeading().length()).min().orElse(0);
        StringBuilder text = new StringBuilder();
        for (String line : kept) {
            text.append(line.isBlank() ? "" : line.substring(indent)).append('\n');
        }
        return text.toString();
    }

    @Test
    void theExamplesShownAreTheExamples() throws IOException {
        int count = 0;
        for (String page : PAGES) {
            for (Block block : blocks(page)) {
                if (block.mark() != null && block.mark().startsWith("java-example: ")) {
                    String[] target = block.mark().substring("java-example: ".length()).split("#");
                    assertEquals(part(target[0], target[1]), block.text(), page + ": " + block.mark());
                    count++;
                }
            }
        }
        assertTrue(count >= 6, "the guide shows the examples");
    }

    @Test
    void theJavaOfEveryPageCompiles() throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        Path directory = Files.createTempDirectory("kmipkit-agility-guide");
        StringBuilder guide = new StringBuilder("""
            import io.github.kmipkit.*;
            import io.github.kmipkit.agility.*;
            import io.github.kmipkit.agility.Connection;
            import java.nio.file.Path;
            import java.time.Duration;
            import java.util.List;
            class Guide {
            """);
        int count = 0;
        for (String page : PAGES) {
            for (Block block : blocks(page)) {
                if (block.language().equals("java") && block.mark() == null) {
                    guide.append("    static void block").append(count++).append('(').append(GIVEN)
                        .append(") {\n").append(block.text()).append("    }\n");
                }
            }
        }
        guide.append("}\n");
        Path source = directory.resolve("Guide.java");
        Files.writeString(source, guide);
        int status = compiler.run(null, null, null, "-Xlint:all", "-Werror", "-proc:none",
            "-cp", System.getProperty("java.class.path"), "-d", directory.toString(), source.toString());
        assertEquals(0, status, guide.toString());
        assertTrue(count >= 2);
    }

    @Test
    void everyLinkLeadsSomewhere() throws IOException {
        Pattern link = Pattern.compile("\\]\\(([^)#\\s]+)(?:#[^)]*)?\\)");
        for (String page : PAGES) {
            String text = Files.readString(TestServer.repository().resolve(page));
            Matcher found = link.matcher(text);
            while (found.find()) {
                String target = found.group(1);
                if (target.contains("://")) {
                    continue;
                }
                Path file = TestServer.repository().resolve(page).getParent().resolve(target).normalize();
                assertTrue(Files.exists(file), page + " links to " + target + ", which does not exist");
            }
        }
    }
}
