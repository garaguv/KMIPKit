package io.github.kmipkit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The pages of the Java binding's documentation, as the tests read them:
 * the guide (docs/java.md and docs/java/, with the page of each operation in
 * docs/java/operations/), the READMEs of the binding and of its examples, and
 * the README of the battery written with it.
 *
 * <p>A page is read with its line ends made {@code \n} (git on Windows may
 * check it out with CRLF) and its paths resolved from the repository, so
 * that the checks say the same on every system.
 */
final class Docs {
    private Docs() {}

    /**
     * A fenced block of a page.
     *
     * @param page the page it is in, relative to the repository, with {@code /}
     * @param line the line of its opening fence, from 1
     * @param language what follows the fence ({@code java}, {@code text}...), or ""
     * @param marker the HTML comment on the line before the fence
     *     ({@code java-example: path}, {@code output: Name}), or null
     * @param text what is inside
     */
    record Block(String page, int line, String language, String marker, String text) {
        /** The value of a marker of this kind ({@code "java-example"}), or null. */
        String marked(String kind) {
            String prefix = kind + ":";
            return marker != null && marker.startsWith(prefix) ? marker.substring(prefix.length()).trim() : null;
        }

        String where() {
            return page + ":" + line;
        }
    }

    private static final Pattern BLOCK = Pattern.compile(
        "(?:^<!-- ([^\\n]*?) -->\\n)?^```([A-Za-z0-9]*)\\n(.*?)^```$", Pattern.DOTALL | Pattern.MULTILINE);

    /** The pages, relative to the repository, with {@code /} on every system. */
    static List<String> pages() throws IOException {
        Path repository = TestServer.repository();
        List<String> pages = new ArrayList<>();
        pages.add("docs/java.md");
        try (Stream<Path> files = Files.walk(repository.resolve("docs/java"))) {
            files.map(path -> repository.relativize(path).toString().replace('\\', '/'))
                .filter(name -> name.endsWith(".md"))
                // The pages of other packages, kmipkit-agility and the starter: their own tests read them.
                .filter(name -> !List.of("docs/java/agility.md", "docs/java/field-encryption.md", "docs/java/spring-boot.md")
                    .contains(name))
                .sorted()
                .forEach(pages::add);
        }
        pages.add("bindings/java/README.md");
        pages.add("bindings/java/examples/README.md");
        pages.add("verifications/runners/java/README.md");
        return pages;
    }

    /** A file of the repository as text, its line ends made {@code \n}. */
    static String read(String relative) throws IOException {
        return Files.readString(TestServer.repository().resolve(relative)).replace("\r\n", "\n");
    }

    /** The fenced blocks of a page, in order. */
    static List<Block> blocks(String page) throws IOException {
        String text = read(page);
        List<Block> blocks = new ArrayList<>();
        Matcher matcher = BLOCK.matcher(text);
        while (matcher.find()) {
            int fence = matcher.start(2) - 3;
            int line = 1 + (int) text.substring(0, fence).chars().filter(c -> c == '\n').count();
            blocks.add(new Block(page, line, matcher.group(2), matcher.group(1), matcher.group(3)));
        }
        return blocks;
    }

    /** The block of a page that follows the marker {@code kind: value}. */
    static Block marked(String page, String kind, String value) throws IOException {
        for (Block block : blocks(page)) {
            if (value.equals(block.marked(kind))) {
                return block;
            }
        }
        throw new AssertionError(page + " has no block after <!-- " + kind + ": " + value + " -->");
    }
}
