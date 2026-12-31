package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import org.junit.jupiter.api.Test;

/**
 * What the documentation of the binding shows is what the binding has: the
 * guide (docs/java.md and the pages of docs/java/), the READMEs of the
 * binding and of its examples, and the README of the battery
 * ({@link Docs#pages()}).
 *
 * <ul>
 *   <li>Every block of Java compiles, with every warning an error, so that no
 *       page can show a method that does not exist or a field that was
 *       renamed.
 *   <li>A block marked as an example is that example, to the letter.
 *   <li>The pages that say they list everything do: every operation, every
 *       setting, every kind of error.
 *   <li>An error shown after {@code <!-- error: case -->} is what the library
 *       says when the case is reproduced against the test server: its
 *       message and its hint, with the names of Java in it. After
 *       {@code <!-- error-hint: case -->}, whose message has the text of
 *       OpenSSL or of the system, only the hint.
 *   <li>Every relative link leads to a file that exists, and to a heading of
 *       it if it names one.
 * </ul>
 *
 * <p>How a block of Java is compiled: one that declares a class is compiled
 * as it is. One that declares methods ({@code static ...}) goes into a class
 * of its own page. Any other is the body of a method that has what the guide
 * takes as given ({@link #GIVEN}).
 */
class GuideTest {
    private static final String IMPORTS = """
        import io.github.kmipkit.*;
        import io.github.kmipkit.spec.*;
        import io.github.kmipkit.types.*;
        import io.github.kmipkit.vendors.*;
        import java.nio.charset.StandardCharsets;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.time.Duration;
        import java.util.ArrayList;
        import java.util.Arrays;
        import java.util.List;
        import java.util.Optional;
        import java.util.concurrent.CompletableFuture;
        import java.util.concurrent.CompletionException;
        import java.util.concurrent.Executor;
        import java.util.concurrent.ExecutorService;
        import java.util.concurrent.Executors;
        import java.util.concurrent.Future;
        import java.util.concurrent.Semaphore;
        import java.util.function.Function;
        """;

    /** What a fragment of the guide takes as given (docs/java.md says so). */
    private static final String GIVEN = "Client client, ClientOptions options, String key, String privateKey, "
        + "String publicKey, String certificate, String wrappingKey, byte[] data, byte[] signature, Handler handler";

    @Test
    void theJavaOfEveryPageCompiles() throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        Path directory = Files.createTempDirectory("kmipkit-guide");
        try {
            compileEveryPage(compiler, directory);
        } finally {
            TestServer.deleteTree(directory);
        }
    }

    private static void compileEveryPage(JavaCompiler compiler, Path directory) throws IOException {
        StringBuilder failures = new StringBuilder();
        int count = 0;
        int number = 0;
        for (String page : Docs.pages()) {
            // Each page is compiled apart: two pages may name a class alike.
            Path sources = directory.resolve("page" + number++);
            Files.createDirectories(sources);
            List<Path> files = new ArrayList<>();
            StringBuilder guideClass = new StringBuilder(IMPORTS).append("\nclass Guide {\n");
            for (Docs.Block block : Docs.blocks(page)) {
                if (!block.language().equals("java") || block.marked("java-example") != null) {
                    continue;
                }
                count++;
                String text = block.text();
                Matcher declared = Pattern.compile("(?m)^(?:public )?(?:final )?class (\\w+)").matcher(text);
                if (declared.find()) {
                    Path source = sources.resolve(declared.group(1) + ".java");
                    assertFalse(Files.exists(source), () -> block.where() + ": a second class " + declared.group(1));
                    Files.writeString(source, text);
                    files.add(source);
                } else if (text.startsWith("static ")) {
                    guideClass.append("// ").append(block.where()).append('\n').append(text).append('\n');
                } else {
                    guideClass.append("// ").append(block.where()).append('\n')
                        .append("void line").append(block.line()).append('(').append(GIVEN)
                        .append(") throws Exception {\n").append(text).append("}\n");
                }
            }
            Path guide = sources.resolve("Guide.java");
            Files.writeString(guide, guideClass.append("}\n"));
            files.add(guide);

            DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
            StringWriter messages = new StringWriter();
            try (StandardJavaFileManager manager = compiler.getStandardFileManager(diagnostics, null, null)) {
                List<String> options = List.of(
                    "-Xlint:all", "-Werror",
                    "-classpath", System.getProperty("java.class.path"),
                    "-d", sources.resolve("classes").toString());
                boolean compiled = compiler.getTask(messages, manager, diagnostics, options, null,
                    manager.getJavaFileObjectsFromPaths(files)).call();
                if (!compiled) {
                    failures.append("the Java of ").append(page).append(" does not compile:\n")
                        .append(messages);
                    diagnostics.getDiagnostics().forEach(diagnostic -> failures.append(diagnostic).append('\n'));
                }
            }
        }
        assertTrue(failures.isEmpty(), failures::toString);
        assertTrue(count >= 40, "the guide has its examples in ```java blocks: " + count);
    }

    /** A fence that is not at the start of its line would hide its block from these tests. */
    @Test
    void everyFenceStartsItsLine() throws IOException {
        for (String page : Docs.pages()) {
            Matcher indented = Pattern.compile("(?m)^[ \\t>]+```").matcher(Docs.read(page));
            assertFalse(indented.find(), () -> page + " has a fence that does not start its line");
            long fences = Docs.read(page).lines().filter(line -> line.startsWith("```")).count();
            assertEquals(0, fences % 2, () -> page + " has a fence that is not closed");
        }
    }

    @Test
    void anExampleShownIsTheExample() throws IOException {
        int shown = 0;
        for (String page : Docs.pages()) {
            for (Docs.Block block : Docs.blocks(page)) {
                String example = block.marked("java-example");
                if (example != null) {
                    shown++;
                    assertEquals(Docs.read(example), block.text(),
                        () -> block.where() + " is not " + example + " as it is now");
                }
            }
        }
        assertTrue(shown >= 1, "the guide shows the quickstart");
    }

    /** The names of the public methods of a class that return it: its fluent setters. */
    private static Set<String> setters(Class<?> type) {
        Set<String> names = new TreeSet<>();
        for (Method method : type.getDeclaredMethods()) {
            if (Modifier.isPublic(method.getModifiers()) && method.getReturnType() == type
                && method.getParameterCount() > 0) {
                names.add(method.getName());
            }
        }
        return names;
    }

    private static void assertNames(String page, Set<String> names, String before, String after) throws IOException {
        String text = Docs.read(page);
        List<String> missing = new ArrayList<>();
        for (String name : names) {
            if (!text.contains(before + name + after)) {
                missing.add(before + name + after);
            }
        }
        assertTrue(missing.isEmpty(), () -> page + " does not have " + missing);
    }

    @Test
    void theOperationsPageHasEveryOperation() throws IOException {
        Set<String> operations = new TreeSet<>();
        for (Method method : Operations.class.getDeclaredMethods()) {
            if (method.isDefault()) {
                operations.add(method.getName());
            }
        }
        assertTrue(operations.size() >= 60, operations::toString);
        assertNames("docs/java/operations.md", operations, "client.", "(new ");
    }

    /**
     * The page of the shortcuts has each start of docs/rust/shortcuts.md under its
     * Rust name and its Java name, each method of the classes the starts
     * return, and each of those classes.
     */
    @Test
    void theShortcutsPageHasEveryShortcut() throws IOException {
        String page = "docs/java/shortcuts.md";
        Set<String> rust = new TreeSet<>();
        Set<String> starts = new TreeSet<>();
        for (String name : ShortcutsTest.startsInJava()) {
            starts.add(name);
        }
        for (Method method : Shortcuts.class.getDeclaredMethods()) {
            if (method.isDefault()) {
                assertTrue(starts.contains(method.getName()) || ShortcutsTest.DAILY.contains(method.getName()), () -> method.getName() + " is not in ShortcutsTest");
            }
        }
        assertNames(page, starts, "`client.", "(");
        assertNames(page, ShortcutsTest.DAILY, "`client.", "(");
        Set<Class<?>> classes = new HashSet<>();
        Set<String> methods = new TreeSet<>();
        for (Method start : Shortcuts.class.getDeclaredMethods()) {
            for (Class<?> type = start.getReturnType(); Shortcut.class.isAssignableFrom(type); type = type.getSuperclass()) {
                classes.add(type);
            }
        }
        for (Class<?> type : classes) {
            for (Method method : type.getDeclaredMethods()) {
                if (Modifier.isPublic(method.getModifiers()) && !method.getName().equals("toString")) {
                    methods.add(method.getName());
                }
            }
        }
        assertTrue(methods.containsAll(ShortcutsTest.refinementsInJava()), methods::toString);
        assertNames(page, methods, "`.", "(");
        Set<String> names = new TreeSet<>();
        classes.forEach(type -> names.add(type.getSimpleName()));
        names.add("Shortcuts");
        names.add("AsyncShortcuts");
        assertNames(page, names, "`", "");
        String text = Docs.read(page);
        for (String start : ShortcutsTest.startsInJava()) {
            // The Rust name: create_aes_key for createAesKey.
            rust.add(start.replaceAll("([A-Z])", "_$1").toLowerCase(java.util.Locale.ROOT));
        }
        List<String> missing = rust.stream().filter(name -> !text.contains("| `" + name + "(")).toList();
        assertTrue(missing.isEmpty(), () -> page + " does not have the Rust names " + missing);
    }

    @Test
    void theSettingsPageHasEverySetting() throws IOException {
        assertNames("docs/java/settings.md", setters(ClientOptions.class), "`", "(");
        assertNames("docs/java/settings.md", setters(ListenerOptions.class), "`", "(");
        assertNames("docs/java/settings.md", setters(Call.class), "`", "(");
    }

    @Test
    void theErrorsPageHasEveryKind() throws IOException {
        Set<String> kinds = new TreeSet<>();
        for (ErrorKind kind : ErrorKind.values()) {
            kinds.add(kind.name());
        }
        assertNames("docs/java/errors.md", kinds, "`", "`");
    }

    // ---- Errors

    /** What a case throws; it must throw a {@link KmipException}. */
    private static KmipException failure(String name, Runnable reproduce) {
        try {
            reproduce.run();
        } catch (KmipException error) {
            return error;
        }
        throw new AssertionError(name + " did not fail");
    }

    private static void connect(ClientOptions options) {
        try (Client client = Client.connect(options)) {
            client.discoverVersions(new DiscoverVersionsRequest());
        }
    }

    /** The cases the pages show, by the name of their marker. */
    private static Map<String, Runnable> errorCases(TestServer server) {
        Map<String, Runnable> cases = new TreeMap<>();
        cases.put("untrusted", () -> connect(new ClientOptions().host("localhost").port(server.port)));
        cases.put("mismatch", () -> connect(server.options().host("127.0.0.1")));
        cases.put("unreadable", () -> connect(server.options().caFile(server.file("there-is-no-such-file.pem"))));
        cases.put("refused", () -> connect(server.options().host("127.0.0.1").port(1)));
        cases.put("wrong-port", () -> connect(server.options().port(server.httpsPort).timeout(Duration.ofSeconds(1))));
        cases.put("closed", () -> connect(server.options().https(true)));
        cases.put("not-found", () -> connect(server.options().port(server.httpsPort).https(true).httpsPath("/nothing")));
        cases.put("not-in-version", () -> {
            try (Client client = Client.connect(server.options())) {
                client.deactivate(new DeactivateRequest().uniqueIdentifier("x"));
            }
        });
        cases.put("not-supported", () -> {
            try (Client client = Client.connect(server.options())) {
                client.check(new CheckRequest().uniqueIdentifier("nothing"));
            }
        });
        cases.put("not-found-object", () -> {
            try (Client client = Client.connect(server.options())) {
                client.get(new GetRequest().uniqueIdentifier("nothing"));
            }
        });
        cases.put("no-such-object", () -> {
            try (Client client = Client.connect(server.options())) {
                client.get(new GetRequest().uniqueIdentifier("there is no such object"));
            }
        });
        // The echo server answers with the request itself: a name that says
        // "invalid" next to a mask is what a server that reads masks only as
        // numbers says, as far as the library can tell.
        cases.put("mask-form", () -> {
            try (Client client = Client.connect(server.echoOptions(Encoding.JSON))) {
                client.create(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
                    .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
                    .addName("invalid mask")));
            }
        });
        // The server whose answers cannot be read: JSON that is not KMIP.
        cases.put("unread-answer", () -> {
            try (Client client = Client.connect(server.unreadableOptions(Encoding.JSON))) {
                client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            }
        });
        // The server whose answers name another object than the request did.
        cases.put("other-identifier", () -> {
            try (Client client = Client.connect(server.otherIdentifierOptions())) {
                String id = client.create(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
                    .attributes(new Attributes()
                        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)))
                    .uniqueIdentifier().text();
                try {
                    client.get(new GetRequest().uniqueIdentifier(id));
                } finally {
                    client.send(new DestroyRequest().uniqueIdentifier(id),
                        new Call().identifierCheck(IdentifierCheck.OFF));
                }
            }
        });
        cases.put("request-hook", () -> {
            RequestHook noDestroy = message -> RequestHookTest.operationsOf(message).contains(
                io.github.kmipkit.spec.Operation.DESTROY)
                ? Verdict.refuse("this program never destroys keys")
                : Verdict.send();
            try (Client client = Client.connect(server.options().requestHook(noDestroy))) {
                client.destroy("nothing").send();
            }
        });
        cases.put("unknown-profile", () -> Profile.find("Cosmian KMS", "5.31.0"));
        cases.put("pool", () -> {
            try (Pool pool = Pool.open(server.options().poolWait(Duration.ofMillis(200)), 1);
                 Client first = pool.acquire();
                 Client second = pool.acquire()) {
                // Not reached: the second waits for the first, which is not given back.
                first.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
                second.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            }
        });
        return cases;
    }

    @Test
    void theErrorsShownAreWhatTheLibrarySays() throws IOException {
        Map<String, Runnable> cases = errorCases(TestServer.get());
        Set<String> shown = new TreeSet<>();
        List<String> wrong = new ArrayList<>();
        for (String page : Docs.pages()) {
            for (Docs.Block block : Docs.blocks(page)) {
                String exact = block.marked("error");
                String name = exact != null ? exact : block.marked("error-hint");
                if (name == null) {
                    continue;
                }
                Runnable reproduce = cases.get(name);
                assertNotNull(reproduce, () -> block.where() + ": no case called " + name);
                shown.add(name);
                KmipException error = failure(name, reproduce);
                List<String> lines = block.text().lines().toList();
                String hint = lines.stream().filter(line -> line.startsWith("hint: ")).findFirst().orElse(null);
                String expected = error.hint() == null ? null : "hint: " + error.hint();
                if (!java.util.Objects.equals(expected, hint)) {
                    wrong.add(block.where() + ": the hint is now\n  " + expected);
                }
                if (exact != null && !lines.get(0).equals("error: " + error.getMessage())) {
                    wrong.add(block.where() + ": the message is now\n  error: " + error.getMessage());
                }
            }
        }
        assertTrue(wrong.isEmpty(), () -> String.join("\n", wrong));
        assertEquals(cases.keySet(), shown, "every case is shown");
    }

    // ---- Links

    private static final Pattern LINK = Pattern.compile("(?<!!)\\[(?:[^\\]\\[]|\\[[^\\]]*\\])*\\]\\(([^)\\s]+)\\)");

    /** A page without its fenced blocks and its inline code: where links are links. */
    private static String prose(String text) {
        return text.replaceAll("(?ms)^```.*?^```$", "").replaceAll("`[^`\\n]*`", "``");
    }

    /** The anchors GitHub gives the headings of a page. */
    private static Set<String> anchors(String text) {
        Set<String> anchors = new HashSet<>();
        Map<String, Integer> seen = new HashMap<>();
        Matcher heading = Pattern.compile("(?m)^#{1,6}\\s+(.*?)\\s*$").matcher(text.replaceAll("(?ms)^```.*?^```$", ""));
        while (heading.find()) {
            String title = heading.group(1)
                .replaceAll("\\[([^\\]]*)\\]\\([^)]*\\)", "$1")
                .replaceAll("[`*]", "")
                .toLowerCase(java.util.Locale.ROOT);
            StringBuilder slug = new StringBuilder();
            for (int point : Normalizer.normalize(title, Normalizer.Form.NFC).codePoints().toArray()) {
                if (Character.isLetterOrDigit(point) || point == '-' || point == '_') {
                    slug.appendCodePoint(point);
                } else if (point == ' ') {
                    slug.append('-');
                }
            }
            int count = seen.merge(slug.toString(), 1, Integer::sum);
            anchors.add(count == 1 ? slug.toString() : slug + "-" + (count - 1));
        }
        return anchors;
    }

    @Test
    void everyRelativeLinkLeadsSomewhere() throws IOException {
        Path repository = TestServer.repository();
        List<String> broken = new ArrayList<>();
        int links = 0;
        for (String page : Docs.pages()) {
            Matcher link = LINK.matcher(prose(Docs.read(page)));
            while (link.find()) {
                String target = link.group(1);
                if (target.matches("^[a-z][a-z0-9+.-]*:.*")) {
                    continue; // https:, mailto:
                }
                links++;
                int hash = target.indexOf('#');
                String file = hash < 0 ? target : target.substring(0, hash);
                String anchor = hash < 0 ? null : target.substring(hash + 1);
                Path from = repository.resolve(page).getParent();
                Path to = file.isEmpty() ? repository.resolve(page) : from.resolve(file).normalize();
                if (!Files.exists(to)) {
                    broken.add(page + ": " + target + " (no such file)");
                } else if (anchor != null && Files.isRegularFile(to) && to.toString().endsWith(".md")
                    && !anchors(Files.readString(to).replace("\r\n", "\n")).contains(anchor)) {
                    broken.add(page + ": " + target + " (no such heading)");
                }
            }
        }
        assertTrue(broken.isEmpty(), () -> String.join("\n", broken));
        assertTrue(links >= 100, "the pages link to each other: " + links);
    }
}
