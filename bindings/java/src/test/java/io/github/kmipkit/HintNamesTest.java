package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Every hint the library gives, as C writes it ({@code
 * crates/kmipkit-ffi/tests/hints.txt}, kept by the tests of the C library),
 * read with the names of Java: nothing of C or Rust is left, and every
 * {@code Class.member} it names is public in this jar.
 */
class HintNamesTest {
    private static final Pattern CODE = Pattern.compile("`([^`]*)`");
    private static final Pattern SNAKE = Pattern.compile("\\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\\b");
    private static final Pattern MEMBER = Pattern.compile("\\b([A-Z][A-Za-z0-9]*)\\.([A-Za-z_][A-Za-z0-9_]*)");
    private static final String[] PACKAGES = {"io.github.kmipkit", "io.github.kmipkit.spec",
        "io.github.kmipkit.types", "io.github.kmipkit.vendors"};

    static List<String> hintsInC() throws IOException {
        Path file = TestServer.repository().resolve("crates/kmipkit-ffi/tests/hints.txt");
        List<String> hints = new ArrayList<>();
        for (String line : Files.readAllLines(file)) {
            if (!line.isBlank() && !line.startsWith("#")) {
                hints.add(line);
            }
        }
        return hints;
    }

    @Test
    void everyHintNamesOnlyJava() throws IOException {
        List<String> hints = hintsInC();
        assertTrue(hints.size() >= 30, "hints.txt has " + hints.size() + " hints");
        List<String> leaks = new ArrayList<>();
        for (String c : hints) {
            String java = CNames.translate(c);
            leaks.addAll(leaks(java));
        }
        assertEquals(List.of(), leaks);
    }

    /** What a text names that this jar does not have. */
    static List<String> leaks(String text) {
        List<String> found = new ArrayList<>();
        for (String bad : new String[] {"kmip_", "KMIP_", "::"}) {
            if (text.contains(bad)) {
                found.add(bad + " in: " + text);
            }
        }
        Matcher code = CODE.matcher(text);
        while (code.find()) {
            String inside = code.group(1);
            if (inside.contains(" = ")) {
                found.add("an assignment, `" + inside + "`, in: " + text);
            }
            Matcher snake = SNAKE.matcher(inside.replaceAll("\"[^\"]*\"", ""));
            while (snake.find()) {
                found.add("`" + snake.group() + "` in: " + text);
            }
            Matcher member = MEMBER.matcher(inside);
            while (member.find()) {
                if (!exists(member.group(1), member.group(2))) {
                    found.add(member.group() + " in: " + text);
                }
            }
        }
        return found;
    }

    private static boolean exists(String className, String member) {
        for (String pkg : PACKAGES) {
            Class<?> type;
            try {
                type = Class.forName(pkg + "." + className);
            } catch (ClassNotFoundException absent) {
                continue;
            }
            if (!Modifier.isPublic(type.getModifiers())) {
                return false;
            }
            return Arrays.stream(type.getMethods()).anyMatch(m -> m.getName().equals(member))
                || Arrays.stream(type.getFields()).anyMatch(f -> f.getName().equals(member))
                || Arrays.stream(type.getClasses()).anyMatch(c -> c.getSimpleName().equals(member));
        }
        return false;
    }

    @Test
    void theCheckFindsWhatIsNotJava() {
        assertFalse(leaks("`ClientOptions.unreadableAttributes = UnreadableAttributes.KEEP` then `unread_attributes`").isEmpty());
        assertFalse(leaks("`Client.noSuchMethod`").isEmpty());
        assertFalse(leaks("`kmip_locate`").isEmpty());
        assertEquals(List.of(), leaks("`Client.locate`, `UnreadableAttributes.KEEP`, `Profile.find(\"Cosmian KMS\", \"5.30.0\")`"));
    }
}
