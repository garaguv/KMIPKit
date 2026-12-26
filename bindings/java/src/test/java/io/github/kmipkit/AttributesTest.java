package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.types.UsageLimits;
import org.junit.jupiter.api.Test;

/** The attributes of KMIP by their names: {@link StandardAttributes}. */
class AttributesTest {
    private static Object value(String kind, String text, Class<?> type, Item item) throws Exception {
        return switch (kind) {
            case "text" -> text;
            case "boolean" -> Boolean.valueOf(text);
            case "bytes" -> HexFormat.of().parseHex(text);
            case "date", "long" -> Long.valueOf(text);
            case "structure" -> type.getMethod("of", Item.class).invoke(null, item);
            default -> Integer.valueOf(text);
        };
    }

    /** Each line of tests/attributes.txt, which Rust wrote: added, compared and read back. */
    @Test
    void everyAttributeIsAddedByItsNameAndReadBack() throws Exception {
        List<String> lines = Files.readAllLines(
            TestServer.repository().resolve("crates/kmipkit-ffi/tests/attributes.txt"), StandardCharsets.UTF_8);
        int seen = 0;
        for (String line : lines) {
            if (line.startsWith("#")) {
                continue;
            }
            seen++;
            String[] parts = line.split("\t");
            String name = parts[0];
            if (name.equals("Name")) {
                continue; // what it reads is its text, and has tests of its own
            }
            Method adder = Arrays.stream(StandardAttributes.class.getDeclaredMethods())
                .filter(each -> each.getName().equals("add" + name)).findFirst().orElseThrow();
            Method reader = StandardAttributes.class.getMethod(name.substring(0, 1).toLowerCase() + name.substring(1));
            Attributes attributes = new Attributes();
            assertNull(reader.invoke(attributes), name);
            Item item = Item.decode(Encoding.TTLV, HexFormat.of().parseHex(parts[4]));
            Object value = value(parts[2], parts[3], adder.getParameterTypes()[0], item);
            assertSame(attributes, adder.invoke(attributes, value), name);
            assertEquals(1, attributes.size(), name);
            assertEquals(parts[4], HexFormat.of().withUpperCase()
                .formatHex(attributes.at(0).encode(Encoding.TTLV)), name);
            assertTrue(Show.same(value, reader.invoke(attributes)), name);
        }
        assertEquals(122, seen);
    }

    @Test
    void theFirstIsReadAndOneOfAnotherTypeIsNot() {
        Attributes attributes = new Attributes().addComment("one").addComment("two")
            .addText(Tag.ACTIVATION_DATE, "soon");
        assertEquals("one", attributes.comment());
        assertEquals(2, attributes.all(Tag.COMMENT).size());
        assertNull(attributes.activationDate());
        assertEquals("soon", attributes.first(Tag.ACTIVATION_DATE).textValue());
    }

    @Test
    void aStructureThatCannotBeReadIsAnErrorThatNamesIt() {
        Attributes attributes = new Attributes().addItem(Item.structure(Tag.DIGEST));
        KmipException refused = assertThrows(KmipException.class, attributes::digest);
        assertTrue(refused.getMessage().contains("Hashing Algorithm"), refused.getMessage());
        assertThrows(RuntimeException.class, () -> attributes.addUsageLimits(new UsageLimits()));
        assertEquals(1, attributes.size());
    }
}
