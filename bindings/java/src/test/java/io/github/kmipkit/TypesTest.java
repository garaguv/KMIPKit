package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UsageLimitsUnit;
import io.github.kmipkit.types.CredentialPassword;
import io.github.kmipkit.types.CredentialUsernameAndPassword;
import io.github.kmipkit.types.KeyBlock;
import io.github.kmipkit.types.KeyInformation;
import io.github.kmipkit.types.KeyWrappingSpecification;
import io.github.kmipkit.types.SymmetricKey;
import io.github.kmipkit.types.UsageLimits;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** The structures of KMIP as classes ({@link KmipStructure}). */
class TypesTest {
    record Line(String field, String kind, String value) {}

    record Sample(String type, List<Line> lines, byte[] ttlv) {}

    /** The values of tests/types.txt, which Rust wrote, by name ({@code "Name full"}). */
    static Map<String, Sample> samples() throws IOException {
        Map<String, Sample> samples = new LinkedHashMap<>();
        String name = "";
        List<Line> lines = new ArrayList<>();
        for (String line : Files.readAllLines(
                TestServer.repository().resolve("crates/kmipkit-ffi/tests/types.txt"), StandardCharsets.UTF_8)) {
            if (line.startsWith("[")) {
                name = line.substring(1, line.length() - 1);
                lines = new ArrayList<>();
            } else if (line.startsWith("= ")) {
                samples.put(name, new Sample(name.split(" ")[0], lines, HexFormat.of().parseHex(line.substring(2))));
            } else if (!line.isEmpty() && !line.startsWith("#")) {
                String[] parts = line.split(" ", 3);
                lines.add(new Line(parts[0], parts[1], parts.length > 2 ? parts[2] : ""));
            }
        }
        return samples;
    }

    /** The class of a type; null for the one that is not a {@link KmipStructure}. */
    private static Class<? extends KmipStructure> typeOf(String name) throws ClassNotFoundException {
        if (name.equals("ProtocolVersion")) {
            return null;
        }
        String place = name.equals("CryptographicParameters") ? "" : "types.";
        return Class.forName("io.github.kmipkit." + place + name).asSubclass(KmipStructure.class);
    }

    static List<KmipStructure> oneOfEach() throws ReflectiveOperationException, IOException {
        List<KmipStructure> made = new ArrayList<>();
        for (String type : samples().values().stream().map(Sample::type).distinct().toList()) {
            Class<? extends KmipStructure> c = typeOf(type);
            if (c != null) {
                made.add(c.getDeclaredConstructor().newInstance());
            }
        }
        return made;
    }

    static List<Method> setters(Class<?> type, String field) {
        String name = field.replace("_", "");
        return Arrays.stream(type.getDeclaredMethods())
            .filter(m -> m.getParameterCount() == 1 && m.getName().replace("_", "").equalsIgnoreCase(name)
                && m.getParameterTypes()[0] != String.class | m.getReturnType() == type && !hasId(type, m))
            // Nor the one that takes a structure too: CommonCasesTest has it.
            .filter(m -> m.getParameterTypes()[0] != ItemSource.class)
            .toList();
    }

    /** Whether the method is the one that takes the text of an {@link Id}. */
    private static boolean hasId(Class<?> type, Method method) {
        return method.getParameterTypes()[0] == String.class && Arrays.stream(type.getDeclaredMethods())
            .anyMatch(m -> m.getName().equals(method.getName()) && m.getReturnType() == Id.class);
    }

    private static <T> List<T> list(String value, Function<String, T> of) {
        return Arrays.stream(value.split("\\|")).map(of).toList();
    }

    private static Item item(String hex) {
        return Item.decode(Encoding.TTLV, HexFormat.of().parseHex(hex));
    }

    static KmipStructure build(Map<String, Sample> samples, String name) {
        Sample sample = samples.get(name);
        try {
            Class<? extends KmipStructure> type = typeOf(sample.type());
            KmipStructure made = type.getDeclaredConstructor().newInstance();
            for (Line line : sample.lines()) {
                List<Method> setters = setters(type, line.field());
                assertEquals(1, setters.size(), name + "." + line.field());
                Method setter = setters.get(0);
                assertEquals(made, setter.invoke(made, value(samples, line, setter.getParameterTypes()[0])));
            }
            return made;
        } catch (InvocationTargetException e) {
            throw new AssertionError(name + ": " + e.getCause(), e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(name + ": " + e, e);
        }
    }

    static Object value(Map<String, Sample> samples, Line line, Class<?> type) {
        String value = line.value();
        HexFormat hex = HexFormat.of();
        return switch (line.kind()) {
            case "text" -> value;
            case "texts" -> list(value, each -> each);
            case "bytes" -> hex.parseHex(value);
            case "bytes_list" -> list(value, hex::parseHex);
            case "number" -> type == KmipVersion.class ? (Object) KmipVersion.of(Integer.parseInt(value))
                : type == long.class || type == Long.class ? (Object) Long.valueOf(value)
                : (Object) Integer.parseUnsignedInt(value);
            case "numbers" -> list(value, Integer::parseUnsignedInt);
            case "boolean" -> Boolean.valueOf(value);
            case "id" -> Id.of(value);
            case "ids" -> list(value, Id::of);
            case "nested" -> build(samples, value);
            case "nested_list" -> list(value, each -> build(samples, each));
            case "item" -> item(value);
            case "items" -> list(value, TypesTest::item);
            case "attributes" -> list(value, TypesTest::item).stream()
                .collect(Attributes::new, Attributes::addItem, (a, b) -> { });
            default -> throw new AssertionError("no kind " + line.kind());
        };
    }

    @Test
    void everyStructureIsWrittenAsRustDoesAndReadBack() throws Exception {
        Map<String, Sample> samples = samples();
        assertTrue(samples.size() > 150, samples.size() + " samples");
        for (Map.Entry<String, Sample> each : samples.entrySet()) {
            Class<? extends KmipStructure> type = typeOf(each.getValue().type());
            if (type == null) {
                Item item = Item.decode(Encoding.TTLV, each.getValue().ttlv());
                assertEquals(item, ProtocolVersion.of(item).item());
                continue;
            }
            KmipStructure made = build(samples, each.getKey());
            Item item = made.item();
            assertEquals(HexFormat.of().formatHex(each.getValue().ttlv()),
                HexFormat.of().formatHex(item.encode(Encoding.TTLV)), each.getKey());
            Object read = type.getMethod("of", Item.class).invoke(null, item);
            assertEquals(made.toString(), read.toString(), each.getKey());
            assertEquals(made, read, each.getKey());
            assertEquals(made.hashCode(), read.hashCode(), each.getKey());
            for (Line line : each.getValue().lines()) {
                Method getter = type.getMethod(setters(type, line.field()).get(0).getName());
                Object value = value(samples, line, getter.getReturnType());
                assertTrue(Show.same(value, getter.invoke(read)), each.getKey() + "." + line.field());
            }
        }
    }

    @Test
    void aWrappingSpecificationInARequest() {
        KeyWrappingSpecification wrapping = new KeyWrappingSpecification()
            .wrappingMethod(1)
            .encryptionKeyInformation(new KeyInformation()
                .uniqueIdentifier("wrapping")
                .cryptographicParameters(new CryptographicParameters().blockCipherMode(0xD)))
            .attributeNames(List.of("Name"));
        KeyWrappingSpecification read = KeyWrappingSpecification.of(wrapping.item());
        assertEquals("wrapping", read.encryptionKeyInformation().uniqueIdentifier().text());
        assertEquals(0xD, read.encryptionKeyInformation().cryptographicParameters().blockCipherMode());
        assertEquals(List.of("Name"), read.attributeNames());
        assertEquals(wrapping, read);
    }

    @Test
    void aKeyInTheClearAndItsBytesAreCopies() {
        byte[] bytes = new byte[16];
        SymmetricKey key = new SymmetricKey().keyBlock(new KeyBlock()
            .keyFormatType(KeyFormatType.RAW)
            .keyMaterial(bytes)
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .cryptographicLength(128));
        bytes[0] = 1;
        key.keyBlock().keyMaterial()[1] = 1;
        SymmetricKey read = SymmetricKey.of(key.item());
        assertArrayEquals(new byte[16], read.keyBlock().keyMaterial());
        assertEquals(128, read.keyBlock().cryptographicLength());
        assertTrue(read.toString().contains("keyMaterial=<16 bytes>"), read.toString());
    }

    @Test
    void aPasswordIsNotShown() {
        CredentialUsernameAndPassword credential = new CredentialUsernameAndPassword().username("ana").password("secreto");
        assertEquals("CredentialUsernameAndPassword[username=ana, password=<redacted>]", credential.toString());
        assertEquals("secreto", credential.password());
        assertFalse(new CredentialPassword().password("secreto").toString().contains("secreto"));
        assertNotEquals(credential, new CredentialUsernameAndPassword().username("ana").password("otro"));
    }

    @Test
    void whatHasNoPlaceIsAnErrorThatNamesIt() {
        Item limits = new UsageLimits().total(100).unit(UsageLimitsUnit.BYTE).item();
        assertEquals(100, UsageLimits.of(limits).total());
        List<Item> children = new ArrayList<>(limits.children());
        children.add(Item.integer(0x540001, 7));
        KmipException more = assertThrows(KmipException.class,
            () -> UsageLimits.of(Item.structure(Tag.USAGE_LIMITS, children.toArray(Item[]::new))));
        assertTrue(more.getMessage().contains("540001"), more.getMessage());
        ErrorValues extra = more.values().orElseThrow();
        assertTrue(extra.unexpected() && !extra.missing(), extra.toString());
        KmipException less = assertThrows(KmipException.class,
            () -> UsageLimits.of(Item.structure(Tag.USAGE_LIMITS)));
        assertTrue(less.getMessage().contains("Usage Limits Total"), less.getMessage());
        ErrorValues lacks = less.values().orElseThrow();
        assertTrue(lacks.missing() && !lacks.unexpected(), lacks.toString());
        assertEquals(Tag.USAGE_LIMITS_TOTAL, lacks.tag());
        KmipException other = assertThrows(KmipException.class, () -> UsageLimits.of(Item.structure(Tag.NAME)));
        assertEquals(ErrorKind.INVALID_ARGUMENT, other.kind());
        // A value no version defines is its number.
        assertEquals(0x80000001, UsageLimits.of(new UsageLimits().total(1).unit(0x80000001).item()).unit());
        KmipException nul = assertThrows(KmipException.class,
            () -> new KeyInformation().uniqueIdentifier("a\0b").item());
        assertTrue(nul.getMessage().contains("KeyInformation.uniqueIdentifier"), nul.getMessage());
        KmipException unset = assertThrows(KmipException.class, () -> new KeyInformation().item());
        assertTrue(unset.getMessage().contains("uniqueIdentifier: is required"), unset.getMessage());
    }
}
