package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The structures of the binding have the layout C gives the header's, computed
 * here from the header with the rules of C on a 64-bit system, without a C
 * compiler: a second reading, independent of the generator's.
 */
class LayoutTest {
    private static final Pattern STRUCT = Pattern.compile("typedef struct (\\w+) \\{(.*?)\\} \\1;", Pattern.DOTALL);
    private static final Pattern FUNCTION_TYPE = Pattern.compile("typedef \\w+ \\(\\*(\\w+)\\)");
    private static final Pattern FUNCTION_FIELD = Pattern.compile("\\(\\*(\\w+)\\)");
    private static final Pattern WORD = Pattern.compile("\\w+");

    private record CField(String name, String type, boolean pointer) {}

    private record CLayout(long size, long align, Map<String, Long> offsets) {}

    private final Map<String, List<CField>> structs = new LinkedHashMap<>();
    private final Set<String> functionTypes = new HashSet<>();
    private final Map<String, CLayout> computed = new HashMap<>();

    private void parse(Path header) throws IOException {
        String text = Files.readString(header).replace("\r\n", "\n")
            .replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\n]*", "");
        Matcher function = FUNCTION_TYPE.matcher(text);
        while (function.find()) {
            functionTypes.add(function.group(1));
        }
        Matcher struct = STRUCT.matcher(text);
        while (struct.find()) {
            List<CField> fields = new ArrayList<>();
            for (String declaration : struct.group(2).split(";")) {
                String d = declaration.trim();
                if (d.isEmpty()) {
                    continue;
                }
                Matcher pointerToFunction = FUNCTION_FIELD.matcher(d);
                if (pointerToFunction.find()) {
                    fields.add(new CField(pointerToFunction.group(1), "void", true));
                    continue;
                }
                List<String> words = new ArrayList<>();
                Matcher word = WORD.matcher(d);
                while (word.find()) {
                    if (!word.group().equals("const")) {
                        words.add(word.group());
                    }
                }
                String type = words.get(0);
                fields.add(new CField(words.get(words.size() - 1), type, d.contains("*") || functionTypes.contains(type)));
            }
            structs.put(struct.group(1), fields);
        }
    }

    private CLayout layout(String struct) {
        CLayout known = computed.get(struct);
        if (known != null) {
            return known;
        }
        List<CField> fields = structs.get(struct);
        assertNotNull(fields, "no structure " + struct + " in the header");
        long offset = 0;
        long align = 1;
        Map<String, Long> offsets = new LinkedHashMap<>();
        for (CField field : fields) {
            long[] sizeAndAlign = sizeAndAlign(field);
            offset = (offset + sizeAndAlign[1] - 1) / sizeAndAlign[1] * sizeAndAlign[1];
            offsets.put(field.name(), offset);
            offset += sizeAndAlign[0];
            align = Math.max(align, sizeAndAlign[1]);
        }
        CLayout result = new CLayout((offset + align - 1) / align * align, align, offsets);
        computed.put(struct, result);
        return result;
    }

    private long[] sizeAndAlign(CField field) {
        if (field.pointer()) {
            return new long[] {8, 8};
        }
        return switch (field.type()) {
            case "size_t", "int64_t", "uint64_t" -> new long[] {8, 8};
            case "uint32_t", "int32_t", "kmip_status" -> new long[] {4, 4};
            case "uint16_t", "int16_t" -> new long[] {2, 2};
            case "uint8_t", "int8_t", "bool", "char" -> new long[] {1, 1};
            default -> {
                CLayout nested = layout(field.type());
                yield new long[] {nested.size(), nested.align()};
            }
        };
    }

    /** Every structure layout of the binding: Structs, and each operation's. */
    private static List<StructLayout> javaLayouts() throws ReflectiveOperationException {
        List<StructLayout> layouts = new ArrayList<>();
        for (Field field : Structs.class.getDeclaredFields()) {
            if (field.getType() == StructLayout.class) {
                field.setAccessible(true);
                layouts.add((StructLayout) field.get(null));
            }
        }
        Set<Class<?>> classes = new HashSet<>();
        for (Method method : Operations.class.getMethods()) {
            if (method.getParameterCount() == 1 && Request.class.isAssignableFrom(method.getParameterTypes()[0])
                && method.getParameterTypes()[0] != Request.class) {
                classes.add(method.getParameterTypes()[0]);
                classes.add(method.getReturnType());
            }
        }
        for (Class<?> c : classes) {
            Field field = c.getDeclaredField("LAYOUT");
            field.setAccessible(true);
            layouts.add((StructLayout) field.get(null));
        }
        return layouts;
    }

    @Test
    void theStructuresAreLaidOutAsInTheHeader() throws Exception {
        assumeTrue(ValueLayout.ADDRESS.byteSize() == 8, "the rules here are those of a 64-bit system");
        Path include = TestServer.repository().resolve("crates/kmipkit-ffi/include");
        assumeTrue(Files.isDirectory(include), "the C headers are not here");
        parse(include.resolve("kmipkit.h"));
        parse(include.resolve("kmipkit_operations.h"));
        assertTrue(structs.size() > 100, "read " + structs.size() + " structures");

        int checked = 0;
        for (StructLayout java : javaLayouts()) {
            String name = java.name().orElseThrow();
            CLayout c = layout(name);
            assertEquals(c.size(), java.byteSize(), name + ": size");
            for (MemoryLayout member : java.memberLayouts()) {
                if (member.name().isEmpty() || member instanceof java.lang.foreign.PaddingLayout) {
                    continue;
                }
                String field = member.name().get();
                Long offset = c.offsets().get(field);
                assertNotNull(offset, name + " has no field " + field + " in the header");
                assertEquals(offset.longValue(),
                    java.byteOffset(MemoryLayout.PathElement.groupElement(field)), name + "." + field);
            }
            assertEquals(c.offsets().size(), java.memberLayouts().stream()
                .filter(m -> m.name().isPresent() && !(m instanceof java.lang.foreign.PaddingLayout)).count(),
                name + ": number of fields");
            checked++;
        }
        assertTrue(checked > 140, "checked " + checked + " structures");

        // The structures of KMIP, whose fields have in Java the names of Java:
        // the same places in the same order.
        for (KmipStructure each : TypesTest.oneOfEach()) {
            StructLayout java = each.shape.layout();
            CLayout c = layout(java.name().orElseThrow());
            assertEquals(c.size(), java.byteSize(), java.name().get() + ": size");
            assertEquals(List.copyOf(c.offsets().values()), java.memberLayouts().stream()
                .filter(m -> !(m instanceof java.lang.foreign.PaddingLayout))
                .map(m -> java.byteOffset(MemoryLayout.PathElement.groupElement(m.name().orElseThrow())))
                .toList(), java.name().get() + ": fields");
        }
    }
}
