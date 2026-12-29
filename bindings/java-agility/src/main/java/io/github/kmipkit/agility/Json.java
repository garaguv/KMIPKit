package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The JSON the library gives, read as maps, lists, texts, {@code Long} (an
 * unsigned one if it has no sign), {@code Boolean} and null: the JDK has no reader of its own. Whole numbers
 * only, as the library writes no others, and not a checker of what is JSON.
 */
final class Json {
    private final String text;
    private int at;

    private Json(String text) {
        this.text = text;
    }

    /**
     * The value {@code text} says.
     *
     * @throws AgilityException {@link AgilityException#INTERNAL} if it cannot be read
     */
    static Object read(String text) {
        Json json = new Json(text);
        try {
            Object value = json.value();
            json.blanks();
            if (json.at == text.length()) {
                return value;
            }
        } catch (IndexOutOfBoundsException | IllegalArgumentException unreadable) {
            // Said below.
        }
        throw new AgilityException(AgilityException.INTERNAL,
            "kmipkit-agility: the library's JSON cannot be read at " + json.at, 0, 0, "");
    }

    /** An object of these names, each before its value, in the order the library writes them. */
    static Map<String, Object> object(Object... named) {
        Map<String, Object> object = new TreeMap<>();
        for (int at = 0; at < named.length; at += 2) {
            object.put((String) named[at], named[at + 1]);
        }
        return object;
    }

    /** The JSON of a map, a list, a text, a number, a boolean or null. */
    static String write(Object value) {
        return switch (value) {
            case null -> "null";
            case Map<?, ?> map -> map.entrySet().stream()
                .map(entry -> write(entry.getKey()) + ":" + write(entry.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
            case List<?> list -> list.stream().map(Json::write).collect(Collectors.joining(",", "[", "]"));
            case String text -> {
                StringBuilder out = new StringBuilder("\"");
                text.chars().forEach(each -> {
                    if (each < ' ' || each == '"' || each == '\\') {
                        out.append(String.format("\\u%04x", each));
                    } else {
                        out.append((char) each);
                    }
                });
                yield out.append('"').toString();
            }
            default -> value.toString();
        };
    }

    /** The identifier {@code name}, of the kind that is next to it (none, from a library before 1.5.0); or null. */
    static Id id(Map<?, ?> json, String name) {
        Integer kind = integer(json.get(name + "_kind"));
        return Native.id((String) json.get(name), kind == null ? 0 : kind);
    }

    /** What {@link #integer} read, as the library writes it: its bits, unsigned. */
    static Long number(Integer value) {
        return value == null ? null : Integer.toUnsignedLong(value);
    }

    /** A number as the {@code int} its bits are, as the constants of KMIP; null for null. */
    static Integer integer(Object number) {
        return number == null ? null : ((Long) number).intValue();
    }

    private void blanks() {
        while (at < text.length() && " \t\r\n".indexOf(text.charAt(at)) >= 0) {
            at++;
        }
    }

    /** Whether {@code next} comes next, then passed. */
    private boolean passed(String next) {
        blanks();
        if (!text.startsWith(next, at)) {
            return false;
        }
        at += next.length();
        return true;
    }

    private void expect(String next) {
        if (!passed(next)) {
            throw new IllegalArgumentException(next);
        }
    }

    private Object value() {
        if (passed("{")) {
            Map<String, Object> object = new LinkedHashMap<>();
            if (!passed("}")) {
                do {
                    String key = string();
                    expect(":");
                    object.put(key, value());
                } while (passed(","));
                expect("}");
            }
            return object;
        }
        if (passed("[")) {
            List<Object> array = new ArrayList<>();
            if (!passed("]")) {
                do {
                    array.add(value());
                } while (passed(","));
                expect("]");
            }
            return array;
        }
        if (passed("null")) {
            return null;
        }
        if (passed("true")) {
            return true;
        }
        if (passed("false")) {
            return false;
        }
        if (text.charAt(at) == '"') {
            return string();
        }
        int start = at;
        while (at < text.length() && "-0123456789".indexOf(text.charAt(at)) >= 0) {
            at++;
        }
        String number = text.substring(start, at);
        // The serial of a policy is an unsigned number of 64 bits.
        return number.startsWith("-") ? Long.parseLong(number) : Long.parseUnsignedLong(number);
    }

    private String string() {
        expect("\"");
        StringBuilder read = new StringBuilder();
        for (char next = text.charAt(at++); next != '"'; next = text.charAt(at++)) {
            read.append(next == '\\' ? escaped() : next);
        }
        return read.toString();
    }

    private char escaped() {
        char escape = text.charAt(at++);
        return switch (escape) {
            case 'b' -> '\b';
            case 'f' -> '\f';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'u' -> {
                at += 4;
                yield (char) Integer.parseInt(text, at - 4, at, 16);
            }
            default -> escape;
        };
    }
}
