package io.github.kmipkit;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * What the generated classes share: how they are printed, compared and
 * copied. Bytes are never printed, only counted, because they may be a key
 * or a plaintext.
 */
final class Show {
    private Show() {}

    /** {@code Name[field=value, ...]}, leaving out the fields that are absent. */
    static String structure(String name, Object... fieldsAndValues) {
        StringBuilder out = new StringBuilder(name).append('[');
        boolean first = true;
        for (int index = 0; index + 1 < fieldsAndValues.length; index += 2) {
            Object value = fieldsAndValues[index + 1];
            if (value == null) {
                continue;
            }
            if (!first) {
                out.append(", ");
            }
            first = false;
            out.append(fieldsAndValues[index]).append('=').append(value(value));
        }
        return out.append(']').toString();
    }

    /** The path of an HTTPS request without its query, which may hold a credential. */
    static String withoutQuery(String path) {
        return path == null ? null : path.split("\\?", 2)[0];
    }

    /** A value as it is printed: bytes as how many, and a text on one line, which a server may have sent. */
    static String value(Object value) {
        if (value instanceof String || value instanceof Id) {
            return Item.onOneLine(value.toString());
        }
        if (value instanceof byte[] bytes) {
            return "<" + bytes.length + " bytes>";
        }
        if (value instanceof List<?> list) {
            StringBuilder out = new StringBuilder("[");
            for (int index = 0; index < list.size(); index++) {
                out.append(index == 0 ? "" : ", ").append(value(list.get(index)));
            }
            return out.append(']').toString();
        }
        return String.valueOf(value);
    }

    /** Equality that compares what arrays and lists of arrays hold. */
    static boolean same(Object a, Object b) {
        if (a instanceof byte[] x && b instanceof byte[] y) {
            return Arrays.equals(x, y);
        }
        if (a instanceof List<?> x && b instanceof List<?> y) {
            if (x.size() != y.size()) {
                return false;
            }
            for (int index = 0; index < x.size(); index++) {
                if (!same(x.get(index), y.get(index))) {
                    return false;
                }
            }
            return true;
        }
        return Objects.equals(a, b);
    }

    /** A hash consistent with {@link #same}. */
    static int hash(Object... values) {
        int hash = 1;
        for (Object value : values) {
            hash = 31 * hash + hashOf(value);
        }
        return hash;
    }

    private static int hashOf(Object value) {
        if (value instanceof byte[] bytes) {
            return Arrays.hashCode(bytes);
        }
        if (value instanceof List<?> list) {
            int hash = 1;
            for (Object element : list) {
                hash = 31 * hash + hashOf(element);
            }
            return hash;
        }
        return Objects.hashCode(value);
    }

    /** A copy nobody can change; null stays null. */
    static byte[] copy(byte[] bytes) {
        return bytes == null ? null : bytes.clone();
    }

    /** A copy nobody can change; null stays null. */
    static <T> List<T> copy(List<T> list) {
        return list == null ? null : Collections.unmodifiableList(new java.util.ArrayList<>(list));
    }

    /** A copy nobody can change; null is empty. */
    static <T> List<T> list(List<T> list) {
        return list == null ? List.of() : copy(list);
    }
}
