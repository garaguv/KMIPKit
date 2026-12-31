package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.ParameterizedType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

/** The data of the common tests ({@code tests/common/cases.txt}). */
final class Cases {
    /** The error of the library among the causes of a cancellation: {@code join} wraps it in some versions of Java. */
    static KmipException cancelled(CompletableFuture<?> future) {
        Throwable cause = assertThrows(CancellationException.class, future::join);
        while (cause != null && !(cause instanceof KmipException)) {
            cause = cause.getCause();
        }
        assertNotNull(cause, "nothing says what was done");
        return (KmipException) cause;
    }

    private Cases() {}

    /** The bytes that a line has in hexadecimal; {@code -} is none. */
    static byte[] unhex(String digits) {
        return digits.equals("-") ? new byte[0] : HexFormat.of().parseHex(digits);
    }

    /** The fields of each {@code data} line of the case {@code name}. */
    static List<String[]> rows(String name) {
        List<String> lines;
        try {
            lines = Files.readAllLines(TestServer.repository().resolve("tests/common/cases.txt"));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        int start = lines.indexOf("case " + name);
        List<String[]> rows = new ArrayList<>();
        for (String line : lines.subList(start + 1, lines.size())) {
            if (line.startsWith("case ")) {
                break;
            }
            if (line.startsWith("data ")) {
                rows.add(line.substring("data ".length()).split(" "));
            }
        }
        if (start < 0 || rows.isEmpty()) {
            throw new IllegalArgumentException("no data of " + name);
        }
        return rows;
    }

    /** The request of each operation, with its response: every {@code *Request.java} of the library. */
    static Map<Class<?>, Class<?>> operations() {
        Path sources = TestServer.repository().resolve("bindings/java/src/main/java/io/github/kmipkit");
        Map<Class<?>, Class<?>> all = new LinkedHashMap<>();
        try (Stream<Path> files = Files.list(sources)) {
            for (Path file : files.sorted().toList()) {
                String name = file.getFileName().toString();
                if (name.endsWith("Request.java") && !name.equals("Request.java")) {
                    Class<?> request = Class.forName("io.github.kmipkit." + name.substring(0, name.length() - 5));
                    if (!java.lang.reflect.Modifier.isPublic(request.getModifiers())) {
                        continue; // That of a vendor's operation, which is written as items.
                    }
                    ParameterizedType is = (ParameterizedType) request.getGenericSuperclass();
                    all.put(request, (Class<?>) is.getActualTypeArguments()[0]);
                }
            }
        } catch (IOException | ClassNotFoundException e) {
            throw new AssertionError(e);
        }
        return all;
    }
}
