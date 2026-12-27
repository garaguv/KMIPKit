package io.github.kmipkit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** The data of the common tests ({@code tests/common/cases.txt}). */
final class Cases {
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
}
