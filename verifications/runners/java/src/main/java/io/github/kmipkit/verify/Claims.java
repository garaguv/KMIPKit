package io.github.kmipkit.verify;

import io.github.kmipkit.KmipVersion;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What a server's documentation says it supports, read from a file, so that
 * the report can compare it with what the checks measure. The format is
 * described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it
 * is the same file the Rust and C verifiers read.
 */
public final class Claims {
    /** What the documentation says about one row, for one KMIP version. */
    public enum Claim {
        /** Supported. */
        YES,
        /** Not implemented. */
        NO,
        /** Not defined in that KMIP version. */
        NOT_APPLICABLE,
        /** Not mentioned. */
        UNLISTED,
        /**
         * Not covered: the file says nothing of that KMIP version, or has no section for the table.
         * Nothing is compared.
         */
        NOT_COVERED
    }

    private record Row(List<Claim> claims, String remark) {}

    private String product = "";
    private String source = "";
    private final List<KmipVersion> versions = new ArrayList<>();
    private final Map<Area, String> sources = new EnumMap<>(Area.class);
    /** The tables the file has a section for. */
    private final Set<Area> tables = EnumSet.noneOf(Area.class);
    private final Map<String, Row> rows = new LinkedHashMap<>();

    private Claims() {}

    private static String key(Area area, String row) {
        return area + "\u0000" + row;
    }

    /** The version with that label ("2.1"), or null. */
    public static KmipVersion versionFromLabel(String label) {
        for (KmipVersion v : KmipVersion.values()) {
            if (v.toString().equals(label)) {
                return v;
            }
        }
        return null;
    }

    /**
     * Reads a claims file's text.
     *
     * @throws IllegalArgumentException saying the line that is wrong
     */
    public static Claims parse(String fileText) {
        Claims c = new Claims();
        Catalogue.Table current = null;
        // A file checked out on Windows may end its lines with CRLF.
        String[] lines = fileText.replace("\r\n", "\n").split("\n", -1);
        int count = lines.length;
        // A last line ended by its newline is not one more line.
        if (count > 0 && lines[count - 1].isEmpty()) {
            count--;
        }
        for (int number = 1; number <= count; number++) {
            String line = lines[number - 1].strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            try {
                current = c.readLine(current, line);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("line " + number + ": " + e.getMessage());
            }
        }
        if (c.versions.isEmpty()) {
            throw new IllegalArgumentException("no \"versions:\" line");
        }
        return c;
    }

    private Catalogue.Table readLine(Catalogue.Table current, String line) {
        if (line.startsWith("[") && line.endsWith("]")) {
            String key = line.substring(1, line.length() - 1).strip();
            for (Catalogue.Table t : Catalogue.TABLES) {
                if (t.key().equals(key)) {
                    tables.add(t.area());
                    return t;
                }
            }
            throw new IllegalArgumentException("no table is called " + key);
        }
        int equals = line.indexOf(" = ");
        if (equals >= 0) {
            if (current == null) {
                throw new IllegalArgumentException("a row before any [table]");
            }
            readRow(current, line.substring(0, equals), line.substring(equals + 3));
            return current;
        }
        int colon = line.indexOf(':');
        String name = colon >= 0 ? line.substring(0, colon) : "";
        String value = colon >= 0 ? line.substring(colon + 1).strip() : "";
        if (name.equals("source")) {
            if (current == null) {
                source = value;
            } else {
                sources.put(current.area(), value);
            }
            return current;
        }
        if (name.equals("product") && current == null) {
            product = value;
            return current;
        }
        if (name.equals("versions") && current == null) {
            for (String label : value.split("[ \t]+")) {
                if (label.isEmpty()) {
                    continue;
                }
                KmipVersion version = versionFromLabel(label);
                if (version == null) {
                    throw new IllegalArgumentException(label + " is not a KMIP version");
                }
                if (versions.size() == KmipVersion.values().length) {
                    throw new IllegalArgumentException("more versions than KMIPKit speaks");
                }
                versions.add(version);
            }
            return current;
        }
        throw new IllegalArgumentException("cannot read \"" + line + "\"");
    }

    /** Reads "Name = claim claim | remark" (already split at " = "). */
    private void readRow(Catalogue.Table table, String name, String rest) {
        if (!table.hasRow(name)) {
            throw new IllegalArgumentException("the table " + table.key() + " has no row " + name);
        }
        int bar = rest.indexOf(" | ");
        String values = (bar >= 0 ? rest.substring(0, bar) : rest).strip();
        List<Claim> read = new ArrayList<>();
        for (String word : values.split("[ \t]+")) {
            if (word.isEmpty()) {
                continue;
            }
            read.add(switch (word) {
                case "yes" -> Claim.YES;
                case "no" -> Claim.NO;
                case "n/a" -> Claim.NOT_APPLICABLE;
                case "-" -> Claim.UNLISTED;
                default -> throw new IllegalArgumentException(word + " is not yes, no, n/a or -");
            });
        }
        // One claim counts for every version.
        if (read.size() == 1) {
            while (read.size() < versions.size()) {
                read.add(read.get(0));
            }
        }
        if (read.size() != versions.size()) {
            throw new IllegalArgumentException(read.size() + " claims for " + versions.size() + " versions");
        }
        rows.put(key(table.area(), name), new Row(read, bar >= 0 ? rest.substring(bar + 3).strip() : ""));
    }

    /** The product and version the claims are about. */
    public String product() {
        return product;
    }

    /** Where they were read. */
    public String source() {
        return source;
    }

    /**
     * What is claimed about a row in a KMIP version: NOT_COVERED if the file does not have the
     * version or a section for the table, UNLISTED if it has both and not the row.
     */
    public Claim claim(Area area, String row, KmipVersion version) {
        int index = versions.indexOf(version);
        if (index < 0 || !tables.contains(area)) {
            return Claim.NOT_COVERED;
        }
        Row found = rows.get(key(area, row));
        return found == null ? Claim.UNLISTED : found.claims.get(index);
    }

    /** The remark about a row; empty if there is none. */
    public String remark(Area area, String row) {
        Row found = rows.get(key(area, row));
        return found != null ? found.remark : "";
    }

    /** Where the claims of a table were read, or null. */
    public String sourceOf(Area area) {
        return sources.get(area);
    }
}
