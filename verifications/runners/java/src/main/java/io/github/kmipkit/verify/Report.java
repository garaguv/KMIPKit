package io.github.kmipkit.verify;

import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Profile;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Writes the results file: the claims next to what was measured, table by
 * table, and the detail of every check that did not pass.
 *
 * <p>The document has the structure and the words of the one
 * verifications/runners/rust/src/report.rs writes (and verifications/runners/c/report.c), so
 * that they can be compared line by line. Only the lines that say which
 * program wrote it differ.
 */
public final class Report {
    private Report() {}

    /** What the server said about itself, for the header. */
    public record Server(String name, String version, String vendor, String versions) {}

    /**
     * A run, as the report tells it.
     *
     * @param records every check
     * @param configs the configurations the checks ran in
     * @param server what the server said about itself
     * @param leftBehind objects the suite could not destroy
     * @param settings of the constraints and the defaults of the server
     * @param claims null without --claims
     * @param vendor the product --vendor named, or null
     * @param profile the profile --profile gave, which is what the flexible way was; or null
     * @param command the options that say what was verified
     */
    public record Run(List<Record> records, List<Config> configs, Server server, List<String> leftBehind,
            Settings.Told settings, Claims claims, String vendor, Profile profile, String command) {}

    /** The mark of a table cell. */
    private enum Mark {
        YES("✅"),
        /** Every check passed, some of them only the flexible way. */
        FLEXIBLE("🔧"),
        NO("❌"),
        PARTIAL("⚠️"),
        NOT_APPLICABLE("N/A"),
        /** No check ran, or none could: the report says why. */
        NOTHING("·");

        final String symbol;

        Mark(String symbol) {
            this.symbol = symbol;
        }
    }

    private static String claimSymbol(Claims.Claim c) {
        return switch (c) {
            case YES -> "✅";
            case NO -> "❌";
            case NOT_APPLICABLE -> "N/A";
            case UNLISTED -> "—";
            case NOT_COVERED -> "";
        };
    }

    /**
     * Whether what was measured is not what the documentation says.
     * Something that works and is not documented counts: it is worth a marker.
     */
    private static boolean disagrees(Claims.Claim c, Mark m) {
        if (m == Mark.NOTHING) {
            return false;
        }
        return switch (c) {
            case YES -> m != Mark.YES;
            case NO -> m != Mark.NO;
            case NOT_APPLICABLE -> m != Mark.NOT_APPLICABLE;
            case UNLISTED -> !(m == Mark.NO || m == Mark.NOT_APPLICABLE);
            case NOT_COVERED -> false;
        };
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isUuid(String s, int at) {
        if (at + 36 > s.length()) {
            return false;
        }
        for (int n = 0; n < 36; n++) {
            char c = s.charAt(at + n);
            boolean hyphen = n == 8 || n == 13 || n == 18 || n == 23;
            if (hyphen ? c != '-' : !isHex(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isAsciiAlnum(char c) {
        return isAsciiDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /**
     * Replaces what changes from run to run (identifiers, the names of this
     * run's objects) so that equal outcomes compare equal and the file is
     * stable.
     */
    static String stable(String source) {
        String name = "kmipkit-interop-";
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < source.length()) {
            if (isUuid(source, i)) {
                out.append("<id>");
                i += 36;
                // Cosmian KMS names the public key of a pair after the private one.
                if (source.startsWith("_pk", i)) {
                    i += 3;
                }
            } else if (source.startsWith(name, i) && i + name.length() < source.length()
                    && isAsciiDigit(source.charAt(i + name.length()))) {
                out.append("<name>");
                i += name.length();
                while (i < source.length() && (isAsciiAlnum(source.charAt(i)) || source.charAt(i) == '-')) {
                    i++;
                }
            } else {
                out.append(source.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    /**
     * A text the server or the library wrote, as a table cell or a list line: on one line, and shown
     * as written. Markdown would take {@code <id>} for an HTML tag and hide it, {@code *} for
     * emphasis, {@code &lt;} for a character: each such character is escaped with a backslash.
     */
    static String cell(String source) {
        String steady = stable(source);
        StringBuilder out = new StringBuilder(steady.length());
        for (int i = 0; i < steady.length(); i++) {
            char c = steady.charAt(i);
            if (c == '\r' || c == '\n') {
                out.append(' ');
            } else {
                if ("|\\`*<>&".indexOf(c) >= 0) {
                    out.append('\\');
                }
                out.append(c);
            }
        }
        return out.toString();
    }

    /**
     * Markdown the claims file wrote (its source has links): on one line, and only {@code |}
     * escaped.
     */
    static String markdownCell(String source) {
        return source.replace("|", "\\|").replace("\r", " ").replace("\n", " ");
    }

    /**
     * A text the server wrote, as a code span in a table cell: on one line, {@code |} escaped, and
     * between fences of one backtick more than the longest run of backticks in it, with a space
     * inside each when it starts or ends with a backtick or a space (CommonMark 6.1): no text ends
     * the span early.
     */
    static String codeSpan(String source) {
        String text = markdownCell(source);
        int longest = 0;
        int run = 0;
        for (int i = 0; i < text.length(); i++) {
            run = text.charAt(i) == '`' ? run + 1 : 0;
            longest = Math.max(longest, run);
        }
        String fence = "`".repeat(longest + 1);
        boolean pad = !text.isEmpty()
            && ("` ".indexOf(text.charAt(0)) >= 0 || "` ".indexOf(text.charAt(text.length() - 1)) >= 0);
        String space = pad ? " " : "";
        return fence + space + text + space + fence;
    }

    /** The versions of the configurations, in their order, each once. */
    private static List<KmipVersion> versionsOf(List<Config> configs) {
        List<KmipVersion> found = new ArrayList<>();
        for (Config c : configs) {
            if (!found.contains(c.version())) {
                found.add(c.version());
            }
        }
        return found;
    }

    /** The records of one row, by variant in the order they ran. */
    private static Map<String, List<Record>> collect(List<Record> all, Area area, String row) {
        Map<String, List<Record>> found = new LinkedHashMap<>();
        for (Record r : all) {
            if (r.area() == area && r.row().equals(row)) {
                found.computeIfAbsent(r.variant(), v -> new ArrayList<>()).add(r);
            }
        }
        return found;
    }

    /**
     * What the checks of a row say for a version: those that ran or could not,
     * those that could not, those the version has, and those that passed.
     */
    private record RowTally(int run, int notRun, int applicable, int passed, int standard) {}

    /** Over one transport, or every transport when {@code transport} is null. */
    private static RowTally count(Map<String, List<Record>> found, KmipVersion version, Transport transport) {
        int run = 0;
        int notRun = 0;
        int applicable = 0;
        int passed = 0;
        int standard = 0;
        for (List<Record> variant : found.values()) {
            for (Record r : variant) {
                if (r.config().version() != version || (transport != null && r.config().transport() != transport)) {
                    continue;
                }
                run++;
                notRun += r.outcome().kind() == Outcome.Kind.NOT_RUN ? 1 : 0;
                if (!r.outcome().counts()) {
                    continue;
                }
                applicable++;
                passed += r.outcome().isPass() ? 1 : 0;
                standard += r.outcome().isStandardPass() ? 1 : 0;
            }
        }
        return new RowTally(run, notRun, applicable, passed, standard);
    }

    private static Mark markOf(RowTally tally) {
        if (tally.run == 0 || tally.applicable == 0 && tally.notRun > 0) {
            return Mark.NOTHING;
        }
        if (tally.applicable == 0) {
            return Mark.NOT_APPLICABLE;
        }
        if (tally.standard == tally.applicable) {
            return Mark.YES;
        }
        if (tally.passed == tally.applicable) {
            return Mark.FLEXIBLE;
        }
        return tally.passed == 0 ? Mark.NO : Mark.PARTIAL;
    }

    /** "3/3", or "3/3 (1 🔧)". */
    private static String passedOf(Map<String, List<Record>> found, KmipVersion version) {
        RowTally tally = count(found, version, null);
        if (tally.applicable == 0) {
            return "–";
        }
        int flexible = tally.passed - tally.standard;
        if (flexible == 0) {
            return tally.passed + "/" + tally.applicable;
        }
        return tally.passed + "/" + tally.applicable + " (" + flexible + " 🔧)";
    }

    /**
     * Groups the configurations that had the same outcome: "KMIP 2.0, every
     * transport; KMIP 2.1 over TTLV/TLS".
     */
    private static String configurations(List<Config> some, List<Config> all) {
        if (some.size() == all.size()) {
            return "every configuration";
        }
        List<String> parts = new ArrayList<>();
        for (KmipVersion version : versionsOf(all)) {
            long total = all.stream().filter(c -> c.version() == version).count();
            List<String> transports = new ArrayList<>();
            for (Config c : some) {
                if (c.version() == version) {
                    transports.add(c.transport().label());
                }
            }
            if (transports.isEmpty()) {
                continue;
            }
            if (transports.size() == total) {
                parts.add("KMIP " + version + ", every transport");
            } else {
                parts.add("KMIP " + version + " over " + String.join(" and ", transports));
            }
        }
        return String.join("; ", parts);
    }

    /** The variants of one row. With {@code everything}, the ones that passed too. */
    private static void detail(StringBuilder w, Run r, Area area, String row, boolean everything) {
        Map<String, List<Record>> found = collect(r.records(), area, row);
        if (found.isEmpty()) {
            if (everything) {
                w.append("- **").append(row).append("**: nothing tried.\n");
            }
            return;
        }
        w.append("- **").append(row).append("**\n");
        for (Map.Entry<String, List<Record>> entry : found.entrySet()) {
            List<Record> variant = entry.getValue();
            boolean allPass = variant.stream().allMatch(x -> x.outcome().isStandardPass());
            if (allPass && !everything) {
                continue;
            }
            String sent = cell(variant.get(0).sent());
            if (allPass) {
                w.append("    - *").append(entry.getKey()).append("*: pass. Sent: ").append(sent).append(".\n");
            } else {
                w.append("    - *").append(entry.getKey()).append("*. Sent: ").append(sent).append(".\n");
                // The outcomes, grouped by equal outcome.
                Map<String, List<Config>> groups = new LinkedHashMap<>();
                for (Record x : variant) {
                    List<Config> group = groups.computeIfAbsent(stable(x.outcome().text()), k -> new ArrayList<>());
                    // Two checks of a row may have the same variant.
                    if (!group.contains(x.config())) {
                        group.add(x.config());
                    }
                }
                for (Map.Entry<String, List<Config>> group : groups.entrySet()) {
                    w.append("        - ").append(configurations(group.getValue(), r.configs())).append(": ")
                        .append(cell(group.getKey())).append('\n');
                }
            }
            if (everything) {
                List<String> notes = new ArrayList<>();
                for (Record x : variant) {
                    for (String note : x.notes()) {
                        String steady = stable(note);
                        if (!notes.contains(steady)) {
                            notes.add(steady);
                        }
                    }
                }
                for (String note : notes) {
                    w.append("        - noted: ").append(cell(note)).append('\n');
                }
            }
        }
    }

    /** Whether some check of the row that was run did not pass the standard way. */
    private static boolean rowFails(List<Record> all, Area area, String row) {
        for (Record r : all) {
            if (r.area() == area && r.row().equals(row) && r.outcome().kind() != Outcome.Kind.NOT_RUN
                    && !r.outcome().isStandardPass()) {
                return true;
            }
        }
        return false;
    }

    /** What a suite came to: never added to that of another. {@code pass} has the flexible ones too. */
    record Tally(int pass, int flexible, int fail, int notRun) {
        /** How many were tried. */
        int tried() {
            return pass + fail;
        }

        /** The result of a suite in a line. */
        @Override
        public String toString() {
            return pass + " of " + tried() + " checks pass, " + flexible + " of them only the flexible way; " + notRun
                + " not run";
        }
    }

    /**
     * The records that count in a suite, in one configuration or in all
     * (null): post-quantum has those of others.
     */
    private static List<Record> recordsOf(List<Record> all, Catalogue.Suite suite, Config only) {
        return all.stream().filter(r -> (only == null || r.config().equals(only))
            && Options.asksIn(suite.key(), Catalogue.tableOf(r.area()), r.row())).toList();
    }

    static Tally tallyOf(List<Record> all, Catalogue.Suite suite, Config only) {
        int pass = 0;
        int flexible = 0;
        int fail = 0;
        int notRun = 0;
        for (Record r : recordsOf(all, suite, only)) {
            if (!r.outcome().counts()) {
                notRun++;
            } else if (r.outcome().isPass()) {
                pass++;
                flexible += r.outcome().isStandardPass() ? 0 : 1;
            } else {
                fail++;
            }
        }
        return new Tally(pass, flexible, fail, notRun);
    }

    /** The suites the run was asked for, in their order. */
    static List<Catalogue.Suite> askedSuites() {
        return Catalogue.SUITES.stream().filter(suite -> Options.asksSuite(suite.key())).toList();
    }

    /** The rows of a table that count in a suite the run was asked for. */
    private static List<String> askedRows(Catalogue.Table table) {
        return table.rows().stream().filter(row -> Options.asksRow(table, row)).toList();
    }

    /** What the flexible way of the run was. */
    private static String flexibleWay(Run r) {
        if (r.profile() != null) {
            List<String> settings = new ArrayList<>();
            for (Profile.Entry entry : r.profile().entries()) {
                settings.add("`" + entry.setting() + ": " + entry.value().name().toLowerCase(Locale.ROOT) + "`");
            }
            return "the settings of the profile of " + r.profile() + " ("
                + (settings.isEmpty() ? "none" : String.join(", ", settings)) + ")";
        }
        String vendor = r.vendor() == null ? ""
            : ", and the tags and values " + r.vendor() + " adds to KMIP declared and written by name";
        return "`EnumerationNames::Hexadecimal` (enumeration values "
            + "written as numbers in JSON and XML, the other form the KMIP Profiles define), "
            + "`MaskNames::Number` (masks written as their numbers instead of the names of their bits, "
            + "the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as "
            + "KMIP defines them, which are kept apart)" + vendor;
    }

    /** " Claimed 2.0 | Claimed 2.1 |" */
    private static void columns(StringBuilder w, String name, List<KmipVersion> versions) {
        for (KmipVersion v : versions) {
            w.append(' ').append(name).append(' ').append(v).append(" |");
        }
    }

    private record Mismatch(int table, String row) {}

    /**
     * Builds the whole results document.
     *
     * @throws IllegalStateException if a check names a row no table has: a mistake in the suite
     */
    public static String render(Run r) {
        StringBuilder w = new StringBuilder();
        List<Record> all = r.records();
        Server server = r.server();
        Claims claims = r.claims();
        List<KmipVersion> versions = versionsOf(r.configs());
        List<Transport> transports = new ArrayList<>();
        for (Transport t : Transport.values()) {
            if (r.configs().stream().anyMatch(c -> c.transport() == t)) {
                transports.add(t);
            }
        }

        String title;
        if (server.name().isEmpty()) {
            title = "KMIP server";
        } else if (server.version().isEmpty()) {
            title = server.name();
        } else {
            title = server.name() + " " + server.version();
        }
        w.append("# ").append(cell(title)).append(": KMIP interoperability results\n\n");
        String now = ZonedDateTime.now(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));
        w.append("> **Generated file.** Written by `").append(Options.PROGRAM)
            .append("` (`verifications/runners/java`), with KMIPKit ").append(Kmip.libraryVersion()).append(", on ")
            .append(now).append(" UTC. Do not edit it: run the verification again.\n\n");
        if (!r.settings().warnings().isEmpty()) {
            w.append("> [!WARNING]\n> ")
                .append(String.join("\n>\n> ", r.settings().warnings().stream().map(Report::cell).toList()))
                .append("\n\n");
        }
        for (String note : r.settings().notes()) {
            w.append(cell(note)).append("\n\n");
        }
        w.append("| | |\n|---|---|\n");
        w.append("| Server (from *Query*) | ").append(cell(server.name())).append(' ').append(cell(server.version()))
            .append(", vendor identification ").append(codeSpan(server.vendor()))
            .append(" |\n| KMIP versions the server offers (*Discover Versions*) | ").append(cell(server.versions()))
            .append(" |\n| Configurations run | ");
        for (int i = 0; i < r.configs().size(); i++) {
            w.append(i > 0 ? "; " : "").append(r.configs().get(i).label());
        }
        w.append(" |\n| Transports | ");
        for (int i = 0; i < transports.size(); i++) {
            w.append(i > 0 ? "; " : "").append(transports.get(i).label()).append(" (")
                .append(transports.get(i).address()).append(')');
        }
        w.append(" |\n");
        if (claims != null) {
            w.append("| Claims compared against | ").append(markdownCell(claims.product())).append(": ")
                .append(markdownCell(claims.source())).append(" |\n");
        } else {
            w.append("| Claims compared against | None: the tables show only what was measured |\n");
        }
        w.append("\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, ")
            .append("`--key`...):\n\n```bash\n").append(Options.PROGRAM).append(' ').append(r.command())
            .append("\n```\n\n");

        // --- Summary
        w.append("## Summary\n\n");
        w.append("A *check* is one thing tried in one configuration (KMIP version, transport and encoding). "
            + "Its outcome is one of: **pass** (the server did it and the result was verified, with "
            + "KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not "
            + "pass that way, and passed with KMIPKit's options to adapt to a server turned on); "
            + "**server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit "
            + "could not write the request or read the response); **wrong result** (everything was "
            + "exchanged, and the result is not what it must be); **not in this version** (KMIPKit says "
            + "the request does not exist in that KMIP version, so nothing was sent); **transport error**; "
            + "**not run** (it needs an option of the run or an operation of the server that is not "
            + "there, and the report says which).\n\n"
            + "Each suite has its own result, of the checks that were tried: what was not run, or is "
            + "not in a version of KMIP, is no failure and is in no total. The results of the suites "
            + "are not added: each says something else.\n\n");
        w.append("Every check is tried **the standard way** first. If it does not pass, it is tried again, "
            + "from the start, **the flexible way**: ").append(flexibleWay(r)).append(". Passing either way counts as "
            + "compatible, and the outcome says which; a check fails only if both ways fail, and then "
            + "the outcome shown is that of the flexible way, the furthest the check got, with the "
            + "standard way's failure as a note (\"the standard way: ...\") when it was another.\n\n");
        w.append("| Suite | Result | Pass | Flexible only | Fail | Not run |\n|---|---:|---:|---:|---:|---:|\n");
        for (Catalogue.Suite suite : askedSuites()) {
            Tally tally = tallyOf(all, suite, null);
            w.append("| `").append(suite.key()).append("` | ").append(tally.pass()).append(" of ")
                .append(tally.tried()).append(r.settings().doubt(tally)).append(" | ").append(tally.pass() - tally.flexible()).append(" | ")
                .append(tally.flexible()).append(" | ").append(tally.fail()).append(" | ").append(tally.notRun())
                .append(" |\n");
        }
        for (Catalogue.Suite suite : askedSuites()) {
            w.append("\n### `").append(suite.key()).append("` in each configuration\n\n").append(suite.tries())
                .append("\n\n| Configuration | Pass | Pass, flexible only | Server refuses | Library error | "
                    + "Wrong result | Transport error | Not in this version | Not run |\n"
                    + "|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
            for (Config c : r.configs()) {
                w.append("| ").append(c.label()).append(" |");
                List<Record> found = recordsOf(all, suite, c);
                for (Outcome.Kind kind : List.of(Outcome.Kind.PASS, Outcome.Kind.FLEXIBLE, Outcome.Kind.REFUSED,
                        Outcome.Kind.LIBRARY, Outcome.Kind.WRONG, Outcome.Kind.TRANSPORT,
                        Outcome.Kind.NOT_IN_VERSION, Outcome.Kind.NOT_RUN)) {
                    w.append(' ').append(found.stream().filter(one -> one.outcome().kind() == kind).count())
                        .append(" |");
                }
                w.append('\n');
            }
        }
        w.append("\nA check that is the evidence for two tables (for example, *Query Server Information* "
            + "for the operation *Query* and for the base object *Server Information*) is counted in "
            + "both, and one of `post-quantum` also in the suite it is of.\n\n");
        if (!r.leftBehind().isEmpty()) {
            w.append("**Objects the verification could not destroy:** ").append(String.join(", ", r.leftBehind()))
                .append("\n\n");
        }

        w.append("### How to read the tables\n\n");
        if (claims != null) {
            w.append("- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, "
                + "N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation "
                + "that was transcribed does not cover that KMIP version or that table, and nothing is "
                + "compared.\n");
        }
        w.append("- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, "
            + "some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did "
            + "not; N/A KMIPKit does not send it in that version because the standard does not define it "
            + "there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.\n"
            + "- **Passed**: checks passed / checks run for that version, over every transport; in "
            + "brackets, how many of them only the flexible way.\n");
        if (claims != null) {
            w.append("- **≠**: what was measured is not what is claimed (or works without being "
                + "documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n");
        } else {
            w.append("- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail "
                + "list at the end.\n");
        }
        w.append('\n');

        // --- Tables
        int number = 0;
        List<Mismatch> mismatches = new ArrayList<>();
        for (int t = 0; t < Catalogue.TABLES.size(); t++) {
            Catalogue.Table tb = Catalogue.TABLES.get(t);
            List<String> rows = askedRows(tb);
            if (rows.isEmpty()) {
                continue;
            }
            number++;
            w.append("## ").append(number).append(". ").append(tb.title()).append("\n\n");
            String source = claims != null ? claims.sourceOf(tb.area()) : null;
            if (source != null) {
                w.append("Claims from: ").append(source).append(".\n\n");
            }
            w.append("| ").append(tb.heading()).append(" |");
            if (claims != null) {
                columns(w, "Claimed", versions);
            }
            columns(w, "Measured", versions);
            columns(w, "Passed", versions);
            w.append(" |\n|---|");
            int count = versions.size() * (claims != null ? 3 : 2) + 1;
            for (int i = 0; i < count; i++) {
                w.append(":---:|");
            }
            w.append('\n');
            boolean anyRemark = false;
            for (String row : rows) {
                Map<String, List<Record>> found = collect(all, tb.area(), row);
                boolean differs = false;
                w.append("| ").append(row).append(" |");
                if (claims != null) {
                    for (KmipVersion v : versions) {
                        w.append(' ').append(claimSymbol(claims.claim(tb.area(), row, v))).append(" |");
                    }
                }
                for (KmipVersion v : versions) {
                    Mark overall = markOf(count(found, v, null));
                    if (claims != null && disagrees(claims.claim(tb.area(), row, v), overall)) {
                        differs = true;
                    }
                    // The marks by transport, when they differ.
                    StringBuilder each = new StringBuilder();
                    boolean differ = false;
                    Mark first = Mark.NOTHING;
                    for (int i = 0; i < transports.size(); i++) {
                        Mark m = markOf(count(found, v, transports.get(i)));
                        if (i == 0) {
                            first = m;
                        }
                        differ = differ || m != first;
                        each.append(i > 0 ? ", " : "").append(transports.get(i).label()).append(' ').append(m.symbol);
                    }
                    if (differ) {
                        differs = differs || claims == null;
                        w.append(' ').append(overall.symbol).append(" (").append(each).append(") |");
                    } else {
                        w.append(' ').append(overall.symbol).append(" |");
                    }
                }
                for (KmipVersion v : versions) {
                    w.append(' ').append(passedOf(found, v)).append(" |");
                }
                w.append(' ').append(differs ? "≠" : "").append(" |\n");
                if (differs) {
                    mismatches.add(new Mismatch(t, row));
                }
                if (claims != null && !claims.remark(tb.area(), row).isEmpty()) {
                    anyRemark = true;
                }
            }
            if (anyRemark) {
                w.append('\n');
                for (String row : rows) {
                    String remark = claims.remark(tb.area(), row);
                    if (!remark.isEmpty()) {
                        w.append("- **").append(row).append("**: ").append(remark).append('\n');
                    }
                }
            }
            w.append('\n');
        }

        // --- Detail
        number++;
        if (claims != null) {
            w.append("## ").append(number).append(". Rows where measured and claimed differ\n\n");
        } else {
            w.append("## ").append(number).append(". Rows where the transports disagree\n\n");
        }
        if (mismatches.isEmpty()) {
            w.append("None.\n\n");
        }
        for (int t = 0; t < Catalogue.TABLES.size(); t++) {
            boolean titled = false;
            for (Mismatch m : mismatches) {
                if (m.table() != t) {
                    continue;
                }
                Catalogue.Table tb = Catalogue.TABLES.get(t);
                if (!titled) {
                    w.append("### ").append(tb.title()).append("\n\n");
                    titled = true;
                }
                // A row that works against the documentation has no failure
                // to show: its passing checks are the evidence.
                detail(w, r, tb.area(), m.row(), !rowFails(all, tb.area(), m.row()));
            }
        }

        number++;
        w.append("## ").append(number).append(". Other checks that did not pass the standard way\n\n");
        if (claims != null) {
            w.append("Rows where the outcome is what the documentation says (not implemented, or not "
                + "mentioned and refused) or the documentation does not cover, for the record of what was "
                + "sent and what came back.\n\n");
        } else {
            w.append("What was sent and what came back.\n\n");
        }
        for (int t = 0; t < Catalogue.TABLES.size(); t++) {
            Catalogue.Table tb = Catalogue.TABLES.get(t);
            boolean titled = false;
            for (String row : tb.rows()) {
                int table = t;
                boolean mismatched = mismatches.stream().anyMatch(m -> m.table() == table && m.row().equals(row));
                if (mismatched || !rowFails(all, tb.area(), row)) {
                    continue;
                }
                if (!titled) {
                    w.append("### ").append(tb.title()).append("\n\n");
                    titled = true;
                }
                detail(w, r, tb.area(), row, false);
            }
        }

        number++;
        w.append("## ").append(number).append(". Other checks: those not run, and why\n\n");
        Map<String, List<String>> reasons = new LinkedHashMap<>();
        for (Record x : all) {
            if (x.outcome().kind() == Outcome.Kind.NOT_RUN) {
                List<String> rows =
                    reasons.computeIfAbsent(x.outcome().text().substring("not run: ".length()), k -> new ArrayList<>());
                if (!rows.contains(x.row())) {
                    rows.add(x.row());
                }
            }
        }
        reasons.forEach((why, rows) ->
            w.append("- ").append(cell(why)).append(": ").append(String.join("; ", rows)).append(".\n"));
        if (reasons.isEmpty()) {
            w.append("None.\n");
        }
        w.append('\n');

        number++;
        w.append("## ").append(number).append(". Every check\n\n"
            + "One line per check: what was sent and, when the check noted something, what the "
            + "server answered. \"pass\" without more means every configuration passed the "
            + "standard way.\n\n");
        for (Catalogue.Table tb : Catalogue.TABLES) {
            List<String> rows = askedRows(tb);
            if (rows.isEmpty()) {
                continue;
            }
            w.append("### ").append(tb.title()).append("\n\n");
            for (String row : rows) {
                detail(w, r, tb.area(), row, true);
            }
        }

        // Rows the checks name that no table has are a mistake in the suite.
        List<String> orphans = new ArrayList<>();
        for (Record x : all) {
            boolean known = Catalogue.TABLES.stream().anyMatch(t -> t.area() == x.area() && t.hasRow(x.row()));
            if (!known) {
                orphans.add(x.row());
            }
        }
        if (!orphans.isEmpty()) {
            throw new IllegalStateException("a check for a row no table has: " + String.join(", ", orphans));
        }
        return w.toString();
    }
}
