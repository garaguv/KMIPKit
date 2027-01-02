package io.github.kmipkit.verify;

import io.github.kmipkit.Client;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.DiscoverVersionsResponse;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Profile;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.checks.Agility;
import io.github.kmipkit.verify.checks.Algorithms;
import io.github.kmipkit.verify.checks.Attributes;
import io.github.kmipkit.verify.checks.Clients;
import io.github.kmipkit.verify.checks.Connection;
import io.github.kmipkit.verify.checks.Data;
import io.github.kmipkit.verify.checks.Envelopes;
import io.github.kmipkit.verify.checks.Messages;
import io.github.kmipkit.verify.checks.Objects;
import io.github.kmipkit.verify.checks.Operations;
import io.github.kmipkit.verify.checks.Policies;
import io.github.kmipkit.verify.checks.Signing;
import io.github.kmipkit.verify.checks.Transfers;
import io.github.kmipkit.verify.checks.Vendors;
import io.github.kmipkit.verify.checks.Versions;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Verifies what a KMIP server does: tries everything KMIP defines against it
 * with KMIPKit, through its Java binding, check by check, and writes what it
 * found as a report.
 *
 * <pre>
 *     java --enable-native-access=ALL-UNNAMED -jar kmipkit-verify.jar --host kms.example.com \
 *         --ca ca.crt --cert client.crt --key client.key
 * </pre>
 *
 * <p>--help lists the options (in {@link Options}); every one can be given in
 * the environment too. One run tries every check in each KMIP version
 * (--versions; those the server offers by default) over each transport
 * (--transports; TTLV over TLS by default).
 *
 * <p>Every check is tried two ways. First the standard way: the library as it
 * is by default, which is what KMIP says and nothing else. If that does not
 * pass, the flexible way: with the options the library has to adapt to a
 * server (enumerations in hexadecimal in JSON and XML, unreadable attributes
 * kept instead of failing, the items of the product --vendor names by name).
 * A check that passes either way passes, and the report says which; only one
 * that fails both ways fails.
 *
 * <p>--suite says what is tried (--list-suites): what KMIP defines, by default.
 * Each suite has its own result. A check that needs an option or an operation
 * that is not there is not run, which is no failure.
 *
 * <p>A check never stops the run: its outcome is recorded and the next one
 * starts. Every object a check creates has a name starting with
 * {@code kmipkit-interop-} and is destroyed when the check ends.
 *
 * <p>The report is {@code <name>-results.md} in --output. With --claims, it
 * compares the outcomes with what the server's documentation says, which a
 * file in verifications/vendors holds as data. With --profile, the flexible way
 * is the settings of that profile.
 *
 * <p>The process ends with 0 when the verification was done, whatever the
 * server supports; with 1 when it could not be done (the server cannot be
 * reached, an option is wrong), left objects on the server, or the constraints
 * or the defaults of the server are not those of before.
 *
 * <p>This is the Java counterpart of verifications/runners/rust (and of
 * verifications/runners/c): the same options, the same checks and the same report,
 * so that they can be compared.
 */
public final class Main {
    private Main() {}

    /** Why the verification could not be done. */
    private static final class Problem extends Exception {
        private static final long serialVersionUID = 1L;

        Problem(String message) {
            super(message, null, false, false);
        }
    }

    public static void main(String[] arguments) {
        int result;
        try {
            String wrong = Options.parse(arguments);
            if (wrong != null) {
                throw new Problem(wrong);
            }
            result = run();
        } catch (Problem problem) {
            System.err.println(Options.PROGRAM + ": " + problem.getMessage());
            result = 1;
        }
        System.out.flush();
        System.exit(result);
    }

    /** The versions --versions names; empty if it is not set. */
    private static List<KmipVersion> askedVersions() throws Problem {
        List<String> names = Options.optionList("versions");
        List<KmipVersion> versions = new ArrayList<>();
        if (names == null) {
            return versions;
        }
        for (String name : names) {
            KmipVersion version = Claims.versionFromLabel(name);
            if (version == null) {
                throw new Problem("--versions " + name + ": KMIPKit speaks 2.0, 2.1 and 3.0");
            }
            if (!versions.contains(version)) {
                versions.add(version);
            }
        }
        return versions;
    }

    /** Asks the server who it is and which versions it has. */
    private static Report.Server identify(Transport transport, KmipVersion version) throws Problem {
        String name = "";
        String serverVersion = "";
        String vendor = "";
        String offered = "";
        Client client;
        try {
            client = transport.connect(version, Way.STANDARD, Reach.RUN);
        } catch (KmipException e) {
            String message = e.getMessage() != null ? e.getMessage() : "no details";
            throw new Problem(e.hint() != null
                ? "cannot connect over " + transport.label() + ": " + message + ". " + e.hint()
                : "cannot connect over " + transport.label() + ": " + message);
        }
        try (client) {
            try {
                DiscoverVersionsResponse discovered = client.send(new DiscoverVersionsRequest());
                List<String> listed = new ArrayList<>();
                for (Item item : discovered.protocolVersions()) {
                    Item major = item.child(Tag.PROTOCOL_VERSION_MAJOR);
                    Item minor = item.child(Tag.PROTOCOL_VERSION_MINOR);
                    int a = major != null && major.integerValue() != null ? major.integerValue() : 0;
                    int b = minor != null && minor.integerValue() != null ? minor.integerValue() : 0;
                    listed.add(a + "." + b);
                }
                offered = String.join(", ", listed);
            } catch (KmipException e) {
                // The versions stay unknown.
            }
            try {
                QueryResponse answer = client.send(
                    new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
                if (answer.vendorIdentification() != null) {
                    vendor = answer.vendorIdentification();
                }
                Item information = answer.serverInformation();
                if (information != null) {
                    Item n = information.child(Tag.SERVER_NAME);
                    Item v = information.child(Tag.SERVER_VERSION);
                    if (n != null && n.textValue() != null) {
                        name = n.textValue();
                    }
                    if (v != null && v.textValue() != null) {
                        serverVersion = v.textValue();
                    }
                }
            } catch (KmipException e) {
                // The server stays unnamed.
            }
        }
        return new Report.Server(name, serverVersion, vendor, offered);
    }

    /** The name of the report file: letters, digits, dots and hyphens. */
    private static String fileName(Report.Server server) {
        String name = Options.option("name") != null ? Options.option("name") : server.name() + " " + server.version();
        StringBuilder slug = new StringBuilder();
        for (char c : name.toCharArray()) {
            boolean alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (alnum || c == '.') {
                slug.append(Character.toLowerCase(c));
            } else if (!slug.isEmpty() && slug.charAt(slug.length() - 1) != '-') {
                slug.append('-');
            }
        }
        while (!slug.isEmpty() && slug.charAt(slug.length() - 1) == '-') {
            slug.setLength(slug.length() - 1);
        }
        return slug.isEmpty() ? "kmip-server" : slug.toString();
    }

    /**
     * The options that say what was verified, as a command line: no files and
     * no secrets, so that the report can show it.
     */
    private static String command() {
        String[] shown = {"host", "transports", "versions", "tls-port", "https-port", "https-path", "connection", "vendor", "name",
            "suite", "file-size", "concurrency"};
        List<String> parts = new ArrayList<>();
        for (String name : shown) {
            if (Options.option(name) != null) {
                parts.add("--" + name + " " + Options.option(name));
            }
        }
        if (Options.option("server-settings") != null) {
            parts.add("--server-settings");
        }
        for (String name : new String[] {"profile", "claims"}) {
            String path = Options.option(name);
            if (path != null) {
                // An absolute path says where the files of whoever ran it are.
                int slash = path.lastIndexOf('/');
                String file = path.startsWith("/") && slash >= 0 && slash + 1 < path.length()
                    ? path.substring(slash + 1) : path;
                parts.add("--" + name + " " + file);
            }
        }
        return String.join(" ", parts);
    }

    /** The run. Returns 0 if the verification was done, 1 if it left something undone. */
    private static int run() throws Problem {
        if (Options.option("help") != null) {
            System.out.print(Options.usage());
            return 0;
        }
        if (Options.option("list-suites") != null) {
            System.out.print(Options.suitesText());
            return 0;
        }
        if (Options.option("host") == null) {
            throw new Problem("--host is required (--help lists the options)");
        }
        // The product --vendor names, among those KMIPKit has tables for.
        String product = null;
        if (Options.option("vendor") != null) {
            product = Kmip.vendorProduct(Options.option("vendor"));
            if (product == null) {
                throw new Problem("--vendor " + Options.option("vendor") + ": KMIPKit has tables for "
                    + String.join(", ", Kmip.vendorProducts()));
            }
        }
        Profile profile;
        try {
            profile = Options.profile();
            Options.toProfile();
        } catch (IllegalArgumentException e) {
            throw new Problem(e.getMessage());
        }
        Claims documented = null;
        if (Options.option("claims") != null) {
            String text;
            try {
                text = Files.readString(Path.of(Options.option("claims")), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new Problem(Options.option("claims") + ": " + e.getMessage());
            }
            try {
                documented = Claims.parse(text);
            } catch (IllegalArgumentException e) {
                throw new Problem(Options.option("claims") + ": " + e.getMessage());
            }
        }
        List<Transport> transports;
        try {
            transports = Transport.selected();
        } catch (IllegalArgumentException e) {
            throw new Problem(e.getMessage());
        }
        List<KmipVersion> versions = askedVersions();
        Report.Server server = identify(transports.get(0), versions.isEmpty() ? null : versions.get(0));
        System.out.println("server: " + server.name() + " " + server.version());
        if (versions.isEmpty()) {
            // Those of the versions KMIPKit speaks that the server offers.
            for (KmipVersion v : KmipVersion.values()) {
                if ((", " + server.versions() + ",").contains(", " + v + ",")) {
                    versions.add(v);
                }
            }
            if (versions.isEmpty()) {
                throw new Problem("the server offers no KMIP version KMIPKit speaks (Discover Versions: "
                    + server.versions() + "); --versions says which to try anyway");
            }
        }

        // Every version over every transport, in the order of the report.
        List<Config> configs = new ArrayList<>();
        for (KmipVersion v : versions) {
            for (Transport t : transports) {
                configs.add(new Config(v, t));
            }
        }
        // Before anything else is asked, whatever the suites.
        Settings.Now had = new Settings.Now(configs);
        Settings.Told settings = had.before();
        settings.notes().forEach(System.out::println);
        settings.warnings().forEach(warning -> System.out.println("WARNING: " + warning));

        List<Record> all = new ArrayList<>();
        List<String> leftBehind = new ArrayList<>();
        for (Config c : configs) {
            System.out.println("--- KMIP " + c.label() + " ---");
            System.out.flush();
            Session s = new Session(c);
            Operations.run(s);
            Messages.run(s);
            Connection.run(s);
            Objects.run(s);
            Algorithms.run(s);
            Attributes.run(s);
            Versions.run(s);
            Agility.run(s);
            Policies.run(s);
            Envelopes.run(s);
            Data.run(s);
            Clients.run(s);
            Signing.run(s);
            Transfers.run(s);
            Vendors.run(s);
            for (Catalogue.Suite suite : Report.askedSuites()) {
                System.out.println(suite.key() + ", " + c.label() + ": " + Report.tallyOf(s.records(), suite, c));
            }
            all.addAll(s.records());
            leftBehind.addAll(s.leftBehind());
            s.close();
        }

        List<String> changed = had.changed(new Settings.Now(configs));
        settings.warnings().addAll(changed);
        System.out.println("--- result of each suite ---");
        for (Catalogue.Suite suite : Report.askedSuites()) {
            Report.Tally tally = Report.tallyOf(all, suite, null);
            System.out.println(suite.key() + ": " + tally + settings.doubt(tally));
        }
        changed.forEach(warning -> System.out.println("WARNING: " + warning));

        String document;
        try {
            document = Report.render(new Report.Run(all, configs, server, leftBehind, settings, documented, product, profile,
                command()));
        } catch (IllegalStateException e) {
            throw new Problem(e.getMessage());
        }
        if (Options.option("only") != null) {
            System.out.println("partial run (--only): the report is not written");
        } else {
            String directory = Options.option("output") != null ? Options.option("output") : ".";
            Path path = Path.of(directory, fileName(server) + "-results.md");
            try {
                Files.createDirectories(Path.of(directory));
                Files.writeString(path, document, StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new Problem(path + ": " + e.getMessage());
            }
            System.out.println("report written to " + directory + "/" + fileName(server) + "-results.md");
        }

        int result = changed.isEmpty() ? 0 : 1;
        if (!leftBehind.isEmpty()) {
            System.err.println("objects left on the server: " + String.join(", ", leftBehind));
            result = 1;
        }
        // A check that could not even reach the server says nothing about it.
        long unreachable = all.stream()
            .filter(x -> x.outcome().kind() == Outcome.Kind.TRANSPORT && "connect".equals(x.outcome().step()))
            .count();
        if (unreachable > 0) {
            System.err.println(String.format(Locale.ROOT, "%d checks could not connect", unreachable));
            result = 1;
        }
        return result;
    }
}
