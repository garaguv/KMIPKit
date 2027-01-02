package io.github.kmipkit.verify;

import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The options of a run: flags on the command line, or the same names in the
 * environment ({@code --tls-port} is {@code KMIPKIT_INTEROP_TLS_PORT}). A
 * flag wins.
 */
public final class Options {
    private Options() {}

    /** The name the program gives itself in messages. */
    public static final String PROGRAM = "kmipkit-verify-java";

    /** One option: its flag, the placeholder of its value (empty for a switch) and what it is for. */
    private record Flag(String name, String value, String help) {}

    /** Every option, in the order --help lists them. */
    private static final List<Flag> FLAGS = List.of(
        new Flag("host", "HOST", "The server. The only option that is required."),
        new Flag("suite", "LIST",
            "What is tried, separated by commas: kmip (the default), post-quantum, agility, data, "
                + "signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but "
                + "load. --list-suites says what each one tries and needs."),
        new Flag("list-suites", "",
            "Print the suites, their parts, what each needs of the server and its options."),
        new Flag("transports", "LIST",
            "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
                + "Every check runs once over each. Default: ttlv-tls."),
        new Flag("versions", "LIST",
            "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
                + "them the server lists in Discover Versions."),
        new Flag("tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."),
        new Flag("https-port", "PORT", "The port of KMIP over HTTPS. Default: 5696."),
        new Flag("https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."),
        new Flag("ca", "FILE", "The CA certificates the server is verified with (PEM)."),
        new Flag("cert", "FILE", "The client certificate (PEM), with --key."),
        new Flag("key", "FILE", "The client private key (PEM), with --cert."),
        new Flag("pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."),
        new Flag("pkcs12-password", "TEXT", "The password of the PKCS#12 archive."),
        new Flag("server-name", "NAME", "The name the server certificate is checked against."),
        new Flag("cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."),
        new Flag("allow-common-name", "", "Take the server certificate by its Common Name, if it has no other name."),
        new Flag("insecure", "", "Do not verify the server certificate."),
        new Flag("ipv6-host", "ADDRESS",
            "An IPv6 address of the server, for the IPv6 check. Default: one --host has."),
        new Flag("connection", "MODE",
            "The connection: persistent (one kept open, the default) or per-request (one for each "
                + "request, for a server that closes it after each answer)."),
        new Flag("timeout", "SECONDS", "How long to wait for the server in each read and write. Default: 30."),
        new Flag("username", "TEXT", "A Username and Password credential for every request."),
        new Flag("password", "TEXT", "Its password. Better in the environment than as a flag."),
        new Flag("vendor", "NAME",
            "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
                + "written by name in the flexible way, and the suite vendor runs too."),
        new Flag("profile", "FILE",
            "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
                + "way is then its settings, at the newest version it lists, instead of every option "
                + "that adapts to a server."),
        new Flag("claims", "FILE",
            "What the server's documentation says it supports, to compare with what is measured "
                + "(see verifications/vendors for the format)."),
        new Flag("name", "NAME",
            "The name of the report file. Default: the server's name and version from Query."),
        new Flag("output", "DIR", "Where the report is written. Default: the current directory."),
        new Flag("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
        new Flag("server-settings", "",
            "Also try what changes the whole server for a moment, for every client: Set Constraints "
                + "and Set Defaults. What the server says it had is put back after each check, also if the "
                + "check fails; not if the run is stopped (Ctrl-C). Not on a server that others use."),
        new Flag("policy", "PATH",
            "agility: policies of your own, a file or a folder, in place of the program's. Keys are "
                + "made by their recipes."),
        new Flag("policy-signers", "FILE", "agility: the public keys (PEM) that sign the policies of --policy."),
        new Flag("issuer", "ID",
            "agility: the certificate of the authority in the server that issues certificates."),
        new Flag("file-size", "BYTES", "data: the size of the large file. Default: 5242881, up to 1073741824."),
        new Flag("pkcs11-module", "FILE",
            "signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it."),
        new Flag("cloud-key", "FILE",
            "transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made "
                + "here, with which the result is opened and compared."),
        new Flag("to-host", "HOST",
            "transfer: the second server, which gets copies of keys that this program makes, and "
                + "destroys them. KMIP in TTLV over TLS."),
        new Flag("to-port", "PORT", "transfer: its port. Default: 5696."),
        new Flag("to-ca", "FILE", "transfer: the CA certificates it is verified with (PEM)."),
        new Flag("to-cert", "FILE", "transfer: the client certificate for it (PEM), with --to-key."),
        new Flag("to-key", "FILE", "transfer: the client private key for it (PEM), with --to-cert."),
        new Flag("to-profile", "FILE", "transfer: its server profile, as --profile."),
        new Flag("concurrency", "NUMBER", "client: how many threads, or calls at once. Default: 8, up to 256."),
        new Flag("listen", "ADDRESS:PORT",
            "client: where to wait for the requests of the server, an address it can reach. The "
                + "certificate shown there is that of --cert."),
        new Flag("verbose", "", "Print the checks that pass too."),
        new Flag("help", "", "Print this."));

    /** What a run may ask of a machine: past it, an option is refused before anything is done. */
    public static final long MAX_FILE_SIZE = 1L << 30;
    public static final long MAX_CONCURRENCY = 256;

    /** The value each flag was given on the command line. */
    private static final Map<String, String> GIVEN = new HashMap<>();

    private static Flag flag(String name) {
        for (Flag flag : FLAGS) {
            if (flag.name.equals(name)) {
                return flag;
            }
        }
        return null;
    }

    /** Reads the command line. Returns null, or what is wrong in it. */
    public static String parse(String[] arguments) {
        for (int i = 0; i < arguments.length; i++) {
            String argument = arguments[i];
            if (!argument.startsWith("--")) {
                return argument + ": options start with --";
            }
            String body = argument.substring(2);
            int equals = body.indexOf('=');
            String name = equals >= 0 ? body.substring(0, equals) : body;
            Flag flag = flag(name);
            if (flag == null) {
                return "--" + name + ": no such option";
            }
            String value;
            if (flag.value.isEmpty()) {
                if (equals >= 0) {
                    return "--" + flag.name + " takes no value";
                }
                value = "yes";
            } else if (equals >= 0) {
                value = body.substring(equals + 1);
            } else if (i + 1 < arguments.length) {
                value = arguments[++i];
            } else {
                return "--" + flag.name + " needs a value";
            }
            GIVEN.put(flag.name, value);
        }
        String mode = valueOf("connection");
        if (mode != null && !mode.equals("persistent") && !mode.equals("per-request")) {
            return "--connection " + mode + ": persistent or per-request";
        }
        // Whatever is wrong with a port or a switch is said before anything is
        // done.
        for (Flag flag : FLAGS) {
            String value = valueOf(flag.name);
            if (flag.value.equals("PORT") && value != null && !value.isEmpty() && !isPort(value)) {
                return "--" + flag.name + " " + value + ": a port is a number from 1 to 65535";
            }
            if (flag.value.isEmpty() && value != null && !value.isEmpty() && switchValue(value) == null) {
                return variable(flag.name) + " is \"" + value
                    + "\": a switch is 1, true, yes or on, or 0, false, no or off";
            }
        }
        for (String name : new String[] {"transports", "versions", "suite"}) {
            List<String> items = optionList(name);
            if (items != null && items.isEmpty()) {
                return "--" + name + " " + valueOf(name) + ": the list is empty";
            }
        }
        String address = option("ipv6-host");
        if (address != null && !isIpv6(address)) {
            return "--ipv6-host " + address + ": not an IPv6 address";
        }
        return wrongInSuites();
    }

    /** What is wrong with --suite and the options of suites; null if nothing is. */
    private static String wrongInSuites() {
        try {
            askedParts();
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
        for (Catalogue.Suite suite : Catalogue.SUITES) {
            for (String name : suite.options()) {
                if (option(name) != null && !asksSuite(suite.key())) {
                    return "--" + name + " is only for --suite " + suite.key();
                }
            }
        }
        for (Map.Entry<String, Long> limit : List.of(Map.entry("file-size", MAX_FILE_SIZE),
                Map.entry("concurrency", MAX_CONCURRENCY))) {
            String value = option(limit.getKey());
            if (value != null && !isNumber(value, limit.getValue())) {
                return "--" + limit.getKey() + " " + value + ": a number from 1 to " + limit.getValue();
            }
        }
        String listen = option("listen");
        if (listen != null && !isAddressAndPort(listen)) {
            return "--listen " + listen + ": an IP address and a port";
        }
        for (String[] pair : new String[][] {{"policy-signers", "policy"}, {"to-port", "to-host"}, {"to-ca", "to-host"},
                {"to-cert", "to-host"}, {"to-key", "to-host"}, {"to-profile", "to-host"}, {"to-cert", "to-key"},
                {"to-key", "to-cert"}}) {
            if (option(pair[0]) != null && option(pair[1]) == null) {
                return "--" + pair[0] + " needs --" + pair[1];
            }
        }
        return null;
    }

    private static boolean isNumber(String value, long most) {
        return value.matches("[0-9]{1,18}") && Long.parseLong(value) >= 1 && Long.parseLong(value) <= most;
    }

    /** {@code 192.0.2.1:5697} or {@code [2001:db8::1]:5697}. */
    private static boolean isAddressAndPort(String value) {
        int colon = value.lastIndexOf(':');
        if (colon < 0 || !isPort(value.substring(colon + 1))) {
            return false;
        }
        String address = value.substring(0, colon);
        if (address.startsWith("[") && address.endsWith("]")) {
            return isIpv6(address.substring(1, address.length() - 1));
        }
        String byteOfIt = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
        return address.matches(byteOfIt + "(\\." + byteOfIt + "){3}");
    }

    /**
     * The suites --suite asks for, each with its part if it names one.
     *
     * @throws IllegalArgumentException with what is wrong in it
     */
    private static List<Catalogue.Place> askedParts() {
        List<String> names = optionList("suite");
        List<Catalogue.Place> asked = new ArrayList<>();
        List<String> known = Catalogue.SUITES.stream().map(Catalogue.Suite::key).toList();
        boolean hasVendor = option("vendor") != null;
        if (names == null) {
            names = hasVendor ? List.of("kmip", "vendor") : List.of("kmip");
        }
        for (String name : names) {
            if (name.equals("all")) {
                known.stream().filter(key -> hasVendor || !key.equals("vendor"))
                    .forEach(key -> asked.add(new Catalogue.Place(key, null)));
                continue;
            }
            String[] of = name.split(":", 2);
            if (Catalogue.ONLY_RUST.contains(of[0])) {
                throw new IllegalArgumentException(
                    "--suite " + name + ": only the program of Rust has it (verifications/runners/rust)");
            }
            Catalogue.Suite suite = Catalogue.SUITES.stream().filter(one -> one.key().equals(of[0])).findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                    "--suite " + name + ": it is one of " + String.join(", ", known) + ", or all"));
            List<String> parts = suite.parts().stream().map(Catalogue.Part::key).toList();
            if (of[0].equals("vendor") && !hasVendor) {
                throw new IllegalArgumentException("--suite " + name + " needs --vendor NAME: "
                    + String.join(", ", parts.stream().filter(part -> !part.equals("cases")).toList()));
            }
            if (of.length == 2 && !parts.contains(of[1])) {
                throw new IllegalArgumentException(
                    "--suite " + name + ": the parts of " + of[0] + " are " + String.join(", ", parts));
            }
            if (name.startsWith("vendor:") && !of[1].equals("cases") && !vendorIs(of[1])) {
                throw new IllegalArgumentException("--suite " + name + " needs --vendor " + of[1]);
            }
            asked.add(new Catalogue.Place(of[0], of.length == 2 ? of[1] : null));
        }
        return asked;
    }

    /** Whether --vendor names this product, which is a part of the suite vendor. */
    static boolean vendorIs(String product) {
        String vendor = option("vendor") == null ? null : Kmip.vendorProduct(option("vendor"));
        return vendor != null && vendor.toLowerCase(Locale.ROOT).startsWith(product);
    }

    /** Whether the run is asked for something of this suite. */
    static boolean asksSuite(String suite) {
        return askedParts().stream().anyMatch(place -> place.suite().equals(suite));
    }

    /** Whether a row counts in this suite, in a part that the run asks for. */
    static boolean asksIn(String suite, Catalogue.Table table, String row) {
        // Of the products, only the one the server is.
        if (table.suite().equals("vendor") && !table.part().equals("cases") && !vendorIs(table.part())) {
            return false;
        }
        List<Catalogue.Place> asked = askedParts();
        return table.places(row).stream().filter(in -> in.suite().equals(suite))
            .anyMatch(in -> asked.contains(in) || asked.contains(new Catalogue.Place(suite, null)));
    }

    /** Whether a row counts in some suite the run asks for. */
    static boolean asksRow(Catalogue.Table table, String row) {
        return Catalogue.SUITES.stream().anyMatch(suite -> asksIn(suite.key(), table, row));
    }

    /** Whether the run is asked for a row: some suite of it is, and --only does not leave it out. */
    static boolean asks(Area area, String row) {
        String only = option("only");
        return (only == null || row.contains(only)) && asksRow(Catalogue.tableOf(area), row);
    }

    /** The text of --list-suites: that of verifications/catalog/suites.txt. */
    static String suitesText() {
        StringBuilder text = new StringBuilder("The suites of --suite LIST, separated by commas. SUITE:PART runs "
            + "one part.\nThe default is kmip, and vendor too with --vendor. all is every suite but load, and has\n"
            + "vendor only with --vendor.\n");
        for (Catalogue.Suite suite : Catalogue.SUITES) {
            text.append('\n').append(suite.key()).append("\n  ").append(suite.tries())
                .append("\n  Needs of the server: ").append(suite.needs()).append(".\n");
            if (!suite.options().isEmpty()) {
                text.append("  Options of its own: --").append(String.join(" --", suite.options())).append('\n');
            }
            for (Catalogue.Part part : suite.parts()) {
                text.append("    ").append(part.key()).append(": ").append(part.tries()).append('\n');
            }
        }
        return text.toString();
    }

    private static boolean isPort(String value) {
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535;
        } catch (NumberFormatException notOne) {
            return false;
        }
    }

    /**
     * Whether it is an IPv6 address, without looking at the zone of a
     * link-local one, which is the system's.
     */
    private static boolean isIpv6(String address) {
        String bare = address.split("%", 2)[0];
        // Only what cannot be a name, which the JDK would look up.
        if (!bare.contains(":") || !bare.matches("[0-9A-Fa-f:.]+")) {
            return false;
        }
        try {
            // An IPv4-mapped address comes out as an Inet4Address.
            return InetAddress.getByName(bare) instanceof Inet6Address;
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /** What the value of a switch says; null if it says nothing. */
    private static Boolean switchValue(String value) {
        return switch (value.strip().toLowerCase(Locale.ROOT)) {
            case "1", "true", "yes", "on" -> Boolean.TRUE;
            case "0", "false", "no", "off" -> Boolean.FALSE;
            default -> null;
        };
    }

    /** The variable of the environment of an option. */
    private static String variable(String name) {
        return "KMIPKIT_INTEROP_" + name.replace('-', '_').toUpperCase(Locale.ROOT);
    }

    /** What an option was given, on the command line or in the environment. */
    private static String valueOf(String name) {
        String value = GIVEN.get(name);
        return value != null ? value : System.getenv(variable(name));
    }

    /**
     * The value of an option, from its flag or from the environment. Null if
     * it is not set, is empty, or is a switch that says no.
     */
    public static String option(String name) {
        Flag flag = flag(name);
        String value = flag == null ? null : valueOf(name);
        if (value == null || value.isEmpty()) {
            return null;
        }
        return flag.value.isEmpty() && !Boolean.TRUE.equals(switchValue(value)) ? null : value;
    }

    /** The items of an option that is a list separated by commas; null if it is not set. */
    public static List<String> optionList(String name) {
        String value = option(name);
        if (value == null) {
            return null;
        }
        List<String> items = new ArrayList<>();
        for (String item : value.split(",", -1)) {
            if (!item.isBlank()) {
                items.add(item.strip());
            }
        }
        return items;
    }

    /** What {@link #profile()} and {@link #toProfile()} read, by the name of the option. */
    private static final Map<String, Profile> PROFILES = new HashMap<>();

    /**
     * The profile in the file --profile names, at the newest version it lists;
     * null if it is not set. Read once.
     *
     * @throws IllegalArgumentException with what is wrong in it
     */
    public static Profile profile() {
        return profile("profile");
    }

    /** That of the second server, of --to-profile. */
    public static Profile toProfile() {
        return profile("to-profile");
    }

    private static Profile profile(String name) {
        String path = option(name);
        if (path == null || PROFILES.containsKey(name)) {
            return PROFILES.get(name);
        }
        Path file = Path.of(path);
        try {
            Profile.load(file);
        } catch (KmipException e) {
            throw new IllegalArgumentException("--" + name + " " + path + ": " + e.getMessage(), e);
        }
        // The binding does not say which versions a file lists, but the library
        // has them all now: the newest one the file gives a profile for.
        List<String> versions = new ArrayList<>(Profile.all().stream().map(Profile::version).distinct().toList());
        versions.sort(Comparator.comparing(Options::versionNumber).reversed());
        for (String version : versions) {
            try {
                PROFILES.put(name, Profile.fromFile(file, version));
                return PROFILES.get(name);
            } catch (KmipException e) {
                // A version of another profile.
            }
        }
        throw new IllegalArgumentException("--" + name + " " + path + ": it lists no version");
    }

    /** The numbers of a version, to compare: {@code major.minor.patch}, each of 32 bits at most. */
    private static BigInteger versionNumber(String version) {
        BigInteger number = BigInteger.ZERO;
        for (String part : version.split("\\.")) {
            number = number.shiftLeft(64).add(new BigInteger(part));
        }
        return number;
    }

    /** The text of --help. */
    public static String usage() {
        StringBuilder usage = new StringBuilder();
        usage.append(PROGRAM).append(": tries everything KMIP defines against a server and writes what it ")
            .append("found as a report.\n\nUsage: ").append(PROGRAM).append(" --host HOST [options]\n\n")
            .append("Every option can also be given in the environment: --tls-port is ")
            .append("KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or ")
            .append("off.\n\n");
        for (Flag flag : FLAGS) {
            if (flag.value.isEmpty()) {
                usage.append("  --").append(flag.name).append("\n      ").append(flag.help).append('\n');
            } else {
                usage.append("  --").append(flag.name).append(' ').append(flag.value).append("\n      ")
                    .append(flag.help).append('\n');
            }
        }
        return usage.toString();
    }
}
