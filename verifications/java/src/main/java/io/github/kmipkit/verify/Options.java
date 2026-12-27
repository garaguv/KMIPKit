package io.github.kmipkit.verify;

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
        new Flag("insecure", "", "Do not verify the server certificate."),
        new Flag("ipv6-host", "ADDRESS",
            "An IPv6 address of the server, for the IPv6 check. Default: one --host has."),
        new Flag("connection", "MODE",
            "The connection: persistent (one kept open, the default) or per-request (one for each "
                + "request, for a server that closes it after each answer)."),
        new Flag("timeout", "SECONDS",
            "How long to wait for the server in each read and write. Default: 30."),
        new Flag("username", "TEXT", "A Username and Password credential for every request."),
        new Flag("password", "TEXT", "Its password. Better in the environment than as a flag."),
        new Flag("vendor", "NAME",
            "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
                + "written by name in the flexible way, and the checks of its extensions run."),
        new Flag("profile", "FILE",
            "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
                + "way is then its settings, at the newest version it lists, instead of every option "
                + "that adapts to a server."),
        new Flag("claims", "FILE",
            "What the server's documentation says it supports, to compare with what is measured "
                + "(see verifications/claims for the format)."),
        new Flag("name", "NAME",
            "The name of the report file. Default: the server's name and version from Query."),
        new Flag("output", "DIR", "Where the report is written. Default: the current directory."),
        new Flag("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
        new Flag("verbose", "", "Print the checks that pass too."),
        new Flag("help", "", "Print this."));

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
        for (String name : new String[] {"transports", "versions"}) {
            List<String> items = optionList(name);
            if (items != null && items.isEmpty()) {
                return "--" + name + " " + valueOf(name) + ": the list is empty";
            }
        }
        String address = option("ipv6-host");
        if (address != null && !isIpv6(address)) {
            return "--ipv6-host " + address + ": not an IPv6 address";
        }
        return null;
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

    /** What {@link #profile()} read; null before, and if --profile is not set. */
    private static Profile profile;

    /**
     * The profile in the file --profile names, at the newest version it lists;
     * null if it is not set. Read once.
     *
     * @throws IllegalArgumentException with what is wrong in it
     */
    public static Profile profile() {
        String path = option("profile");
        if (path == null || profile != null) {
            return profile;
        }
        Path file = Path.of(path);
        try {
            Profile.load(file);
        } catch (KmipException e) {
            throw new IllegalArgumentException("--profile " + path + ": " + e.getMessage(), e);
        }
        // The binding does not say which versions a file lists, but the library
        // has them all now: the newest one the file gives a profile for.
        List<String> versions = new ArrayList<>(Profile.all().stream().map(Profile::version).distinct().toList());
        versions.sort(Comparator.comparing(Options::versionNumber).reversed());
        for (String version : versions) {
            try {
                profile = Profile.fromFile(file, version);
                return profile;
            } catch (KmipException e) {
                // A version of another profile.
            }
        }
        throw new IllegalArgumentException("--profile " + path + ": it lists no version");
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
