package io.github.kmipkit.verify;

import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.ConnectionMode;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EnumerationNames;
import io.github.kmipkit.ExtensionNames;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.MaskNames;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.Vendor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/** How messages travel to the server. */
public enum Transport {
    /** TTLV straight over TLS (--tls-port, 5696). */
    TTLV_TLS("TTLV/TLS", "ttlv-tls"),
    /** TTLV in HTTPS requests (--https-port, 5696). */
    TTLV_HTTPS("TTLV/HTTPS", "ttlv-https"),
    /** JSON in HTTPS requests. */
    JSON_HTTPS("JSON/HTTPS", "json-https"),
    /** XML in HTTPS requests. */
    XML_HTTPS("XML/HTTPS", "xml-https");

    private final String label;
    private final String key;

    Transport(String label, String key) {
        this.label = label;
        this.key = key;
    }

    /** "TTLV/TLS"... */
    public String label() {
        return label;
    }

    /** The name of the transport in --transports: "ttlv-tls"... */
    public String key() {
        return key;
    }

    /**
     * The transports --transports names; TTLV over TLS, which every KMIP
     * server has, when it is not set.
     *
     * @throws IllegalArgumentException with what is wrong
     */
    public static List<Transport> selected() {
        List<String> keys = Options.optionList("transports");
        List<Transport> selected = new ArrayList<>();
        if (keys == null) {
            selected.add(TTLV_TLS);
            return selected;
        }
        for (String key : keys) {
            Transport found = null;
            for (Transport t : values()) {
                if (t.key.equals(key)) {
                    found = t;
                }
            }
            if (found == null) {
                throw new IllegalArgumentException(
                    "--transports " + key + ": it is one of ttlv-tls, ttlv-https, json-https, xml-https");
            }
            if (!selected.contains(found)) {
                selected.add(found);
            }
        }
        return selected;
    }

    /**
     * The number an option holds, or {@code fallback} if it is not set. A
     * value that is not a number from 0 to {@code maximum} ends the program:
     * the run cannot say anything true about a server it did not reach as
     * asked.
     */
    public static long numberOption(String name, long fallback, long maximum, String what) {
        String value = Options.option(name);
        if (value == null) {
            return fallback;
        }
        long number = -1;
        try {
            number = Long.parseLong(value);
        } catch (NumberFormatException e) {
            number = -1;
        }
        if (number < 0 || number > maximum) {
            System.err.println(Options.PROGRAM + ": --" + name + " " + value + ": " + what);
            System.exit(1);
        }
        return number;
    }

    /** What --connection says: a connection kept open unless told otherwise. */
    private static ConnectionMode connection() {
        String value = Options.option("connection");
        if (value == null || value.equals("persistent")) {
            return ConnectionMode.PERSISTENT;
        }
        if (value.equals("per-request")) {
            return ConnectionMode.PER_REQUEST;
        }
        System.err.println(Options.PROGRAM + ": --connection " + value + ": persistent or per-request");
        System.exit(1);
        return null;
    }

    private static int port(String name, int fallback) {
        return (int) numberOption(name, fallback, 65535, "a port is a number");
    }

    private static String httpsPath() {
        String path = Options.option("https-path");
        return path != null ? path : "/kmip";
    }

    /** The port of the server the transport uses in this run. */
    public int port() {
        return this == TTLV_TLS ? port("tls-port", 5696) : port("https-port", 5696);
    }

    /** The port and, over HTTPS, the path the transport uses in this run. */
    public String address() {
        if (this == TTLV_TLS) {
            return "port " + port();
        }
        return "port " + port() + ", path `" + httpsPath() + "`";
    }

    /**
     * Connects as the options say, changed as {@code reach} says, in
     * {@code version} (null: the one the library negotiates), with the library
     * behaving the {@code way} asked.
     *
     * @throws io.github.kmipkit.KmipException if it cannot connect
     */
    public Client connect(KmipVersion version, Way way, Reach reach) {
        return Client.connect(options(version, way, reach));
    }

    /** The options {@link #connect} connects with. */
    ClientOptions options(KmipVersion version, Way way, Reach reach) {
        String host = Options.option("host");
        ClientOptions options = new ClientOptions().host(reach.address() != null ? reach.address() : host);
        if (reach.minimumTls() != null) {
            options.minimumTlsVersion(reach.minimumTls());
        }
        if (reach.maximumTls() != null) {
            options.maximumTlsVersion(reach.maximumTls());
        }
        if (Options.option("ca") != null) {
            options.caFile(Path.of(Options.option("ca")));
        }
        if (Options.option("cert") != null && Options.option("key") != null) {
            options.certificateFile(Path.of(Options.option("cert")));
            options.keyFile(Path.of(Options.option("key")));
        }
        if (Options.option("pkcs12") != null) {
            byte[] archive;
            try {
                archive = Files.readAllBytes(Path.of(Options.option("pkcs12")));
            } catch (IOException e) {
                System.err.println(Options.PROGRAM + ": " + Options.option("pkcs12") + " cannot be read");
                System.exit(1);
                return null;
            }
            String password = Options.option("pkcs12-password");
            options.pkcs12(archive, password != null ? password : "");
        }
        if (Options.option("server-name") != null) {
            options.serverName(Options.option("server-name"));
        } else if (reach.address() != null) {
            // The certificate is still checked against the name of --host.
            options.serverName(host);
        }
        if (Options.option("cipher-list") != null) {
            options.cipherList(Options.option("cipher-list"));
        }
        if (reach.groups() != null) {
            options.groups(reach.groups());
        }
        options.insecureSkipVerification(Options.option("insecure") != null);
        options.allowCommonName(Options.option("allow-common-name") != null);
        if (Options.option("timeout") != null) {
            options.timeout(Duration.ofSeconds(numberOption("timeout", 30, 86400, "a number of seconds")));
        }
        options.connection(connection());
        if (version != null) {
            options.version(version);
        }
        options.port(reach.port() != null ? reach.port() : port());
        if (this != TTLV_TLS) {
            options.https(true);
            options.httpsPath(httpsPath());
        }
        if (this == JSON_HTTPS) {
            options.encoding(Encoding.JSON);
        } else if (this == XML_HTTPS) {
            options.encoding(Encoding.XML);
        }
        if (way == Way.FLEXIBLE && Options.profile() != null) {
            options.profile(Options.profile());
            if (Options.option("vendor") != null) {
                options.vendor(Vendor.of(Options.option("vendor")));
            }
        } else if (way == Way.FLEXIBLE) {
            options.enumerationNames(EnumerationNames.HEXADECIMAL);
            options.maskNames(MaskNames.NUMBER);
            options.unreadableAttributes(UnreadableAttributes.KEEP);
            if (Options.option("vendor") != null) {
                options.vendor(Vendor.of(Options.option("vendor")));
                options.extensionNames(ExtensionNames.BY_NAME);
            }
        }
        if (Options.option("username") != null && !reach.noCredential()) {
            options.credential(Options.option("username"), Options.option("password"));
        }
        return options;
    }
}
