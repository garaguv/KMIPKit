package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.NativeLibraries;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * How a store connects to a KMIP server or a central server: a connection
 * of the store's own, apart from the program's clients. Either of a host, in
 * TTLV over mutual TLS with the certificate in files, or of the whole
 * {@link ClientOptions} of the core: HTTPS, JSON, XML, a certificate from
 * memory or in PKCS #12, a user name and a password, and the rest.
 */
public final class Connection {
    private final String host;
    private final ClientOptions options;
    private int port;
    private Path caFile;
    private Path certificateFile;
    private Path keyFile;
    private KmipVersion version;
    private String profileProduct;
    private String profileVersion;
    private Duration timeout;

    /**
     * A connection to {@code host}, on port 5696.
     *
     * @param host the server's host name
     */
    public Connection(String host) {
        this.host = Objects.requireNonNull(host, "host");
        this.options = null;
    }

    /**
     * The connection that {@code options} describe, read when a source is
     * made of it or it is given to a store: the methods of this class are not
     * used with it. They have neither a trace nor a request hook, which are of
     * a client. Their profile is one built in, or loaded with
     * {@link Profiles}: this library has its own.
     *
     * @param options what {@code Client.connect} takes
     */
    public Connection(ClientOptions options) {
        this.host = null;
        this.options = Objects.requireNonNull(options, "options");
    }

    /**
     * The port; 5696 by default (or 0).
     *
     * @param port the port, from 0 to 65535
     * @return this connection
     * @throws IllegalArgumentException if it is not one
     */
    public Connection port(int port) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("a port is from 0 to 65535, not " + port);
        }
        this.port = port;
        return this;
    }

    /**
     * The authority that signed the server's certificate; the system's by default.
     *
     * @param file a PEM file
     * @return this connection
     */
    public Connection caFile(Path file) {
        this.caFile = file;
        return this;
    }

    /**
     * The client's certificate and key: required, every connection is
     * mutual TLS.
     *
     * @param certificate a PEM file with the certificate
     * @param key a PEM file with its key
     * @return this connection
     */
    public Connection identityFiles(Path certificate, Path key) {
        this.certificateFile = certificate;
        this.keyFile = key;
        return this;
    }

    /**
     * The KMIP version; the library's default otherwise.
     *
     * @param version the version
     * @return this connection
     */
    public Connection version(KmipVersion version) {
        this.version = version;
        return this;
    }

    /**
     * A server profile (docs/profiles.md): the product and its version;
     * standard KMIP otherwise.
     *
     * @param product the product ("Cosmian KMS")
     * @param productVersion its version ("5.30.0")
     * @return this connection
     */
    public Connection profile(String product, String productVersion) {
        this.profileProduct = product;
        this.profileVersion = productVersion;
        return this;
    }

    /**
     * How long a request may take; 30 seconds by default (or zero). Less
     * than a millisecond is one.
     *
     * @param timeout the time
     * @return this connection
     * @throws IllegalArgumentException if it is negative
     */
    public Connection timeout(Duration timeout) {
        Native.millis(timeout, "the timeout");
        this.timeout = timeout;
        return this;
    }

    /** Calls {@code use} with the kmip_agility_connection of it, which lives until it returns. */
    void with(Arena arena, Consumer<MemorySegment> use) {
        if (options == null) {
            use.accept(toNative(arena));
            return;
        }
        if (port != 0 || caFile != null || certificateFile != null || keyFile != null || version != null
            || profileProduct != null || profileVersion != null || timeout != null) {
            throw new IllegalStateException("a Connection of ClientOptions takes everything from them");
        }
        NativeLibraries.withOptions(options, (given, credentials) -> {
            MemorySegment connection = arena.allocate(Native.CONNECTION);
            connection.set(JAVA_LONG, 0, Native.CONNECTION.byteSize());
            connection.set(ADDRESS, Native.offset(Native.CONNECTION, "options"), given);
            connection.asSlice(Native.offset(Native.CONNECTION, "credentials"), credentials.byteSize())
                .copyFrom(credentials);
            use.accept(connection);
        });
    }

    private MemorySegment toNative(Arena arena) {
        if (certificateFile == null || keyFile == null) {
            throw new IllegalStateException(
                "a Connection needs identityFiles(certificate, key): every connection is mutual TLS");
        }
        MemorySegment connection = arena.allocate(Native.CONNECTION);
        connection.set(JAVA_LONG, 0, Native.CONNECTION.byteSize());
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "host"), Native.c(arena, host));
        connection.set(JAVA_SHORT, Native.offset(Native.CONNECTION, "port"), (short) port);
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "ca_file"), Native.c(arena, caFile));
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "certificate_file"),
            Native.c(arena, certificateFile));
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "key_file"), Native.c(arena, keyFile));
        connection.set(JAVA_INT, Native.offset(Native.CONNECTION, "version"),
            version == null ? 0 : version.number());
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "profile_product"),
            Native.c(arena, profileProduct));
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "profile_version"),
            Native.c(arena, profileVersion));
        connection.set(JAVA_LONG, Native.offset(Native.CONNECTION, "timeout_ms"),
            Native.millis(timeout, "the timeout"));
        return connection;
    }
}
