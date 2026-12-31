package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.TlsVersion;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * A central server of policies (docs/agility/central-server.md): it serves
 * the policies of its folder to the programs {@code clients.yaml} names, by
 * the Common Name of their certificates, and pushes each new version. It
 * serves on threads of its own until it is closed.
 */
public final class CentralServer extends Owned {
    /** How often it reads its folder, unless told otherwise. */
    public static final Duration DEFAULT_EVERY = Duration.ofSeconds(1);
    /** How often it asks each client whether it is there. */
    public static final Duration DEFAULT_PING = Duration.ofSeconds(10);
    /** Its TLS handshakes at once. */
    public static final int DEFAULT_HANDSHAKES = 64;
    /** Those from one address. */
    public static final int DEFAULT_HANDSHAKES_PER_ADDRESS = 8;
    /** How long a handshake may take. */
    public static final Duration DEFAULT_HANDSHAKE_TIMEOUT = Duration.ofSeconds(5);
    /** Its connections open at once. */
    public static final int DEFAULT_MAX_CONNECTIONS = 2048;
    /** Those with one Common Name. */
    public static final int DEFAULT_MAX_CONNECTIONS_PER_CLIENT = 256;
    /** The largest answer to a check it reads, in bytes. */
    public static final int DEFAULT_MAX_MESSAGE_SIZE = 2 * 1024 * 1024;
    /** The file of the assignments, in the folder of the policies. */
    public static final String CLIENTS_FILE = "clients.yaml";
    /** The state folder, in the folder of the policies. */
    public static final String STATE_FOLDER = ".state";
    /** The file of the status, in the state folder. */
    public static final String STATUS_FILE = "status.json";

    private final String address;
    private final int port;

    private CentralServer(MemorySegment pointer) {
        super(pointer, Native.CENTRAL_FREE);
        this.address = Native.text((MemorySegment) Native.get(Native.CENTRAL_ADDRESS, pointer));
        this.port = Short.toUnsignedInt((short) Native.get(Native.CENTRAL_PORT, pointer));
        // Until here the cleaner must not free the pointer read above.
        Reference.reachabilityFence(this);
    }

    /**
     * How a central server of {@code folder} starts.
     *
     * @param folder the folder of the policies
     * @param certificate the server's certificate, PEM
     * @param key its key, PEM
     * @param caFile the authorities of the clients' certificates, PEM: every
     *     client shows a certificate
     * @return the builder
     */
    public static Builder builder(Path folder, Path certificate, Path key, Path caFile) {
        return new Builder(folder)
            .certificateFile(Objects.requireNonNull(certificate, "certificate"))
            .keyFile(Objects.requireNonNull(key, "key"))
            .caFile(Objects.requireNonNull(caFile, "caFile"));
    }

    /**
     * How a central server of {@code folder} starts, when its certificate, its
     * key or the authorities are not all PEM files. The builder is given a
     * certificate ({@link Builder#certificateFile}, {@link Builder#certificatePem}
     * or {@link Builder#pkcs12}) and the authorities of the clients
     * ({@link Builder#caFile} or {@link Builder#caPem}). From 1.4.0 on.
     *
     * @param folder the folder of the policies
     * @return the builder
     */
    public static Builder builder(Path folder) {
        return new Builder(folder);
    }

    /**
     * How a central server starts: the certificate and the authorities are
     * required; every other setting has a default.
     */
    public static final class Builder {
        private final Path folder;
        private Path certificate;
        private Path key;
        private Path caFile;
        private List<Path> caFiles = List.of();
        private byte[] certificatePem;
        private byte[] keyPem;
        private byte[] pkcs12;
        private String pkcs12Password;
        private String keyPassphrase;
        private byte[] caPem;
        private String address;
        private Duration every;
        private Duration pingEvery;
        private List<TrustedKey> signedBy = List.of();
        private Path clients;
        private Path state;
        private long handshakes;
        private long handshakesPerAddress;
        private Duration handshakeTimeout;
        private Duration messageTimeout;
        private Duration timeout;
        private Duration acceptTimeout;
        private long maxMessageSize;
        private long maxDepth;
        private long maxConnections;
        private long maxConnectionsPerClient;
        private Path crlFile;
        private List<Path> crlFiles = List.of();
        private byte[] crlPem;
        private List<String> serverNames = List.of();
        private boolean allowCommonName;
        private long maxMessageItems;
        private TlsVersion minimumTlsVersion;
        private String cipherList;
        private String cipherSuites;

        private Builder(Path folder) {
            this.folder = Objects.requireNonNull(folder, "folder");
        }

        private static byte[] copy(byte[] bytes) {
            return bytes == null ? null : bytes.clone();
        }

        /**
         * The server's certificate, and the chain after it: a PEM file, with
         * {@link #keyFile}. The certificate is given in one of three ways: this,
         * {@link #certificatePem} or {@link #pkcs12}.
         *
         * @param path the file
         * @return this builder
         */
        public Builder certificateFile(Path path) {
            this.certificate = path;
            return this;
        }

        /**
         * Its private key, a PEM file. If it is encrypted, {@link #keyPassphrase}
         * gives its passphrase.
         *
         * @param path the file
         * @return this builder
         */
        public Builder keyFile(Path path) {
            this.key = path;
            return this;
        }

        /**
         * The certificate, and the chain after it, in memory (PEM), with
         * {@link #keyPem}. From 1.4.0 on, as every setting that is not a file.
         *
         * @param pem the certificate
         * @return this builder
         */
        public Builder certificatePem(byte[] pem) {
            this.certificatePem = copy(pem);
            return this;
        }

        /**
         * Its private key, in memory (PEM).
         *
         * @param pem the key
         * @return this builder
         */
        public Builder keyPem(byte[] pem) {
            this.keyPem = copy(pem);
            return this;
        }

        /**
         * The certificate, its chain and its key as a PKCS#12 archive.
         *
         * @param archive the archive
         * @param password its password, or null for an empty one
         * @return this builder
         */
        public Builder pkcs12(byte[] archive, String password) {
            this.pkcs12 = copy(archive);
            this.pkcs12Password = password;
            return this;
        }

        /**
         * The passphrase of the private key, if it is encrypted. An encrypted key
         * without it is an error of {@link #start}: nothing asks for it on the terminal.
         *
         * @param passphrase the passphrase
         * @return this builder
         */
        public Builder keyPassphrase(String passphrase) {
            this.keyPassphrase = passphrase;
            return this;
        }

        /**
         * The authorities of the clients' certificates, a PEM file. This,
         * {@link #caPem} or both: every client shows a certificate.
         *
         * @param path the file
         * @return this builder
         */
        public Builder caFile(Path path) {
            this.caFile = path;
            return this;
        }

        /**
         * More files like {@link #caFile}: the authorities of all of them count.
         *
         * @param paths the files
         * @return this builder
         * @since 1.6.0
         */
        public Builder caFiles(Path... paths) {
            this.caFiles = List.of(paths);
            return this;
        }

        /**
         * The same, in memory (PEM).
         *
         * @param pem the authorities
         * @return this builder
         */
        public Builder caPem(byte[] pem) {
            this.caPem = copy(pem);
            return this;
        }

        /**
         * Where it listens; {@code 0.0.0.0:5696} by default. Port 0 is any free port.
         *
         * @param address host and port
         * @return this builder
         */
        public Builder address(String address) {
            this.address = address;
            return this;
        }

        /**
         * How often it reads the folder; every second by default.
         *
         * @param every how often
         * @return this builder
         */
        public Builder every(Duration every) {
            this.every = every;
            return this;
        }

        /**
         * How often it asks each client something; every 10 seconds by default.
         *
         * @param every how often
         * @return this builder
         */
        public Builder pingEvery(Duration every) {
            this.pingEvery = every;
            return this;
        }

        /**
         * Publish only policies signed by one of {@code keys}. If it is not
         * called, no signature is asked for.
         *
         * @param keys the keys (copied)
         * @return this builder
         * @throws IllegalArgumentException if there is none
         */
        public Builder signedBy(List<TrustedKey> keys) {
            this.signedBy = TrustedKey.signers(keys);
            return this;
        }

        /**
         * The assignments; {@code clients.yaml} in the folder by default.
         *
         * @param file the file
         * @return this builder
         */
        public Builder clients(Path file) {
            this.clients = file;
            return this;
        }

        /**
         * The state folder; {@code .state} in the folder by default.
         *
         * @param folder the folder
         * @return this builder
         */
        public Builder state(Path folder) {
            this.state = folder;
            return this;
        }

        /**
         * TLS handshakes at once, and from one address; 64 and 8 by default.
         *
         * @param total at once
         * @param perAddress from one address
         * @return this builder
         */
        public Builder handshakes(long total, long perAddress) {
            this.handshakes = Native.count(total, "handshakes");
            this.handshakesPerAddress = Native.count(perAddress, "handshakes per address");
            return this;
        }

        /**
         * How long a handshake may take; 5 seconds by default.
         *
         * @param timeout the time
         * @return this builder
         */
        public Builder handshakeTimeout(Duration timeout) {
            this.handshakeTimeout = timeout;
            return this;
        }

        /**
         * How long a whole message may take on a connection, from its first
         * byte to its last, however its bytes are spread; 120 seconds by
         * default. Past it the connection is closed, so that whoever sends a
         * byte now and then cannot hold it. From 1.2.0 on.
         *
         * @param timeout the time
         * @return this builder
         */
        public Builder messageTimeout(Duration timeout) {
            this.messageTimeout = timeout;
            return this;
        }

        /**
         * How long to wait for each read and write on a connection, and so for the next request of a program:
         * 30 seconds by default. Negative, for ever. From 1.4.0 on, as
         * the three that follow.
         *
         * @param timeout the time
         * @return this
         */
        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        /**
         * How long each wait for a connection lasts before the server waits again: 5 minutes by default.
         * Negative, for as long as it takes.
         *
         * @param timeout the time
         * @return this
         */
        public Builder acceptTimeout(Duration timeout) {
            this.acceptTimeout = timeout;
            return this;
        }

        /**
         * The largest message accepted, in bytes: 2 MiB by default, and
         * with 0 (16 MiB before 1.6.0).
         *
         * @param bytes the size
         * @return this
         */
        public Builder maxMessageSize(long bytes) {
            this.maxMessageSize = Native.count(bytes, "maxMessageSize");
            return this;
        }

        /**
         * The deepest nesting accepted, at most 128: 64 by default, and with 0.
         *
         * @param depth the depth
         * @return this
         */
        public Builder maxDepth(long depth) {
            this.maxDepth = Native.count(depth, "maxDepth");
            return this;
        }

        /**
         * Connections open at once; 2048 by default.
         *
         * @param max how many
         * @return this builder
         */
        public Builder maxConnections(long max) {
            this.maxConnections = Native.count(max, "max connections");
            return this;
        }

        /**
         * Connections open at once with one Common Name; 256 by default. Past
         * it, a new one is closed. The copies of a program that share a
         * certificate are one client. From 1.6.0 on.
         *
         * @param max how many
         * @return this builder
         */
        public Builder maxConnectionsPerClient(long max) {
            this.maxConnectionsPerClient = Native.count(max, "max connections per client");
            return this;
        }

        /**
         * The certificate revocation lists (CRL) in which the certificate of each
         * client, and those of its chain, are looked for: a revoked one is not let
         * in. The file is read again for each connection, and while it cannot be used,
         * or its <em>Next Update</em> has passed, nobody is let in. Unless set,
         * nothing is looked for.
         *
         * @param path a PEM file: the list of every authority of the chain, one after another
         * @return this
         * @since 1.6.0
         */
        public Builder crlFile(Path path) {
            this.crlFile = path;
            return this;
        }

        /**
         * More files like {@link #crlFile}, each read again as it is: the lists of
         * all of them count.
         *
         * @param paths the files
         * @return this
         * @since 1.6.0
         */
        public Builder crlFiles(Path... paths) {
            this.crlFiles = List.of(paths);
            return this;
        }

        /**
         * The same lists in memory, those of the server while it runs; with
         * {@link #crlFile}, all count.
         *
         * @param pem the lists, in PEM
         * @return this
         * @since 1.6.0
         */
        public Builder crlPem(byte[] pem) {
            this.crlPem = copy(pem);
            return this;
        }

        /**
         * Lets in only the clients whose certificate is for one of these names, as
         * {@link io.github.kmipkit.ListenerOptions} does. Unless set, or empty, any that
         * the authorities signed.
         *
         * @param names host names or IP addresses
         * @return this
         * @since 1.6.0
         */
        public Builder serverNames(List<String> names) {
            this.serverNames = List.copyOf(names);
            return this;
        }

        /**
         * Looks for the {@link #serverNames} in the <i>Common Name</i> too, of a
         * certificate that has no host name in its <i>Subject Alternative Name</i>.
         * Unless set, it does not count.
         *
         * @param allow whether it counts
         * @return this
         * @since 2.0.0
         */
        public Builder allowCommonName(boolean allow) {
            this.allowCommonName = allow;
            return this;
        }

        /**
         * The most items of a message of a client, counting each structure and each
         * field; 16,384 unless set, or with 0.
         *
         * @param items how many
         * @return this
         * @since 1.6.0
         */
        public Builder maxMessageItems(long items) {
            this.maxMessageItems = Native.count(items, "maxMessageItems");
            return this;
        }

        /**
         * The oldest version of TLS accepted from whoever connects: one that
         * offers only older versions fails the handshake. Null, the default:
         * TLS 1.2. From 1.2.0 on, as {@link #messageTimeout}.
         *
         * @param version the version, or null
         * @return this builder
         */
        public Builder minimumTlsVersion(TlsVersion version) {
            this.minimumTlsVersion = version;
            return this;
        }

        /**
         * The TLS 1.2 ciphers accepted, in OpenSSL's syntax
         * ({@code "ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"}). Whoever
         * connects and shares none fails the handshake; with a list OpenSSL
         * does not accept, {@link #start} fails with the status
         * {@code CONFIGURATION}. Null, the default: those of Mozilla's
         * "intermediate" configuration for servers (ECDHE and DHE with
         * AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are another
         * setting, {@link #cipherSuites}. From 1.2.0 on, as
         * {@link #messageTimeout}.
         *
         * @param ciphers the list, or null
         * @return this builder
         */
        public Builder cipherList(String ciphers) {
            this.cipherList = ciphers;
            return this;
        }

        /**
         * The TLS 1.3 cipher suites accepted, in OpenSSL's syntax
         * ({@code "TLS_AES_256_GCM_SHA384"}). Null, the default:
         * {@code TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256}.
         * From 1.2.0 on, as {@link #messageTimeout}.
         *
         * @param suites the suites, or null
         * @return this builder
         */
        public Builder cipherSuites(String suites) {
            this.cipherSuites = suites;
            return this;
        }

        /**
         * Starts it: it reads the folder and {@code clients.yaml}, and fails
         * if they cannot be published, or if it cannot listen.
         *
         * @return the server
         */
        public CentralServer start() {
            // Read once: what the library is given is what is held.
            List<TrustedKey> signedBy = this.signedBy;
            try (Arena arena = Native.wiped(Arena.ofConfined())) {
                MemorySegment options = arena.allocate(Native.CENTRAL_OPTIONS);
                options.set(JAVA_LONG, 0, Native.CENTRAL_OPTIONS.byteSize());
                set(options, "folder", Native.c(arena, folder));
                set(options, "certificate_file", Native.c(arena, certificate));
                set(options, "key_file", Native.c(arena, key));
                set(options, "ca_file", Native.c(arena, caFile));
                set(options, "address", Native.c(arena, address));
                set(options, "every_ms", Native.millis(every, "every"));
                set(options, "ping_ms", Native.millis(pingEvery, "ping every"));
                set(options, "signed_by", Native.pointers(arena, signedBy));
                set(options, "signed_by_count", signedBy.size());
                set(options, "clients_file", Native.c(arena, clients));
                set(options, "state_folder", Native.c(arena, state));
                set(options, "handshakes", handshakes);
                set(options, "handshakes_per_address", handshakesPerAddress);
                set(options, "handshake_timeout_ms", Native.millis(handshakeTimeout, "the handshake timeout"));
                set(options, "max_connections", maxConnections);
                set(options, "cipher_list", Native.c(arena, cipherList));
                set(options, "cipher_suites", Native.c(arena, cipherSuites));
                options.set(JAVA_INT, Native.offset(Native.CENTRAL_OPTIONS, "minimum_tls_version"),
                    minimumTlsVersion == null ? 0 : minimumTlsVersion.number());
                set(options, "message_timeout_ms", Native.limit(messageTimeout));
                set(options, "timeout_ms", Native.limit(timeout));
                set(options, "accept_timeout_ms", Native.limit(acceptTimeout));
                set(options, "max_message_size", maxMessageSize);
                set(options, "max_depth", maxDepth);
                set(options, "max_connections_per_client", maxConnectionsPerClient);
                set(options, "crl_file", Native.c(arena, crlFile));
                Steps.put(arena, options, Native.CENTRAL_OPTIONS, "crl_pem", crlPem);
                texts(arena, options, "server_names", serverNames);
                options.set(JAVA_BOOLEAN, Native.offset(Native.CENTRAL_OPTIONS, "allow_common_name"), allowCommonName);
                texts(arena, options, "ca_files", caFiles.stream().map(Path::toString).toList());
                texts(arena, options, "crl_files", crlFiles.stream().map(Path::toString).toList());
                set(options, "max_message_items", maxMessageItems);
                Steps.put(arena, options, Native.CENTRAL_OPTIONS, "certificate_pem", certificatePem);
                Steps.put(arena, options, Native.CENTRAL_OPTIONS, "key_pem", keyPem);
                Steps.put(arena, options, Native.CENTRAL_OPTIONS, "pkcs12", pkcs12);
                set(options, "pkcs12_password", Native.c(arena, pkcs12Password));
                set(options, "key_passphrase", Native.c(arena, keyPassphrase));
                Steps.put(arena, options, Native.CENTRAL_OPTIONS, "ca_pem", caPem);
                MemorySegment out = arena.allocate(ADDRESS);
                Native.check(arena, error -> (int) Native.CENTRAL_START.invokeExact(options, out, error),
                    signedBy.toArray(Owned[]::new));
                return new CentralServer(out.get(ADDRESS, 0));
            }
        }

        private static void texts(Arena arena, MemorySegment options, String field, List<String> texts) {
            MemorySegment array = arena.allocate(ADDRESS, Math.max(1, texts.size()));
            for (int index = 0; index < texts.size(); index++) {
                array.setAtIndex(ADDRESS, index, Native.c(arena, texts.get(index)));
            }
            set(options, field, array);
            set(options, field + "_count", texts.size());
        }

        private static void set(MemorySegment options, String field, MemorySegment value) {
            options.set(ADDRESS, Native.offset(Native.CENTRAL_OPTIONS, field), value);
        }

        private static void set(MemorySegment options, String field, long value) {
            options.set(JAVA_LONG, Native.offset(Native.CENTRAL_OPTIONS, field), value);
        }
    }

    /**
     * Where it listens ({@code 127.0.0.1:5696}): with port 0 asked for, the port given.
     *
     * @return host and port
     */
    public String address() {
        return address;
    }

    /**
     * Its port.
     *
     * @return the port
     */
    public int port() {
        return port;
    }

    /**
     * Reads the folder now, as it does every so often, and pushes what changed.
     *
     * @return the names of the policies with a new version
     */
    public List<String> refresh() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CENTRAL_REFRESH.invokeExact(pointer(), out, error), this);
            return Native.strings(out.get(ADDRESS, 0));
        }
    }

    /**
     * The policies it gives, by name, the deprecated ones too. From 1.4.0 on.
     *
     * @return one for each policy
     */
    public List<PublishedPolicy> policies() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment names = arena.allocate(ADDRESS);
            MemorySegment identifiers = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CENTRAL_POLICIES.invokeExact(
                pointer(), names, identifiers, error), this);
            List<String> named = Native.strings(names.get(ADDRESS, 0));
            List<String> versions = Native.strings(identifiers.get(ADDRESS, 0));
            List<PublishedPolicy> policies = new ArrayList<>();
            for (int index = 0; index < named.size(); index++) {
                policies.add(new PublishedPolicy(named.get(index), versions.get(index)));
            }
            return List.copyOf(policies);
        }
    }

    /**
     * What it knows now, in the JSON of its {@code status.json}: the
     * policies and their state, each program and the state of each of its
     * policies there.
     *
     * @return the JSON
     */
    public String status() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CENTRAL_STATUS.invokeExact(pointer(), out, error), this);
            return Native.owned(out.get(ADDRESS, 0));
        }
    }

    /**
     * What it knows of each connection, those open and the last 256 that
     * ended: from where each program connects, whether it listens, and the
     * version of each policy it was sent. From 1.4.0 on.
     *
     * @return one report for each connection, in the order they were accepted
     */
    public List<ClientReport> clients() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CENTRAL_CLIENTS.invokeExact(pointer(), out, error), this);
            return ClientReport.all(Native.owned(out.get(ADDRESS, 0)));
        }
    }

    /**
     * Asks the programs that listen, and whose Common Name matches
     * {@code cn}, whether the KMSs they registered ({@link Store#checkWith})
     * can make the keys of {@code policy}. No program applies it.
     *
     * @param policy the text of a policy, which need not be published nor signed
     * @param cn the Common Names, where {@code *} stands for any text
     * @param wait how long the answers are waited for, an hour at most; zero
     *     does not wait
     * @return one answer for each program, in the order of the names
     * @throws AgilityException {@link AgilityException#INVALID_POLICY} if the
     *     policy is not valid
     */
    public List<CheckAnswer> check(String policy, String cn, Duration wait) {
        long millis = Native.millis(Objects.requireNonNull(wait, "wait"), "the wait");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.CENTRAL_CHECK.invokeExact(
                pointer(), Native.c(arena, policy), Native.c(arena, cn), millis, out, error), this);
            return CheckAnswer.all(Native.owned(out.get(ADDRESS, 0)));
        }
    }

    /**
     * Stops it: the port is released, the connections that listen are closed;
     * if a call with it runs in another thread, when that one ends.
     */
    @Override
    public void close() {
        super.close();
    }
}
