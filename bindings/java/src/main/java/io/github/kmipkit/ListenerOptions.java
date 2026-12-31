package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * Where servers connect to, for a {@link Listener}
 * ({@code kmip_listener_options} in C). What is not set takes the library's
 * default.
 */
public final class ListenerOptions {
    private static final long SIZE = offset("size");
    private static final long ADDRESS_FIELD = offset("address");
    private static final long CERTIFICATE_FILE = offset("certificate_file");
    private static final long KEY_FILE = offset("key_file");
    private static final long CERTIFICATE_PEM = offset("certificate_pem");
    private static final long KEY_PEM = offset("key_pem");
    private static final long PKCS12 = offset("pkcs12");
    private static final long PKCS12_PASSWORD = offset("pkcs12_password");
    private static final long CA_FILE = offset("ca_file");
    private static final long CA_FILES = offset("ca_files");
    private static final long CA_PEM = offset("ca_pem");
    private static final long INSECURE = offset("insecure_accept_anyone");
    private static final long ENCODING = offset("encoding");
    private static final long HTTPS = offset("https");
    private static final long HTTPS_PATH = offset("https_path");
    private static final long TIMEOUT = offset("timeout_ms");
    private static final long MAX_MESSAGE_SIZE = offset("max_message_size");
    private static final long MAX_DEPTH = offset("max_depth");
    private static final long KEY_PASSPHRASE = offset("key_passphrase");
    private static final long ACCEPT_TIMEOUT = offset("accept_timeout_ms");
    private static final long NAMING = offset("naming");
    private static final long HAND_OVER = offset("hand_over_unreadable");
    private static final long HANDSHAKE_TIMEOUT = offset("handshake_timeout_ms");
    private static final long MESSAGE_TIMEOUT = offset("message_timeout_ms");
    private static final long CIPHER_LIST = offset("cipher_list");
    private static final long CIPHER_SUITES = offset("cipher_suites");
    private static final long MINIMUM_TLS = offset("minimum_tls_version");
    private static final long SERVER_NAMES = offset("server_names");
    private static final long ALLOW_COMMON_NAME = offset("allow_common_name");
    private static final long CRL_FILE = offset("crl_file");
    private static final long CRL_FILES = offset("crl_files");
    private static final long CRL_PEM = offset("crl_pem");
    private static final long MAX_HANDSHAKES = offset("max_handshakes");
    private static final long MAX_HANDSHAKES_PER_ADDRESS = offset("max_handshakes_per_address");
    private static final long MAX_MESSAGE_ITEMS = offset("max_message_items");

    private static long offset(String field) {
        return Layouts.offset(Structs.KMIP_LISTENER_OPTIONS, field);
    }

    private final String address;
    private Path certificateFile;
    private Path keyFile;
    private byte[] certificatePem;
    private byte[] keyPem;
    private byte[] pkcs12;
    private String pkcs12Password;
    private String keyPassphrase;
    private Path caFile;
    private List<Path> caFiles = List.of();
    private byte[] caPem;
    private boolean insecureAcceptAnyone;
    private Encoding encoding;
    private boolean https;
    private String httpsPath;
    private Duration timeout;
    private Duration acceptTimeout;
    private Duration handshakeTimeout;
    private Duration messageTimeout;
    private TlsVersion minimumTlsVersion;
    private String cipherList;
    private String cipherSuites;
    private long maxMessageSize;
    private long maxDepth;
    private Naming naming;
    private boolean handOverUnreadable;
    private List<String> serverNames = List.of();
    private boolean allowCommonName;
    private Path crlFile;
    private List<Path> crlFiles = List.of();
    private byte[] crlPem;
    private long maxHandshakes;
    private long maxHandshakesPerAddress;
    private long maxMessageItems;

    /**
     * Options to listen at {@code address}.
     *
     * @param address {@code "0.0.0.0:5697"}, {@code "127.0.0.1:0"}...
     */
    public ListenerOptions(String address) {
        this.address = java.util.Objects.requireNonNull(address, "address");
    }

    /**
     * The listener's certificate (and its chain), a PEM file.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions certificateFile(Path path) {
        this.certificateFile = path;
        return this;
    }

    /**
     * Its private key, a PEM file. If it is encrypted,
     * {@link #keyPassphrase} gives its passphrase.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions keyFile(Path path) {
        this.keyFile = path;
        return this;
    }

    /**
     * The certificate, in memory (PEM).
     *
     * @param pem the certificate
     * @return these options
     */
    public ListenerOptions certificatePem(byte[] pem) {
        this.certificatePem = Show.copy(pem);
        return this;
    }

    /**
     * The private key, in memory (PEM).
     *
     * @param pem the key
     * @return these options
     */
    public ListenerOptions keyPem(byte[] pem) {
        this.keyPem = Show.copy(pem);
        return this;
    }

    /**
     * Certificate and key as a PKCS #12 archive.
     *
     * @param archive the archive
     * @param password its password, or null
     * @return these options
     */
    public ListenerOptions pkcs12(byte[] archive, String password) {
        this.pkcs12 = Show.copy(archive);
        this.pkcs12Password = password;
        return this;
    }

    /**
     * The passphrase of the private key of {@link #keyFile} or
     * {@link #keyPem}, when it is encrypted. Without it (null, the default)
     * an encrypted key is a {@link KmipException} of kind
     * {@link ErrorKind#CONFIGURATION} from {@link Listener#bind}: nothing
     * asks for it on the terminal.
     *
     * @param passphrase the passphrase, or null
     * @return these options
     */
    public ListenerOptions keyPassphrase(String passphrase) {
        this.keyPassphrase = passphrase;
        return this;
    }

    /**
     * A file with the CAs whose servers are accepted, in PEM. EVERY certificate
     * of those CAs is accepted, also the one of another client of the KMS,
     * unless {@link #serverNames} says which. A revocation list in it is refused:
     * it goes in {@link #crlFile}.
     *
     * @param path the file
     * @return these options
     */
    public ListenerOptions caFile(Path path) {
        this.caFile = path;
        return this;
    }

    /**
     * More files like {@link #caFile}: those of all of them are accepted. It
     * needs {@code kmipkit_c} 1.5.0.
     *
     * @param files the files
     * @return these options
     */
    public ListenerOptions caFiles(Path... files) {
        this.caFiles = List.of(files);
        return this;
    }

    /**
     * The CAs whose servers are accepted, in memory (PEM).
     *
     * @param pem the CAs
     * @return these options
     */
    public ListenerOptions caPem(byte[] pem) {
        this.caPem = Show.copy(pem);
        return this;
    }

    /**
     * The names of the servers accepted, host names or IP addresses: only one
     * whose certificate is for any of them is, as a client looks for the name of
     * its server (in the <i>Subject Alternative Name</i>, unless
     * {@link #allowCommonName} says otherwise). The rest fail the
     * handshake, although a CA of these options signed their certificate. None,
     * the default: every certificate of those CAs is accepted, which is enough
     * only if they sign nothing but the certificates of the servers. It needs
     * {@code kmipkit_c} 1.6.0.
     *
     * @param names the names
     * @return these options
     */
    public ListenerOptions serverNames(String... names) {
        this.serverNames = List.of(names);
        return this;
    }

    /**
     * Whether the {@link #serverNames} are looked for in the <i>Common Name</i> too,
     * of a certificate that has no host name in its <i>Subject Alternative Name</i>,
     * as {@link ClientOptions#allowCommonName} of a client. False, the default: it
     * does not count.
     *
     * @param allow whether the Common Name counts
     * @return these options
     * @since 2.0.0
     */
    public ListenerOptions allowCommonName(boolean allow) {
        this.allowCommonName = allow;
        return this;
    }

    /**
     * A PEM file with the certificate revocation lists (CRL) that the certificate
     * of whoever connects, and every one of its chain, is looked for in, as
     * {@link ClientOptions#crlFile} says for a client. It is read again for each
     * connection, and the CAs with it. WHILE IT CANNOT BE USED, OR ITS <i>Next
     * Update</i> HAS PASSED, NOBODY IS ACCEPTED: each handshake fails, and says
     * why. Null, the default: nothing is checked. It needs {@code kmipkit_c}
     * 1.6.0.
     *
     * @param pem the file, or null
     * @return these options
     */
    public ListenerOptions crlFile(Path pem) {
        this.crlFile = pem;
        return this;
    }

    /**
     * More files like {@link #crlFile}, each read again as it is: the lists of
     * all of them count. It needs {@code kmipkit_c} 1.6.0.
     *
     * @param files the files
     * @return these options
     */
    public ListenerOptions crlFiles(Path... files) {
        this.crlFiles = List.of(files);
        return this;
    }

    /**
     * The same lists as those of {@link #crlFile}, in memory: they are those of
     * the listener while it lives. With both, every list counts. It needs
     * {@code kmipkit_c} 1.6.0.
     *
     * @param pem the lists, or null
     * @return these options
     */
    public ListenerOptions crlPem(byte[] pem) {
        this.crlPem = Show.copy(pem);
        return this;
    }

    /**
     * How many servers may be between connecting and the end of their TLS
     * handshake at once: those of {@link Listener#accept}, and each
     * {@link Incoming} until its handshake ends or it is closed. Who connects past
     * it is closed at once. 0: the default, 64; {@link Long#MAX_VALUE}: no limit.
     * From 1.6.0 on.
     *
     * @param handshakes how many
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxHandshakes(long handshakes) {
        this.maxHandshakes = Marshal.size(handshakes, "maxHandshakes");
        return this;
    }

    /**
     * How many of those of {@link #maxHandshakes} may come from one address, or
     * from one network of 64 bits of IPv6. Behind a balancer or a NAT every server
     * may come from the same: raise it there. 0: the default, 16;
     * {@link Long#MAX_VALUE}: no limit. From 1.6.0 on.
     *
     * @param handshakes how many
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxHandshakesPerAddress(long handshakes) {
        this.maxHandshakesPerAddress = Marshal.size(handshakes, "maxHandshakesPerAddress");
        return this;
    }

    /**
     * Accepts whoever connects, with or without a certificate. For tests.
     *
     * @param anyone whether to
     * @return these options
     */
    public ListenerOptions insecureAcceptAnyone(boolean anyone) {
        this.insecureAcceptAnyone = anyone;
        return this;
    }

    /**
     * Whether a listener with these options asks whoever connects for a
     * certificate that its authorities sign: true unless
     * {@link #insecureAcceptAnyone(boolean)} was set. For a program that
     * takes its options from elsewhere and must not start open to anyone.
     * From 1.4.0 on.
     *
     * @return whether a client must show such a certificate
     */
    public boolean verifiesClients() {
        return !insecureAcceptAnyone;
    }

    /**
     * The encoding of the messages. Default: TTLV.
     *
     * @param encoding the encoding
     * @return these options
     */
    public ListenerOptions encoding(Encoding encoding) {
        this.encoding = encoding;
        return this;
    }

    /**
     * Expects the messages in HTTPS POST requests, at {@code path} (null:
     * {@code /kmip}).
     *
     * @param path the path, or null
     * @return these options
     */
    public ListenerOptions https(String path) {
        this.https = true;
        this.httpsPath = path;
        return this;
    }

    /**
     * How long to wait for each read and write on a connection, and so for
     * a server's next request; negative: for ever; null: the default, 30
     * seconds. Zero is refused, as {@link ClientOptions#timeout} says.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions timeout(Duration timeout) {
        this.timeout = ClientOptions.notZero(timeout, "timeout");
        return this;
    }

    /**
     * How long {@link Listener#accept} waits for a server to connect before
     * it throws a {@link KmipException} of kind {@link ErrorKind#TIMEOUT}
     * (no other failure of {@code accept} has that kind); the listener is
     * still usable: a loop that serves accepts again. Null, the default: 5
     * minutes. Zero: it does not wait, and takes who has already connected.
     * Negative: for as long as it takes. Either way {@link Listener#close}
     * interrupts the wait.
     *
     * @param timeout the time
     * @return these options
     */
    public ListenerOptions acceptTimeout(Duration timeout) {
        this.acceptTimeout = timeout;
        return this;
    }

    /**
     * How long the whole TLS handshake with a server that connected may
     * take, however its reads and writes are spread: past it, the handshake
     * fails and the connection is closed. Null, the default: the
     * {@link #timeout}, and 30 seconds at most. Negative: no bound beyond the
     * timeout of each read and write, and then {@link Listener#accept} makes one
     * handshake after another: a server that says nothing holds the rest. Zero is
     * refused.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions handshakeTimeout(Duration timeout) {
        this.handshakeTimeout = ClientOptions.notZero(timeout, "handshakeTimeout");
        return this;
    }

    /**
     * How long a whole message may take on a connection, from its first byte
     * to its last, however its bytes are spread: what is received, and the
     * answer sent. Past it, {@link Connection#serve} throws a
     * {@link KmipException} of kind {@link ErrorKind#TIMEOUT} and the
     * connection is closed. The wait for the next message is not in it: that
     * is the {@link #timeout}, which is also the longest between two bytes.
     * Null, the default: 120 seconds, or that timeout if it is longer or for
     * ever. Negative: no bound beyond the timeout of each read and write. Zero is refused. From
     * 1.2.0 on.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ListenerOptions messageTimeout(Duration timeout) {
        this.messageTimeout = ClientOptions.notZero(timeout, "messageTimeout");
        return this;
    }

    /**
     * The oldest version of TLS accepted from whoever connects: one that
     * offers only older versions fails the handshake. Null, the default:
     * TLS 1.2. From 1.2.0 on, as {@link #messageTimeout}.
     *
     * @param version the version, or null
     * @return these options
     */
    public ListenerOptions minimumTlsVersion(TlsVersion version) {
        this.minimumTlsVersion = version;
        return this;
    }

    /**
     * The TLS 1.2 ciphers accepted, in OpenSSL's syntax
     * ({@code "ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"}). Whoever
     * connects and shares none fails the handshake; a list OpenSSL does not
     * accept is an error of kind {@link ErrorKind#CONFIGURATION} when the
     * listener is made. Null, the default: those of Mozilla's
     * "intermediate" configuration for servers (ECDHE and DHE with AES-GCM
     * or ChaCha20-Poly1305). The suites of TLS 1.3 are another setting,
     * {@link #cipherSuites}. From 1.2.0 on, as {@link #messageTimeout}.
     *
     * @param ciphers the list, or null
     * @return these options
     */
    public ListenerOptions cipherList(String ciphers) {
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
     * @return these options
     */
    public ListenerOptions cipherSuites(String suites) {
        this.cipherSuites = suites;
        return this;
    }

    /**
     * The largest message accepted, in bytes. 0: the default, 16 MiB.
     *
     * @param bytes the size
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxMessageSize(long bytes) {
        this.maxMessageSize = Marshal.size(bytes, "maxMessageSize");
        return this;
    }

    /**
     * The deepest nesting accepted. 0: the default, 64 levels. At most
     * 128: more is taken as 128.
     *
     * @param depth the depth
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxDepth(long depth) {
        this.maxDepth = Marshal.size(depth, "maxDepth");
        return this;
    }

    /**
     * The most items a request may have, counting each structure and each
     * field. 0: the default, 262,144, or one for each 64 bytes of
     * {@link #maxMessageSize} if that is more. From 1.6.0 on.
     *
     * @param items how many
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ListenerOptions maxMessageItems(long items) {
        this.maxMessageItems = Marshal.size(items, "maxMessageItems");
        return this;
    }

    /**
     * How the responses are written in JSON and XML, how strictly the
     * requests are read, and which products' names are understood: for a
     * server that reads only some of the forms KMIP allows, as the settings
     * of a client are (docs/profiles.md). Null, the default: the forms of the
     * standard, with KMIP's names only.
     *
     * @param naming the forms, or null
     * @return these options
     */
    public ListenerOptions naming(Naming naming) {
        this.naming = naming;
        return this;
    }

    /**
     * Whether the program is told of a request over HTTPS whose JSON or XML
     * cannot be read. False, the default: it is not, and whoever sent it is
     * answered {@code 400 Bad Request}. True: {@link Connection#receive} throws
     * a {@link KmipException} of kind {@link ErrorKind#INVALID_RESPONSE}, as it
     * does without HTTPS, and the connection goes on: the program answers with
     * {@link Connection#reply}, which writes in the encoding of the request
     * ({@link Connection#encoding}), and receives again. From 1.5.0 on.
     *
     * @param handOver whether it is told
     * @return these options
     */
    public ListenerOptions handOverUnreadable(boolean handOver) {
        this.handOverUnreadable = handOver;
        return this;
    }

    private static String path(Path path) {
        return path == null ? null : path.toString();
    }

    private static long millis(Duration duration) {
        return ClientOptions.millis(duration);
    }

    /** The C structure, in memory of {@code marshal}. */
    MemorySegment write(Marshal marshal) {
        MemorySegment o = marshal.allocate(Structs.KMIP_LISTENER_OPTIONS);
        o.set(JAVA_LONG, SIZE, Structs.KMIP_LISTENER_OPTIONS.byteSize());
        o.set(ADDRESS, ADDRESS_FIELD, marshal.cText(address, "ListenerOptions.address"));
        o.set(ADDRESS, CERTIFICATE_FILE, marshal.cText(path(certificateFile), "ListenerOptions.certificateFile"));
        o.set(ADDRESS, KEY_FILE, marshal.cText(path(keyFile), "ListenerOptions.keyFile"));
        marshal.bytes(o, CERTIFICATE_PEM, certificatePem);
        marshal.bytes(o, KEY_PEM, keyPem);
        marshal.bytes(o, PKCS12, pkcs12);
        o.set(ADDRESS, PKCS12_PASSWORD, marshal.cText(pkcs12Password, "ListenerOptions.pkcs12Password"));
        o.set(ADDRESS, KEY_PASSPHRASE, marshal.cText(keyPassphrase, "ListenerOptions.keyPassphrase"));
        o.set(ADDRESS, CA_FILE, marshal.cText(path(caFile), "ListenerOptions.caFile"));
        marshal.texts(o, CA_FILES, caFiles.stream().map(Path::toString).toList(), "ListenerOptions.caFiles");
        marshal.bytes(o, CA_PEM, caPem);
        o.set(JAVA_BOOLEAN, INSECURE, insecureAcceptAnyone);
        o.set(JAVA_INT, ENCODING, encoding == null ? 0 : encoding.number());
        o.set(JAVA_BOOLEAN, HTTPS, https);
        o.set(ADDRESS, HTTPS_PATH, marshal.cText(httpsPath, "ListenerOptions.httpsPath"));
        o.set(JAVA_LONG, TIMEOUT, millis(timeout));
        o.set(JAVA_LONG, MAX_MESSAGE_SIZE, maxMessageSize);
        o.set(JAVA_LONG, MAX_DEPTH, maxDepth);
        if (acceptTimeout != null && acceptTimeout.isZero()) {
            // KMIP_NO_WAIT
            o.set(JAVA_LONG, ACCEPT_TIMEOUT, Long.MIN_VALUE);
        } else {
            o.set(JAVA_LONG, ACCEPT_TIMEOUT, millis(acceptTimeout));
        }
        o.set(ADDRESS, NAMING, naming == null ? MemorySegment.NULL : naming.write(marshal));
        o.set(JAVA_BOOLEAN, HAND_OVER, handOverUnreadable);
        o.set(JAVA_LONG, HANDSHAKE_TIMEOUT, millis(handshakeTimeout));
        o.set(JAVA_LONG, MESSAGE_TIMEOUT, millis(messageTimeout));
        o.set(ADDRESS, CIPHER_LIST, marshal.cText(cipherList, "ListenerOptions.cipherList"));
        o.set(ADDRESS, CIPHER_SUITES, marshal.cText(cipherSuites, "ListenerOptions.cipherSuites"));
        o.set(JAVA_INT, MINIMUM_TLS, minimumTlsVersion == null ? 0 : minimumTlsVersion.number());
        marshal.texts(o, SERVER_NAMES, serverNames, "ListenerOptions.serverNames");
        o.set(JAVA_BOOLEAN, ALLOW_COMMON_NAME, allowCommonName);
        o.set(ADDRESS, CRL_FILE, marshal.cText(path(crlFile), "ListenerOptions.crlFile"));
        marshal.texts(o, CRL_FILES, crlFiles.stream().map(Path::toString).toList(), "ListenerOptions.crlFiles");
        marshal.bytes(o, CRL_PEM, crlPem);
        o.set(JAVA_LONG, MAX_HANDSHAKES, maxHandshakes);
        o.set(JAVA_LONG, MAX_HANDSHAKES_PER_ADDRESS, maxHandshakesPerAddress);
        o.set(JAVA_LONG, MAX_MESSAGE_ITEMS, maxMessageItems);
        return o;
    }

    @Override
    public String toString() {
        return Show.structure("ListenerOptions",
            "address", address,
            "certificateFile", certificateFile,
            "keyFile", keyFile,
            "certificatePem", certificatePem,
            "keyPem", keyPem == null ? null : "<set>",
            "pkcs12", pkcs12 == null ? null : "<set>",
            "keyPassphrase", keyPassphrase == null ? null : "<set>",
            "caFile", caFile,
            "caFiles", caFiles.isEmpty() ? null : caFiles,
            "caPem", caPem,
            "insecureAcceptAnyone", insecureAcceptAnyone ? true : null,
            "encoding", encoding,
            "https", https ? true : null,
            "httpsPath", Show.withoutQuery(httpsPath),
            "timeout", timeout,
            "acceptTimeout", acceptTimeout,
            "handshakeTimeout", handshakeTimeout,
            "messageTimeout", messageTimeout,
            "minimumTlsVersion", minimumTlsVersion,
            "cipherList", cipherList,
            "cipherSuites", cipherSuites,
            "maxMessageSize", maxMessageSize == 0 ? null : maxMessageSize,
            "maxDepth", maxDepth == 0 ? null : maxDepth,
            "naming", naming,
            "handOverUnreadable", handOverUnreadable ? true : null,
            "serverNames", serverNames.isEmpty() ? null : serverNames,
            "allowCommonName", allowCommonName ? true : null,
            "crlFile", crlFile,
            "crlFiles", crlFiles.isEmpty() ? null : crlFiles,
            "crlPem", crlPem,
            "maxHandshakes", maxHandshakes == 0 ? null : maxHandshakes,
            "maxHandshakesPerAddress", maxHandshakesPerAddress == 0 ? null : maxHandshakesPerAddress,
            "maxMessageItems", maxMessageItems == 0 ? null : maxMessageItems);
    }
}
