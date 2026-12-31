package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import io.github.kmipkit.spec.Tag;
import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Everything that can be said of a connection ({@code kmip_options} in C,
 * docs/configuration.md). Only {@link #host} is required: what is not set is
 * the default of the library.
 *
 * <pre>{@code
 * ClientOptions options = new ClientOptions()
 *     .host("kms.example.com")
 *     .caFile(Path.of("ca.pem"))
 *     .certificateFile(Path.of("client.pem"))
 *     .keyFile(Path.of("client.key"));
 * }</pre>
 *
 * <p>The options are read when a client or pool is made; changing them
 * afterwards changes nothing that exists. {@link #toString()} does not show
 * the password, the private key, its passphrase or the PKCS #12 archive.
 */
public final class ClientOptions {
    private static final long SIZE = offset("size");
    private static final long HOST = offset("host");
    private static final long PORT = offset("port");
    private static final long CA_FILE = offset("ca_file");
    private static final long CA_FILES = offset("ca_files");
    private static final long CA_PEM = offset("ca_pem");
    private static final long CERTIFICATE_FILE = offset("certificate_file");
    private static final long KEY_FILE = offset("key_file");
    private static final long CERTIFICATE_PEM = offset("certificate_pem");
    private static final long KEY_PEM = offset("key_pem");
    private static final long PKCS12 = offset("pkcs12");
    private static final long PKCS12_PASSWORD = offset("pkcs12_password");
    private static final long SERVER_NAME = offset("server_name");
    private static final long INSECURE = offset("insecure_skip_verification");
    private static final long REQUIRE_SUBJECT_ALT_NAME = offset("require_subject_alt_name");
    private static final long CIPHER_LIST = offset("cipher_list");
    private static final long CIPHER_SUITES = offset("cipher_suites");
    private static final long GROUPS = offset("groups");
    private static final long SIGNATURE_ALGORITHMS = offset("signature_algorithms");
    private static final long CRL_FILE = offset("crl_file");
    private static final long CRL_FILES = offset("crl_files");
    private static final long CRL_PEM = offset("crl_pem");
    private static final long DISABLE_TLS_SESSION_REUSE = offset("disable_tls_session_reuse");
    private static final long MINIMUM_TLS = offset("minimum_tls_version");
    private static final long MAXIMUM_TLS = offset("maximum_tls_version");
    private static final long HTTPS = offset("https");
    private static final long HTTPS_PATH = offset("https_path");
    private static final long ENCODING = offset("encoding");
    private static final long VERSIONS = offset("versions");
    private static final long VERSION = offset("version");
    private static final long TIMEOUT = offset("timeout_ms");
    private static final long CONNECT_TIMEOUT = offset("connect_timeout_ms");
    private static final long MAX_MESSAGE_SIZE = offset("max_message_size");
    private static final long MAX_DEPTH = offset("max_depth");
    private static final long MAX_MESSAGE_ITEMS = offset("max_message_items");
    private static final long POOL_WAIT = offset("pool_wait_ms");
    private static final long USERNAME = offset("username");
    private static final long PASSWORD = offset("password");
    private static final long CREDENTIALS = offset("credentials");
    private static final long VENDORS = offset("vendors");
    private static final long EXTENSION_NAMES = offset("extension_names");
    private static final long ENUMERATION_NAMES = offset("enumeration_names");
    private static final long UNREADABLE = offset("unreadable_attributes");
    private static final long RETRY = offset("retry");
    private static final long CONNECTION = offset("connection");
    private static final long TRACE = offset("trace");
    private static final long TRACE_USER = offset("trace_user");
    private static final long REQUEST_HOOK = offset("request_hook");
    private static final long REQUEST_HOOK_USER = offset("request_hook_user");
    private static final long KEY_PASSPHRASE = offset("key_passphrase");
    private static final long TAG_NAMES = offset("tag_names");
    private static final long MASK_NAMES = offset("mask_names");
    private static final long JSON_NUMBERS = offset("json_numbers");
    private static final long JSON_DATE_TIMES = offset("json_date_times");
    private static final long STRUCTURE_TYPES = offset("structure_types");
    private static final long XML_NAMESPACE = offset("xml_namespace");
    private static final long TEXT_READING = offset("text_reading");
    private static final long NEGOTIATION = offset("negotiation");
    private static final long PROFILE_PRODUCT = offset("profile_product");
    private static final long PROFILE_VERSION = offset("profile_version");
    private static final long KEEP_UNREAD_ANSWER = offset("keep_unread_answer");
    private static final long CONNECT_RETRY = offset("connect_retry");
    private static final long HEADER_FIELDS = offset("header_fields");
    private static final long EXCHANGE_TIMEOUT = offset("exchange_timeout_ms");
    private static final long IDENTIFIER_CHECK = offset("identifier_check");

    private static long offset(String name) {
        return Layouts.offset(Structs.KMIP_OPTIONS, name);
    }

    private String host;
    private Integer port;
    private Path caFile;
    private List<Path> caFiles = List.of();
    private byte[] caPem;
    private Path certificateFile;
    private Path keyFile;
    private byte[] certificatePem;
    private byte[] keyPem;
    private byte[] pkcs12;
    private String pkcs12Password;
    private String keyPassphrase;
    private String serverName;
    private boolean insecureSkipVerification;
    private boolean requireSubjectAltName;
    private String cipherList;
    private String cipherSuites;
    private String groups;
    private String signatureAlgorithms;
    private Path crlFile;
    private List<Path> crlFiles = List.of();
    private byte[] crlPem;
    private boolean disableTlsSessionReuse;
    private TlsVersion minimumTlsVersion;
    private TlsVersion maximumTlsVersion;
    private boolean https;
    private String httpsPath;
    private Encoding encoding;
    private List<KmipVersion> versions = List.of();
    private KmipVersion version;
    private Duration timeout;
    private Duration connectTimeout;
    private Duration exchangeTimeout;
    private long maxMessageSize;
    private long maxDepth;
    private long maxMessageItems;
    private Duration poolWait;
    private String username;
    private String password;
    private final List<Item> credentials = new ArrayList<>();
    private final List<Vendor> vendors = new ArrayList<>();
    private ExtensionNames extensionNames;
    private EnumerationNames enumerationNames;
    private UnreadableAttributes unreadableAttributes;
    private TagNames tagNames;
    private MaskNames maskNames;
    private JsonNumbers jsonNumbers;
    private JsonDateTimes jsonDateTimes;
    private StructureTypes structureTypes;
    private XmlNamespace xmlNamespace;
    private TextReading textReading;
    private Integer keepUnreadAnswer;
    private IdentifierCheck identifierCheck;
    private Negotiation negotiation;
    private Profile profile;
    private Retry retry;
    private Retry connectRetry;
    private HeaderFields headerFields;
    private ConnectionMode connection;
    private Consumer<Event> trace;
    private RequestHook requestHook;

    /** Options with nothing set: {@link #host} is still to be given. */
    public ClientOptions() {}

    /**
     * The server. Required: a name, an IPv4 address or an IPv6 address
     * without brackets, never with a port ({@link #port(Integer)}).
     *
     * @param host a host name or an address
     * @return these options
     */
    public ClientOptions host(String host) {
        this.host = host;
        return this;
    }

    /**
     * Its port. Null, the default: 5696.
     *
     * @param port the port
     * @return these options
     * @throws IllegalArgumentException if it is 0, or no port
     */
    public ClientOptions port(Integer port) {
        if (port != null && (port <= 0 || port > 65535)) {
            throw new IllegalArgumentException("not a port: " + port);
        }
        this.port = port;
        return this;
    }

    /**
     * A file with the CA certificates to trust, in PEM. Default: the system's.
     *
     * @param file the file
     * @return these options
     */
    public ClientOptions caFile(Path file) {
        this.caFile = file;
        return this;
    }

    /**
     * More files like {@link #caFile}: those of all of them are trusted. It
     * needs {@code kmipkit_c} 1.5.0.
     *
     * @param files the files
     * @return these options
     */
    public ClientOptions caFiles(Path... files) {
        this.caFiles = List.of(files);
        return this;
    }

    /**
     * The CA certificates to trust, in PEM, in memory.
     *
     * @param pem the certificates
     * @return these options
     */
    public ClientOptions caPem(byte[] pem) {
        this.caPem = pem == null ? null : pem.clone();
        return this;
    }

    /**
     * The client's certificate (and its chain), a PEM file.
     *
     * @param file the file
     * @return these options
     */
    public ClientOptions certificateFile(Path file) {
        this.certificateFile = file;
        return this;
    }

    /**
     * The client's private key, a PEM file. If it is encrypted,
     * {@link #keyPassphrase} gives its passphrase.
     *
     * @param file the file
     * @return these options
     */
    public ClientOptions keyFile(Path file) {
        this.keyFile = file;
        return this;
    }

    /**
     * The client's certificate, in PEM, in memory.
     *
     * @param pem the certificate
     * @return these options
     */
    public ClientOptions certificatePem(byte[] pem) {
        this.certificatePem = pem == null ? null : pem.clone();
        return this;
    }

    /**
     * The client's private key, in PEM, in memory.
     *
     * @param pem the key
     * @return these options
     */
    public ClientOptions keyPem(byte[] pem) {
        this.keyPem = pem == null ? null : pem.clone();
        return this;
    }

    /**
     * The client's certificate and key as a PKCS #12 archive.
     *
     * @param archive the archive
     * @param password its password, or null
     * @return these options
     */
    public ClientOptions pkcs12(byte[] archive, String password) {
        this.pkcs12 = archive == null ? null : archive.clone();
        this.pkcs12Password = password;
        return this;
    }

    /**
     * The passphrase of the private key of {@link #keyFile} or
     * {@link #keyPem}, when it is encrypted. Without it (null, the default)
     * an encrypted key is a {@link KmipException} of kind
     * {@link ErrorKind#CONFIGURATION} when connecting: nothing asks for it
     * on the terminal. A key that is not encrypted ignores it; a PKCS #12
     * archive has its own password ({@link #pkcs12}).
     *
     * @param passphrase the passphrase, or null
     * @return these options
     */
    public ClientOptions keyPassphrase(String passphrase) {
        this.keyPassphrase = passphrase;
        return this;
    }

    /**
     * The name the server's certificate must have, if not {@link #host}
     * (an IPv6 host without its zone).
     *
     * @param name the name
     * @return these options
     */
    public ClientOptions serverName(String name) {
        this.serverName = name;
        return this;
    }

    /**
     * Does not verify the server's certificate. For tests only.
     *
     * @param insecure true to accept any server
     * @return these options
     */
    public ClientOptions insecureSkipVerification(boolean insecure) {
        this.insecureSkipVerification = insecure;
        return this;
    }

    /**
     * Looks for the name of the server only in the <i>Subject Alternative
     * Name</i> of its certificate, as RFC 9525 asks. Default: a certificate that
     * has no host name there is taken by its <i>Common Name</i>. With it, such a
     * certificate is an error of kind {@link ErrorKind#TLS} that says so. From
     * 1.6.0 on.
     *
     * @param required true to look nowhere else
     * @return these options
     */
    public ClientOptions requireSubjectAltName(boolean required) {
        this.requireSubjectAltName = required;
        return this;
    }

    /**
     * The TLS 1.2 ciphers, in OpenSSL's syntax.
     *
     * @param ciphers the list
     * @return these options
     */
    public ClientOptions cipherList(String ciphers) {
        this.cipherList = ciphers;
        return this;
    }

    /**
     * The TLS 1.3 cipher suites, in OpenSSL's syntax.
     *
     * @param suites the suites
     * @return these options
     */
    public ClientOptions cipherSuites(String suites) {
        this.cipherSuites = suites;
        return this;
    }

    /**
     * The key exchange groups to offer, in order of preference, in OpenSSL's
     * syntax: {@code "X25519MLKEM768:x25519"}. Default: OpenSSL's list. A
     * hybrid post-quantum group needs OpenSSL 3.5 or later; one this OpenSSL
     * does not have fails with {@link ErrorKind#CONFIGURATION} when
     * connecting. {@link Client#tlsDetails()} says which one TLS agreed on.
     *
     * @param groups the groups, separated by colons
     * @return these options
     */
    public ClientOptions groups(String groups) {
        this.groups = groups;
        return this;
    }

    /**
     * The signature algorithms of the TLS handshake, in order of preference,
     * by the names OpenSSL gives them:
     * {@code "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"}. They are those
     * the server may sign with, and those this client signs with if it has a
     * certificate; TLS announces them for the signatures of the certificates
     * too. Default: OpenSSL's list. {@code mldsa87} and its like need OpenSSL
     * 3.5 or later; a name this OpenSSL does not have fails with
     * {@link ErrorKind#CONFIGURATION} when connecting, and the message says
     * which. From 1.5.0 on.
     *
     * @param algorithms the names, separated by colons
     * @return these options
     */
    public ClientOptions signatureAlgorithms(String algorithms) {
        this.signatureAlgorithms = algorithms;
        return this;
    }

    /**
     * A PEM file with the certificate revocation lists (CRL) that say whether
     * the server's certificate, or one of its chain, was revoked: one of each
     * authority of the chain, the root's included, one after another.
     * Default: nothing is checked. With a file, a certificate that was revoked
     * does not connect, and neither does one whose authority has no list in it, or
     * one out of date or signed by somebody else. The file is read again for
     * each connection that is opened; the library never downloads a list. With
     * {@link #insecureSkipVerification} nothing is checked. From 1.5.0 on.
     *
     * @param pem the file
     * @return these options
     */
    public ClientOptions crlFile(Path pem) {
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
    public ClientOptions crlFiles(Path... files) {
        this.crlFiles = List.of(files);
        return this;
    }

    /**
     * The same as {@link #crlFile}, in memory: one list or several, one after
     * another. With both, the lists of both count. They are those of the client,
     * or of the pool, for as long as it lives: with new ones the program makes
     * another. From 1.5.0 on.
     *
     * @param pem the lists, in PEM; copied
     * @return these options
     */
    public ClientOptions crlPem(byte[] pem) {
        this.crlPem = pem == null ? null : pem.clone();
        return this;
    }

    /**
     * Makes a whole TLS handshake for every connection. Without it, the
     * connections of a client, or of a pool, after the first offer the server a
     * TLS session of the ones before, for five minutes at most, and the
     * handshake is shorter. A session is only for the same server and these same
     * options, and with a revocation list none is offered.
     * From 1.6.0 on.
     *
     * @param disable true to offer none; false by default
     * @return these options
     */
    public ClientOptions disableTlsSessionReuse(boolean disable) {
        this.disableTlsSessionReuse = disable;
        return this;
    }

    /**
     * Checks the settings of TLS without connecting: it reads the files and
     * gives everything to OpenSSL, as {@link Client#connect} would, and keeps
     * nothing. Nothing is sent and no name is looked up: the host is not
     * needed. Whether the server accepts them only connecting says. A private key
     * that OpenSSL reads from a device, with a provider of its own, is asked
     * for: its module is loaded, and may log in. From 1.5.0 on.
     *
     * @throws KmipException of kind {@link ErrorKind#CONFIGURATION} if one cannot
     *     be used: {@link ErrorValues#setting} of its {@link KmipException#values}
     *     says which
     */
    public void checkTls() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment error = marshal.pointer();
            MemorySegment options = fill(marshal, MemorySegment.NULL, MemorySegment.NULL);
            KmipException.check(Native.kmip_options_check_tls(options, error), error);
        }
    }

    /**
     * The oldest version of TLS accepted. Default: TLS 1.2.
     *
     * @param version the version
     * @return these options
     */
    public ClientOptions minimumTlsVersion(TlsVersion version) {
        this.minimumTlsVersion = version;
        return this;
    }

    /**
     * The newest version of TLS offered, to see whether a server accepts an
     * older one. Default: the newest OpenSSL has. Older than
     * {@link #minimumTlsVersion} is an error of kind
     * {@link ErrorKind#CONFIGURATION} when connecting.
     *
     * @param version the version
     * @return these options
     */
    public ClientOptions maximumTlsVersion(TlsVersion version) {
        this.maximumTlsVersion = version;
        return this;
    }

    /**
     * Sends the messages in HTTPS POST requests instead of straight over TLS.
     *
     * @param https true for HTTPS
     * @return these options
     */
    public ClientOptions https(boolean https) {
        this.https = https;
        return this;
    }

    /**
     * The path of the HTTPS requests. Default: {@code /kmip}. It turns
     * HTTPS on by itself.
     *
     * @param path the path
     * @return these options
     */
    public ClientOptions httpsPath(String path) {
        this.httpsPath = path;
        return this;
    }

    /**
     * How the messages are written. Default: TTLV.
     *
     * @param encoding the encoding
     * @return these options
     */
    public ClientOptions encoding(Encoding encoding) {
        this.encoding = encoding;
        return this;
    }

    /**
     * The versions of KMIP to agree on with the server, which is asked which
     * of them it has, also if there is one. None (the default): every one of
     * the library. {@link #version} asks nothing.
     *
     * @param versions the versions
     * @return these options
     */
    public ClientOptions versions(KmipVersion... versions) {
        this.versions = List.of(versions);
        return this;
    }

    /**
     * The version of KMIP to speak, without asking the server whether it has
     * it: one that does not refuses the first request. {@link #versions} does
     * nothing then. Null, the default: one is agreed on. From 1.5.0 on.
     *
     * @param version the version
     * @return these options
     */
    public ClientOptions version(KmipVersion version) {
        this.version = version;
        return this;
    }

    /**
     * How long to wait for each read and each write (writing a request, each
     * part of reading its response), for the whole TLS handshake, and for the
     * connection to open unless {@link #connectTimeout} is set. A limit on each wait,
     * not on a whole request: {@link #exchangeTimeout} is that. A negative duration waits for ever; null: the
     * library's default, 30 seconds (docs/configuration.md). Zero is refused:
     * every read would fail at once. Less than a millisecond is a millisecond;
     * longer than the C ABI can say ({@code Long.MAX_VALUE} ms) is that.
     * Which wait applies to what: docs/java/settings.md, "Timeouts".
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ClientOptions timeout(Duration timeout) {
        this.timeout = notZero(timeout, "timeout");
        return this;
    }

    /**
     * How long to wait for the connection to open (TCP), each address of
     * the host in turn; after that, {@link #timeout} applies. Null, the
     * default: as long as {@link #timeout} says. Negative, zero and less
     * than a millisecond are taken as by {@link #timeout}.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ClientOptions connectTimeout(Duration timeout) {
        this.connectTimeout = notZero(timeout, "connectTimeout");
        return this;
    }

    /**
     * The longest a whole exchange may take: writing a request and reading
     * its whole response. {@link #timeout} bounds each read and each write,
     * which a server that answers a few bytes at a time can stretch; this
     * bounds them together. When it passes, the call fails with
     * {@link ErrorKind#TIMEOUT}, and is sent again only as {@link #retry}
     * says. Null: the library's default, 120 seconds. Negative: no bound
     * beyond {@link #timeout}.
     * Zero is refused, as by {@link #timeout}; less than a millisecond is a
     * millisecond. Rust: {@code ClientBuilder::exchange_timeout}.
     *
     * @param timeout the time
     * @return these options
     * @throws IllegalArgumentException if it is zero
     */
    public ClientOptions exchangeTimeout(Duration timeout) {
        this.exchangeTimeout = notZero(timeout, "exchangeTimeout");
        return this;
    }

    /**
     * The largest message accepted, in bytes. 0: the default.
     *
     * @param bytes the size
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ClientOptions maxMessageSize(long bytes) {
        this.maxMessageSize = Marshal.size(bytes, "maxMessageSize");
        return this;
    }

    /**
     * The deepest nesting accepted. 0: the default (64). At most 128: more
     * is taken as 128, so that no message can overflow the stack of the
     * thread that reads it.
     *
     * @param depth the depth
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ClientOptions maxDepth(long depth) {
        this.maxDepth = Marshal.size(depth, "maxDepth");
        return this;
    }

    /**
     * The most items a message may have, counting each structure and each
     * field. 0: the default, 262,144, or one for each 64 bytes of
     * {@link #maxMessageSize} if that is more. From 1.6.0 on.
     *
     * @param items how many
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ClientOptions maxMessageItems(long items) {
        this.maxMessageItems = Marshal.size(items, "maxMessageItems");
        return this;
    }

    /**
     * How long a pool makes a caller wait for a connection. A negative
     * duration waits for ever; null: until 30 seconds pass without any coming back. Zero
     * does not wait.
     *
     * @param wait the time
     * @return these options
     */
    public ClientOptions poolWait(Duration wait) {
        this.poolWait = wait;
        return this;
    }

    /**
     * A <em>Username and Password</em> credential sent with every request.
     *
     * @param username the <em>Username</em>
     * @param password the <em>Password</em>, or null
     * @return these options
     */
    public ClientOptions credential(String username, String password) {
        this.username = username;
        this.password = password;
        return this;
    }

    /**
     * One more credential sent with every request, of any type (device,
     * attestation, one-time password, ticket...): a <em>Credential</em>
     * structure. Every connection made with these options sends it: those of
     * a pool, synchronous or asynchronous, and those opened again. They are
     * sent after that of {@link #credential(String, String)}, in the order
     * they were added.
     *
     * @param credential the <em>Credential</em> item; what is not one fails
     *     when connecting, with {@link ErrorKind#INVALID_ARGUMENT}
     * @return these options
     */
    public ClientOptions credential(Item credential) {
        this.credentials.add(Objects.requireNonNull(credential, "credential"));
        return this;
    }

    /**
     * {@link #credential(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param credential the item, or the structure
     * @return these options
     */
    public ClientOptions credential(ItemSource credential) {
        return credential(Starts.item(credential));
    }

    /**
     * One more product the server is, so that its extensions have names.
     *
     * @param vendor the product
     * @return these options
     */
    public ClientOptions vendor(Vendor vendor) {
        this.vendors.add(Objects.requireNonNull(vendor, "vendor"));
        return this;
    }

    /**
     * The server's profile ({@link Profile#find}): the settings that product
     * at that version needs, for whatever these options, a call or a batch do
     * not say. The product is also told, as {@link #vendor} would, if the
     * library has its vendor tables. Default: none, the standard.
     *
     * @param profile the profile, or null for none
     * @return these options
     */
    public ClientOptions profile(Profile profile) {
        this.profile = profile;
        return this;
    }

    /**
     * How the tags of KMIP are written in JSON and XML. Default: what the
     * profile says, or by name. A call or a batch may say otherwise.
     *
     * @param names how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions tagNames(TagNames names) {
        this.tagNames = names;
        return this;
    }

    /**
     * How the values of enumerations are written in JSON and XML. Default:
     * what the profile says, or by name. Both forms are KMIP's; reading
     * accepts both. A call or a batch may say otherwise.
     *
     * @param names how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions enumerationNames(EnumerationNames names) {
        this.enumerationNames = names;
        return this;
    }

    /**
     * How masks are written in JSON and XML. Default: what the profile says,
     * or by the names of their bits. Both forms are KMIP's; reading accepts
     * both. A call or a batch may say otherwise.
     *
     * @param names how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions maskNames(MaskNames names) {
        this.maskNames = names;
        return this;
    }

    /**
     * How the items of a vendor are written in JSON and XML. Default: what
     * the profile says, or in hexadecimal. A call or a batch may say
     * otherwise.
     *
     * @param names how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions extensionNames(ExtensionNames names) {
        this.extensionNames = names;
        return this;
    }

    /**
     * How numbers are written in JSON. Default: what the profile says, or as
     * JSON numbers. A call or a batch may say otherwise.
     *
     * @param numbers how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions jsonNumbers(JsonNumbers numbers) {
        this.jsonNumbers = numbers;
        return this;
    }

    /**
     * How Date-Time values are written in JSON. Default: what the profile
     * says, or as text. A call or a batch may say otherwise.
     *
     * @param dateTimes how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions jsonDateTimes(JsonDateTimes dateTimes) {
        this.jsonDateTimes = dateTimes;
        return this;
    }

    /**
     * Whether structures are written with their type in JSON and XML.
     * Default: what the profile says, or without. A call or a batch may say
     * otherwise.
     *
     * @param types whether, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions structureTypes(StructureTypes types) {
        this.structureTypes = types;
        return this;
    }

    /**
     * Whether an XML message is in KMIP's namespace. Default: what the
     * profile says, or not. A call or a batch may say otherwise.
     *
     * @param namespace whether, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions xmlNamespace(XmlNamespace namespace) {
        this.xmlNamespace = namespace;
        return this;
    }

    /**
     * How strictly a response in JSON or XML is read. Default: what the
     * profile says, or leniently. A call or a batch may say otherwise.
     *
     * @param reading how, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions textReading(TextReading reading) {
        this.textReading = reading;
        return this;
    }

    /**
     * What to do with an attribute of a response that cannot be read.
     * Default: what the profile says, or fail. A call or a batch may say
     * otherwise, and {@link Client#setUnreadableAttributes} changes it later.
     *
     * @param what what to do, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions unreadableAttributes(UnreadableAttributes what) {
        this.unreadableAttributes = what;
        return this;
    }

    /**
     * Keeps the start of an answer that arrived whole and cannot be read
     * (TTLV that is not valid, JSON or XML that is not KMIP) in the
     * exception, where {@link KmipException#unreadAnswer()} gives it: up to
     * this many bytes. Also for {@link Client#sendRaw} and the agreement on
     * the version when connecting. Default: null, off; no profile turns it
     * on. 0 keeps nothing; more than {@link UnreadAnswer#MAX} (1 MiB) keeps
     * that many. A call or a batch may say otherwise.
     *
     * <p>The answer can hold secrets (keys, passwords): for diagnosing a
     * server only. Nothing else of the exception shows it, nor a trace.
     *
     * @param bytes the most bytes, 0 for none, or null to leave it off
     * @return these options
     * @throws IllegalArgumentException if it is negative
     */
    public ClientOptions keepUnreadAnswer(Integer bytes) {
        this.keepUnreadAnswer = Settings.bytes(bytes);
        return this;
    }

    /**
     * Whether a response must be about the object its request named. KMIP
     * says the response to an operation on one object (Get, Activate,
     * Revoke, Destroy, Encrypt, Decrypt, Sign, Get Attributes...) carries
     * the <em>Unique Identifier</em> its request named: by default
     * ({@link IdentifierCheck#MATCH}) one about another object fails with
     * {@link ErrorKind#INVALID_RESPONSE}, since the server may have mixed up
     * two requests. {@link IdentifierCheck#OFF} does not compare it, for a
     * server known to write identifiers in a form of its own. Nothing changes
     * on the wire. No profile sets it. A call or a batch may say otherwise,
     * and {@link Client#setSettings} changes it later.
     *
     * @param check whether, or null for the default
     * @return these options
     */
    public ClientOptions identifierCheck(IdentifierCheck check) {
        this.identifierCheck = check;
        return this;
    }

    /**
     * Sets what {@code settings} says over what these options said before;
     * what it does not say stays as it was. The same as calling
     * {@link #maskNames}, {@link #enumerationNames}... for each setting it
     * says.
     *
     * @param settings the settings
     * @return these options
     */
    public ClientOptions settings(Settings settings) {
        Objects.requireNonNull(settings, "settings");
        Settings merged = settings.or(new Settings()
            .tagNames(tagNames).enumerationNames(enumerationNames).maskNames(maskNames)
            .extensionNames(extensionNames).jsonNumbers(jsonNumbers).jsonDateTimes(jsonDateTimes)
            .structureTypes(structureTypes).xmlNamespace(xmlNamespace).textReading(textReading)
            .unreadableAttributes(unreadableAttributes).keepUnreadAnswer(keepUnreadAnswer)
            .identifierCheck(identifierCheck));
        tagNames = merged.tagNames();
        enumerationNames = merged.enumerationNames();
        maskNames = merged.maskNames();
        extensionNames = merged.extensionNames();
        jsonNumbers = merged.jsonNumbers();
        jsonDateTimes = merged.jsonDateTimes();
        structureTypes = merged.structureTypes();
        xmlNamespace = merged.xmlNamespace();
        textReading = merged.textReading();
        unreadableAttributes = merged.unreadableAttributes();
        keepUnreadAnswer = merged.keepUnreadAnswer();
        identifierCheck = merged.identifierCheck();
        return this;
    }

    /**
     * What the agreement on the KMIP version makes of an answer to
     * <em>Discover Versions</em> it cannot read. Default: what the profile
     * says, or a refusal of that version. Only the connection says it: the
     * version is agreed once, for every call.
     *
     * @param negotiation what, or null to leave it to the profile
     * @return these options
     */
    public ClientOptions negotiation(Negotiation negotiation) {
        this.negotiation = negotiation;
        return this;
    }

    /**
     * When to send a request again after the connection failed, on a client
     * that is connected: it opens the connection again when a request finds
     * it lost. Connecting is {@link #connectRetry(Retry)}.
     *
     * @param retry when, or null for the default
     * @return these options
     */
    public ClientOptions retry(Retry retry) {
        this.retry = retry;
        return this;
    }

    /**
     * How {@link Client#connect(ClientOptions)} tries again when it cannot
     * open the first connection: nothing listens yet, the TLS handshake
     * fails (a server that has just started may accept the TCP connection
     * before its TLS is ready), or the connection is lost while the version
     * of KMIP is agreed. It tries as many more times as {@code retry} says,
     * after its waits; each attempt is a {@link EventKind#RETRYING} event of
     * the trace. Nothing else is tried again: an answer of the server, or a
     * setting that cannot be used. A handshake refused for a certificate
     * fails the same way every time, so a long retry only delays that
     * error. {@link Retry#also()} means nothing here. The clients of a
     * {@link Pool} connect the same way. Rust: {@code ClientBuilder::connect_retry}.
     *
     * <p>Default (null): one attempt, and its failure is the error of
     * {@code connect}.
     *
     * <pre>{@code
     * // Up to five more attempts, after 0.5, 1, 2, 4 and 8 seconds.
     * options.connectRetry(Retry.of(5, Duration.ofMillis(500)));
     * }</pre>
     *
     * @param retry how, or null for one attempt
     * @return these options
     */
    public ClientOptions connectRetry(Retry retry) {
        this.connectRetry = retry;
        return this;
    }

    /**
     * Fields of the header of every request, such as the <em>Maximum Response
     * Size</em>, but of those that agree on the version. A call or a batch
     * may say others. Null, the default: none. From 1.4.0 on.
     *
     * @param fields the fields, or null
     * @return these options
     */
    public ClientOptions headerFields(HeaderFields fields) {
        this.headerFields = fields;
        return this;
    }

    /**
     * When to connect.
     *
     * @param connection when
     * @return these options
     */
    public ClientOptions connection(ConnectionMode connection) {
        this.connection = connection;
        return this;
    }

    /**
     * A function told what the client does: every request and response, as
     * text with the secrets masked, and every reconnection, retry and failure.
     * It is called by the thread that uses the client (the pool's thread, for
     * an asynchronous pool), and must not throw: what it throws is ignored.
     *
     * @param trace the function, or null
     * @return these options
     */
    public ClientOptions trace(Consumer<Event> trace) {
        this.trace = trace;
        return this;
    }

    /**
     * A function asked about every request message before it leaves: to
     * send it, refuse it (the call throws {@link ErrorKind#REFUSED} and
     * nothing is sent) or send it with fields added (docs/request-hook.md).
     * Every client of a pool made with these options asks it. Null, the
     * default: nothing is asked, and what the program wrote is sent.
     *
     * @param hook the function, or null
     * @return these options
     */
    public ClientOptions requestHook(RequestHook hook) {
        this.requestHook = hook;
        return this;
    }

    /**
     * The host.
     *
     * @return the host, or null
     */
    public String host() {
        return host;
    }

    /**
     * The trace function.
     *
     * @return the function, or null
     */
    Consumer<Event> trace() {
        return trace;
    }

    /**
     * The request hook.
     *
     * @return the function, or null
     */
    RequestHook requestHook() {
        return requestHook;
    }

    /** A timeout, refused if zero. */
    static Duration notZero(Duration duration, String name) {
        if (duration != null && duration.isZero()) {
            throw new IllegalArgumentException(name + " of zero would fail at once: "
                + "a negative duration waits for ever, null is the default");
        }
        return duration;
    }

    /** {@link #millis}, where zero is not to wait: {@code KMIP_NO_WAIT}. */
    static long poolWaitMillis(Duration wait) {
        return wait != null && wait.isZero() ? Long.MIN_VALUE : millis(wait);
    }

    /**
     * A wait in the milliseconds of the C ABI: 0 for null (the default), -1
     * for negative (for ever), at least 1, at most {@code Long.MAX_VALUE}.
     */
    static long millis(Duration duration) {
        if (duration == null) {
            return 0;
        }
        if (duration.isNegative()) {
            return -1;
        }
        try {
            // A part of a millisecond is a whole one.
            return Math.max(duration.plusNanos(999_999).toMillis(), 1);
        } catch (ArithmeticException tooLong) {
            return Long.MAX_VALUE;
        }
    }

    private static String path(Path path) {
        return path == null ? null : path.toString();
    }

    /** Takes the credentials out of {@code written}, what {@link #write} gave: a {@code kmip_bytes} of them in TTLV. */
    MemorySegment credentialsApart(Marshal marshal, MemorySegment written) {
        MemorySegment apart = marshal.allocate(Structs.KMIP_BYTES);
        if (!credentials.isEmpty()) {
            written.asSlice(CREDENTIALS, Structs.KMIP_ITEM_LIST.byteSize()).fill((byte) 0);
            byte[] encoded = Item.structure(Tag.AUTHENTICATION, credentials).encode(Encoding.TTLV);
            apart.set(ADDRESS, 0, marshal.cBytes(encoded));
            apart.set(JAVA_LONG, ADDRESS.byteSize(), encoded.length);
            Arrays.fill(encoded, (byte) 0);
        }
        return apart;
    }

    /**
     * The C structure, in memory of {@code marshal}; the trace function is
     * called with {@code traceUser} (NULL: no trace), and there is no request
     * hook.
     */
    MemorySegment write(Marshal marshal, MemorySegment traceUser) {
        return write(marshal, traceUser, MemorySegment.NULL);
    }

    /**
     * The same, with the request hook called with {@code hookUser} (NULL:
     * none).
     */
    MemorySegment write(Marshal marshal, MemorySegment traceUser, MemorySegment hookUser) {
        if (host == null) {
            throw KmipException.ofBinding(ErrorKind.INVALID_ARGUMENT, "the options do not name the host");
        }
        return fill(marshal, traceUser, hookUser);
    }

    private MemorySegment fill(Marshal marshal, MemorySegment traceUser, MemorySegment hookUser) {
        MemorySegment o = marshal.allocate(Structs.KMIP_OPTIONS);
        o.set(JAVA_LONG, SIZE, Structs.KMIP_OPTIONS.byteSize());
        o.set(ADDRESS, HOST, marshal.cText(host, "ClientOptions.host"));
        o.set(JAVA_SHORT, PORT, port == null ? 0 : port.shortValue());
        o.set(ADDRESS, CA_FILE, marshal.cText(path(caFile), "ClientOptions.caFile"));
        marshal.texts(o, CA_FILES, caFiles.stream().map(Path::toString).toList(), "ClientOptions.caFiles");
        marshal.bytes(o, CA_PEM, caPem);
        o.set(ADDRESS, CERTIFICATE_FILE, marshal.cText(path(certificateFile), "ClientOptions.certificateFile"));
        o.set(ADDRESS, KEY_FILE, marshal.cText(path(keyFile), "ClientOptions.keyFile"));
        marshal.bytes(o, CERTIFICATE_PEM, certificatePem);
        marshal.bytes(o, KEY_PEM, keyPem);
        marshal.bytes(o, PKCS12, pkcs12);
        o.set(ADDRESS, PKCS12_PASSWORD, marshal.cText(pkcs12Password, "ClientOptions.pkcs12Password"));
        o.set(ADDRESS, KEY_PASSPHRASE, marshal.cText(keyPassphrase, "ClientOptions.keyPassphrase"));
        o.set(ADDRESS, SERVER_NAME, marshal.cText(serverName, "ClientOptions.serverName"));
        o.set(JAVA_BOOLEAN, INSECURE, insecureSkipVerification);
        o.set(JAVA_BOOLEAN, REQUIRE_SUBJECT_ALT_NAME, requireSubjectAltName);
        o.set(ADDRESS, CIPHER_LIST, marshal.cText(cipherList, "ClientOptions.cipherList"));
        o.set(ADDRESS, CIPHER_SUITES, marshal.cText(cipherSuites, "ClientOptions.cipherSuites"));
        o.set(ADDRESS, GROUPS, marshal.cText(groups, "ClientOptions.groups"));
        o.set(ADDRESS, SIGNATURE_ALGORITHMS,
            marshal.cText(signatureAlgorithms, "ClientOptions.signatureAlgorithms"));
        o.set(ADDRESS, CRL_FILE, marshal.cText(path(crlFile), "ClientOptions.crlFile"));
        marshal.texts(o, CRL_FILES, crlFiles.stream().map(Path::toString).toList(), "ClientOptions.crlFiles");
        marshal.bytes(o, CRL_PEM, crlPem);
        o.set(JAVA_BOOLEAN, DISABLE_TLS_SESSION_REUSE, disableTlsSessionReuse);
        o.set(JAVA_INT, MINIMUM_TLS, minimumTlsVersion == null ? 0 : minimumTlsVersion.number());
        o.set(JAVA_INT, MAXIMUM_TLS, maximumTlsVersion == null ? 0 : maximumTlsVersion.number());
        o.set(JAVA_BOOLEAN, HTTPS, https);
        o.set(ADDRESS, HTTPS_PATH, marshal.cText(httpsPath, "ClientOptions.httpsPath"));
        o.set(JAVA_INT, ENCODING, encoding == null ? 0 : encoding.number());
        if (version != null) {
            o.set(JAVA_INT, VERSION, version.number());
        }
        if (!versions.isEmpty()) {
            marshal.integers(o, VERSIONS, versions.stream().map(KmipVersion::number).toList());
        }
        o.set(JAVA_LONG, TIMEOUT, millis(timeout));
        o.set(JAVA_LONG, CONNECT_TIMEOUT, millis(connectTimeout));
        o.set(JAVA_LONG, EXCHANGE_TIMEOUT, millis(exchangeTimeout));
        o.set(JAVA_LONG, MAX_MESSAGE_SIZE, maxMessageSize);
        o.set(JAVA_LONG, MAX_DEPTH, maxDepth);
        o.set(JAVA_LONG, MAX_MESSAGE_ITEMS, maxMessageItems);
        o.set(JAVA_LONG, POOL_WAIT, poolWaitMillis(poolWait));
        o.set(ADDRESS, USERNAME, marshal.cText(username, "ClientOptions.username"));
        o.set(ADDRESS, PASSWORD, marshal.cText(password, "ClientOptions.password"));
        if (!credentials.isEmpty()) {
            marshal.items(o, CREDENTIALS, credentials);
        }
        int vendorCount = vendors.size();
        if (vendorCount > 0) {
            MemorySegment array = marshal.allocate(
                java.lang.foreign.MemoryLayout.sequenceLayout(vendorCount, Structs.KMIP_VENDOR));
            for (int index = 0; index < vendorCount; index++) {
                vendors.get(index).write(marshal, array, index * Structs.KMIP_VENDOR.byteSize());
            }
            o.set(ADDRESS, VENDORS + Marshal.LIST_ITEMS, array);
            o.set(JAVA_LONG, VENDORS + Marshal.LIST_COUNT, vendorCount);
        }
        o.set(JAVA_INT, EXTENSION_NAMES, extensionNames == null ? 0 : extensionNames.number());
        o.set(JAVA_INT, ENUMERATION_NAMES, enumerationNames == null ? 0 : enumerationNames.number());
        o.set(JAVA_INT, UNREADABLE, unreadableAttributes == null ? 0 : unreadableAttributes.number());
        o.set(JAVA_INT, TAG_NAMES, tagNames == null ? 0 : tagNames.number());
        o.set(JAVA_INT, MASK_NAMES, maskNames == null ? 0 : maskNames.number());
        o.set(JAVA_INT, JSON_NUMBERS, jsonNumbers == null ? 0 : jsonNumbers.number());
        o.set(JAVA_INT, JSON_DATE_TIMES, jsonDateTimes == null ? 0 : jsonDateTimes.number());
        o.set(JAVA_INT, STRUCTURE_TYPES, structureTypes == null ? 0 : structureTypes.number());
        o.set(JAVA_INT, XML_NAMESPACE, xmlNamespace == null ? 0 : xmlNamespace.number());
        o.set(JAVA_INT, TEXT_READING, textReading == null ? 0 : textReading.number());
        o.set(JAVA_INT, NEGOTIATION, negotiation == null ? 0 : negotiation.number());
        o.set(JAVA_LONG, KEEP_UNREAD_ANSWER, Settings.keepNumber(keepUnreadAnswer));
        o.set(JAVA_INT, IDENTIFIER_CHECK, identifierCheck == null ? 0 : identifierCheck.number());
        if (profile != null) {
            o.set(ADDRESS, PROFILE_PRODUCT, marshal.cText(profile.product(), "ClientOptions.profile"));
            o.set(ADDRESS, PROFILE_VERSION, marshal.cText(profile.version(), "ClientOptions.profile"));
        }
        o.set(ADDRESS, RETRY, retry == null ? MemorySegment.NULL : retry.write(marshal));
        o.set(ADDRESS, CONNECT_RETRY, connectRetry == null ? MemorySegment.NULL : connectRetry.write(marshal));
        o.set(ADDRESS, HEADER_FIELDS, HeaderFields.write(marshal, headerFields));
        o.set(JAVA_INT, CONNECTION, connection == null ? 0 : connection.number());
        if (trace != null && !traceUser.equals(MemorySegment.NULL)) {
            o.set(ADDRESS, TRACE, Upcalls.Trace.FUNCTION);
            o.set(ADDRESS, TRACE_USER, traceUser);
        }
        if (requestHook != null && !hookUser.equals(MemorySegment.NULL)) {
            o.set(ADDRESS, REQUEST_HOOK, Upcalls.RequestHooks.FUNCTION);
            o.set(ADDRESS, REQUEST_HOOK_USER, hookUser);
        }
        return o;
    }

    /**
     * The options, without the secrets: the password and the keys are only said to be set, and the query of
     * {@link #httpsPath(String)} is left out.
     */
    @Override
    public String toString() {
        return Show.structure("ClientOptions",
            "host", host,
            "port", port,
            "caFile", caFile,
            "caFiles", caFiles.isEmpty() ? null : caFiles,
            "caPem", caPem,
            "certificateFile", certificateFile,
            "keyFile", keyFile,
            "certificatePem", certificatePem,
            "keyPem", keyPem == null ? null : "<set>",
            "pkcs12", pkcs12 == null ? null : "<set>",
            "keyPassphrase", keyPassphrase == null ? null : "<set>",
            "serverName", serverName,
            "insecureSkipVerification", insecureSkipVerification ? true : null,
            "requireSubjectAltName", requireSubjectAltName ? true : null,
            "cipherList", cipherList,
            "cipherSuites", cipherSuites,
            "groups", groups,
            "signatureAlgorithms", signatureAlgorithms,
            "crlFile", crlFile,
            "crlFiles", crlFiles.isEmpty() ? null : crlFiles,
            "crlPem", crlPem,
            "disableTlsSessionReuse", disableTlsSessionReuse ? true : null,
            "minimumTlsVersion", minimumTlsVersion,
            "maximumTlsVersion", maximumTlsVersion,
            "https", https ? true : null,
            "httpsPath", Show.withoutQuery(httpsPath),
            "encoding", encoding,
            "versions", versions.isEmpty() ? null : versions,
            "version", version,
            "timeout", timeout,
            "connectTimeout", connectTimeout,
            "exchangeTimeout", exchangeTimeout,
            "maxMessageSize", maxMessageSize == 0 ? null : maxMessageSize,
            "maxDepth", maxDepth == 0 ? null : maxDepth,
            "maxMessageItems", maxMessageItems == 0 ? null : maxMessageItems,
            "poolWait", poolWait,
            "username", username,
            "password", password == null ? null : "<set>",
            "credentials", credentials.isEmpty() ? null : "<set>",
            "vendors", vendors.isEmpty() ? null : vendors,
            "profile", profile,
            "tagNames", tagNames,
            "enumerationNames", enumerationNames,
            "maskNames", maskNames,
            "extensionNames", extensionNames,
            "jsonNumbers", jsonNumbers,
            "jsonDateTimes", jsonDateTimes,
            "structureTypes", structureTypes,
            "xmlNamespace", xmlNamespace,
            "textReading", textReading,
            "unreadableAttributes", unreadableAttributes,
            "keepUnreadAnswer", keepUnreadAnswer,
            "identifierCheck", identifierCheck,
            "negotiation", negotiation,
            "retry", retry,
            "connectRetry", connectRetry,
            "connection", connection,
            "headerFields", headerFields);
    }
}
