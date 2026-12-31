package io.github.kmipkit.spring;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The settings {@code kmipkit.*} of {@code application.yml}
 * (docs/java/spring-boot.md has them all). The same names as the command
 * line {@code kmipkit}.
 */
@ConfigurationProperties("kmipkit")
public class KmipKitProperties {
    /** The server. Required. */
    private String host;
    /** Its port. Default: 5696, also over HTTPS, which Cosmian KMS has on 9998. */
    private Integer port;
    /** The CA certificates (PEM) the server is verified with. Default: the system's. */
    private Path ca;
    /** The client certificate (PEM), with kmipkit.key. */
    private Path cert;
    /** The key of the client certificate (PEM), with kmipkit.cert. */
    private Path key;
    /** The passphrase of the key, when it is encrypted. */
    private String keyPassphrase;
    /** The client certificate and its key in one PKCS#12 archive, instead of cert and key. */
    private Path pkcs12;
    /** The password of the archive. */
    private String pkcs12Password;
    /** The name the server's certificate is checked against, when it is not the host. */
    private String serverName;
    /** The oldest TLS accepted: 1.2 (default) or 1.3. */
    private String minimumTlsVersion;
    /** The newest TLS offered: 1.2 or 1.3. Default: the newest OpenSSL has. */
    private String maximumTlsVersion;
    /** The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. Default: OpenSSL's. */
    private String cipherList;
    /** The cipher suites of TLS 1.3, separated by colons. Default: OpenSSL's. */
    private String cipherSuites;
    /** The key exchange groups of TLS, separated by colons, the first preferred. Default: OpenSSL's. */
    private String groups;
    /** The signature algorithms of the TLS handshake, separated by colons. Default: OpenSSL's. */
    private String signatureAlgorithms;
    /**
     * The revocation lists (PEM) the server's certificate and its chain are looked for in, read again for each connection.
     * Default: nothing is checked.
     */
    private Path crlFile;
    /**
     * Takes the certificate of the server by its <i>Common Name</i>, if it has no host name in its <i>Subject Alternative
     * Name</i>. Default: the name is looked for only there.
     */
    private boolean allowCommonName;
    /** Makes a whole TLS handshake for every connection. Default: a later one offers the TLS session of an earlier one. */
    private boolean disableTlsSessionReuse;
    /** The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated. */
    private String kmipVersion;
    /** The server's profile, product and version: "Cosmian KMS 5.30.0". Default: standard KMIP. */
    private String profile;
    /** A profile file to load first; kmipkit.profile then names it. */
    private Path profileFile;
    /** ttlv-tls (default), ttlv-https, json-https or xml-https. */
    private String transport = "ttlv-tls";
    /** The path of the requests over HTTPS. Default: /kmip. */
    private String httpsPath;
    /**
     * How long each read and each write may take, and the whole TLS handshake; connecting too, unless connectTimeout
     * is set. A whole request has ClientOptions.exchangeTimeout. Default: the library's.
     */
    private Duration timeout;
    /** The time connecting may take. Default: the library's. */
    private Duration connectTimeout;
    /** The longest that a request and its whole answer may take. Default: 120 seconds. */
    private Duration exchangeTimeout;
    /** persistent, or per-request for a server that closes the connection after its answer. */
    private String connection = "persistent";
    /** A user name sent with every request. */
    private String username;
    /** Its password. */
    private String password;
    /**
     * The serial number of a Device credential, sent with every request to a server that knows its clients by it.
     * Any of its fields sends it.
     */
    private String deviceSerialNumber;
    /** The password of the device. */
    private String devicePassword;
    /** The device identifier of the Device credential. */
    private String deviceIdentifier;
    /** The network identifier of the Device credential. */
    private String networkIdentifier;
    /** The machine identifier of the Device credential. */
    private String machineIdentifier;
    /** The media identifier of the Device credential. */
    private String mediaIdentifier;
    /** Metrics and spans of every call and of the pool, with OpenTelemetry on the class path. */
    private boolean telemetry;
    /** Made by Spring. */
    public KmipKitProperties() {}

    private final Pool pool = new Pool();
    private final Envelope envelope = new Envelope();
    private final Agility agility = new Agility();
    private final Health health = new Health();

    /** The pool of connections. */
    public static class Pool {
        /** Made by Spring. */
        public Pool() {}

        /** The most connections at once. */
        private int size = 4;
        /**
         * The longest a thread waits for a connection when all are in use. Default: until 30 seconds pass without
         * any coming back; negative: no limit.
         */
        private Duration wait;
        /** Connect when the application starts, and fail it if that fails; else at the first use. */
        private boolean connectAtStart;

        /**
         * Gives {@code kmipkit.pool.size}.
         *
         * @return its value
         */
        public int getSize() { return size; }

        /**
         * Sets {@code kmipkit.pool.size}.
         *
         * @param size its value
         */
        public void setSize(int size) { this.size = size; }

        /**
         * Gives {@code kmipkit.pool.wait}.
         *
         * @return its value
         */
        public Duration getWait() { return wait; }

        /**
         * Sets {@code kmipkit.pool.wait}.
         *
         * @param wait its value
         */
        public void setWait(Duration wait) { this.wait = wait; }

        /**
         * Gives {@code kmipkit.pool.connect-at-start}.
         *
         * @return its value
         */
        public boolean isConnectAtStart() { return connectAtStart; }

        /**
         * Sets {@code kmipkit.pool.connect-at-start}.
         *
         * @param connectAtStart its value
         */
        public void setConnectAtStart(boolean connectAtStart) { this.connectAtStart = connectAtStart; }
    }

    /** The envelope (docs/envelope.md): a bean of it when its key is set. */
    public static class Envelope {
        /** Made by Spring. */
        public Envelope() {}

        /** The KMS key that wraps the data keys of what is sealed. */
        private String key;
        /** Other KMS keys whose sealed data is opened too: the former keys. */
        private List<String> accept = new ArrayList<>();
        /**
         * The suite of what is sealed: 1, or 2 for approved cryptography, which KMIPKit 1.4.0 and earlier do not open
         * (docs/envelope.md).
         */
        private int suite = 1;
        /**
         * The sealed keys of the fingerprints of encrypted columns, in base64
         * (docs/blind-index.md): one, or two while it is being changed. They are of
         * every column that column-index-keys does not name.
         */
        private List<String> indexKeys = new ArrayList<>();
        /**
         * The same of one column each, by its context between brackets,
         * [customers.iban]: a key that is not of that column is an error. From 1.6.0 on.
         */
        private Map<String, List<String>> columnIndexKeys = new LinkedHashMap<>();

        /**
         * Gives {@code kmipkit.envelope.key}.
         *
         * @return its value
         */
        public String getKey() { return key; }

        /**
         * Sets {@code kmipkit.envelope.key}.
         *
         * @param key its value
         */
        public void setKey(String key) { this.key = key; }

        /**
         * Gives {@code kmipkit.envelope.accept}.
         *
         * @return its value
         */
        public List<String> getAccept() { return accept; }

        /**
         * Sets {@code kmipkit.envelope.accept}.
         *
         * @param accept its value
         */
        public void setAccept(List<String> accept) { this.accept = accept; }

        /**
         * Gives {@code kmipkit.envelope.suite}.
         *
         * @return its value
         */
        public int getSuite() { return suite; }

        /**
         * Sets {@code kmipkit.envelope.suite}.
         *
         * @param suite its value
         */
        public void setSuite(int suite) { this.suite = suite; }

        /**
         * Gives {@code kmipkit.envelope.index-keys}.
         *
         * @return its value
         */
        public List<String> getIndexKeys() { return indexKeys; }

        /**
         * Sets {@code kmipkit.envelope.index-keys}.
         *
         * @param indexKeys its value
         */
        public void setIndexKeys(List<String> indexKeys) { this.indexKeys = indexKeys; }

        /**
         * Gives {@code kmipkit.envelope.column-index-keys}.
         *
         * @return its value
         */
        public Map<String, List<String>> getColumnIndexKeys() { return columnIndexKeys; }

        /**
         * Sets {@code kmipkit.envelope.column-index-keys}.
         *
         * @param columnIndexKeys its value
         */
        public void setColumnIndexKeys(Map<String, List<String>> columnIndexKeys) { this.columnIndexKeys = columnIndexKeys; }
    }

    /** Crypto-agility (docs/java/agility.md), when kmipkit-agility is on the class path. */
    public static class Agility {
        /** Made by Spring. */
        public Agility() {}

        /** A policy file applied to every request. */
        private Path policy;
        /** enforce (default): what the policy refuses is not sent; warn: it is sent, and told to the guard's listener; off. */
        private String mode = "enforce";

        /**
         * Gives {@code kmipkit.agility.policy}.
         *
         * @return its value
         */
        public Path getPolicy() { return policy; }

        /**
         * Sets {@code kmipkit.agility.policy}.
         *
         * @param policy its value
         */
        public void setPolicy(Path policy) { this.policy = policy; }

        /**
         * Gives {@code kmipkit.agility.mode}.
         *
         * @return its value
         */
        public String getMode() { return mode; }

        /**
         * Sets {@code kmipkit.agility.mode}.
         *
         * @param mode its value
         */
        public void setMode(String mode) { this.mode = mode; }
    }

    /** The health indicator (with Actuator); management.health.kmipkit.enabled=false turns it off. */
    public static class Health {
        /** Made by Spring. */
        public Health() {}

        /** The time the check (Discover Versions) may take before the server is said down. */
        private Duration timeout = Duration.ofSeconds(5);

        /**
         * Gives {@code kmipkit.health.timeout}.
         *
         * @return its value
         */
        public Duration getTimeout() { return timeout; }

        /**
         * Sets {@code kmipkit.health.timeout}.
         *
         * @param timeout its value
         */
        public void setTimeout(Duration timeout) { this.timeout = timeout; }
    }

    /**
     * Gives {@code kmipkit.host}.
     *
     * @return its value
     */
    public String getHost() { return host; }

    /**
     * Sets {@code kmipkit.host}.
     *
     * @param host its value
     */
    public void setHost(String host) { this.host = host; }

    /**
     * Gives {@code kmipkit.port}.
     *
     * @return its value
     */
    public Integer getPort() { return port; }

    /**
     * Sets {@code kmipkit.port}.
     *
     * @param port its value
     */
    public void setPort(Integer port) { this.port = port; }

    /**
     * Gives {@code kmipkit.ca}.
     *
     * @return its value
     */
    public Path getCa() { return ca; }

    /**
     * Sets {@code kmipkit.ca}.
     *
     * @param ca its value
     */
    public void setCa(Path ca) { this.ca = ca; }

    /**
     * Gives {@code kmipkit.cert}.
     *
     * @return its value
     */
    public Path getCert() { return cert; }

    /**
     * Sets {@code kmipkit.cert}.
     *
     * @param cert its value
     */
    public void setCert(Path cert) { this.cert = cert; }

    /**
     * Gives {@code kmipkit.key}.
     *
     * @return its value
     */
    public Path getKey() { return key; }

    /**
     * Sets {@code kmipkit.key}.
     *
     * @param key its value
     */
    public void setKey(Path key) { this.key = key; }

    /**
     * Gives {@code kmipkit.key-passphrase}.
     *
     * @return its value
     */
    public String getKeyPassphrase() { return keyPassphrase; }

    /**
     * Sets {@code kmipkit.key-passphrase}.
     *
     * @param keyPassphrase its value
     */
    public void setKeyPassphrase(String keyPassphrase) { this.keyPassphrase = keyPassphrase; }

    /**
     * Gives {@code kmipkit.pkcs12}.
     *
     * @return its value
     */
    public Path getPkcs12() { return pkcs12; }

    /**
     * Sets {@code kmipkit.pkcs12}.
     *
     * @param pkcs12 its value
     */
    public void setPkcs12(Path pkcs12) { this.pkcs12 = pkcs12; }

    /**
     * Gives {@code kmipkit.pkcs12-password}.
     *
     * @return its value
     */
    public String getPkcs12Password() { return pkcs12Password; }

    /**
     * Sets {@code kmipkit.pkcs12-password}.
     *
     * @param pkcs12Password its value
     */
    public void setPkcs12Password(String pkcs12Password) { this.pkcs12Password = pkcs12Password; }

    /**
     * Gives {@code kmipkit.server-name}.
     *
     * @return its value
     */
    public String getServerName() { return serverName; }

    /**
     * Sets {@code kmipkit.server-name}.
     *
     * @param serverName its value
     */
    public void setServerName(String serverName) { this.serverName = serverName; }

    /**
     * Gives {@code kmipkit.minimum-tls-version}.
     *
     * @return its value
     */
    public String getMinimumTlsVersion() { return minimumTlsVersion; }

    /**
     * Sets {@code kmipkit.minimum-tls-version}.
     *
     * @param minimumTlsVersion its value
     */
    public void setMinimumTlsVersion(String minimumTlsVersion) { this.minimumTlsVersion = minimumTlsVersion; }

    /**
     * Gives {@code kmipkit.maximum-tls-version}.
     *
     * @return its value
     */
    public String getMaximumTlsVersion() { return maximumTlsVersion; }

    /**
     * Sets {@code kmipkit.maximum-tls-version}.
     *
     * @param maximumTlsVersion its value
     */
    public void setMaximumTlsVersion(String maximumTlsVersion) { this.maximumTlsVersion = maximumTlsVersion; }

    /**
     * Gives {@code kmipkit.cipher-list}.
     *
     * @return its value
     */
    public String getCipherList() { return cipherList; }

    /**
     * Sets {@code kmipkit.cipher-list}.
     *
     * @param cipherList its value
     */
    public void setCipherList(String cipherList) { this.cipherList = cipherList; }

    /**
     * Gives {@code kmipkit.cipher-suites}.
     *
     * @return its value
     */
    public String getCipherSuites() { return cipherSuites; }

    /**
     * Sets {@code kmipkit.cipher-suites}.
     *
     * @param cipherSuites its value
     */
    public void setCipherSuites(String cipherSuites) { this.cipherSuites = cipherSuites; }

    /**
     * Gives {@code kmipkit.groups}.
     *
     * @return its value
     */
    public String getGroups() { return groups; }

    /**
     * Sets {@code kmipkit.groups}.
     *
     * @param groups its value
     */
    public void setGroups(String groups) { this.groups = groups; }

    /**
     * Gives {@code kmipkit.signature-algorithms}.
     *
     * @return its value
     */
    public String getSignatureAlgorithms() { return signatureAlgorithms; }

    /**
     * Sets {@code kmipkit.signature-algorithms}.
     *
     * @param signatureAlgorithms its value
     */
    public void setSignatureAlgorithms(String signatureAlgorithms) { this.signatureAlgorithms = signatureAlgorithms; }

    /**
     * Gives {@code kmipkit.crl-file}.
     *
     * @return its value
     */
    public Path getCrlFile() { return crlFile; }

    /**
     * Sets {@code kmipkit.crl-file}.
     *
     * @param crlFile its value
     */
    public void setCrlFile(Path crlFile) { this.crlFile = crlFile; }

    /**
     * Gives {@code kmipkit.allow-common-name}.
     *
     * @return its value
     */
    public boolean isAllowCommonName() { return allowCommonName; }

    /**
     * Sets {@code kmipkit.allow-common-name}.
     *
     * @param allowCommonName its value
     */
    public void setAllowCommonName(boolean allowCommonName) {
        this.allowCommonName = allowCommonName;
    }

    /**
     * Refuses {@code kmipkit.require-subject-alt-name}, which is gone: Spring would pass over a property it does not know.
     *
     * @param required its value
     */
    public void setRequireSubjectAltName(boolean required) {
        throw new IllegalArgumentException("kmipkit.require-subject-alt-name is what is always done from 2.0.0 on: take it "
            + "out; for a certificate with only a Common Name, kmipkit.allow-common-name=true");
    }

    /**
     * Gives {@code kmipkit.disable-tls-session-reuse}.
     *
     * @return its value
     */
    public boolean isDisableTlsSessionReuse() { return disableTlsSessionReuse; }

    /**
     * Sets {@code kmipkit.disable-tls-session-reuse}.
     *
     * @param disableTlsSessionReuse its value
     */
    public void setDisableTlsSessionReuse(boolean disableTlsSessionReuse) {
        this.disableTlsSessionReuse = disableTlsSessionReuse;
    }

    /**
     * Gives {@code kmipkit.kmip-version}.
     *
     * @return its value
     */
    public String getKmipVersion() { return kmipVersion; }

    /**
     * Sets {@code kmipkit.kmip-version}.
     *
     * @param kmipVersion its value
     */
    public void setKmipVersion(String kmipVersion) { this.kmipVersion = kmipVersion; }

    /**
     * Gives {@code kmipkit.profile}.
     *
     * @return its value
     */
    public String getProfile() { return profile; }

    /**
     * Sets {@code kmipkit.profile}.
     *
     * @param profile its value
     */
    public void setProfile(String profile) { this.profile = profile; }

    /**
     * Gives {@code kmipkit.profile-file}.
     *
     * @return its value
     */
    public Path getProfileFile() { return profileFile; }

    /**
     * Sets {@code kmipkit.profile-file}.
     *
     * @param profileFile its value
     */
    public void setProfileFile(Path profileFile) { this.profileFile = profileFile; }

    /**
     * Gives {@code kmipkit.transport}.
     *
     * @return its value
     */
    public String getTransport() { return transport; }

    /**
     * Sets {@code kmipkit.transport}.
     *
     * @param transport its value
     */
    public void setTransport(String transport) { this.transport = transport; }

    /**
     * Gives {@code kmipkit.https-path}.
     *
     * @return its value
     */
    public String getHttpsPath() { return httpsPath; }

    /**
     * Sets {@code kmipkit.https-path}.
     *
     * @param httpsPath its value
     */
    public void setHttpsPath(String httpsPath) { this.httpsPath = httpsPath; }

    /**
     * Gives {@code kmipkit.timeout}.
     *
     * @return its value
     */
    public Duration getTimeout() { return timeout; }

    /**
     * Sets {@code kmipkit.timeout}.
     *
     * @param timeout its value
     */
    public void setTimeout(Duration timeout) { this.timeout = timeout; }

    /**
     * Gives {@code kmipkit.connect-timeout}.
     *
     * @return its value
     */
    public Duration getConnectTimeout() { return connectTimeout; }

    /**
     * Sets {@code kmipkit.connect-timeout}.
     *
     * @param connectTimeout its value
     */
    public void setConnectTimeout(Duration connectTimeout) { this.connectTimeout = connectTimeout; }

    /**
     * Gives {@code kmipkit.exchange-timeout}.
     *
     * @return its value
     */
    public Duration getExchangeTimeout() { return exchangeTimeout; }

    /**
     * Sets {@code kmipkit.exchange-timeout}.
     *
     * @param exchangeTimeout its value
     */
    public void setExchangeTimeout(Duration exchangeTimeout) { this.exchangeTimeout = exchangeTimeout; }

    /**
     * Gives {@code kmipkit.connection}.
     *
     * @return its value
     */
    public String getConnection() { return connection; }

    /**
     * Sets {@code kmipkit.connection}.
     *
     * @param connection its value
     */
    public void setConnection(String connection) { this.connection = connection; }

    /**
     * Gives {@code kmipkit.username}.
     *
     * @return its value
     */
    public String getUsername() { return username; }

    /**
     * Sets {@code kmipkit.username}.
     *
     * @param username its value
     */
    public void setUsername(String username) { this.username = username; }

    /**
     * Gives {@code kmipkit.password}.
     *
     * @return its value
     */
    public String getPassword() { return password; }

    /**
     * Sets {@code kmipkit.password}.
     *
     * @param password its value
     */
    public void setPassword(String password) { this.password = password; }

    /**
     * Gives {@code kmipkit.device-serial-number}.
     *
     * @return its value
     */
    public String getDeviceSerialNumber() { return deviceSerialNumber; }

    /**
     * Sets {@code kmipkit.device-serial-number}.
     *
     * @param deviceSerialNumber its value
     */
    public void setDeviceSerialNumber(String deviceSerialNumber) { this.deviceSerialNumber = deviceSerialNumber; }

    /**
     * Gives {@code kmipkit.device-password}.
     *
     * @return its value
     */
    public String getDevicePassword() { return devicePassword; }

    /**
     * Sets {@code kmipkit.device-password}.
     *
     * @param devicePassword its value
     */
    public void setDevicePassword(String devicePassword) { this.devicePassword = devicePassword; }

    /**
     * Gives {@code kmipkit.device-identifier}.
     *
     * @return its value
     */
    public String getDeviceIdentifier() { return deviceIdentifier; }

    /**
     * Sets {@code kmipkit.device-identifier}.
     *
     * @param deviceIdentifier its value
     */
    public void setDeviceIdentifier(String deviceIdentifier) { this.deviceIdentifier = deviceIdentifier; }

    /**
     * Gives {@code kmipkit.network-identifier}.
     *
     * @return its value
     */
    public String getNetworkIdentifier() { return networkIdentifier; }

    /**
     * Sets {@code kmipkit.network-identifier}.
     *
     * @param networkIdentifier its value
     */
    public void setNetworkIdentifier(String networkIdentifier) { this.networkIdentifier = networkIdentifier; }

    /**
     * Gives {@code kmipkit.machine-identifier}.
     *
     * @return its value
     */
    public String getMachineIdentifier() { return machineIdentifier; }

    /**
     * Sets {@code kmipkit.machine-identifier}.
     *
     * @param machineIdentifier its value
     */
    public void setMachineIdentifier(String machineIdentifier) { this.machineIdentifier = machineIdentifier; }

    /**
     * Gives {@code kmipkit.media-identifier}.
     *
     * @return its value
     */
    public String getMediaIdentifier() { return mediaIdentifier; }

    /**
     * Sets {@code kmipkit.media-identifier}.
     *
     * @param mediaIdentifier its value
     */
    public void setMediaIdentifier(String mediaIdentifier) { this.mediaIdentifier = mediaIdentifier; }

    /**
     * Gives {@code kmipkit.telemetry}.
     *
     * @return its value
     */
    public boolean isTelemetry() { return telemetry; }

    /**
     * Sets {@code kmipkit.telemetry}.
     *
     * @param telemetry its value
     */
    public void setTelemetry(boolean telemetry) { this.telemetry = telemetry; }

    /**
     * Gives {@code kmipkit.pool.*}.
     *
     * @return its value
     */
    public Pool getPool() { return pool; }

    /**
     * Gives {@code kmipkit.envelope.*}.
     *
     * @return its value
     */
    public Envelope getEnvelope() { return envelope; }

    /**
     * Gives {@code kmipkit.agility.*}.
     *
     * @return its value
     */
    public Agility getAgility() { return agility; }

    /**
     * Gives {@code kmipkit.health.*}.
     *
     * @return its value
     */
    public Health getHealth() { return health; }

    /** Where it connects, without the password. */
    @Override
    public String toString() {
        return "KmipKitProperties[host=" + host + ", port=" + port + ", transport=" + transport
            + ", username=" + username + ", password=" + (password == null ? "none" : "(hidden)") + "]";
    }
}
