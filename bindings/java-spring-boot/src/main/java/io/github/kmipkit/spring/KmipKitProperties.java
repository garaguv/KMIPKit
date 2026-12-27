package io.github.kmipkit.spring;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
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
    /** The name the server's certificate is checked against, when it is not the host. */
    private String serverName;
    /** The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated. */
    private String kmipVersion;
    /** The server's profile, product and version: "Cosmian KMS 5.30.0". Default: standard KMIP. */
    private String profile;
    /** A profile file to load first; kmipkit.profile then names it. */
    private Path profileFile;
    /** ttlv-tls (default), ttlv-https, json-https or xml-https. */
    private String transport = "ttlv-tls";
    /**
     * How long each read and each write may take, and the whole TLS handshake; connecting too, unless connectTimeout
     * is set. A whole request has ClientOptions.exchangeTimeout. Default: the library's.
     */
    private Duration timeout;
    /** The time connecting may take. Default: the library's. */
    private Duration connectTimeout;
    /** A user name sent with every request. */
    private String username;
    /** Its password. */
    private String password;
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
         * The sealed keys of the fingerprints of encrypted columns, in base64
         * (docs/blind-index.md): one, or two while it is being changed.
         */
        private List<String> indexKeys = new ArrayList<>();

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
