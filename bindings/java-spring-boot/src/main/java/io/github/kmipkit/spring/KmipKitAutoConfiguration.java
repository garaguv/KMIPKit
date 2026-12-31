package io.github.kmipkit.spring;

import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.ConnectionMode;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorValues;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Pool;
import io.github.kmipkit.Profile;
import io.github.kmipkit.TlsVersion;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spring.jpa.KmipFieldEncryption;
import io.github.kmipkit.telemetry.Telemetry;
import io.github.kmipkit.types.CredentialDevice;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import jakarta.persistence.EntityManagerFactory;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.endpoint.SanitizableData;
import org.springframework.boot.actuate.endpoint.SanitizingFunction;
import org.springframework.boot.autoconfigure.AbstractDependsOnBeanFactoryPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.source.ConfigurationProperty;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.health.autoconfigure.contributor.ConditionalOnEnabledHealthIndicator;
import org.springframework.cloud.context.environment.EnvironmentChangeEvent;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.event.EventListener;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;

/**
 * The beans of KMIPKit, each only when the program has none of its own: the
 * {@link ClientOptions} of {@code kmipkit.*}, a {@link Pool}, an
 * {@link Envelope} when {@code kmipkit.envelope.key} is set, the guard of
 * {@code kmipkit.agility.policy} with kmipkit-agility, the envelope of the
 * encrypted columns with JPA, the {@link Telemetry} of
 * {@code kmipkit.telemetry} with OpenTelemetry, and the health indicator
 * {@code kmipkit} with Actuator.
 */
@AutoConfiguration
@EnableConfigurationProperties(KmipKitProperties.class)
public class KmipKitAutoConfiguration {
    /** Made by Spring. */
    public KmipKitAutoConfiguration() {}

    /**
     * The options of {@code kmipkit.*}, then of the customizers.
     *
     * @param properties kmipkit.*
     * @param customizers the customizers, in their order
     * @return the options
     */
    @Bean
    @ConditionalOnMissingBean
    public ClientOptions kmipKitClientOptions(KmipKitProperties properties,
            ObjectProvider<KmipKitOptionsCustomizer> customizers) {
        ClientOptions options = options(properties);
        customizers.orderedStream().forEach(customizer -> customizer.customize(options));
        return options;
    }

    /**
     * The pool, closed with the context. It connects at the first use, or
     * now with {@code kmipkit.pool.connect-at-start}.
     *
     * @param options the options
     * @param properties kmipkit.*
     * @return the pool
     */
    @Bean
    @ConditionalOnMissingBean
    public Pool kmipKitPool(ClientOptions options, KmipKitProperties properties) {
        int size = properties.getPool().getSize();
        if (size < 1) {
            throw wrong("kmipkit.pool.size", size + " is not a size: at least 1");
        }
        Pool pool = Pool.open(options, size);
        if (properties.getPool().isConnectAtStart()) {
            try {
                pool.acquire().close();
            } catch (RuntimeException failure) {
                pool.close();
                throw new IllegalStateException("kmipkit.pool.connect-at-start: cannot connect to "
                    + properties.getHost() + ": " + failure.getMessage(), failure);
            }
        }
        return pool;
    }

    /**
     * The envelope of {@code kmipkit.envelope.key}, opening also what the
     * keys of {@code kmipkit.envelope.accept} sealed.
     *
     * @param properties kmipkit.*
     * @return the envelope
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty("kmipkit.envelope.key")
    public Envelope kmipKitEnvelope(KmipKitProperties properties) {
        int suite = properties.getEnvelope().getSuite();
        if (suite != 1 && suite != 2) {
            throw wrong("kmipkit.envelope.suite", suite + " is not 1 or 2");
        }
        Envelope envelope = new Envelope(properties.getEnvelope().getKey()).suite(suite);
        properties.getEnvelope().getAccept().forEach(envelope::accept);
        return envelope;
    }

    /**
     * The envelope and the pool of the encrypted columns
     * ({@link io.github.kmipkit.spring.jpa.KmipFieldEncryption}), when JPA is
     * on the class path and the context has one envelope and one pool, or
     * several and one of them is {@code @Primary}. The pool is made only then: without
     * encrypted columns, the entity managers do not wait for it.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "jakarta.persistence.AttributeConverter")
    // Its own, for the index keys: this class is also used without the one around it.
    @EnableConfigurationProperties(KmipKitProperties.class)
    static class FieldEncryptionConfiguration {
        @Bean
        AutoCloseable kmipKitFieldEncryption(ObjectProvider<Envelope> envelope, ObjectProvider<Pool> pools,
                KmipKitProperties properties) {
            // Neither is required: a program may have them for something else, and no encrypted column.
            Envelope chosen = envelope.getIfUnique();
            Pool pool = chosen == null ? null : pools.getIfUnique();
            if (pool == null) {
                return () -> { };
            }
            Map<String, List<byte[]>> columnIndexKeys = new HashMap<>();
            properties.getEnvelope().getColumnIndexKeys().forEach((context, keys) -> columnIndexKeys.put(context,
                decoded("kmipkit.envelope.column-index-keys[" + context + "]", keys)));
            KmipFieldEncryption.use(chosen, pool,
                decoded("kmipkit.envelope.index-keys", properties.getEnvelope().getIndexKeys()), columnIndexKeys);
            return () -> KmipFieldEncryption.forget(chosen, pool);
        }

        private static List<byte[]> decoded(String property, List<String> keys) {
            try {
                return keys.stream().map(Base64.getDecoder()::decode).toList();
            } catch (IllegalArgumentException failure) {
                throw wrong(property, "not in base64: " + failure.getMessage());
            }
        }

        /** The entity managers wait for the envelope: a bean may read an entity while the context starts. */
        @Bean
        static AbstractDependsOnBeanFactoryPostProcessor kmipKitFieldEncryptionFirst() {
            return new AbstractDependsOnBeanFactoryPostProcessor(EntityManagerFactory.class, "kmipKitFieldEncryption") { };
        }
    }

    /** The guard of {@code kmipkit.agility.policy}, when kmipkit-agility is on the class path. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.github.kmipkit.agility.Guard")
    @ConditionalOnProperty("kmipkit.agility.policy")
    static class AgilityConfiguration {
        @Bean
        @ConditionalOnMissingBean
        Guard kmipKitGuard(KmipKitProperties properties) {
            KmipKitProperties.Agility agility = properties.getAgility();
            Mode mode;
            try {
                mode = Mode.valueOf(agility.getMode().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException failure) {
                throw wrong("kmipkit.agility.mode", agility.getMode() + " is not one of off, warn, enforce");
            }
            try {
                return Guard.of(Policy.fromFile(agility.getPolicy()), mode);
            } catch (RuntimeException failure) {
                throw new IllegalStateException("kmipkit.agility.policy: " + failure.getMessage(), failure);
            }
        }

    }

    /** The hook of the guard, the starter's or the application's own, in the options. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.github.kmipkit.agility.Guard")
    static class AgilityHookConfiguration {
        @Bean
        KmipKitOptionsCustomizer kmipKitGuardCustomizer(ObjectProvider<Guard> guard) {
            return options -> guard.ifAvailable(each -> options.requestHook(each.hook()));
        }
    }

    /**
     * With {@code kmipkit.telemetry}, metrics and spans of every call and of
     * the pool, when the OpenTelemetry API is on the class path: with the
     * application's {@code OpenTelemetry} bean, or the global one.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.opentelemetry.api.OpenTelemetry")
    @ConditionalOnProperty("kmipkit.telemetry")
    static class TelemetryConfiguration {
        @Bean
        @ConditionalOnMissingBean
        Telemetry kmipKitTelemetry(ObjectProvider<OpenTelemetry> openTelemetry) {
            return new Telemetry(openTelemetry.getIfAvailable(GlobalOpenTelemetry::get));
        }

        /** The first customizer: a trace of the application's own replaces it. */
        @Bean
        @Order(Ordered.HIGHEST_PRECEDENCE)
        KmipKitOptionsCustomizer kmipKitTelemetryCustomizer(Telemetry telemetry) {
            return options -> options.trace(telemetry);
        }

        @Bean
        AutoCloseable kmipKitPoolTelemetry(Telemetry telemetry, Pool pool) {
            return telemetry.observePool("kmipkit", pool);
        }
    }

    /** The health indicator {@code kmipkit}, with Actuator. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.health.contributor.HealthIndicator")
    @ConditionalOnEnabledHealthIndicator("kmipkit")
    static class HealthConfiguration {
        @Bean
        @ConditionalOnMissingBean(name = "kmipkitHealthIndicator")
        KmipKitHealthIndicator kmipkitHealthIndicator(Pool pool, KmipKitProperties properties) {
            return new KmipKitHealthIndicator(pool, properties.getHealth().getTimeout());
        }
    }

    /**
     * Actuator's /env and /configprops, also with show-values, hide every value that came from the KMS, every setting
     * whose definition has a placeholder of the KMS (also when an optional one fell back to its default), and the
     * passwords of the connection to the KMS, which cannot come from it.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.actuate.endpoint.SanitizingFunction")
    static class SecretsSanitizingConfiguration {
        /** The settings kmipkit.* (and KMIP_*) that are secrets, with their letters and digits only, in lower case. */
        private static final List<String> CONNECTION_SECRETS = List.of(
            "kmipkitpassword", "kmipkitkeypassphrase", "kmipkitpkcs12password", "kmipkitdevicepassword",
            "kmippassword", "kmipkeypassphrase", "kmippkcs12password", "kmipdevicepassword");

        @Bean
        @Lazy(false)
        SanitizingFunction kmipKitSecretsSanitizer(ConfigurableEnvironment environment) {
            // During a refresh another one is in its place, which knows only what it gave itself.
            Optional<KmipSecrets> original = secrets(environment);
            return data -> hides(data, environment,
                Stream.concat(original.stream(), secrets(environment).stream()).toList()) ? data.withSanitizedValue() : data;
        }

        /**
         * Whether Actuator hides {@code data}: a password of the connection, whatever the form of its name
         * ({@code kmipkit.key-passphrase}, {@code kmipkit.keyPassphrase}, {@code KMIPKIT_KEY_PASSPHRASE}); a setting
         * whose raw definition (or value) has a placeholder of the KMS, also when an optional one fell back to its
         * default; or a value (text, {@code char[]} or {@code byte[]}) that has one of the secrets given by the KMS.
         */
        static boolean hides(SanitizableData data, ConfigurableEnvironment environment, List<KmipSecrets> secrets) {
            Object value = data.getValue();
            if (value == null) {
                return false;
            }
            String key = data.getKey();
            if (key != null && CONNECTION_SECRETS.contains(key.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT))) {
                return true;
            }
            String raw = rawText(data.getPropertySource(), key, environment);
            if (raw != null && usesKmipPlaceholder(raw, environment, 5)) {
                return true;
            }
            if (value instanceof char[] chars) {
                String text = new String(chars);
                return usesKmipPlaceholder(text, environment, 0) || secrets.stream().anyMatch(each -> each.isIn(text));
            }
            if (value instanceof byte[] bytes) {
                String utf8 = new String(bytes, StandardCharsets.UTF_8);
                String base64 = Base64.getEncoder().encodeToString(bytes);
                return usesKmipPlaceholder(utf8, environment, 0)
                    || secrets.stream().anyMatch(each -> each.isIn(utf8) || each.isIn(base64));
            }
            String text = value.toString();
            return usesKmipPlaceholder(text, environment, 0) || secrets.stream().anyMatch(each -> each.isIn(text));
        }

        /** The unresolved text of {@code key} in {@code source} (or in {@code environment} if {@code source} is null). */
        private static String rawText(PropertySource<?> source, String key, ConfigurableEnvironment environment) {
            if (key == null || key.isEmpty()) {
                return null;
            }
            if (source != null) {
                return rawIn(source, key);
            }
            if (environment == null) {
                return null;
            }
            for (PropertySource<?> each : environment.getPropertySources()) {
                String found = rawIn(each, key);
                if (found != null) {
                    return found;
                }
            }
            return null;
        }

        private static String rawIn(PropertySource<?> source, String key) {
            // Never ask KmipSecrets here: Actuator must not call the KMS.
            if (source instanceof KmipSecrets) {
                return null;
            }
            Object direct = source.getProperty(key);
            if (direct != null) {
                return direct.toString();
            }
            ConfigurationPropertyName name = configurationName(key);
            if (name == null) {
                return null;
            }
            ConfigurationPropertySource adapted = ConfigurationPropertySource.from(source);
            ConfigurationProperty property = adapted == null ? null : adapted.getConfigurationProperty(name);
            return property == null || property.getValue() == null ? null : property.getValue().toString();
        }

        private static ConfigurationPropertyName configurationName(String key) {
            try {
                return ConfigurationPropertyName.adapt(key, '.');
            } catch (RuntimeException ignored) {
                return null;
            }
        }

        private static boolean usesKmipPlaceholder(String text, ConfigurableEnvironment environment, int depth) {
            if (text.contains("${kmip@") || text.contains("${kmip-optional@")) {
                return true;
            }
            if (depth <= 0 || environment == null) {
                return false;
            }
            int at = 0;
            while ((at = text.indexOf("${", at)) >= 0) {
                int end = text.indexOf('}', at + 2);
                if (end < 0) {
                    break;
                }
                String reference = text.substring(at + 2, end);
                int colon = reference.indexOf(':');
                String name = colon >= 0 ? reference.substring(0, colon) : reference;
                String referenced = rawText(null, name, environment);
                if (referenced != null && usesKmipPlaceholder(referenced, environment, depth - 1)) {
                    return true;
                }
                at += 2; // Not after its end: its default may have another in it.
            }
            return false;
        }
    }

    /** A refresh of Spring Cloud reads the secrets again, before the beans that use them are made again. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.cloud.context.environment.EnvironmentChangeEvent")
    @Lazy(false)
    static class SecretsRefreshConfiguration {
        private final ConfigurableEnvironment environment;
        private final Optional<KmipSecrets> secrets;

        SecretsRefreshConfiguration(ConfigurableEnvironment environment) {
            this.environment = environment;
            this.secrets = secrets(environment);
        }

        @EventListener
        @Order(Ordered.HIGHEST_PRECEDENCE)
        void refresh(EnvironmentChangeEvent event) {
            secrets.ifPresent(original -> {
                // The refresh has put another in its place, that knows no value and reads a copy of the settings.
                environment.getPropertySources().replace(KmipSecrets.NAME, original);
                original.refresh();
            });
        }
    }

    private static Optional<KmipSecrets> secrets(ConfigurableEnvironment environment) {
        return Optional.ofNullable((KmipSecrets) environment.getPropertySources().get(KmipSecrets.NAME));
    }

    static ClientOptions options(KmipKitProperties properties) {
        if (properties.getHost() == null || properties.getHost().isBlank()) {
            throw wrong("kmipkit.host", "not set: the server is required");
        }
        ClientOptions options = new ClientOptions().host(properties.getHost());
        String transport = properties.getTransport();
        switch (transport) {
            case "ttlv-tls" -> { }
            case "ttlv-https" -> options.https(true);
            case "json-https" -> options.https(true).encoding(Encoding.JSON);
            case "xml-https" -> options.https(true).encoding(Encoding.XML);
            default -> throw wrong("kmipkit.transport", transport + " is not one of ttlv-tls, ttlv-https, json-https, xml-https");
        }
        Integer port = properties.getPort();
        int chosen = port != null ? port : 5696;
        if (chosen < 1 || chosen > 65535) {
            throw wrong("kmipkit.port", chosen + " is not a port");
        }
        options.port(chosen);
        if (properties.getHttpsPath() != null) {
            if (transport.equals("ttlv-tls")) {
                throw wrong("kmipkit.https-path", "it needs kmipkit.transport to be ttlv-https, json-https or xml-https");
            }
            if (!properties.getHttpsPath().startsWith("/")) {
                throw wrong("kmipkit.https-path", "it has to begin with /");
            }
            options.httpsPath(properties.getHttpsPath());
        }
        if (properties.getCa() != null) {
            options.caFile(properties.getCa());
        }
        if (properties.getServerName() != null) {
            options.serverName(properties.getServerName());
        }
        options.minimumTlsVersion(tlsVersion("kmipkit.minimum-tls-version", properties.getMinimumTlsVersion()))
            .maximumTlsVersion(tlsVersion("kmipkit.maximum-tls-version", properties.getMaximumTlsVersion()))
            .cipherList(properties.getCipherList()).cipherSuites(properties.getCipherSuites())
            .groups(properties.getGroups()).signatureAlgorithms(properties.getSignatureAlgorithms())
            .requireSubjectAltName(properties.isRequireSubjectAltName())
            .disableTlsSessionReuse(properties.isDisableTlsSessionReuse());
        if (properties.getCrlFile() != null) {
            options.crlFile(properties.getCrlFile());
        }
        // Before the key is given: one in a device would be logged in to twice. The first connection says what is wrong with it.
        try {
            options.checkTls();
        } catch (KmipException failure) {
            String setting = failure.values().map(ErrorValues::setting).orElse(null);
            if (setting == null) {
                throw failure;
            }
            throw new IllegalStateException("kmipkit." + (setting.equals("ca_file") ? "ca" : setting.replace('_', '-'))
                + ": " + failure.getMessage(), failure);
        }
        if ((properties.getCert() == null) != (properties.getKey() == null)) {
            throw wrong(properties.getCert() == null ? "kmipkit.cert" : "kmipkit.key",
                "not set: kmipkit.cert and kmipkit.key go together");
        }
        if (properties.getCert() != null) {
            options.certificateFile(properties.getCert()).keyFile(properties.getKey());
        }
        if (properties.getKeyPassphrase() != null) {
            if (properties.getKey() == null) {
                throw wrong("kmipkit.key-passphrase", "it needs kmipkit.key, which it opens");
            }
            options.keyPassphrase(properties.getKeyPassphrase());
        }
        if (properties.getPkcs12() != null) {
            if (properties.getCert() != null) {
                throw wrong("kmipkit.pkcs12", "it has the certificate and the key: it goes without kmipkit.cert and kmipkit.key");
            }
            byte[] archive = null;
            try {
                archive = Files.readAllBytes(properties.getPkcs12());
                options.pkcs12(archive, properties.getPkcs12Password());
            } catch (IOException failure) {
                throw wrong("kmipkit.pkcs12", properties.getPkcs12() + " cannot be read");
            } finally {
                // The options keep a copy of their own: this one, with the private key, does not stay in the heap.
                if (archive != null) {
                    Arrays.fill(archive, (byte) 0);
                }
            }
        } else if (properties.getPkcs12Password() != null) {
            throw wrong("kmipkit.pkcs12-password", "it needs kmipkit.pkcs12, which it opens");
        }
        if (properties.getKmipVersion() != null) {
            String version = properties.getKmipVersion();
            options.version(Arrays.stream(KmipVersion.values()).filter(each -> each.toString().equals(version))
                .findFirst().orElseThrow(() -> wrong("kmipkit.kmip-version", version + " is not one of 2.0, 2.1, 3.0")));
        }
        if (properties.getProfileFile() != null) {
            try {
                Profile.load(properties.getProfileFile());
            } catch (RuntimeException failure) {
                throw new IllegalStateException("kmipkit.profile-file: " + failure.getMessage(), failure);
            }
        }
        if (properties.getProfile() != null) {
            String profile = properties.getProfile().trim();
            int space = profile.lastIndexOf(' ');
            if (space < 1) {
                throw wrong("kmipkit.profile", profile + " is not a product and its version: \"Cosmian KMS 5.30.0\"");
            }
            try {
                options.profile(Profile.find(profile.substring(0, space), profile.substring(space + 1)));
            } catch (RuntimeException failure) {
                throw new IllegalStateException("kmipkit.profile: " + failure.getMessage(), failure);
            }
        }
        if (properties.getTimeout() != null) {
            options.timeout(limit("kmipkit.timeout", properties.getTimeout()));
        }
        if (properties.getConnectTimeout() != null) {
            options.connectTimeout(limit("kmipkit.connect-timeout", properties.getConnectTimeout()));
        }
        if (properties.getExchangeTimeout() != null) {
            options.exchangeTimeout(limit("kmipkit.exchange-timeout", properties.getExchangeTimeout()));
        }
        if (properties.getPool().getWait() != null) {
            options.poolWait(properties.getPool().getWait());
        }
        switch (properties.getConnection()) {
            case "persistent" -> { }
            case "per-request" -> options.connection(ConnectionMode.PER_REQUEST);
            default -> throw wrong("kmipkit.connection", properties.getConnection() + " is not one of persistent, per-request");
        }
        if ((properties.getUsername() == null) != (properties.getPassword() == null)) {
            throw wrong(properties.getUsername() == null ? "kmipkit.username" : "kmipkit.password",
                "not set: kmipkit.username and kmipkit.password go together");
        }
        if (properties.getUsername() != null) {
            options.credential(properties.getUsername(), properties.getPassword());
        }
        if (Stream.of(properties.getDeviceSerialNumber(), properties.getDeviceIdentifier(), properties.getNetworkIdentifier(),
                properties.getMachineIdentifier(), properties.getMediaIdentifier()).anyMatch(Objects::nonNull)) {
            options.credential(new CredentialDevice().deviceSerialNumber(properties.getDeviceSerialNumber())
                .password(properties.getDevicePassword()).deviceIdentifier(properties.getDeviceIdentifier())
                .networkIdentifier(properties.getNetworkIdentifier()).machineIdentifier(properties.getMachineIdentifier())
                .mediaIdentifier(properties.getMediaIdentifier()).item());
        } else if (properties.getDevicePassword() != null) {
            throw wrong("kmipkit.device-password", "it needs kmipkit.device-serial-number or another field of the device");
        }
        return options;
    }

    private static Duration limit(String setting, Duration limit) {
        if (limit.isZero()) {
            throw wrong(setting, "zero is not a time to wait");
        }
        return limit;
    }

    private static TlsVersion tlsVersion(String setting, String version) {
        return switch (version) {
            case null -> null;
            case "1.2" -> TlsVersion.TLS_1_2;
            case "1.3" -> TlsVersion.TLS_1_3;
            default -> throw wrong(setting, version + " is not 1.2 or 1.3");
        };
    }

    private static IllegalStateException wrong(String setting, String why) {
        return new IllegalStateException(setting + ": " + why);
    }
}
