package io.github.kmipkit.spring;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Call;
import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesCall;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.IdKind;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateCall;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.EnumerablePropertySource;

/**
 * The secrets of the KMS as properties: {@code ${kmip@name=NAME}} and
 * {@code ${kmip@UNIQUE-IDENTIFIER}} in any setting, read the first time
 * something asks for them and kept (docs/config-secrets.md,
 * docs/decisions/0057-secrets-in-configuration.md). It lists no names, so
 * that nothing that walks the environment finds them.
 */
final class KmipSecrets extends EnumerablePropertySource<Object> {
    static final String NAME = "kmipkit-secrets";
    private static final String REQUIRED = "kmip@";
    private static final String OPTIONAL = "kmip-optional@";
    /** The most objects a name may bring, page after page: a KMS that always gives others would never end. */
    private static final int MOST = 100_000;
    private static final Pattern BREAKS_A_LINE = Pattern.compile("[\\p{Cc}\\x{2028}\\x{2029}]");

    private final ConfigurableEnvironment environment;
    /** By property; empty for one the KMS does not have and that may be missing. Replaced whole, never changed. */
    private volatile Map<String, Optional<String>> values = Map.of();
    /** The optional ones that a setting names with a default. */
    private final Set<String> withDefault = ConcurrentHashMap.newKeySet();
    /** Every value given, also those since replaced: a bean may still have them. */
    private final Set<String> given = ConcurrentHashMap.newKeySet();
    /** The same in Base64, as /configprops shows a {@code byte[]}. */
    private final Set<String> givenInBase64 = ConcurrentHashMap.newKeySet();
    /** Set in the thread that reads the settings of the connection. */
    private final ThreadLocal<Boolean> connecting = new ThreadLocal<>();

    KmipSecrets(ConfigurableEnvironment environment) {
        super(NAME, new Object());
        this.environment = environment;
    }

    @Override
    public String[] getPropertyNames() {
        return new String[0];
    }

    /** Spring asks here for every property that no other source has, so nothing in it waits for another thread. */
    @Override
    public Object getProperty(String property) {
        boolean optional = property.startsWith(OPTIONAL);
        if (!optional && !property.startsWith(REQUIRED)) {
            return null;
        }
        int colon = property.indexOf(':');
        if (optional && colon >= 0) {
            // Spring asks first with the default, as part of the name. The default is not for the KMS, nor for the log.
            withDefault.add(property.substring(0, colon));
            return null;
        }
        if (connecting.get() != null) {
            throw new IllegalStateException(property
                + ": the settings kmipkit.* say how to reach the KMS, so none of them can come from it");
        }
        Optional<String> value = values.get(property);
        if (value == null) {
            try (Client client = connect()) {
                value = read(client, property);
            } catch (KmipException failure) {
                if (!optional || !isDown(failure)) {
                    throw wrong(property, failure);
                }
                LogFactory.getLog(KmipSecrets.class).warn(property + ": left out: " + failure.getMessage());
                value = Optional.empty();
            } catch (IllegalStateException failure) {
                throw wrong(property, failure);
            }
            value = first(property, value);
        }
        // Without a default, Spring Boot would leave the text of the placeholder itself as the password.
        if (optional && value.isEmpty() && !withDefault.contains(property)) {
            throw new IllegalStateException(property + ": it could not be read, and has no default: end it with a colon, ${"
                + property + ":}, for an empty one");
        }
        // Nothing escapes a #{ for all who ask: Spring evaluates it in an @Value, and the Binder leaves it as it is.
        if (value.filter(text -> text.contains("#{")).isPresent() && !isForTheBinder()) {
            throw new IllegalStateException(property + ": its value has #{, which Spring takes for an expression in an "
                + "@Value: read it with @ConfigurationProperties");
        }
        // Spring resolves what it gets again: a ${ of the secret itself is escaped, and comes out as it was.
        return value.map(text -> text.replace("${", "\\${")).orElse(null);
    }

    /** Whether it is the Binder of Spring Boot that asks: only the stack tells it apart. */
    private static boolean isForTheBinder() {
        return StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE).walk(frames ->
            frames.anyMatch(frame -> frame.getDeclaringClass() == PropertySourcesPlaceholdersResolver.class));
    }

    /**
     * Reads again every secret given so far. If one that a setting names cannot be read, all stay as they were: an
     * error, unless the KMS does not answer and those that settings name are optional.
     */
    synchronized void refresh() {
        if (values.isEmpty()) {
            return;
        }
        Map<String, Optional<String>> fresh = new HashMap<>();
        try (Client client = connect()) {
            for (String property : values.keySet()) {
                try {
                    fresh.put(property, read(client, property));
                } catch (KmipException | IllegalStateException failure) {
                    if (mayStay(failure)) {
                        throw failure;
                    }
                    if (isNamed(property)) {
                        throw wrong(property, failure);
                    }
                    // The settings have another one now, or it is in the code, in an @Value.
                    LogFactory.getLog(KmipSecrets.class).warn(property + ": left as it was: " + failure.getMessage());
                }
            }
        } catch (KmipException failure) {
            if (!mayStay(failure)) {
                throw failure;
            }
            LogFactory.getLog(KmipSecrets.class).warn("the optional secrets are left as they were: " + failure.getMessage());
            return;
        }
        keep(fresh);
    }

    private static boolean isDown(KmipException failure) {
        return failure.kind() == ErrorKind.CONNECTION || failure.kind() == ErrorKind.TIMEOUT;
    }

    private boolean mayStay(RuntimeException failure) {
        return failure instanceof KmipException kmip && isDown(kmip)
            && values.keySet().stream().noneMatch(property -> property.startsWith(REQUIRED) && isNamed(property));
    }

    private boolean isNamed(String property) {
        return environment.getPropertySources().stream()
            .filter(source -> source instanceof EnumerablePropertySource<?>)
            .map(source -> (EnumerablePropertySource<?>) source)
            .anyMatch(source -> Arrays.stream(source.getPropertyNames())
                .map(name -> String.valueOf(source.getProperty(name)))
                .anyMatch(text -> text.contains("${" + property + "}") || text.contains("${" + property + ":")));
    }

    /** Whether {@code text} has one of the values given, also in Base64 as /configprops shows a {@code byte[]}. */
    boolean isIn(String text) {
        return given.stream().anyMatch(text::contains) || givenInBase64.stream().anyMatch(text::contains);
    }

    /**
     * Keeps what the first read of {@code property} gave, and gives what is kept: another thread may have read it
     * meanwhile, and that value stays, unless it is that there is none and this is one.
     */
    private Optional<String> first(String property, Optional<String> value) {
        synchronized (given) {
            Optional<String> before = values.get(property);
            if (before != null && (before.isPresent() || value.isEmpty())) {
                return before;
            }
            keep(Map.of(property, value));
            return value;
        }
    }

    private void keep(Map<String, Optional<String>> fresh) {
        synchronized (given) {
            fresh.values().forEach(value -> value.ifPresent(text -> {
                given.add(text);
                givenInBase64.add(Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)));
            }));
            Map<String, Optional<String>> all = new HashMap<>(values);
            all.putAll(fresh);
            values = all;
        }
    }

    private Client connect() {
        connecting.set(true);
        try {
            return Client.connect(KmipKitAutoConfiguration.options(
                Binder.get(environment).bind("kmipkit", KmipKitProperties.class).orElseGet(KmipKitProperties::new)));
        } finally {
            connecting.remove();
        }
    }

    private static IllegalStateException wrong(String property, RuntimeException failure) {
        return new IllegalStateException(property + ": " + failure.getMessage(), failure);
    }

    private Optional<String> read(Client client, String property) {
        String reference = property.substring(property.indexOf('@') + 1);
        Optional<Id> id = find(client, reference);
        // Also with a colon: nothing here would have Spring ask for what is before it, which may be another object.
        if (id.isEmpty() && property.startsWith(REQUIRED)) {
            throw new IllegalStateException("the KMS has no such object, or shows none to this client");
        }
        return id.map(found -> text(client, found));
    }

    /** The one object {@code reference} leads to, which is neither destroyed nor revoked. */
    private Optional<Id> find(Client client, String reference) {
        Set<Id> found = new LinkedHashSet<>();
        Integer state = null;
        String name = reference.startsWith("name=") ? reference.substring("name=".length()) : null;
        if (reference.isEmpty() || "".equals(name)) {
            throw new IllegalStateException("it names no object: kmip@name=NAME or kmip@UNIQUE-IDENTIFIER");
        }
        // Each is a request more, and the server says how many there are.
        Limit limit = new Limit(Binder.get(environment).bind("kmipkit.exchange-timeout", Duration.class)
            .orElse(Duration.ofSeconds(120)));
        Set<Id> candidates = name == null ? Set.of(Id.of(reference)) : everyPage(received -> {
            LocateCall<LocateResponse> asked = client.locate().name(name);
            if (received == 0) {
                LocateResponse first = asked.send();
                limit.begin();
                return first;
            }
            return limit.within(received, call -> asked.offsetItems(received).call(call).send());
        });
        for (Id id : candidates) {
            GetAttributesCall<GetAttributesResponse> asked = client.getAttributes(id).attribute(Tag.STATE);
            GetAttributesResponse answer;
            try {
                // Of one given by its identifier the Name is not looked at: it may be one that cannot be read.
                answer = name == null ? asked.send()
                    : limit.within(candidates.size(), call -> asked.attribute(Tag.NAME).call(call).send());
            } catch (KmipException failure) {
                if (failure.resultReason() == ResultReason.ITEM_NOT_FOUND
                    || failure.resultReason() == ResultReason.OBJECT_NOT_FOUND
                    || failure.resultReason() == ResultReason.OBJECT_DESTROYED) {
                    continue;
                }
                throw failure;
            }
            // The profiles of Cosmian KMS and Utimaco ESKM read an answer without what cannot be read.
            if (answer.unreadAttributes().stream().anyMatch(each -> each.tag() == Tag.STATE || each.tag() == Tag.NAME)) {
                throw new IllegalStateException("the KMS does not write the State or the Name of " + shown(id) + " as KMIP says");
            }
            Attributes attributes = answer.attributes();
            Item said = attributes.first(Tag.STATE);
            Integer its = said == null ? null : said.enumerationValue();
            if (its != null && (its == State.DESTROYED || its == State.DESTROYED_COMPROMISED)) {
                continue;
            }
            // A server may find more than was asked for.
            if (name == null || attributes.all(Tag.NAME).stream().anyMatch(each -> name.equals(nameOf(each)))) {
                found.add(id);
                state = its;
            }
            if (found.size() > 1) {
                throw new IllegalStateException("at least 2 objects of the KMS have that name: "
                    + found.stream().map(KmipSecrets::shown).collect(Collectors.joining(", ")));
            }
        }
        if (!found.isEmpty() && state != null && (state == State.DEACTIVATED || state == State.COMPROMISED)) {
            throw new IllegalStateException(shown(found.iterator().next()) + " is " + Kmip.valueName(Tag.STATE, state)
                + ": it is not to be used any more");
        }
        return found.stream().findFirst();
    }

    /**
     * The objects of every page of a Locate, each once; {@code page} is given how many came in the pages before. They
     * are all once as many different ones came as the KMS says there are, or once a page comes empty. A page with nothing
     * new proves nothing: it is of a KMS that does not look at Offset Items, or that gives an object twice and has others
     * after it; so one is let pass, and not two together. Not to know that they are all is an error: another may have the
     * name too.
     */
    static Set<Id> everyPage(IntFunction<LocateResponse> page) {
        Set<Id> all = new LinkedHashSet<>();
        int received = 0;
        int total = -1;
        boolean again = false;
        while (true) {
            LocateResponse located = page.apply(received);
            List<Id> given = Objects.requireNonNullElse(located.uniqueIdentifiers(), List.of());
            int before = all.size();
            given.forEach(id -> all.add(ofObject(id)));
            received += given.size();
            total = Math.max(total, Objects.requireNonNullElse(located.locatedItems(), -1));
            if (all.size() > MOST) {
                throw new IllegalStateException("the KMS gives more than " + MOST + " objects for that name");
            }
            // One that comes twice may be counted twice too.
            if (total >= 0 && all.size() >= total || given.isEmpty() && received >= total) {
                return all;
            }
            boolean repeated = again;
            again = all.size() == before;
            if (given.isEmpty() || again && repeated) {
                throw new IllegalStateException(total >= 0
                    ? "the KMS says that " + total + " objects have that name, and gives " + all.size()
                    : "more objects of the KMS than the " + all.size() + " it gives may have that name: asked for the next "
                        + "ones, it gave the same again");
            }
        }
    }

    /** The time to go through the objects of a name, from the first answer on; without end if it is negative. */
    private static final class Limit {
        private final Duration limit;
        private long start;

        Limit(Duration limit) {
            this.limit = limit;
        }

        void begin() {
            start = System.nanoTime();
        }

        /** What {@code ask} gives in the time that is left; an error if it is not enough. */
        <T> T within(int objects, Function<Call, T> ask) {
            if (limit.isNegative()) {
                return ask.apply(new Call());
            }
            T answer;
            try {
                answer = ask.apply(new Call().exchangeTimeout(left(objects)));
            } catch (KmipException failure) {
                if (failure.kind() == ErrorKind.TIMEOUT) {
                    left(objects);
                }
                throw failure;
            }
            left(objects);
            return answer;
        }

        private Duration left(int objects) {
            Duration left = limit.minusNanos(System.nanoTime() - start);
            if (!left.isPositive()) {
                throw new KmipException(ErrorKind.TIMEOUT, "the KMS gave " + objects
                    + " objects for that name, and to look at them took longer than kmipkit.exchange-timeout");
            }
            return left;
        }
    }

    /** {@code id}, as the KMS wrote it, if it is of a kind that says an object. */
    static Id ofObject(Id id) {
        if (id.kind() != IdKind.TEXT && id.kind() != IdKind.REFERENCE) {
            throw new IllegalStateException("the KMS answered with " + shown(id) + ", which is not the identifier of an object");
        }
        return id;
    }

    /** {@code id} for a message: what a server wrote stays in one line, and a short one (docs/diagnostics.md). */
    static String shown(Id id) {
        String text = id.toString();
        return BREAKS_A_LINE.matcher(text.length() > 128 ? text.substring(0, 128) + "..." : text)
            .replaceAll(each -> "\\\\u{" + Integer.toHexString(each.group().charAt(0)) + "}");
    }

    private static String nameOf(Item name) {
        Item value = name.isStructure() ? name.child(Tag.NAME_VALUE) : name;
        return value == null ? null : value.textValue();
    }

    private static String text(Client client, Id id) {
        Item object = client.get(id).send().object();
        byte[] bytes = switch (object.tag()) {
            case Tag.SECRET_DATA -> client.keyBytes(object);
            case Tag.OPAQUE_OBJECT -> object.child(Tag.OPAQUE_DATA_VALUE).bytesValue();
            case Tag.CERTIFICATE -> pem(id, object);
            default -> throw new IllegalStateException(shown(id) + " is a " + Kmip.tagName(object.tag())
                + ": a setting takes a Secret Data, an Opaque Object or a certificate");
        };
        if (bytes.length == 0) {
            throw new IllegalStateException(shown(id) + " is empty");
        }
        CharBuffer decoded = null;
        try {
            decoded = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch (CharacterCodingException failure) {
            throw new IllegalStateException(shown(id) + " is not text in UTF-8", failure);
        } finally {
            // The String stays (decision 0057); the copies on the way to it do not.
            Arrays.fill(bytes, (byte) 0);
            if (decoded != null && decoded.hasArray()) {
                Arrays.fill(decoded.array(), '\0');
            }
        }
    }

    private static byte[] pem(Id id, Item certificate) {
        Integer type = certificate.child(Tag.CERTIFICATE_TYPE).enumerationValue();
        if (type == null || type != CertificateType.X_509) {
            throw new IllegalStateException(shown(id) + " is a certificate that is not X.509");
        }
        byte[] der = certificate.child(Tag.CERTIFICATE_VALUE).bytesValue();
        if (der.length == 0) {
            return der;
        }
        String base64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        return ("-----BEGIN CERTIFICATE-----\n" + base64 + "\n-----END CERTIFICATE-----\n").getBytes(StandardCharsets.US_ASCII);
    }
}
