package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.Tag;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * No toString of the binding shows a secret: every byte string, password and
 * one time password is filled with a marker, and the marker never appears.
 */
class SecretsTest {
    private static final String MARK = "MARK-5e3c7a";
    private static final byte[] BYTES = MARK.getBytes(StandardCharsets.UTF_8);

    /** An item with every kind of secret a structure can hold. */
    private static Item secretItem() {
        return Item.structure(Tag.CREDENTIAL_VALUE,
            Item.text(Tag.USERNAME, "someone"),
            Item.text(Tag.PASSWORD, MARK),
            Item.text(Tag.ONE_TIME_PASSWORD, MARK),
            Item.bytes(Tag.KEY_MATERIAL, BYTES));
    }

    private static void hidden(Object value) {
        String text = String.valueOf(value);
        assertFalse(text.contains(MARK), value.getClass().getSimpleName() + " shows a secret: " + text);
    }

    /** A value of {@code type} that holds the marker wherever it can. */
    private static Object value(Type type) {
        if (type instanceof ParameterizedType generic && generic.getRawType() == List.class) {
            Object element = value(generic.getActualTypeArguments()[0]);
            return element == null ? null : List.of(element);
        }
        if (!(type instanceof Class<?> c)) {
            return null;
        }
        if (c == byte[].class) {
            return BYTES.clone();
        }
        if (c == Item.class) {
            return secretItem();
        }
        if (c == OperationData.class) {
            return OperationData.of(BYTES.clone());
        }
        if (c == Attributes.class) {
            return new Attributes().addItem(secretItem()).addBytes(Tag.KEY_MATERIAL, BYTES.clone());
        }
        if (c == String.class) {
            // No text field of a request or response is a secret (checked below).
            return "public";
        }
        if (c == Id.class) {
            return Id.of("an-id");
        }
        if (c == Integer.class || c == int.class) {
            return 1;
        }
        if (c == Long.class || c == long.class) {
            return 1L;
        }
        if (c == Boolean.class || c == boolean.class) {
            return true;
        }
        if (c.isEnum()) {
            return c.getEnumConstants()[0];
        }
        return null;
    }

    private static Object primitiveDefault(Class<?> c) {
        if (c == int.class) {
            return 0;
        }
        if (c == long.class) {
            return 0L;
        }
        if (c == boolean.class) {
            return false;
        }
        return null;
    }

    /** Every request and response class: what the operations take and give. */
    private static Set<Class<?>> operationClasses() {
        Set<Class<?>> classes = new LinkedHashSet<>();
        for (Method method : Operations.class.getMethods()) {
            if (method.getParameterCount() == 1 && Request.class.isAssignableFrom(method.getParameterTypes()[0])
                && method.getParameterTypes()[0] != Request.class) {
                classes.add(method.getParameterTypes()[0]);
                classes.add(method.getReturnType());
            }
        }
        return classes;
    }

    @Test
    void noRequestOrResponseShowsASecret() throws Exception {
        Set<Class<?>> classes = operationClasses();
        assertTrue(classes.size() > 100, "found " + classes.size());
        List<String> secretTexts = new ArrayList<>();
        for (Class<?> c : classes) {
            Object filled;
            if (c.isRecord()) {
                RecordComponent[] components = c.getRecordComponents();
                Class<?>[] types = new Class<?>[components.length];
                Object[] arguments = new Object[components.length];
                for (int i = 0; i < components.length; i++) {
                    types[i] = components[i].getType();
                    Object given = value(components[i].getGenericType());
                    arguments[i] = given != null ? given : primitiveDefault(types[i]);
                    if (types[i] == String.class) {
                        secretTexts.add(c.getSimpleName() + "." + components[i].getName());
                    }
                }
                Constructor<?> canonical = c.getDeclaredConstructor(types);
                filled = canonical.newInstance(arguments);
            } else {
                filled = c.getConstructor().newInstance();
                for (Method setter : c.getMethods()) {
                    if (setter.getDeclaringClass() != c || setter.getParameterCount() != 1
                        || setter.getReturnType() != c || Modifier.isStatic(setter.getModifiers())) {
                        continue;
                    }
                    Object given = value(setter.getGenericParameterTypes()[0]);
                    if (given != null) {
                        setter.invoke(filled, given);
                    }
                    if (setter.getParameterTypes()[0] == String.class) {
                        secretTexts.add(c.getSimpleName() + "." + setter.getName());
                    }
                }
            }
            hidden(filled);
        }
        // A text field named for a secret would print in clear: there is none.
        for (String field : secretTexts) {
            String lower = field.toLowerCase(Locale.ROOT);
            assertFalse(lower.contains("password") || lower.contains("secret") || lower.contains("passphrase"),
                field + " is a secret text that toString would show");
        }
    }

    @Test
    void noHandWrittenValueShowsASecret() {
        hidden(secretItem());
        hidden(Item.text(Tag.ONE_TIME_PASSWORD, MARK));
        hidden(Item.text(Tag.PASSWORD, MARK));
        // Of a credential the library does not know: its value, or an item of a vendor in it.
        hidden(Item.text(Tag.CREDENTIAL_VALUE, MARK));
        hidden(Item.structure(Tag.CREDENTIAL_VALUE, Item.text(0x540001, MARK)));
        hidden(new Attributes().addItem(secretItem()).addBytes(Tag.KEY_MATERIAL, BYTES));
        hidden(new Call().extension(secretItem()));
        hidden(OperationData.of(BYTES));
        hidden(new Kmip.Reply(BYTES, 0));
        hidden(new ClientOptions().host("h").credential("someone", MARK).keyPem(BYTES).certificatePem(BYTES)
            .caPem(BYTES).pkcs12(BYTES, MARK));
        hidden(new ListenerOptions("127.0.0.1:0").keyPem(BYTES).certificatePem(BYTES).caPem(BYTES)
            .pkcs12(BYTES, MARK));
        hidden(new KmipException(ErrorKind.INVALID_ARGUMENT, "no secret here"));
        hidden(new EncryptResponse(Id.of("k"), BYTES, BYTES, BYTES, BYTES, BYTES, BYTES, BYTES,
            List.of(secretItem()), List.of(secretItem()), List.of()));
    }
}
