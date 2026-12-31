package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Data;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KeyCompressionType;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.KeyWrapType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.StorageStatusMask;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UniqueIdentifier;
import io.github.kmipkit.spec.WrappingMethod;
import io.github.kmipkit.vendors.Cosmian;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

/**
 * The shortcuts of the Rust client (docs/shortcuts.md, decision 0028): each
 * builds the request the request form builds, and is sent, batched, checked
 * and previewed as a request is.
 *
 * <p>A shortcut and the request form are compared three ways: the request
 * objects (their text), the previews on a TLS connection, and the document
 * the echo server of kmipkit-test-server received in JSON (every field and
 * byte, as it arrived). The test server itself carries out <em>Create</em>,
 * <em>Register</em>, <em>Get</em>, <em>Get Attributes</em>,
 * <em>Locate</em>, <em>Activate</em>, <em>Revoke</em>, <em>Destroy</em>,
 * <em>Add</em>, <em>Set</em>, <em>Modify</em> and <em>Delete
 * Attribute</em>, <em>Encrypt</em> and <em>Decrypt</em> (a XOR with the
 * key): each of those shortcuts makes a round trip. The other operations
 * are sent to it and it refuses each by its name, which shows the message
 * went through.
 */
class ShortcutsTest {
    private static final byte[] DATA = "the invoice of March".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static final byte[] OTHER = {1, 2, 3, 4, 5, 6, 7, 8};
    private static final byte[] IV = new byte[12];
    private static final long DATE = 978_307_200L;

    @AfterAll
    static void everythingCreatedWasDestroyed() {
        assertEquals(0, TestServer.get().stored());
    }

    // ---- The list of docs/rust/shortcuts.md

    /** What the shortcuts of the keys of one kind take: they refuse what makes none. */
    static final Map<String, Object[]> KINDS = Map.ofEntries(
        Map.entry("createAesKey", new Object[] {256, KeyPurpose.WRAP}),
        Map.entry("createSymmetricKey", new Object[] {CryptographicAlgorithm.CAMELLIA, 256, KeyPurpose.ENCRYPT}),
        Map.entry("createKeyPair", new Object[] {CryptographicAlgorithm.DSA, 2048, KeyPurpose.SIGN}),
        Map.entry("createHmacKey", new Object[] {HashingAlgorithm.SHA_256, 256}),
        Map.entry("createRsaKeyPair", new Object[] {3072, KeyPurpose.SIGN}),
        Map.entry("createEcKeyPair", new Object[] {RecommendedCurve.P_256, KeyPurpose.SIGN}),
        Map.entry("createKeyPairOf", new Object[] {CryptographicAlgorithm.ED25519}),
        Map.entry("registerSymmetricKey", new Object[] {CryptographicAlgorithm.AES, new byte[16], 4}),
        Map.entry("registerPrivateKey", new Object[] {file("private_key"), 1, null}),
        Map.entry("registerPublicKey", new Object[] {file("public_key"), 2}),
        Map.entry("registerCertificate", new Object[] {file("certificate"), 2}));

    /** What the calls that programs use most take, in their longest form. */
    private static Object[] daily(String shortcut) {
        Object[] key = {"key", 256, KeyPurpose.ENCRYPT, new byte[16], new byte[] {1}, 0};
        Object[] wrapped = {"new", CryptographicAlgorithm.AES, 128, new byte[24], "with", 4, WrapMode.PADDED};
        return switch (shortcut) {
            case "decryptAesGcm", "decryptChaCha20Poly1305" ->
                new Object[] {new EncryptedData(Id.of("key"), new byte[12], new byte[3], new byte[16])};
            case "deriveAesKeyHkdf" -> key;
            case "deriveAesKeyPbkdf2" -> new Object[] {"key", 256, KeyPurpose.ENCRYPT, new byte[16], 1000, 0};
            case "importWrappedKey" -> wrapped;
            case "registerWrappedKey" -> java.util.Arrays.copyOfRange(wrapped, 1, wrapped.length);
            case "getWrappedKey" -> new Object[] {"key", "with", WrapMode.PADDED};
            case "certifyCsr" -> new Object[] {csr()};
            case "registerPrivateKeySeed" -> new Object[] {CryptographicAlgorithm.ML_DSA_65, new byte[32], 1};
            case "importPrivateKeySeed" -> new Object[] {"new", CryptographicAlgorithm.ML_DSA_65, new byte[32], 1};
            default -> null;
        };
    }

    /** What {@code shortcut} takes: {@code given}, unless it refuses what makes no key. */
    static Object[] arguments(Method shortcut, Object[] given) {
        Object[] kind = KINDS.getOrDefault(shortcut.getName(), daily(shortcut.getName()));
        if (kind == null) {
            return given;
        }
        Object[] made = java.util.Arrays.copyOf(kind, shortcut.getParameterCount());
        for (int at = 0; at < made.length; at++) {
            if (shortcut.getParameterTypes()[at] == Id.class) {
                made[at] = Id.of((String) made[at]);
            }
        }
        return made;
    }

    private static byte[] csr() {
        return Cases.rows("shortcut_certificate_of_a_request").stream()
            .filter(row -> row[0].equals("csr")).map(row -> java.util.Base64.getDecoder().decode(row[1]))
            .findFirst().orElseThrow();
    }

    /** The first file of a kind of the common cases. */
    private static byte[] file(String kind) {
        return Cases.rows("keys_and_certificates_registered").stream()
            .filter(row -> row[0].equals(kind)).map(row -> Cases.unhex(row[4])).findFirst().orElseThrow();
    }

    /** The calls of docs/shortcuts.md#what-programs-use-most: what each does is in {@link CommonShortcutsTest}. */
    static final Set<String> DAILY = Set.of(
        "encryptAesGcm", "decryptAesGcm", "encryptChaCha20Poly1305", "decryptChaCha20Poly1305", "findByName",
        "getWrappedKey", "deriveAesKeyHkdf", "deriveAesKeyPbkdf2", "registerWrappedKey", "importWrappedKey",
        "certifyCsr", "registerPrivateKeySeed", "importPrivateKeySeed", "getPrivateKeySeed", "getProtection");

    /** The starts marked "all" in docs/rust/shortcuts.md: Rust's name, then Java's arguments. */
    private static final Map<String, List<Class<?>>> STARTS = new LinkedHashMap<>();

    static {
        STARTS.put("create", List.of(int.class));
        STARTS.put("create_symmetric_key", List.of(int.class, int.class, KeyPurpose.class));
        STARTS.put("create_key_pair", List.of(int.class, int.class, KeyPurpose.class));
        STARTS.put("create_aes_key", List.of(int.class, KeyPurpose.class));
        STARTS.put("create_hmac_key", List.of(int.class, int.class));
        STARTS.put("create_rsa_key_pair", List.of(int.class, KeyPurpose.class));
        STARTS.put("create_ec_key_pair", List.of(int.class, KeyPurpose.class));
        STARTS.put("create_key_pair_of", List.of(int.class));
        STARTS.put("register", List.of(Item.class));
        STARTS.put("register_symmetric_key", List.of(int.class, byte[].class, int.class));
        STARTS.put("register_private_key", List.of(byte[].class, int.class, String.class));
        STARTS.put("register_public_key", List.of(byte[].class, int.class));
        STARTS.put("register_certificate", List.of(byte[].class, int.class));
        STARTS.put("locate", List.of());
        STARTS.put("get", List.of(String.class));
        STARTS.put("get_attributes", List.of(String.class));
        STARTS.put("activate", List.of(String.class));
        STARTS.put("revoke", List.of(String.class, Item.class));
        STARTS.put("destroy", List.of(String.class));
        STARTS.put("add_attribute", List.of(String.class, Item.class));
        STARTS.put("set_attribute", List.of(String.class, Item.class));
        STARTS.put("modify_attribute", List.of(String.class, Item.class));
        STARTS.put("delete_attribute", List.of(String.class, int.class));
        STARTS.put("re_key", List.of(String.class));
        STARTS.put("re_key_key_pair", List.of(String.class));
        STARTS.put("certify", List.of(String.class));
        STARTS.put("encrypt", List.of(String.class, byte[].class));
        STARTS.put("decrypt", List.of(String.class, byte[].class));
        STARTS.put("sign", List.of(String.class, byte[].class));
        STARTS.put("signature_verify", List.of(String.class, byte[].class, byte[].class));
        STARTS.put("mac", List.of(String.class, byte[].class));
        STARTS.put("mac_verify", List.of(String.class, byte[].class, byte[].class));
    }

    /**
     * The refinements marked "all": Rust's name, the classes that have it
     * (those of the Rust calls that have it), and Java's arguments.
     */
    private record Refinement(String rust, List<Class<?>> on, List<Class<?>> arguments) {}

    private static final List<Class<?>> WITH_ATTRIBUTES = List.of(CreateCall.class, CreateKeyPairCall.class,
        RegisterCall.class, LocateCall.class, ReKeyCall.class, CertifyCall.class);
    private static final List<Class<?>> CRYPTOGRAPHIC = List.of(EncryptCall.class, DecryptCall.class,
        SignCall.class, SignatureVerifyCall.class, MacCall.class, MacVerifyCall.class);

    private static final List<Refinement> REFINEMENTS = List.of(
        new Refinement("name", WITH_ATTRIBUTES.stream().filter(on -> on != CreateKeyPairCall.class).toList(),
            List.of(String.class)),
        new Refinement("name", List.of(CreateKeyPairCall.class), List.of(String.class, String.class)),
        new Refinement("attribute", WITH_ATTRIBUTES, List.of(Item.class)),
        new Refinement("usage", List.of(CreateCall.class, RegisterCall.class), List.of(int.class)),
        new Refinement("usage", List.of(CreateKeyPairCall.class), List.of(int.class, int.class)),
        new Refinement("private_key_attribute", List.of(CreateKeyPairCall.class), List.of(Item.class)),
        new Refinement("public_key_attribute", List.of(CreateKeyPairCall.class), List.of(Item.class)),
        new Refinement("maximum_items", List.of(LocateCall.class), List.of(int.class)),
        new Refinement("offset_items", List.of(LocateCall.class), List.of(int.class)),
        new Refinement("key_format", List.of(GetCall.class), List.of(int.class)),
        new Refinement("key_wrap_type", List.of(GetCall.class), List.of(int.class)),
        new Refinement("key_compression", List.of(GetCall.class), List.of(int.class)),
        new Refinement("wrapped_with", List.of(GetCall.class), List.of(Item.class)),
        new Refinement("attribute", List.of(GetAttributesCall.class), List.of(int.class)),
        new Refinement("attribute", List.of(GetAttributesCall.class), List.of(Item.class)),
        new Refinement("compromised_at", List.of(RevokeCall.class), List.of(long.class)),
        new Refinement("replacing", List.of(ModifyAttributeCall.class), List.of(Item.class)),
        new Refinement("parameters", CRYPTOGRAPHIC, List.of(Item.class)),
        new Refinement("iv", List.of(EncryptCall.class, DecryptCall.class), List.of(byte[].class)),
        new Refinement("additional_data", List.of(EncryptCall.class, DecryptCall.class), List.of(byte[].class)),
        new Refinement("tag", List.of(DecryptCall.class), List.of(byte[].class)),
        new Refinement("first_part", CRYPTOGRAPHIC, List.of()),
        new Refinement("next_part", CRYPTOGRAPHIC, List.of(byte[].class)),
        new Refinement("last_part", CRYPTOGRAPHIC, List.of()),
        // What every call has: what it is sent with, and what checks, shows, gives and sends it.
        new Refinement("asynchronous", List.of(Shortcut.class), List.of(int.class)),
        new Refinement("extension_field", List.of(Shortcut.class), List.of(Item.class)),
        new Refinement("validate", List.of(Shortcut.class), List.of()),
        new Refinement("preview", List.of(Shortcut.class), List.of()),
        new Refinement("request", List.of(Shortcut.class), List.of()),
        new Refinement("with", List.of(Shortcut.class), List.of(java.util.function.Consumer.class)),
        new Refinement("send", List.of(Shortcut.class), List.of()));

    /** {@code create_aes_key} is {@code createAesKey}. */
    static String camel(String snake) {
        StringBuilder out = new StringBuilder();
        boolean upper = false;
        for (char c : snake.toCharArray()) {
            if (c == '_') {
                upper = true;
            } else {
                out.append(upper ? Character.toUpperCase(c) : c);
                upper = false;
            }
        }
        return out.toString();
    }

    @Test
    void everyStartOfTheListIsHereUnderItsRustName() throws Exception {
        assertEquals(32, STARTS.size());
        for (Map.Entry<String, List<Class<?>>> start : STARTS.entrySet()) {
            String name = camel(start.getKey());
            Class<?>[] arguments = start.getValue().toArray(Class<?>[]::new);
            for (Class<?> on : List.of(Shortcuts.class, AsyncShortcuts.class, Client.class, AsyncPool.class)) {
                Method method = on.getMethod(name, arguments);
                assertTrue(Shortcut.class.isAssignableFrom(method.getReturnType()), on + "." + name);
            }
            // An identifier is a String or an Id.
            if (arguments.length > 0 && arguments[0] == String.class) {
                arguments[0] = Id.class;
                Shortcuts.class.getMethod(name, arguments);
                AsyncShortcuts.class.getMethod(name, arguments);
            }
        }
        // And nothing else: the other calls of Rust are the request form.
        Set<String> declared = new TreeSet<>();
        for (Method method : Shortcuts.class.getDeclaredMethods()) {
            if (Modifier.isPublic(method.getModifiers()) && method.isDefault()) {
                declared.add(method.getName());
            }
        }
        Set<String> listed = new TreeSet<>();
        STARTS.keySet().forEach(rust -> listed.add(camel(rust)));
        listed.addAll(DAILY);
        assertEquals(listed, declared);
    }

    @Test
    void everyRefinementOfTheListIsHereUnderItsRustName() throws Exception {
        for (Refinement refinement : REFINEMENTS) {
            for (Class<?> on : refinement.on()) {
                Method method = on.getMethod(camel(refinement.rust()), refinement.arguments().toArray(Class<?>[]::new));
                assertTrue(Modifier.isPublic(method.getModifiers()), on + "." + method.getName());
            }
        }
        // Rust's into_request is request() too; the settings of a call are call(Call).
        Shortcut.class.getMethod("call", Call.class);
    }

    // ---- The same request as the request form

    /** The document the echo server received: the message of its failure. */
    static String echoed(Runnable call) {
        Throwable thrown = assertThrows(Throwable.class, call::run);
        Throwable cause = thrown instanceof CompletionException ? thrown.getCause() : thrown;
        KmipException failure = assertInstanceOf(KmipException.class, cause);
        assertEquals(ErrorKind.SERVER, failure.kind(), failure.toString());
        assertNotNull(failure.resultMessage(), failure.toString());
        return failure.resultMessage();
    }

    /** The shortcut of {@code make} builds {@code form}: as an object, previewed, and on the wire. */
    private static void same(Client tls, Client echo, Function<Client, Shortcut<?, ?, ?>> make, Request<?> form) {
        Shortcut<?, ?, ?> shortcut = make.apply(tls);
        assertEquals(form.toString(), shortcut.request().toString());
        assertEquals(form.getClass(), shortcut.request().getClass());
        assertEquals(tls.previewRequest(form), shortcut.preview());
        shortcut.validate();
        String sent = echoed(() -> make.apply(echo).send());
        assertEquals(echoed(() -> echo.send(form)), sent);
    }

    private static Item gcm() {
        return new CryptographicParameters().blockCipherMode(BlockCipherMode.GCM).tagLength(16).item();
    }

    private static Item contact(String text) {
        return Item.text(Tag.CONTACT_INFORMATION, text);
    }

    private static Item symmetricKey() {
        return Structures.symmetricKey(Structures.keyBlock(KeyFormatType.RAW, new byte[32],
            CryptographicAlgorithm.AES, 256));
    }

    /** A vendor's <em>Attribute Reference</em>: the vendor and the name of the attribute. */
    private static Item tierReference() {
        return Item.structure(Tag.ATTRIBUTE_REFERENCE,
            Item.text(Tag.VENDOR_IDENTIFICATION, "example"), Item.text(Tag.ATTRIBUTE_NAME, "tier"));
    }

    private static Attributes nameUsageContact(String name, int usage) {
        return new Attributes().addName(name).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage).addItem(contact("c"));
    }

    /** The name of an operation only prepares it: what sends a request that is made is {@code send}. */
    @Test
    void aRequestThatIsMadeIsSentWithSendAlone() {
        for (Class<?> of : List.of(Client.class, AsyncPool.class)) {
            Set<String> names = new TreeSet<>();
            for (Method method : of.getMethods()) {
                Class<?>[] takes = method.getParameterTypes();
                // Those of data in parts send nothing yet (CommonPartsTest).
                if (takes.length > 0 && Request.class.isAssignableFrom(takes[0]) && !method.getName().endsWith("Parts")) {
                    names.add(method.getName());
                }
            }
            assertEquals(Set.of("previewRequest", "send", "sendRaw", "validateRequest"), names, of.getSimpleName());
        }
        for (Class<?> of : List.of(Operations.class, AsyncOperations.class)) {
            assertEquals(1, of.getMethods().length, of.getSimpleName());
        }
    }

    @Test
    void everyStartBuildsTheRequestOfTheRequestForm() {
        TestServer server = TestServer.get();
        int encryptDecrypt = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
        Item reason = Structures.revocationReason(RevocationReasonCode.KEY_COMPROMISE, "lost");
        Item wrapping = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
            Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
            Item.structure(Tag.ENCRYPTION_KEY_INFORMATION, Item.text(Tag.UNIQUE_IDENTIFIER, "w")));
        Item pss = new CryptographicParameters().paddingMethod(PaddingMethod.PSS)
            .hashingAlgorithm(HashingAlgorithm.SHA_256).item();
        Item hmac = new CryptographicParameters().cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256).item();
        try (Client tls = Client.connect(server.options());
             Client echo = Client.connect(server.echoOptions(Encoding.JSON))) {
            // Create: the type alone, then what each refinement adds after.
            same(tls, echo, c -> c.create(ObjectType.SYMMETRIC_KEY),
                new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY));
            same(tls, echo, c -> c.create(ObjectType.SECRET_DATA).name("s").usage(CryptographicUsageMask.WRAP_KEY)
                    .attribute(contact("c")),
                new CreateRequest().objectType(ObjectType.SECRET_DATA)
                    .attributes(nameUsageContact("s", CryptographicUsageMask.WRAP_KEY)));
            // Algorithm, then length, first; then the rest in the order given.
            Attributes aes = new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, encryptDecrypt)
                .addName("k")
                .addItem(contact("c"));
            CreateRequest aesForm = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(aes);
            same(tls, echo, c -> c.createAesKey(256, KeyPurpose.ENCRYPT).name("k").attribute(contact("c")), aesForm);
            same(tls, echo, c -> c.createSymmetricKey(CryptographicAlgorithm.AES, 256, KeyPurpose.ENCRYPT).name("k")
                .attribute(contact("c")), aesForm);
            same(tls, echo, c -> c.createSymmetricKey(CryptographicAlgorithm._3DES, 192, KeyPurpose.ENCRYPT),
                new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
                    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm._3DES)
                    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 192)
                    .addUsage(encryptDecrypt)));

            // Create Key Pair: attribute for both keys, the rest for one.
            same(tls, echo, c -> c.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN)
                    .name("signing", "verifying")
                    .attribute(contact("both"))
                    .privateKeyAttribute(contact("private"))
                    .publicKeyAttribute(contact("public")),
                new CreateKeyPairRequest()
                    .commonAttributes(new Attributes()
                        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
                        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
                        .addItem(contact("both")))
                    .privateKeyAttributes(new Attributes()
                        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN)
                        .addName("signing")
                        .addItem(contact("private")))
                    .publicKeyAttributes(new Attributes()
                        .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)
                        .addName("verifying")
                        .addItem(contact("public"))));

            // Register: the type read from the object.
            same(tls, echo, c -> c.register(symmetricKey()).name("r").usage(encryptDecrypt).attribute(contact("c")),
                new RegisterRequest().objectType(ObjectType.SYMMETRIC_KEY).object(symmetricKey())
                    .attributes(nameUsageContact("r", encryptDecrypt)));
            Item secret = Structures.secretData(SecretDataType.PASSWORD, Structures.keyBlock(KeyFormatType.OPAQUE, OTHER));
            same(tls, echo, c -> c.register(secret),
                new RegisterRequest().objectType(ObjectType.SECRET_DATA).object(secret));
            Item certificate = Structures.certificate(CertificateType.X_509, OTHER);
            same(tls, echo, c -> c.register(certificate),
                new RegisterRequest().objectType(ObjectType.CERTIFICATE).object(certificate));

            // Locate.
            same(tls, echo, Client::locate, new LocateRequest());
            same(tls, echo, c -> c.locate().name("k").attribute(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY))
                    .maximumItems(5).offsetItems(2),
                new LocateRequest().attributes(new Attributes().addName("k")
                    .addItem(Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)))
                    .maximumItems(5).offsetItems(2));

            // Get and Get Attributes.
            same(tls, echo, c -> c.get("k"), new GetRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.get(Id.of("k")).keyFormat(KeyFormatType.PKCS_1).keyWrapType(KeyWrapType.AS_REGISTERED)
                    .keyCompression(KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED).wrappedWith(wrapping),
                new GetRequest().uniqueIdentifier("k").keyFormatType(KeyFormatType.PKCS_1)
                    .keyWrapType(KeyWrapType.AS_REGISTERED)
                    .keyCompressionType(KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED)
                    .keyWrappingSpecification(wrapping));
            same(tls, echo, c -> c.getAttributes("k"), new GetAttributesRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.getAttributes(Id.of("k")).attribute(Tag.STATE).attribute(Tag.CRYPTOGRAPHIC_LENGTH),
                new GetAttributesRequest().uniqueIdentifier("k").attributeReferences(List.of(
                    Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE),
                    Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.CRYPTOGRAPHIC_LENGTH))));
            // Also one the latest version no longer has.
            assertEquals(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.LINK), Starts.attributeReference(Tag.LINK));
            // A vendor's attribute: by a tag of the vendor, or by an Attribute Reference item.
            same(tls, echo, c -> c.getAttributes("k").attribute(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)
                    .attribute(tierReference()),
                new GetAttributesRequest().uniqueIdentifier("k").attributeReferences(List.of(
                    Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Cosmian.Tag.CERTIFICATE_ATTRIBUTES), tierReference())));

            // The life of a key.
            same(tls, echo, c -> c.activate("k"), new ActivateRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.activate(Id.of("k")), new ActivateRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.revoke("k", reason), new RevokeRequest().uniqueIdentifier("k").revocationReason(reason));
            same(tls, echo, c -> c.revoke(Id.of("k"), reason).compromisedAt(DATE),
                new RevokeRequest().uniqueIdentifier("k").revocationReason(reason).compromiseOccurrenceDate(DATE));
            same(tls, echo, c -> c.revoke("k", reason).compromisedAt(Instant.ofEpochSecond(DATE)),
                new RevokeRequest().uniqueIdentifier("k").revocationReason(reason).compromiseOccurrenceDate(DATE));
            same(tls, echo, c -> c.destroy("k"), new DestroyRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.destroy(Id.of("k")), new DestroyRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.reKey("k"), new ReKeyRequest().uniqueIdentifier("k"));
            same(tls, echo, c -> c.reKey(Id.of("k")).name("next").attribute(contact("c")),
                new ReKeyRequest().uniqueIdentifier("k").attributes(new Attributes().addName("next").addItem(contact("c"))));
            same(tls, echo, c -> c.reKeyKeyPair("p"), new ReKeyKeyPairRequest().privateKeyUniqueIdentifier("p"));
            same(tls, echo, c -> c.reKeyKeyPair(Id.of("p")), new ReKeyKeyPairRequest().privateKeyUniqueIdentifier("p"));
            same(tls, echo, c -> c.certify("p"), new CertifyRequest().uniqueIdentifier("p"));
            same(tls, echo, c -> c.certify(Id.of("p")).name("cert")
                    .attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)),
                new CertifyRequest().uniqueIdentifier("p").attributes(new Attributes().addName("cert")
                    .addItem(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))));

            // Attributes.
            Item name = Structures.name("alias");
            same(tls, echo, c -> c.addAttribute("k", name), new AddAttributeRequest().uniqueIdentifier("k").newAttribute(name));
            same(tls, echo, c -> c.addAttribute(Id.of("k"), name),
                new AddAttributeRequest().uniqueIdentifier("k").newAttribute(name));
            same(tls, echo, c -> c.setAttribute("k", contact("c")),
                new SetAttributeRequest().uniqueIdentifier("k").newAttribute(contact("c")));
            same(tls, echo, c -> c.setAttribute(Id.of("k"), contact("c")),
                new SetAttributeRequest().uniqueIdentifier("k").newAttribute(contact("c")));
            same(tls, echo, c -> c.modifyAttribute("k", contact("new")),
                new ModifyAttributeRequest().uniqueIdentifier("k").newAttribute(contact("new")));
            same(tls, echo, c -> c.modifyAttribute(Id.of("k"), contact("new")).replacing(contact("old")),
                new ModifyAttributeRequest().uniqueIdentifier("k").newAttribute(contact("new"))
                    .currentAttribute(contact("old")));
            Item reference = Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.CONTACT_INFORMATION);
            same(tls, echo, c -> c.deleteAttribute("k", Tag.CONTACT_INFORMATION),
                new DeleteAttributeRequest().uniqueIdentifier("k").attributeReference(reference));
            same(tls, echo, c -> c.deleteAttribute(Id.of("k"), Tag.CONTACT_INFORMATION),
                new DeleteAttributeRequest().uniqueIdentifier("k").attributeReference(reference));
            same(tls, echo, c -> c.deleteAttribute("k", tierReference()),
                new DeleteAttributeRequest().uniqueIdentifier("k").attributeReference(tierReference()));
            same(tls, echo, c -> c.deleteAttribute(Id.of("k"), tierReference()),
                new DeleteAttributeRequest().uniqueIdentifier("k").attributeReference(tierReference()));

            // The six cryptographic operations, and their parts.
            same(tls, echo, c -> c.encrypt("k", DATA), new EncryptRequest().uniqueIdentifier("k").data(DATA));
            same(tls, echo, c -> c.encrypt(Id.of("k"), DATA).parameters(gcm()).iv(IV).additionalData(OTHER)
                    .firstPart().nextPart(OTHER).lastPart(),
                new EncryptRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(gcm()).ivCounterNonce(IV)
                    .authenticatedEncryptionAdditionalData(OTHER).initIndicator(true).correlationValue(OTHER)
                    .finalIndicator(true));
            same(tls, echo, c -> c.decrypt("k", DATA), new DecryptRequest().uniqueIdentifier("k").data(DATA));
            same(tls, echo, c -> c.decrypt(Id.of("k"), DATA).parameters(gcm()).iv(IV).additionalData(OTHER).tag(OTHER)
                    .firstPart().nextPart(OTHER).lastPart(),
                new DecryptRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(gcm()).ivCounterNonce(IV)
                    .authenticatedEncryptionAdditionalData(OTHER).authenticatedEncryptionTag(OTHER).initIndicator(true)
                    .correlationValue(OTHER).finalIndicator(true));
            same(tls, echo, c -> c.sign("k", DATA), new SignRequest().uniqueIdentifier("k").data(DATA));
            same(tls, echo, c -> c.sign(Id.of("k"), DATA).parameters(pss).firstPart().nextPart(OTHER).lastPart(),
                new SignRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(pss).initIndicator(true)
                    .correlationValue(OTHER).finalIndicator(true));
            same(tls, echo, c -> c.signatureVerify("k", DATA, OTHER),
                new SignatureVerifyRequest().uniqueIdentifier("k").data(DATA).signatureData(OTHER));
            same(tls, echo, c -> c.signatureVerify(Id.of("k"), DATA, OTHER).parameters(pss).firstPart().nextPart(OTHER)
                    .lastPart(),
                new SignatureVerifyRequest().uniqueIdentifier("k").data(DATA).signatureData(OTHER)
                    .cryptographicParameters(pss).initIndicator(true).correlationValue(OTHER).finalIndicator(true));
            same(tls, echo, c -> c.mac("k", DATA), new MacRequest().uniqueIdentifier("k").data(DATA));
            same(tls, echo, c -> c.mac(Id.of("k"), DATA).parameters(hmac).firstPart().nextPart(OTHER).lastPart(),
                new MacRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(hmac).initIndicator(true)
                    .correlationValue(OTHER).finalIndicator(true));
            same(tls, echo, c -> c.macVerify("k", DATA, OTHER),
                new MacVerifyRequest().uniqueIdentifier("k").data(DATA).macData(OTHER));
            same(tls, echo, c -> c.macVerify(Id.of("k"), DATA, OTHER).parameters(hmac).firstPart().nextPart(OTHER)
                    .lastPart(),
                new MacVerifyRequest().uniqueIdentifier("k").data(DATA).macData(OTHER).cryptographicParameters(hmac)
                    .initIndicator(true).correlationValue(OTHER).finalIndicator(true));

            // What an earlier request of a batch produced, in place of the bytes.
            OperationData output = OperationData.outputOf(Data.DECRYPT);
            same(tls, echo, c -> c.encrypt("k", output), new EncryptRequest().uniqueIdentifier("k").data(output));
            same(tls, echo, c -> c.decrypt("k", output), new DecryptRequest().uniqueIdentifier("k").data(output));
            same(tls, echo, c -> c.sign("k", output), new SignRequest().uniqueIdentifier("k").data(output));
            same(tls, echo, c -> c.signatureVerify("k", output, OTHER),
                new SignatureVerifyRequest().uniqueIdentifier("k").data(output).signatureData(OTHER));
            same(tls, echo, c -> c.mac("k", output), new MacRequest().uniqueIdentifier("k").data(output));
            same(tls, echo, c -> c.macVerify("k", output, OTHER),
                new MacVerifyRequest().uniqueIdentifier("k").data(output).macData(OTHER));
            // The parameters by their fields, without item().
            CryptographicParameters fields = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256);
            same(tls, echo, c -> c.sign("k", DATA).parameters(fields),
                new SignRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(fields.item()));
        }
    }

    @Test
    void anAsynchronousPoolBuildsTheSameRequests() {
        TestServer server = TestServer.get();
        try (AsyncPool tls = AsyncPool.open(server.options(), 1);
             AsyncPool echo = AsyncPool.open(server.echoOptions(Encoding.JSON), 1)) {
            Map<Function<AsyncPool, Shortcut<?, ?, ?>>, Request<?>> cases = new LinkedHashMap<>();
            cases.put(p -> p.createAesKey(128, KeyPurpose.ENCRYPT).name("k"), new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 128)
                    .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).addName("k")));
            cases.put(p -> p.encrypt("k", DATA).parameters(gcm()),
                new EncryptRequest().uniqueIdentifier("k").data(DATA).cryptographicParameters(gcm()));
            OperationData output = OperationData.outputOf(Data.DECRYPT);
            cases.put(p -> p.encrypt("k", output), new EncryptRequest().uniqueIdentifier("k").data(output));
            cases.put(p -> p.decrypt("k", output), new DecryptRequest().uniqueIdentifier("k").data(output));
            cases.put(p -> p.sign("k", output), new SignRequest().uniqueIdentifier("k").data(output));
            cases.put(p -> p.signatureVerify("k", output, OTHER),
                new SignatureVerifyRequest().uniqueIdentifier("k").data(output).signatureData(OTHER));
            cases.put(p -> p.mac("k", output), new MacRequest().uniqueIdentifier("k").data(output));
            cases.put(p -> p.macVerify("k", output, OTHER),
                new MacVerifyRequest().uniqueIdentifier("k").data(output).macData(OTHER));
            cases.put(p -> p.getAttributes(Id.of("k")).attribute(Tag.STATE), new GetAttributesRequest().uniqueIdentifier("k")
                .attributeReferences(List.of(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE))));
            for (Map.Entry<Function<AsyncPool, Shortcut<?, ?, ?>>, Request<?>> c : cases.entrySet()) {
                Shortcut<?, ?, ?> shortcut = c.getKey().apply(tls);
                assertEquals(c.getValue().toString(), shortcut.request().toString());
                assertEquals(tls.previewRequest(c.getValue()), shortcut.preview());
                shortcut.validate();
                Object future = c.getKey().apply(echo).send();
                CompletableFuture<?> sent = assertInstanceOf(CompletableFuture.class, future);
                assertEquals(echoed(() -> echo.send(c.getValue()).join()), echoed(sent::join));
            }
        }
    }

    // ---- Sent, batched, checked, previewed

    @Test
    void aKeyMadeReadAndDestroyedWithShortcuts() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options())) {
            CreateResponse created = client.createAesKey(256, KeyPurpose.ENCRYPT)
                .name("java-shortcuts-key")
                .send();
            assertEquals(ObjectType.SYMMETRIC_KEY, created.objectType());
            String id = created.uniqueIdentifier().text();

            GetResponse got = client.get(id).send();
            assertEquals(32, client.keyBytes(got.object()).length);
            GetResponse raw = client.get(created.uniqueIdentifier()).keyFormat(KeyFormatType.RAW).send();
            assertArrayEquals(client.keyBytes(got.object()), client.keyBytes(raw.object()));

            // The test server answers one attribute it cannot read: kept apart.
            GetAttributesResponse attributes = client.getAttributes(id)
                .attribute(Tag.CRYPTOGRAPHIC_LENGTH)
                .call(new Call().unreadableAttributes(UnreadableAttributes.KEEP))
                .send();
            assertEquals(256, attributes.attributes().first(Tag.CRYPTOGRAPHIC_LENGTH).integerValue());
            assertEquals(1, attributes.unreadAttributes().size());

            Id rekeyed = client.reKey(id).send().uniqueIdentifier();
            assertNotEquals(id, rekeyed.text());
            client.destroy(rekeyed).send();
            KmipException noPair = assertThrows(KmipException.class, () -> client.reKeyKeyPair(id).send());
            assertEquals(ResultReason.INVALID_OBJECT_TYPE, noPair.resultReason(), noPair.toString());

            // What the test server does not do is sent, and refused by name.
            List<Shortcut<?, ?, ?>> notDone = List.of(
                client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN),
                client.certify(id),
                client.sign(id, DATA),
                client.signatureVerify(id, DATA, OTHER),
                client.mac(id, DATA),
                client.macVerify(id, DATA, OTHER));
            for (Shortcut<?, ?, ?> shortcut : notDone) {
                KmipException refused = assertThrows(KmipException.class, shortcut::send, shortcut::toString);
                assertEquals(ResultReason.OPERATION_NOT_SUPPORTED, refused.resultReason(), refused.toString());
            }

            DestroyResponse destroyed = client.destroy(id).send();
            assertEquals(id, destroyed.uniqueIdentifier().text());
        }
    }

    @Test
    void theLifeOfAKeyWithTheShortcutsTheTestServerCarriesOut() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options())) {
            Call keep = new Call().unreadableAttributes(UnreadableAttributes.KEEP);
            Function<Id, Integer> stateOf = key -> client.getAttributes(key).attribute(Tag.STATE).call(keep).send()
                .attributes().first(Tag.STATE).enumerationValue();
            Function<Id, List<String>> contactsOf = key -> client.getAttributes(key)
                .attribute(Tag.CONTACT_INFORMATION).call(keep).send()
                .attributes().all(Tag.CONTACT_INFORMATION).stream().map(Item::textValue).toList();

            // register(object).name(...), then locate().name(...).
            byte[] material = new byte[32];
            Arrays.fill(material, (byte) 0x5A);
            Item key = Structures.symmetricKey(Structures.keyBlock(KeyFormatType.RAW, material,
                CryptographicAlgorithm.AES, 256));
            Id registered = client.register(key)
                .name("java-shortcuts-registered")
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .send().uniqueIdentifier();
            assertEquals(List.of(registered),
                client.locate().name("java-shortcuts-registered").maximumItems(5).send().uniqueIdentifiers());

            // activate(id).
            assertEquals(State.PRE_ACTIVE, stateOf.apply(registered));
            assertEquals(registered, client.activate(registered).send().uniqueIdentifier());
            assertEquals(State.ACTIVE, stateOf.apply(registered));

            // encrypt, then decrypt what it gave: the test server's cipher (a XOR
            // with the key) ignores the parameters, which are sent all the same.
            byte[] encrypted = client.encrypt(registered, DATA).parameters(gcm()).iv(IV).additionalData(OTHER)
                .send().data();
            assertFalse(Arrays.equals(DATA, encrypted));
            assertArrayEquals(DATA, client.decrypt(registered, encrypted).parameters(gcm()).iv(IV).tag(OTHER)
                .additionalData(OTHER).send().data());

            // addAttribute, modifyAttribute(...).replacing(...), setAttribute, deleteAttribute.
            client.addAttribute(registered, contact("a@example.com")).send();
            assertEquals(List.of("a@example.com"), contactsOf.apply(registered));
            client.modifyAttribute(registered, contact("b@example.com")).replacing(contact("a@example.com")).send();
            assertEquals(List.of("b@example.com"), contactsOf.apply(registered));
            client.setAttribute(registered, contact("c@example.com")).send();
            assertEquals(List.of("c@example.com"), contactsOf.apply(registered));
            client.deleteAttribute(registered, Tag.CONTACT_INFORMATION).send();
            assertEquals(List.of(), contactsOf.apply(registered));

            // A vendor's attribute, asked for and deleted by its Attribute Reference.
            Function<Id, List<String>> tiersOf = object -> client.getAttributes(object)
                .attribute(tierReference()).call(keep).send()
                .attributes().all(Tag.ATTRIBUTE).stream().map(a -> a.child(Tag.ATTRIBUTE_VALUE).textValue()).toList();
            client.addAttribute(registered, Item.structure(Tag.ATTRIBUTE,
                Item.text(Tag.VENDOR_IDENTIFICATION, "example"), Item.text(Tag.ATTRIBUTE_NAME, "tier"),
                Item.text(Tag.ATTRIBUTE_VALUE, "gold"))).send();
            assertEquals(List.of("gold"), tiersOf.apply(registered));
            client.deleteAttribute(registered, tierReference()).send();
            assertEquals(List.of(), tiersOf.apply(registered));

            // revoke(id, reason).
            Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
            client.revoke(registered, reason).send();
            assertEquals(State.DEACTIVATED, stateOf.apply(registered));
            // retire(id, reason) of a Deactivated object only destroys it.
            assertEquals(registered.text(), client.retire(registered, reason).send().uniqueIdentifier().text());

            // retire of an Active key revokes it first; one already gone is the
            // server's refusal.
            Id active = client.createAesKey(128, KeyPurpose.ENCRYPT).send().uniqueIdentifier();
            client.activate(active).send();
            client.retire(active, reason).send();
            assertThrows(KmipException.class, () -> client.retire(active, reason).state(State.DEACTIVATED).send());
            assertEquals(ErrorKind.INVALID_REQUEST, assertThrows(KmipException.class,
                () -> client.retire(Id.placeholder(1), reason).send()).kind());
            assertThrows(NullPointerException.class, () -> client.retire("k", null));
            assertEquals("RetireCall[id=k, state=3]", client.retire("k", reason).state(State.DEACTIVATED).toString());
        }
    }

    @Test
    void aClientOfAPoolHasThem() {
        try (Pool pool = Pool.open(TestServer.get().options(), 1); Client client = pool.acquire()) {
            Id id = client.createAesKey(128, KeyPurpose.ENCRYPT).send().uniqueIdentifier();
            client.destroy(id).send();
        }
    }

    @Test
    void withoutWaiting() throws Exception {
        TestServer server = TestServer.get();
        try (AsyncPool pool = AsyncPool.open(server.options(), 2)) {
            CompletableFuture<DestroyResponse> done = pool.createAesKey(128, KeyPurpose.ENCRYPT)
                .name("java-shortcuts-async")
                .usage(CryptographicUsageMask.ENCRYPT)
                .send()
                .thenCompose(created -> pool.get(created.uniqueIdentifier()).keyFormat(KeyFormatType.RAW).send())
                .thenCompose(got -> pool.destroy(got.uniqueIdentifier()).send());
            assertEquals(IdKind.TEXT, done.get(30, TimeUnit.SECONDS).uniqueIdentifier().kind());

            CompletionException failure = assertThrows(CompletionException.class,
                () -> pool.reKey("java-shortcuts-none").send().join());
            assertEquals(ResultReason.ITEM_NOT_FOUND,
                assertInstanceOf(KmipException.class, failure.getCause()).resultReason());

            // retire without waiting: an Active key is revoked, then destroyed;
            // one already gone fails the future with the server's refusal.
            Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
            Id active = pool.createAesKey(128, KeyPurpose.ENCRYPT).send().join().uniqueIdentifier();
            pool.activate(active).send().join();
            CompletableFuture<DestroyResponse> retired = pool.retire(active, reason).send();
            assertEquals(active.text(), retired.get(30, TimeUnit.SECONDS).uniqueIdentifier().text());
            CompletionException gone = assertThrows(CompletionException.class,
                () -> pool.retire(active, reason).state(State.DEACTIVATED).send().join());
            assertTrue(KmipException.from(gone).isPresent(), gone::toString);
            CompletionException place = assertThrows(CompletionException.class,
                () -> pool.retire(Id.placeholder(1), reason).send().join());
            assertEquals(ErrorKind.INVALID_REQUEST, KmipException.from(place).orElseThrow().kind());

            CreateCall<CompletableFuture<CreateResponse>> call = pool.createAesKey(256, KeyPurpose.ENCRYPT).name("checked");
            call.validate();
            assertTrue(call.preview().contains("checked"), call::preview);
            assertThrows(KmipException.class, () -> pool.get(Id.name("k")).validate());
        }
    }

    @Test
    void aShortcutsRequestGoesInABatch() {
        try (Client client = Client.connect(TestServer.get().options()); Batch batch = client.batch()) {
            Receipt<CreateResponse> created = batch.add(client.createAesKey(256, KeyPurpose.ENCRYPT).name("java-shortcuts-batch").request());
            Receipt<DestroyResponse> destroyed = batch.add(
                client.destroy(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)).request());
            BatchResults results = batch.send();
            assertEquals(results.get(created).uniqueIdentifier(), results.get(destroyed).uniqueIdentifier());
        }
    }

    @Test
    void whatEveryShortcutHas() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options());
             Client echo = Client.connect(server.echoOptions(Encoding.JSON).vendor(Vendor.of(Cosmian.PRODUCT)))) {
            // request() is the request the shortcut fills, not a copy.
            CreateCall<CreateResponse> call = client.createAesKey(256, KeyPurpose.ENCRYPT);
            assertSame(call.request(), call.request());
            call.request().attributes().addName("given-later");
            assertTrue(call.preview().contains("given-later"), call::preview);

            // with: any field.
            LocateCall<LocateResponse> archived = client.locate()
                .with(request -> request.storageStatusMask(StorageStatusMask.ARCHIVAL_STORAGE));
            assertEquals(client.previewRequest(new LocateRequest().storageStatusMask(StorageStatusMask.ARCHIVAL_STORAGE)),
                archived.preview());

            // asynchronous and extensionField: the call of the shortcut, made if none.
            assertFalse(client.get("k").preview().contains("Asynchronous Indicator"));
            GetCall<GetResponse> later = client.get("k").asynchronous(AsynchronousIndicator.OPTIONAL);
            assertEquals(client.previewRequest(new GetRequest().uniqueIdentifier("k"),
                new Call().asynchronous(AsynchronousIndicator.OPTIONAL)), later.preview());
            Item extension = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES, Item.text(Tag.CERTIFICATE_SUBJECT_CN, "x"));
            assertEquals(
                echoed(() -> echo.send(new GetRequest().uniqueIdentifier("k"), new Call().extension(extension)
                    .asynchronous(AsynchronousIndicator.PROHIBITED))),
                echoed(() -> echo.get("k").extensionField(extension).asynchronous(AsynchronousIndicator.PROHIBITED).send()));

            // call: the settings of this call; what asynchronous changes after.
            Call numbers = new Call().maskNames(MaskNames.NUMBER);
            CreateRequest form = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT));
            String asNumbers = echoed(() -> echo.send(form, new Call().maskNames(MaskNames.NUMBER)));
            assertEquals(asNumbers, echoed(() -> echo.createAesKey(256, KeyPurpose.ENCRYPT).usage(CryptographicUsageMask.ENCRYPT)
                .call(numbers).send()));
            assertTrue(asNumbers.contains("\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":4}"), asNumbers);
            assertEquals(echoed(() -> echo.send(form, new Call().maskNames(MaskNames.NUMBER)
                    .asynchronous(AsynchronousIndicator.PROHIBITED))),
                echoed(() -> echo.createAesKey(256, KeyPurpose.ENCRYPT).usage(CryptographicUsageMask.ENCRYPT)
                    .call(new Call().maskNames(MaskNames.NUMBER)).asynchronous(AsynchronousIndicator.PROHIBITED).send()));
            // call(null): nothing more again.
            assertEquals(client.previewRequest(new GetRequest().uniqueIdentifier("k")),
                client.get("k").asynchronous(AsynchronousIndicator.OPTIONAL).call(null).preview());

            // validate and preview refuse what the version of the connection does not have.
            KmipException notIn = assertThrows(KmipException.class, () -> client.get(Id.name("k")).validate());
            assertTrue(notIn.isNotInVersion());
            assertTrue(assertThrows(KmipException.class, () -> client.get(Id.name("k")).preview()).isNotInVersion());

            // A shortcut can be sent again, and says what it holds.
            GetCall<GetResponse> twice = client.get("java-shortcuts-none");
            assertEquals(ErrorKind.SERVER, assertThrows(KmipException.class, twice::send).kind());
            assertEquals(ErrorKind.SERVER, assertThrows(KmipException.class, twice::send).kind());
            assertTrue(twice.toString().startsWith("GetCall[GetRequest"), twice::toString);
            assertTrue(later.toString().contains("Call"), later::toString);
        }
    }

    @Test
    void whatIsNotOneIsRefusedBeforeAnythingIsSent() {
        try (Client client = Client.connect(TestServer.get().options())) {
            // An item that is not a managed object has no Object Type.
            KmipException notAnObject = assertThrows(KmipException.class, () -> client.register(contact("c")));
            assertEquals(ErrorKind.INVALID_ARGUMENT, notAnObject.kind());
            assertTrue(notAnObject.getMessage().contains("Contact Information"), notAnObject::getMessage);
            // A number that is not a tag is no Attribute Reference.
            assertEquals(ErrorKind.INVALID_ARGUMENT,
                assertThrows(KmipException.class, () -> client.deleteAttribute("k", -1)).kind());
            assertEquals(ErrorKind.INVALID_ARGUMENT,
                assertThrows(KmipException.class, () -> client.getAttributes("k").attribute(-1)).kind());
            // What a shortcut always needs.
            assertThrows(NullPointerException.class, () -> client.get((String) null));
            assertThrows(NullPointerException.class, () -> client.get((Id) null));
            assertThrows(NullPointerException.class, () -> client.deleteAttribute("k", (Item) null));
            assertThrows(NullPointerException.class, () -> client.getAttributes("k").attribute((Item) null));
            assertThrows(NullPointerException.class, () -> client.encrypt("k", (byte[]) null));
            assertThrows(NullPointerException.class, () -> client.encrypt("k", (OperationData) null));
            assertThrows(NullPointerException.class, () -> client.revoke("k", null));
            assertThrows(NullPointerException.class, () -> client.register((Item) null));
            assertThrows(NullPointerException.class, () -> client.send((RegisterRequest) null));
            assertThrows(NullPointerException.class, () -> client.send((GetRequest) null));
        }
    }

    /**
     * An identifier is a text or an {@code Id}, and Java cannot choose between them for a
     * {@code null} written as is: that does not compile, which is what docs/java/shortcuts.md
     * says. Neither takes null; with a cast, each throws (above).
     */
    @Test
    void aNullLiteralNamesNoMethod(@org.junit.jupiter.api.io.TempDir java.nio.file.Path directory)
            throws java.io.IOException {
        javax.tools.JavaCompiler compiler = javax.tools.ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "the tests run on a JDK");
        java.nio.file.Path source = directory.resolve("Wrong.java");
        java.nio.file.Files.writeString(source, """
            import io.github.kmipkit.Client;

            class Wrong {
                void wrong(Client client) {
                    client.get(null);
                }
            }
            """);
        javax.tools.DiagnosticCollector<javax.tools.JavaFileObject> diagnostics = new javax.tools.DiagnosticCollector<>();
        try (javax.tools.StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            List<String> options = List.of(
                "-classpath", System.getProperty("java.class.path"),
                "-d", directory.toString());
            boolean compiled = compiler.getTask(new java.io.StringWriter(), files, diagnostics, options, null,
                files.getJavaFileObjectsFromPaths(List.of(source))).call();
            assertFalse(compiled);
        }
        List<String> messages = diagnostics.getDiagnostics().stream()
            .map(diagnostic -> diagnostic.getLineNumber() + ": " + diagnostic.getMessage(java.util.Locale.ROOT))
            .toList();
        assertEquals(1, messages.size(), messages::toString);
        assertTrue(messages.get(0).startsWith("5: reference to get is ambiguous"), messages::toString);
    }

    /** Every start the list names, and only them, in Java's order of the list (for the page of the guide). */
    static List<String> startsInJava() {
        List<String> names = new ArrayList<>();
        STARTS.keySet().forEach(rust -> names.add(camel(rust)));
        return names;
    }

    /** The refining methods, by the Java name, for the page of the guide. */
    static Set<String> refinementsInJava() {
        Set<String> names = new TreeSet<>();
        for (Refinement refinement : REFINEMENTS) {
            names.add(camel(refinement.rust()));
        }
        names.addAll(Arrays.asList("call", "compromisedAt"));
        return names;
    }
}
