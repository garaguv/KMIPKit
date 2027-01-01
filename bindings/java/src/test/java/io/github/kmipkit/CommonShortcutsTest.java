package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The common tests ({@link CommonCasesTest}) of the calls that programs use most: those of the cases
 * {@code shortcut_...}.
 */
class CommonShortcutsTest {
    private static final int ENCRYPT = CryptographicUsageMask.ENCRYPT;
    private static final int DECRYPT = CryptographicUsageMask.DECRYPT;

    /** A client and an asynchronous pool of a new server, which does what {@code words} say. */
    record On(Client client, AsyncPool pool) implements AutoCloseable {
        static On server(String words, String groups) {
            int port = Integer.parseInt(TestServer.get().ask("shortcuts " + words).substring("shortcuts ".length()));
            ClientOptions options = TestServer.get().options().port(port)
                .version(words.contains("3.0") || words.equals("post-quantum") ? KmipVersion.V3_0 : KmipVersion.V2_1);
            if (groups != null) {
                options.groups(groups);
            }
            return new On(Client.connect(options), AsyncPool.open(options, 1));
        }

        static On server(String words) {
            return server(words, null);
        }

        /** That of the post-quantum keys. Without an OpenSSL that has them the test is skipped. */
        static On postQuantum() {
            String said = TestServer.get().ask("shortcuts post-quantum");
            Assumptions.assumeFalse(said.equals("shortcuts 0"), "openssl has no ML-DSA or ML-KEM");
            return server("post-quantum");
        }

        @Override
        public void close() {
            client.close();
            pool.close();
        }
    }

    static <T> T joined(CompletableFuture<T> future) {
        try {
            return future.join();
        } catch (CompletionException failed) {
            throw (KmipException) failed.getCause();
        }
    }

    static KmipException refused(ErrorKind kind, String words, Executable call) {
        KmipException error = assertThrows(KmipException.class, call);
        assertEquals(kind, error.kind(), error.getMessage());
        assertTrue(error.getMessage().contains(words.replace('_', ' ')), error.getMessage());
        return error;
    }

    /** ChaCha20-Poly1305 is not of FIPS. */
    private static boolean notHere(String name) {
        return !name.equals("AES") && Kmip.fipsState().inUse();
    }

    private static int algorithm(String name) {
        return name.equals("AES") ? CryptographicAlgorithm.AES : CryptographicAlgorithm.CHACHA20POLY1305;
    }

    static byte[] text(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static EncryptedData encrypt(On on, boolean later, String name, Id key, byte[] data) {
        byte[] with = text("for 42");
        boolean aes = name.equals("AES");
        if (later) {
            return joined((aes ? on.pool.encryptAesGcm(key, data) : on.pool.encryptChaCha20Poly1305(key, data))
                .additionalData(with).send());
        }
        return (aes ? on.client.encryptAesGcm(key, data) : on.client.encryptChaCha20Poly1305(key, data))
            .additionalData(with).send();
    }

    private static byte[] decrypt(On on, boolean later, String name, EncryptedData made, String with) {
        boolean aes = name.equals("AES");
        if (later) {
            return joined((aes ? on.pool.decryptAesGcm(made) : on.pool.decryptChaCha20Poly1305(made))
                .additionalData(text(with)).send());
        }
        DecryptCall<byte[]> call =
            aes ? on.client.decryptAesGcm(made) : on.client.decryptChaCha20Poly1305(made);
        return (with == null ? call : call.additionalData(text(with))).send();
    }

    static byte[] changed(byte[] bytes) {
        byte[] other = bytes.clone();
        other[0] ^= 1;
        return other;
    }

    @Test
    void commonShortcutDataInOneCall() {
        for (String[] row : rows("shortcut_data_in_one_call")) {
            if (notHere(row[0])) {
                continue;
            }
            try (On on = On.server("plain")) {
                Supplier<Id> make = () -> on.client.createSymmetricKey(algorithm(row[0]), 256, KeyPurpose.ENCRYPT)
                    .active().send().uniqueIdentifier();
                Id key = make.get();
                for (String text : List.of("a text", "")) {
                    for (boolean later : new boolean[] {false, true}) {
                        EncryptedData made = encrypt(on, later, row[0], key, text(text));
                        assertEquals(key, made.key());
                        assertEquals(List.of(12, text.length(), 16),
                            List.of(made.iv().length, made.data().length, made.tag().length));
                        EncryptedData kept = new EncryptedData(made.key(), made.iv(), made.data(), made.tag());
                        assertArrayEquals(text(text), decrypt(on, later, row[0], kept, "for 42"));
                    }
                }
                EncryptedData made = encrypt(on, false, row[0], key, text("a text"));
                List<Executable> wrong = List.of(
                    () -> decrypt(on, false, row[0], made, null),
                    () -> decrypt(on, false, row[0], made, "for 43"),
                    () -> decrypt(on, false, row[0],
                        new EncryptedData(key, made.iv(), changed(made.data()), made.tag()), "for 42"),
                    () -> decrypt(on, false, row[0],
                        new EncryptedData(key, changed(made.iv()), made.data(), made.tag()), "for 42"),
                    () -> decrypt(on, false, row[0],
                        new EncryptedData(key, made.iv(), made.data(), changed(made.tag())), "for 42"),
                    () -> decrypt(on, false, row[0],
                        new EncryptedData(make.get(), made.iv(), made.data(), made.tag()), "for 42"));
                for (Executable call : wrong) {
                    KmipException error = refused(ErrorKind.SERVER, "", call);
                    assertEquals(ResultReason.CRYPTOGRAPHIC_FAILURE, error.resultReason());
                    assertTrue(error.hint().contains("have to be the same"), error.hint());
                }
            }
        }
    }

    @Test
    void commonShortcutDataOfAVector() {
        for (String[] row : rows("shortcut_data_of_a_vector")) {
            if (notHere(row[0])) {
                continue;
            }
            try (On on = On.server("plain")) {
                Id key = on.client.registerSymmetricKey(algorithm(row[0]), unhex(row[1]), DECRYPT).active().send()
                    .uniqueIdentifier();
                EncryptedData given = new EncryptedData(key, unhex(row[2]), unhex(row[4]), unhex(row[5]));
                DecryptCall<byte[]> call = row[0].equals("AES")
                    ? on.client.decryptAesGcm(given) : on.client.decryptChaCha20Poly1305(given);
                assertArrayEquals(unhex(row[6]), call.additionalData(unhex(row[3])).send());
            }
        }
    }

    @Test
    void commonShortcutDataThatIsNotWhole() {
        for (String[] row : rows("shortcut_data_that_is_not_whole")) {
            if (row[0].equals("before")) {
                try (On on = On.server("plain")) {
                    EncryptedData given = new EncryptedData("a-key", new byte[Integer.parseInt(row[1])], text("abc"),
                        new byte[Integer.parseInt(row[2])]);
                    refused(ErrorKind.INVALID_REQUEST, row[3], () -> on.client.decryptAesGcm(given));
                }
                continue;
            }
            try (On on = On.server(row[1])) {
                Id key = on.client.createAesKey(256, KeyPurpose.ENCRYPT).active().send().uniqueIdentifier();
                EncryptCall<EncryptedData> encrypt = on.client.encryptAesGcm(key, text("a text"));
                if (row[0].equals("encrypt")) {
                    refused(ErrorKind.INVALID_RESPONSE, row[2], encrypt::send);
                } else {
                    EncryptedData made = encrypt.send();
                    refused(ErrorKind.INVALID_RESPONSE, row[2], () -> on.client.decryptAesGcm(made).send());
                }
            }
        }
    }

    @Test
    void commonShortcutDataWithSomethingElseSaid() {
        try (On on = On.server("plain")) {
            EncryptedData given = new EncryptedData("a-key", new byte[12], text("abc"), new byte[16]);
            for (String[] row : rows("shortcut_data_with_something_else_said")) {
                if (row[0].equals("decrypt")) {
                    DecryptCall<byte[]> call = somethingElse(on.client.decryptAesGcm(given), row[1]);
                    refused(ErrorKind.INVALID_REQUEST, row[2], call::validate);
                    refused(ErrorKind.INVALID_REQUEST, row[2], call::send);
                    refused(ErrorKind.INVALID_REQUEST, row[2],
                        () -> joined(somethingElse(on.pool.decryptAesGcm(given), row[1]).send()));
                } else {
                    EncryptCall<EncryptedData> call =
                        somethingElse(on.client.encryptAesGcm(Id.of("a-key"), text("a text")), row[1]);
                    refused(ErrorKind.INVALID_REQUEST, row[2], call::validate);
                    refused(ErrorKind.INVALID_REQUEST, row[2], call::send);
                    refused(ErrorKind.INVALID_REQUEST, row[2], () -> joined(
                        somethingElse(on.pool.encryptAesGcm(Id.of("a-key"), text("a text")), row[1]).send()));
                }
            }
        }
    }

    private static <T> DecryptCall<T> somethingElse(DecryptCall<T> call, String what) {
        return switch (what) {
            case "tag" -> call.tag(new byte[1]);
            case "nonce" -> call.iv(new byte[11]);
            case "parameters" -> call.parameters(Parameters.aesCbcPkcs5(false));
            default -> call.firstPart();
        };
    }

    private static <T> EncryptCall<T> somethingElse(EncryptCall<T> call, String what) {
        return switch (what) {
            case "nonce" -> call.iv(new byte[12]);
            case "parameters" -> call.parameters(Parameters.aesCbcPkcs5(false));
            default -> call.firstPart();
        };
    }

    @Test
    void commonShortcutObjectByItsName() {
        for (String[] row : rows("shortcut_object_by_its_name")) {
            try (On on = On.server(row[0])) {
                List<Id> made = new ArrayList<>();
                for (int n = 0; n < Integer.parseInt(row[1]); n++) {
                    made.add(on.client.createAesKey(256, KeyPurpose.ENCRYPT).name("the name").send().uniqueIdentifier());
                }
                List<Supplier<Found>> ways = List.of(() -> on.client.findByName("the name").send(),
                    () -> joined(on.pool.findByName("the name").send()));
                for (Supplier<Found> way : ways) {
                    if (row[2].equals("refused")) {
                        refused(ErrorKind.INVALID_RESPONSE, "", way::get);
                        continue;
                    }
                    Found found = way.get();
                    assertEquals(row[2].equals("yes") ? made.get(0) : null, found.one());
                    assertEquals(Integer.parseInt(row[3]), found.all().size());
                }
            }
        }
    }

    private static int hash(String name) {
        return switch (name) {
            case "-" -> 0;
            case "SHA_1" -> HashingAlgorithm.SHA_1;
            case "SHA_512" -> HashingAlgorithm.SHA_512;
            default -> throw new AssertionError(name);
        };
    }

    /** The bytes in the server, to derive from. */
    private static Id secret(Client client, int kind, byte[] data) {
        Item stored = Structures.secretData(kind, Structures.keyBlock(KeyFormatType.OPAQUE, data));
        return client.register(stored).usage(CryptographicUsageMask.DERIVE_KEY).active().send().uniqueIdentifier();
    }

    @Test
    void commonShortcutKeyDerived() {
        for (String[] row : rows("shortcut_key_derived")) {
            try (On on = On.server("plain")) {
                byte[] salt = unhex(row[2]);
                int length = Integer.parseInt(row[4]);
                KeyPurpose purpose = KeyPurpose.ENCRYPT;
                DeriveKeyCall<DeriveKeyResponse> call;
                if (row[0].equals("hkdf")) {
                    Id key = secret(on.client, SecretDataType.SEED, unhex(row[1]));
                    call = on.client.deriveAesKeyHkdf(key, length, purpose, salt, unhex(row[3]), hash(row[5]));
                } else {
                    Id key = secret(on.client, SecretDataType.PASSWORD, unhex(row[1]));
                    call = row[3].equals("-")
                        ? on.client.deriveAesKeyPbkdf2(key.text(), length, purpose, salt)
                        : on.client.deriveAesKeyPbkdf2(
                            key, length, purpose, salt, Integer.parseInt(row[3]), hash(row[5]));
                }
                Id made = call.active().send().uniqueIdentifier();
                Item derived = on.client.get(made).send().object();
                assertArrayEquals(unhex(row[6]), Kmip.objectKeyBytes(derived, KmipVersion.V2_1));
                EncryptedData encrypted = on.client.encryptAesGcm(made, text("a text")).send();
                assertArrayEquals(text("a text"), on.client.decryptAesGcm(encrypted).send());
            }
        }
    }

    @Test
    void commonShortcutAttributesSaidTwice() {
        try (On on = On.server("plain")) {
            Id[] keys = twoKeys(on.client, WrapMode.PADDED);
            byte[] wrapped = on.client.getWrappedKey(keys[1], keys[0], WrapMode.PADDED).send();
            Id from = on.client.createAesKey(256, KeyPurpose.ENCRYPT).usage(CryptographicUsageMask.DERIVE_KEY).active()
                .send().uniqueIdentifier();
            Item mask = Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, DECRYPT);
            Id derived = on.client.deriveAesKeyHkdf(from, 256, KeyPurpose.ENCRYPT, null, text("a"), 0).attribute(mask)
                .active().send().uniqueIdentifier();
            Id imported = on.client.importWrappedKey(Id.of("an"), CryptographicAlgorithm.AES, 128, wrapped, keys[0],
                ENCRYPT | DECRYPT, WrapMode.PADDED).attribute(mask).active().send().uniqueIdentifier();
            CreateKeyPairResponse pair = on.client.createEcKeyPair(RecommendedCurve.P_256, KeyPurpose.SIGN)
                .attribute(Item.dateTime(Tag.ACTIVATION_DATE, 1)).active().send();
            List<Id> all = List.of(derived, imported, pair.privateKeyUniqueIdentifier(),
                pair.publicKeyUniqueIdentifier());
            for (Id id : all) {
                List<Item> masks = new ArrayList<>();
                int dates = 0;
                for (Item item : on.client.getAttributes(id).attribute(Tag.CRYPTOGRAPHIC_USAGE_MASK)
                        .attribute(Tag.ACTIVATION_DATE).send().attributes()) {
                    if (item.tag() == Tag.CRYPTOGRAPHIC_USAGE_MASK) {
                        masks.add(item);
                    } else if (item.tag() == Tag.ACTIVATION_DATE) {
                        dates++;
                    }
                }
                assertEquals(1, masks.size());
                assertEquals(1, dates);
                if (all.indexOf(id) < 2) {
                    assertEquals(mask, masks.get(0));
                }
            }
        }
    }

    @Test
    void commonShortcutKeyDerivedRefused() {
        try (On on = On.server("plain")) {
            for (String[] row : rows("shortcut_key_derived_refused")) {
                byte[] salt = new byte[Integer.parseInt(row[1])];
                int length = Integer.parseInt(row[3]);
                KeyPurpose purpose = KeyPurpose.valueOf(row[4].toUpperCase(java.util.Locale.ROOT));
                Id key = Id.of("a");
                refused(ErrorKind.INVALID_REQUEST, row[6], () -> {
                    if (row[0].equals("hkdf")) {
                        on.client.deriveAesKeyHkdf(key, length, purpose, salt, null, hash(row[5]));
                    } else {
                        int rounds = row[2].equals("-") ? 600_000 : Integer.parseInt(row[2]);
                        on.client.deriveAesKeyPbkdf2(key, length, purpose, salt, rounds, hash(row[5]));
                    }
                });
            }
        }
    }

    private static final byte[] SIXTEEN = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

    /** A key to wrap, without padding too if {@code how} says it, and one of the bytes 0 to 15 to encrypt and decrypt. */
    private static Id[] twoKeys(Client client, WrapMode how) {
        CreateCall<CreateResponse> call = client.createAesKey(256, KeyPurpose.WRAP);
        if (how == WrapMode.UNPADDED) {
            call.attribute(Parameters.aesKeyWrap(false).item());
        }
        Id wrapping = call.active().send().uniqueIdentifier();
        Id key = client.registerSymmetricKey(CryptographicAlgorithm.AES, SIXTEEN, ENCRYPT | DECRYPT).active().send()
            .uniqueIdentifier();
        return new Id[] {wrapping, key};
    }

    @Test
    void commonShortcutKeyWrappedWithAnother() {
        for (String[] row : rows("shortcut_key_wrapped_with_another")) {
            WrapMode how = WrapMode.values()[Integer.parseInt(row[0])];
            try (On on = On.server("plain")) {
                Id[] keys = twoKeys(on.client, how);
                boolean said = how != WrapMode.PADDED;
                String[] names = {keys[0].text(), keys[1].text()};
                byte[] wrapped = (said ? on.client.getWrappedKey(keys[1], keys[0], how)
                    : on.client.getWrappedKey(names[1], names[0])).send();
                assertArrayEquals(wrapped, joined((said ? on.pool.getWrappedKey(keys[1], keys[0], how)
                    : on.pool.getWrappedKey(names[1], names[0])).send()));
                assertEquals(24, wrapped.length);
                assertFalse(Arrays.equals(SIXTEEN, Arrays.copyOf(wrapped, 16)));
                int aes = CryptographicAlgorithm.AES;
                int usage = ENCRYPT | DECRYPT;
                Id registered = (said ? on.client.registerWrappedKey(aes, 128, wrapped, keys[0], usage, how)
                    : on.client.registerWrappedKey(aes, 128, wrapped, names[0], usage)).active().send()
                    .uniqueIdentifier();
                Id imported = (said
                    ? on.client.importWrappedKey(Id.of("imported"), aes, 128, wrapped, keys[0], usage, how)
                    : on.client.importWrappedKey("imported", aes, 128, wrapped, names[0], usage)).active().send()
                    .uniqueIdentifier();
                assertEquals(Id.of("imported"), imported);
                for (Id id : List.of(registered, imported)) {
                    Item object = on.client.get(id).send().object();
                    assertArrayEquals(SIXTEEN, Kmip.objectKeyBytes(object, KmipVersion.V2_1));
                    Item block = object.child(Tag.KEY_BLOCK);
                    assertEquals(Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, aes),
                        block.child(Tag.CRYPTOGRAPHIC_ALGORITHM));
                    assertEquals(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128),
                        block.child(Tag.CRYPTOGRAPHIC_LENGTH));
                }
                EncryptedData made = on.client.encryptAesGcm(registered, text("a text")).send();
                EncryptedData same = new EncryptedData(keys[1], made.iv(), made.data(), made.tag());
                assertArrayEquals(text("a text"), on.client.decryptAesGcm(same).send());
            }
        }
    }

    @Test
    void commonShortcutKeyThatIsNotWrapped() {
        for (String[] each : new String[][] {{"in-clear", "without wrapping it"}, {"another-key", "and not with"},
                {"another-way", "and not with AESKeyWrapPadding"},
                {"another-algorithm", "and not with AES"}}) {
            try (On on = On.server(each[0])) {
                Id[] keys = twoKeys(on.client, WrapMode.PADDED);
                refused(ErrorKind.INVALID_RESPONSE, each[1], 
                    () -> on.client.getWrappedKey(keys[1], keys[0], WrapMode.PADDED).send());
                refused(ErrorKind.INVALID_RESPONSE, each[1],
                    () -> joined(on.pool.getWrappedKey(keys[1], keys[0], WrapMode.PADDED).send()));
            }
        }
        try (On on = On.server("plain")) {
            for (String[] row : rows("shortcut_key_that_is_not_wrapped")) {
                byte[] wrapped = new byte[Integer.parseInt(row[1])];
                int usage = Integer.parseInt(row[2]);
                int length = Integer.parseInt(row[3]);
                ErrorKind kind =
                    row[4].equals("Configuration") ? ErrorKind.CONFIGURATION : ErrorKind.INVALID_REQUEST;
                int aes = CryptographicAlgorithm.AES;
                refused(kind, row[5], () -> on.client.registerWrappedKey(aes, length, wrapped, "a", usage));
                refused(kind, row[5], () -> on.client.importWrappedKey("an", aes, length, wrapped, "a", usage));
            }
        }
    }

    @Test
    void commonShortcutCertificateOfARequest() {
        List<String[]> given = rows("shortcut_certificate_of_a_request");
        String body = given.stream().filter(row -> row[0].equals("csr")).findFirst().orElseThrow()[1];
        byte[] der = Base64.getDecoder().decode(body);
        String lines = body.replaceAll("(.{64})", "$1\n");
        List<byte[]> good = new ArrayList<>();
        List<byte[]> bad = new ArrayList<>();
        for (String[] row : given) {
            if (row[0].equals("label")) {
                String label = row[1].replace('_', ' ');
                good.add(text("-----BEGIN " + label + "-----\n" + lines + "\n-----END " + label + "-----\n"));
            } else if (row[0].equals("not")) {
                bad.add(unhex(row[1]));
            }
        }
        String pem = new String(good.get(0), StandardCharsets.UTF_8);
        bad.add(text(pem + pem));
        bad.add(Arrays.copyOf(der, der.length + 1));
        try (On on = On.server("plain")) {
            for (byte[] csr : Stream.concat(good.stream(), Stream.of(der)).toList()) {
                Id made = on.client.certifyCsr(csr).send().uniqueIdentifier();
                GetResponse got = on.client.get(made).send();
                assertEquals(ObjectType.CERTIFICATE, got.objectType());
                assertEquals(0x30, got.object().toDer()[0]);
            }
            for (byte[] csr : bad) {
                refused(ErrorKind.CONFIGURATION, "", () -> on.client.certifyCsr(csr));
            }
        }
    }

    private static String known(Boolean said) {
        return said == null ? "-" : said ? "yes" : "no";
    }

    @Test
    void commonShortcutReadyForPostQuantum() {
        for (String[] row : rows("shortcut_ready_for_post_quantum")) {
            try (On on = On.server(row[0], "secp256r1")) {
                for (PostQuantumReadiness ready : List.of(
                        on.client.postQuantumReadiness(), joined(on.pool.postQuantumReadiness()))) {
                    assertEquals(List.of("no", "no", row[1], row[2]), List.of(known(ready.ready()),
                        known(ready.connection()), known(ready.server()), known(ready.encapsulation())));
                    assertTrue(ready.toString().startsWith("Not ready for post-quantum"), ready.toString());
                    assertTrue(ready.explanation().contains(row[3].replace('_', ' ')), ready.explanation());
                }
            }
        }
    }
}
