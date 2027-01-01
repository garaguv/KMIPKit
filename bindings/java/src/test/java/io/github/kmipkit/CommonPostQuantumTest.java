package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static io.github.kmipkit.CommonShortcutsTest.changed;
import static io.github.kmipkit.CommonShortcutsTest.joined;
import static io.github.kmipkit.CommonShortcutsTest.refused;
import static io.github.kmipkit.CommonShortcutsTest.text;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.CommonShortcutsTest.On;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The common tests ({@link CommonCasesTest}) of post-quantum keys: those of the cases
 * {@code post_quantum_...} and {@code protected_...}.
 */
class CommonPostQuantumTest {
    private static CryptographicParameters toSign(int algorithm, byte[] context) {
        if (algorithm == 88) {
            return Parameters.hashMlDsa(algorithm, context, false);
        }
        return algorithm < 63 ? Parameters.mlDsa(algorithm, context, false)
            : Parameters.slhDsa(algorithm, context, false);
    }

    @Test
    void commonPostQuantumSignatures() {
        for (String[] row : rows("post_quantum_signatures")) {
            try (On on = On.postQuantum()) {
                CreateKeyPairResponse pair =
                    on.client().createKeyPairOf(Integer.parseInt(row[0])).active().send();
                int own = Integer.parseInt(row[1]);
                byte[] with = unhex(row[2]);
                byte[] signature = on.client().sign(pair.privateKeyUniqueIdentifier(), text("a text"))
                    .parameters(toSign(own, with)).send().signatureData();
                record Check(String text, byte[] signature, byte[] context, int says) {}
                for (Check check : List.of(
                        new Check("a text", signature, with, ValidityIndicator.VALID),
                        new Check("a test", signature, with, ValidityIndicator.INVALID),
                        new Check("a text", changed(signature), with, ValidityIndicator.INVALID),
                        new Check("a text", signature, text("other"), ValidityIndicator.INVALID))) {
                    assertEquals(check.says(), on.client()
                        .signatureVerify(pair.publicKeyUniqueIdentifier(), text(check.text()), check.signature())
                        .parameters(toSign(own, check.context())).send().validityIndicator(), row[0]);
                }
            }
        }
    }

    private static Attributes toDerive() {
        return new Attributes().addUsage(CryptographicUsageMask.DERIVE_KEY).addActive();
    }

    private static byte[] derived(On on, Id secret) {
        Id key = on.client().deriveAesKeyHkdf(secret, 256, KeyPurpose.ENCRYPT, null, text("for two"), 0).active()
            .send().uniqueIdentifier();
        return keyIn(on, key, 0);
    }

    /** The bytes of a key, in the format asked for, if there is one. */
    private static byte[] keyIn(On on, Id id, int format) {
        GetCall<GetResponse> call = on.client().get(id);
        return Kmip.objectKeyBytes((format == 0 ? call : call.keyFormat(format)).send().object(), on.client().version());
    }

    private static Id opened(On on, Id key, byte[] data) {
        return on.client().send(
            new DecapsulateRequest().uniqueIdentifier(key).data(data).attributes(toDerive())).uniqueIdentifier();
    }

    @Test
    void commonPostQuantumSecretForTwo() {
        for (String[] row : rows("post_quantum_secret_for_two")) {
            try (On on = On.postQuantum()) {
                CreateKeyPairResponse pair =
                    on.client().createKeyPairOf(Integer.parseInt(row[0])).active().send();
                EncapsulateResponse made = on.client().send(new EncapsulateRequest()
                    .uniqueIdentifier(pair.publicKeyUniqueIdentifier()).attributes(toDerive()));
                assertEquals(Integer.parseInt(row[1]), made.data().length);
                byte[] ours = derived(on, made.uniqueIdentifier());
                Id key = pair.privateKeyUniqueIdentifier();
                assertArrayEquals(ours, derived(on, opened(on, key, made.data())));
                try {
                    Id other = opened(on, key, changed(made.data()));
                    assertFalse(Arrays.equals(ours, derived(on, other)));
                } catch (KmipException error) {
                    assertEquals(ErrorKind.SERVER, error.kind());
                }
            }
        }
    }

    @Test
    void commonPostQuantumKeyByItsSeed() {
        for (String[] row : rows("post_quantum_key_by_its_seed")) {
            try (On on = On.postQuantum()) {
                int algorithm = Integer.parseInt(row[0]);
                byte[] seed = unhex(row[1]);
                int usage = Integer.parseInt(row[2]);
                CreateKeyPairResponse pair = on.client().createKeyPairOf(algorithm).seed(seed).active().send();
                byte[] file = keyIn(on, pair.publicKeyUniqueIdentifier(), KeyFormatType.X_509);
                assertArrayEquals(unhex(row[3]), Arrays.copyOfRange(file, file.length - 64, file.length));
                Id registered = on.client().registerPrivateKeySeed(algorithm, seed, usage).active().send()
                    .uniqueIdentifier();
                Id imported = on.client().importPrivateKeySeed(Id.of("seeded"), algorithm, seed, usage).active()
                    .send().uniqueIdentifier();
                for (Id key : List.of(pair.privateKeyUniqueIdentifier(), registered, imported)) {
                    assertArrayEquals(seed, on.client().getPrivateKeySeed(key).send());
                    assertArrayEquals(seed, joined(on.pool().getPrivateKeySeed(key).send()));
                }
            }
        }
        try (On on = On.postQuantum()) {
            byte[] seed = new byte[48];
            for (int at = 0; at < seed.length; at++) {
                seed[at] = (byte) at;
            }
            CreateKeyPairResponse one = on.client().createKeyPairOf(64).seed(seed).send();
            CreateKeyPairResponse other = on.client().createKeyPairOf(64).seed(seed).send();
            assertArrayEquals(keyIn(on, one.publicKeyUniqueIdentifier(), 0),
                keyIn(on, other.publicKeyUniqueIdentifier(), 0));
            assertNull(on.client().getPrivateKeySeed(one.privateKeyUniqueIdentifier()).send());
        }
    }

    @Test
    void commonPostQuantumSeedRefused() {
        try (On on = On.server("3.0"); On before = On.server("plain")) {
            for (String[] row : rows("post_quantum_seed_refused")) {
                int algorithm = Integer.parseInt(row[1]);
                byte[] seed = new byte[Integer.parseInt(row[2])];
                Arrays.fill(seed, (byte) 171);
                int usage = Integer.parseInt(row[3]);
                if (!row[0].equals("key")) {
                    said(row[4], () -> on.client().createKeyPairOf(algorithm).seed(seed).send());
                }
                if (!row[0].equals("pair")) {
                    said(row[4], () -> on.client().registerPrivateKeySeed(algorithm, seed, usage).send());
                    said(row[4],
                        () -> on.client().importPrivateKeySeed(Id.of("a"), algorithm, seed, usage).send());
                }
            }
            byte[] seed = new byte[32];
            Arrays.fill(seed, (byte) 171);
            Client old = before.client();
            int sign = CryptographicUsageMask.SIGN;
            said("KMIP 2.1", () -> old.createKeyPairOf(61).seed(seed).send());
            said("KMIP 2.1", () -> old.registerPrivateKeySeed(61, seed, sign).send());
            said("KMIP 2.1", () -> old.importPrivateKeySeed(Id.of("a"), 61, seed, sign).send());
            said("KMIP 2.1", () -> old.getPrivateKeySeed(Id.of("a")).send());
            try (On brief = On.server("3.0,short-seed")) {
                Id key = brief.client().registerPrivateKeySeed(61, seed, sign).send().uniqueIdentifier();
                refused(ErrorKind.INVALID_RESPONSE, "has 32 bytes",
                    () -> brief.client().getPrivateKeySeed(key).send());
            }
        }
    }

    /** What is refused before it is sent, without the seed in what it says. */
    private static void said(String words, org.junit.jupiter.api.function.Executable call) {
        String said = refused(ErrorKind.INVALID_REQUEST, words, call).toString();
        assertFalse(said.contains("abab") || said.contains("171, 171"), said);
    }

    @Test
    void commonPostQuantumKeyInAFile() {
        for (String[] row : rows("post_quantum_key_in_a_file")) {
            try (On on = On.postQuantum()) {
                int algorithm = Integer.parseInt(row[0]);
                CreateKeyPairResponse pair = on.client().createKeyPairOf(algorithm).send();
                Id named = pair.publicKeyUniqueIdentifier();
                byte[] whole = keyIn(on, named, KeyFormatType.X_509);
                String file = on.client().get(named).keyFormat(KeyFormatType.RAW).send().object().toPem();
                assertTrue(file.startsWith("-----BEGIN PUBLIC KEY-----\n"), file);
                byte[] secret = keyIn(on, pair.privateKeyUniqueIdentifier(), KeyFormatType.PKCS_8);
                Id key = on.client().registerPublicKey(text(file), Integer.parseInt(row[1])).send()
                    .uniqueIdentifier();
                Id other = on.client().registerPrivateKey(secret, Integer.parseInt(row[2]), null).send()
                    .uniqueIdentifier();
                for (Id each : List.of(key, other)) {
                    assertEquals(algorithm, on.client().getAttributes(each)
                        .attribute(Tag.CRYPTOGRAPHIC_ALGORITHM).send().attributes()
                        .first(Tag.CRYPTOGRAPHIC_ALGORITHM).enumerationValue());
                }
                assertArrayEquals(whole,
                    keyIn(on, key, KeyFormatType.X_509));
            }
        }
    }

    @Test
    void commonProtectedForYears() {
        try (On on = On.server("plain"); On drops = On.server("drops-protection");
                On refuses = On.server("refuses-protection"); On other = On.server("another-type")) {
            for (String[] row : rows("protected_for_years")) {
                CreateCall<CreateResponse> call = on.client().createAesKey(256, KeyPurpose.ENCRYPT).active();
                int years = Integer.parseInt(row[1]);
                if (row[0].equals("not")) {
                    refused(ErrorKind.INVALID_REQUEST, "1 to 136 years, and not for " + years,
                        () -> call.protectedFor(years, 1));
                    continue;
                }
                int level = Integer.parseInt(row[2]);
                Id key = call.protectedFor(years, level).send().uniqueIdentifier();
                Protection kept = new Protection(Long.valueOf(row[3]), level, true, List.of());
                assertEquals(kept, on.client().getProtection(key).send());
                assertEquals(kept, joined(on.pool().getProtection(key).send()));
            }
            Id key = drops.client().createAesKey(256, KeyPurpose.ENCRYPT).protectedFor(13, 1).send()
                .uniqueIdentifier();
            assertEquals(new Protection(null, null, null, List.of()), drops.client().getProtection(key).send());
            Id said = other.client().createAesKey(256, KeyPurpose.ENCRYPT).protectedFor(13, 1).send()
                .uniqueIdentifier();
            Protection kept = new Protection(null, 1, true, List.of(Tag.PROTECTION_PERIOD));
            Call own = new Call();
            assertEquals(kept, other.client().getProtection(said).call(own).send());
            assertEquals(kept, joined(other.pool().getProtection(said).send()));
            refused(ErrorKind.SERVER, "not so safe",
                () -> refuses.client().createAesKey(256, KeyPurpose.ENCRYPT).protectedFor(13, 1).send());
            refused(ErrorKind.INVALID_REQUEST, "KMIP 2.1",
                () -> on.client().createAesKey(256, KeyPurpose.ENCRYPT)
                    .attribute(Item.integer(Tag.NIST_SECURITY_CATEGORY, 5)).send());
        }
    }
}
