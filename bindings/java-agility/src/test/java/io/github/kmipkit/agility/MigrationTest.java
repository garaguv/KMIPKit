package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Request;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.RevokeRequest;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.agility.SignatureCheck.State;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Migration, re-encryption and two signatures (decision 0040), with the
 * client of the core's package.
 */
class MigrationTest {
    private static final byte[] ORDER =
        "order 1: 3 pens, and more than sixteen bytes".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SHELF = "shelf 7".getBytes(StandardCharsets.UTF_8);

    private static Policy policy(int length, String signature) {
        return Policy.fromYaml("""
            format: 1
            name: payments
            serial: LENGTH
            recipes:
              dek:
                object_type: Symmetric Key
                attributes:
                  Cryptographic Algorithm: AES
                  Cryptographic Length: LENGTH
                  Cryptographic Usage Mask: [Encrypt, Decrypt]
              signing:
                object_type: Key Pair
                attributes: {Cryptographic Algorithm: SIGNATURE, Cryptographic Length: 256}
                private_key_attributes: {Cryptographic Usage Mask: [Sign]}
                public_key_attributes: {Cryptographic Usage Mask: [Verify]}
              classic:
                object_type: Key Pair
                attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
            """.replace("LENGTH", Integer.toString(length)).replace("SIGNATURE", signature));
    }

    /** A guard and a client of it, whose hook keeps the operation of each message. */
    static final class Connected implements AutoCloseable {
        final Guard guard;
        final Client client;
        final List<Integer> sent = new ArrayList<>();
        final List<Integer> items = new ArrayList<>();
        RequestHook before;

        Connected(int port) {
            try (Policy policy = policy(256, "Ed25519")) {
                guard = Guard.of(policy, Mode.ENFORCE);
            }
            client = Client.connect(TestServer.get().options().port(port).requestHook(message -> {
                Verdict verdict = before == null ? null : before.check(message);
                if (verdict != null) {
                    return verdict;
                }
                sent.add(message.find(Tag.OPERATION).enumerationValue());
                items.add((int) message.children().stream()
                    .filter(item -> item.tag() == Tag.BATCH_ITEM).count());
                return guard.hook().check(message);
            }));
        }

        void put(Policy policy) {
            try (policy) {
                guard.setPolicy(policy);
            }
        }

        Id make(String recipe, String name) {
            Created made = guard.createKey(client, recipe, name);
            client.activate(made.uniqueIdentifier()).send();
            if (made.publicKey() != null) {
                client.activate(made.publicKey()).send();
            }
            sent.clear();
            return made.uniqueIdentifier();
        }

        /** A key made before the policy changed, which it does then. */
        Id old(String recipe, String name) {
            put(policy(128, "ECDSA"));
            Id id = make(recipe, name);
            put(policy(256, "Ed25519"));
            return id;
        }

        Rotated migrate(String recipe, String name) {
            return guard.migrate(client, recipe, name);
        }

        /** What the key of before encrypted, with the key migrated since. */
        Encrypted encrypted(String name) {
            Id old = old("dek", name);
            Encrypted kept = Encrypted.of(client.send(new EncryptRequest().uniqueIdentifier(old).data(ORDER)
                .cryptographicParameters(gcm()).authenticatedEncryptionAdditionalData(SHELF)), SHELF, gcm());
            fails(AgilityException.NOT_AS_RECIPE, () -> guard.reencrypt(client, "dek", name, kept));
            assertNotNull(migrate("dek", name));
            sent.clear();
            items.clear();
            return kept;
        }

        void reads(Encrypted data) {
            assertArrayEquals(ORDER, client.send(new DecryptRequest().uniqueIdentifier(data.uniqueIdentifier())
                .data(data.data()).cryptographicParameters(data.cryptographicParameters())
                .ivCounterNonce(data.ivCounterNonce())
                .authenticatedEncryptionTag(data.authenticatedEncryptionTag())
                .authenticatedEncryptionAdditionalData(data.authenticatedEncryptionAdditionalData())).data());
        }

        @Override
        public void close() {
            client.close();
            guard.close();
        }
    }

    static Connected connected() {
        return new Connected(TestServer.get().pairs);
    }

    private static AgilityException fails(int status, Executable task) {
        AgilityException failed = assertThrows(AgilityException.class, task);
        assertEquals(status, failed.status(), failed.getMessage());
        return failed;
    }

    @ParameterizedTest
    @ValueSource(strings = {"dek", "signing"})
    void aKeyIsReplacedAndFoundByItsName(String recipe) {
        try (Connected on = connected()) {
            String name = "java-migrated-" + recipe;
            Id old = on.old(recipe, name);
            Rotated migrated = on.migrate(recipe, name);
            assertEquals(List.of(), migrated.problems());
            assertEquals(old, migrated.replaced().uniqueIdentifier());
            assertEquals(List.of(2, 2), List.of(migrated.state(), migrated.replacedState()));
            assertEquals(recipe.equals("dek"), migrated.created().publicKey() == null);
            assertEquals(migrated.created().uniqueIdentifier(), on.guard.key(on.client, name));
            assertNull(on.migrate(recipe, name));
            fails(AgilityException.NOT_FOUND, () -> on.migrate(recipe, "java-nobody"));
        }
    }

    /**
     * Before the key is made the program's own failure comes back; after it,
     * the new key. Then it goes on with the same one, or says which there are.
     */
    @ParameterizedTest
    @ValueSource(strings = {"dek", "signing"})
    void aMigrationStoppedAtEachRequestGoesOn(String recipe) {
        int makes = recipe.equals("dek") ? Operation.CREATE : Operation.CREATE_KEY_PAIR;
        int before = 0;
        int unfinished = 0;
        int continued = 0;
        try (Connected on = connected()) {
            for (int number = 0;; number++) {
                String name = "java-" + recipe + "-" + number;
                Id old = on.old(recipe, name);
                int from = number;
                // Refused by the hook, or with an Error of the program.
                AssertionError error = new AssertionError("the program stopped");
                boolean serious = number % 2 == 1;
                Function<Request<?>, Item> send = request -> {
                    if (serious && on.sent.size() >= from) {
                        throw error;
                    }
                    return on.client.sendRaw(request);
                };
                on.before = message -> !serious && on.sent.size() >= from
                    ? Verdict.refuse("the program stopped") : null;
                Rotated migrated;
                try {
                    migrated = Rotated.of(Steps.run(on.guard, on.client.version().number(), send, on.client::batch,
                        Steps.MIGRATE, recipe, name, null).json());
                } catch (KmipException | AssertionError stopped) {
                    if (serious) {
                        assertSame(error, stopped);
                    }
                    assertFalse(on.sent.contains(makes));
                    before++;
                    continue;
                } finally {
                    on.before = null;
                }
                assertTrue(on.sent.contains(makes));
                Id id = migrated.created().uniqueIdentifier();
                if (migrated.problems().isEmpty()) {
                    break;
                }
                assertEquals(from, on.sent.size());
                assertTrue(migrated.problems().toString().contains("the program stopped"));
                if (migrated.problems().stream()
                        .noneMatch(problem -> problem.kind() == RotationProblem.Kind.NAME_NOT_MOVED)) {
                    assertEquals(id, on.guard.key(on.client, name));
                    continue;
                }
                try {
                    Rotated again = on.migrate(recipe, name);
                    assertTrue(again == null || again.created().uniqueIdentifier().equals(id));
                    assertEquals(id, on.guard.key(on.client, name));
                    continued++;
                } catch (AgilityException why) {
                    assertEquals(AgilityException.UNFINISHED, why.status(), why.getMessage());
                    assertEquals(new Unfinished(old, List.of(old), List.of(id)), why.unfinished());
                    assertTrue(why.getMessage().contains(old.text()));
                    assertNull(why.checks());
                    unfinished++;
                }
            }
        }
        assertTrue(before >= 3 && unfinished >= 1 && continued >= 2, before + " " + unfinished + " " + continued);
    }

    static Item gcm() {
        return new CryptographicParameters().blockCipherMode(BlockCipherMode.GCM).tagLength(16).randomIv(true).item();
    }

    @Test
    void dataIsEncryptedAgainInsideTheServer() {
        try (Connected on = connected()) {
            Encrypted kept = on.encrypted("java-inside");
            Encrypted moved = on.guard.reencrypt(on.client, "dek", "java-inside", kept,
                new ReencryptOptions().cryptographicParameters(gcm()));
            // Two requests, and four, in one message, which the hook saw once.
            List<Integer> batches = on.items.stream().filter(count -> count > 1).sorted().toList();
            assertEquals(List.of(2, 2, 4), batches);
            assertEquals(on.guard.key(on.client, "java-inside"), moved.id());
            assertArrayEquals(SHELF, moved.authenticatedEncryptionAdditionalData());
            assertEquals(gcm(), moved.cryptographicParameters());
            assertNotEquals(kept, moved);
            on.reads(moved);
            // That key did it already.
            assertNull(on.guard.reencrypt(on.client, "dek", "java-inside", moved));
            // The server refuses data that is not whole: the client's own exception.
            Encrypted wrong = new Encrypted(kept.uniqueIdentifier(), kept.data(), kept.ivCounterNonce(),
                new byte[16], SHELF, gcm());
            for (boolean through : List.of(false, true)) {
                assertThrows(KmipException.class, () -> on.guard.reencrypt(on.client, "dek", "java-inside", wrong,
                    new ReencryptOptions().cryptographicParameters(gcm()).throughTheClient(through)));
            }
        }
    }

    @Test
    void thePlaintextComesOnlyIfTheProgramSaysSo() {
        try (Connected on = new Connected(TestServer.get().forgets)) {
            Encrypted kept = on.encrypted("java-through");
            fails(AgilityException.PLAINTEXT_NEEDED,
                () -> on.guard.reencrypt(on.client, "dek", "java-through", kept,
                    new ReencryptOptions().cryptographicParameters(gcm())));
            on.reads(on.guard.reencrypt(on.client, "dek", "java-through", kept,
                new ReencryptOptions().cryptographicParameters(gcm()).throughTheClient(true)));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void dataWithoutATagIsWrong(boolean through) {
        // The first server authenticates nothing, so nor the additional data.
        try (Connected on = new Connected(TestServer.get().port)) {
            Encrypted all = on.encrypted("java-wrong-" + through);
            Encrypted kept = new Encrypted(all.id(), all.data(), null, null, SHELF, null);
            ReencryptOptions options = new ReencryptOptions().throughTheClient(through);
            fails(AgilityException.REFUSED,
                () -> on.guard.reencrypt(on.client, "dek", "java-wrong-" + through, kept, options));
            // Also if the program says that this key encrypts without one.
            fails(AgilityException.WRONG_DATA, () -> on.guard.reencrypt(on.client, "dek", "java-wrong-" + through,
                kept, options.oldKeys(List.of(new OldKey(kept.id(), null)))));
        }
    }

    private static List<State> states(List<SignatureCheck> checks) {
        return checks.stream().map(SignatureCheck::state).toList();
    }

    @Test
    void twoSignatures() {
        try (Connected on = connected()) {
            Id privateKey = on.make("signing", "java-one");
            on.make("classic", "java-two");
            Item sha256 = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item();
            SignWith one = new SignWith("signing", "java-one");
            SignWith two = new SignWith("classic", "java-two", sha256);
            fails(AgilityException.REFUSED, () -> on.guard.signDual(on.client, List.of(one, one), ORDER));
            assertThrows(IllegalArgumentException.class, () -> on.guard.signDual(on.client, List.of(one), ORDER));
            List<KeySignature> signed = on.guard.signDual(on.client, List.of(one, two), ORDER);
            KeySignature first = signed.get(0);
            assertEquals(on.guard.key(on.client, "java-one" + Guard.PUBLIC_SUFFIX), first.id());
            assertNull(first.cryptographicParameters());
            assertEquals(sha256, signed.get(1).cryptographicParameters());
            List<State> good = List.of(State.VALID, State.VALID);
            assertEquals(good, states(on.guard.verifyDual(on.client, ORDER, signed)));
            KmipVersion version = on.client.version();
            List<KeySignature> again = CommonCasesTest.byHand(
                on.guard.signDualSteps(version, List.of(one, two), ORDER), on.client);
            assertEquals(good, states(CommonCasesTest.byHand(
                on.guard.verifyDualSteps(version, ORDER, again, new VerifyOptions()), on.client)));

            List<KeySignature> altered =
                List.of(first, new KeySignature(signed.get(1).publicKey(), new byte[2], sha256));
            AgilityException why = fails(AgilityException.NOT_VERIFIED,
                () -> on.guard.verifyDual(on.client, ORDER, altered));
            assertEquals(List.of(State.VALID, State.INVALID), states(why.checks()));
            assertNull(why.unfinished());
            VerifyOptions enough = new VerifyOptions().oneIsEnough(true);
            assertEquals(List.of(State.VALID, State.INVALID),
                states(on.guard.verifyDual(on.client, ORDER, altered, enough)));
            // The same one twice: none is looked at.
            assertNull(fails(AgilityException.NOT_VERIFIED,
                () -> on.guard.verifyDual(on.client, ORDER, List.of(first, first), enough)).checks());

            on.put(Policy.fromYaml("""
                format: 1
                name: strict
                rules:
                  - {rule: no-rsa, field: Cryptographic Algorithm, deny: [RSA]}
                """));
            SignatureCheck denied = fails(AgilityException.NOT_VERIFIED,
                () -> on.guard.verifyDual(on.client, ORDER, signed)).checks().get(1);
            assertEquals(State.DENIED, denied.state());
            assertTrue(denied.why().contains("no-rsa"), denied.why());
            assertEquals(good, states(on.guard.verifyDual(on.client, ORDER, signed,
                new VerifyOptions().acceptDenied(true))));
            on.put(policy(256, "Ed25519"));

            // More than a TTLV message has by default, and nothing; null is no data.
            for (byte[] data : List.of(new byte[(16 << 20) + 1], new byte[0])) {
                assertEquals(good, states(on.guard.verifyDual(on.client, data,
                    on.guard.signDual(on.client, List.of(one, two), data))));
            }
            fails(AgilityException.INVALID_ARGUMENT, () -> on.guard.signDual(on.client, List.of(one, two), null));
            fails(AgilityException.INVALID_ARGUMENT, () -> on.guard.verifyDual(on.client, null, signed));

            // The private key alone, whatever is accepted.
            on.client.send(new RevokeRequest().uniqueIdentifier(privateKey)
                .revocationReason(Item.structure(Tag.REVOCATION_REASON,
                    Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE))));
            List<SignatureCheck> checks = fails(AgilityException.NOT_VERIFIED, () -> on.guard.verifyDual(on.client,
                ORDER, signed, new VerifyOptions().acceptDenied(true).withoutPrivateKey(true))).checks();
            assertEquals(List.of(State.UNKNOWN, State.VALID), states(checks));
            assertTrue(checks.get(0).why().contains("Compromised"), checks.toString());
        }
    }

    @Test
    void aCheckOfANewerLibraryIsNotValid() {
        assertEquals(List.of(State.UNKNOWN, State.VALID, State.INVALID, State.DENIED, State.UNKNOWN, State.UNKNOWN),
            List.of(0, 1, 2, 3, 4, 99).stream().map(number -> SignatureCheck.of(number, null).state()).toList());
    }

    /** What makes no key ends at once, with the program's own. */
    @Test
    void anErrorEndsTheOthersAndAGuardClosedDoesNot() {
        try (Connected on = connected()) {
            Encrypted kept = on.encrypted("java-error");
            AssertionError error = new AssertionError("of the machine");
            List<Integer> asked = new ArrayList<>();
            assertSame(error, assertThrows(AssertionError.class, () -> Steps.run(on.guard,
                on.client.version().number(), request -> on.client.sendRaw(request), () -> {
                    asked.add(1);
                    throw error;
                }, Steps.REENCRYPT, "dek", "java-error",
                (arena, task) -> {
                    task.set(java.lang.foreign.ValueLayout.ADDRESS,
                        Native.offset(Native.TASK, "encrypted"), Steps.c(arena, kept));
                    Steps.put(arena, task, Native.TASK, "cryptographic_parameters", gcm());
                })));
            assertEquals(Collections.nCopies(1, 1), asked);

            on.old("dek", "java-closed");
            Rotated migrated = Rotated.of(Steps.run(on.guard, on.client.version().number(), request -> {
                Item answer = on.client.sendRaw(request);
                if (request.operation() == Operation.CREATE) {
                    on.guard.close();
                }
                return answer;
            }, on.client::batch, Steps.MIGRATE, "dek", "java-closed", null).json());
            assertNotNull(migrated.created().uniqueIdentifier());
            // Closed, the hook of the guard refuses the rest.
            assertTrue(migrated.problems().toString().contains("closed"), migrated.problems().toString());
        }
    }
}
