import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.agility.AgilityException;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Encrypted;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.KeySignature;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.ReencryptOptions;
import io.github.kmipkit.agility.Rotated;
import io.github.kmipkit.agility.RotationProblem;
import io.github.kmipkit.agility.SignWith;
import io.github.kmipkit.agility.SignatureCheck;
import io.github.kmipkit.agility.VerifyOptions;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.MaskGenerator;
import io.github.kmipkit.spec.PaddingMethod;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The policy changes, and the program follows it: a key of 128 bits is
 * replaced by one of 256, what it encrypted is encrypted again, and a
 * document gets two signatures, of two algorithms. It destroys at the end
 * only the keys it made. The server is named as for every example
 * (Common.java).
 */
public final class PolicyMigrateExample {
    private PolicyMigrateExample() {}

    private static final String ARCHIVE = """
        format: 1
        name: archive
        recipes:
          archive-dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 128
              Cryptographic Usage Mask: [Encrypt, Decrypt]
          archive-rsa:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
          archive-ed25519:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
        """;

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** An Active key, or a pair, by recipe. {@code mine} receives each key made, for {@code main} to destroy. */
    private static Id make(Client client, Guard guard, String recipe, String name, List<Id> mine) {
        Created made = guard.createKey(client, recipe, name);
        mine.add(made.uniqueIdentifier());
        if (made.publicKey() != null) {
            mine.add(made.publicKey());
        }
        client.activate(made.uniqueIdentifier()).send();
        if (made.publicKey() != null) {
            client.activate(made.publicKey()).send();
        }
        return made.uniqueIdentifier();
    }

    private static void data(Client client, Guard guard, String name, List<Id> mine) {
        Id old = make(client, guard, "archive-dek", name, mine);
        byte[] letter = bytes("letter 1: dear all");
        byte[] shelf = bytes("shelf 7");
        Item gcm = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .item();
        // To encrypt, the server makes the IV, and returns it.
        Item gcmRandomIv = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .randomIv(true)
            .item();
        // What the program keeps: all that Decrypt needs.
        Encrypted kept = Encrypted.of(client.send(new EncryptRequest().uniqueIdentifier(old).data(letter)
            .cryptographicParameters(gcmRandomIv).authenticatedEncryptionAdditionalData(shelf)), shelf, gcm);

        // The policy asks for 256 bits from now on.
        try (Policy after = Policy.fromYaml(ARCHIVE.replace("Length: 128", "Length: 256"))) {
            guard.setPolicy(after);
        }
        // [migrate]
        Rotated migrated = guard.migrate(client, "archive-dek", name);
        if (migrated != null) {
            mine.add(migrated.created().uniqueIdentifier());
            // The new key was made all the same: with a problem that the name
            // did not move, migrate again goes on with it.
            System.out.println("migrated, with " + migrated.problems().size() + " problems");
            for (RotationProblem problem : migrated.problems()) {
                System.out.println("problem: " + problem.kind() + ": " + Common.escaped(problem.message()));
            }
        }
        Rotated again = guard.migrate(client, "archive-dek", name);
        System.out.println("there is nothing more to migrate: " + (again == null));
        // [/migrate]

        // [reencrypt]
        // First without the plaintext leaving the server; if it cannot, this
        // program accepts that it comes and goes back.
        ReencryptOptions options = new ReencryptOptions().cryptographicParameters(gcmRandomIv);
        Encrypted moved;
        try {
            moved = guard.reencrypt(client, "archive-dek", name, kept, options);
        } catch (AgilityException why) {
            if (why.status() != AgilityException.PLAINTEXT_NEEDED) {
                throw why;
            }
            System.out.println("the server needs the plaintext to come to the program");
            moved = guard.reencrypt(client, "archive-dek", name, kept, options.throughTheClient(true));
        }
        if (moved != null) {
            // Here a program stores all of `moved`, and only then drops `kept`.
            byte[] read = client.send(new DecryptRequest()
                .uniqueIdentifier(moved.id())
                .data(moved.data())
                .cryptographicParameters(gcm)
                .ivCounterNonce(moved.ivCounterNonce())
                .authenticatedEncryptionTag(moved.authenticatedEncryptionTag())
                .authenticatedEncryptionAdditionalData(moved.authenticatedEncryptionAdditionalData())).data();
            System.out.println("the letter is read with the new key: " + Arrays.equals(read, letter));
        }
        // [/reencrypt]
    }

    private static String shown(List<SignatureCheck> checks) {
        return checks.get(0).state() + ", " + checks.get(1).state();
    }

    private static void signatures(Client client, Guard guard, String rsa, String ed25519) {
        // [sign]
        byte[] contract = bytes("contract 1");
        // An RSA key has to be told how it signs; Ed25519 has one way.
        Item pss = new CryptographicParameters()
            .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
            .paddingMethod(PaddingMethod.PSS)
            .hashingAlgorithm(HashingAlgorithm.SHA_256)
            .saltLength(32) // that of the digest
            .maskGenerator(MaskGenerator.MGF1)
            .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
            .item();
        List<SignWith> keys = List.of(
            new SignWith("archive-rsa", rsa, pss), new SignWith("archive-ed25519", ed25519));
        List<KeySignature> signed = guard.signDual(client, keys, contract);
        // It returns only if both are good.
        List<SignatureCheck> checks = guard.verifyDual(client, contract, signed);
        System.out.println("the two signatures: " + shown(checks));
        // [/sign]

        // [altered]
        // One that is not right is enough to refuse both, by default.
        KeySignature first = signed.get(0);
        byte[] wrong = first.signature().clone();
        wrong[0] ^= 1;
        List<KeySignature> altered = List.of(
            new KeySignature(first.id(), wrong, first.cryptographicParameters()), signed.get(1));
        try {
            guard.verifyDual(client, contract, altered);
        } catch (AgilityException why) {
            if (why.checks() == null) {
                throw why;
            }
            System.out.println("with one altered, refused: " + shown(why.checks()));
        }
        checks = guard.verifyDual(client, contract, altered, new VerifyOptions().oneIsEnough(true));
        System.out.println("if one is enough: " + shown(checks));
        // [/altered]
    }

    public static void main(String[] args) {
        List<Id> mine = new ArrayList<>();
        try (Policy policy = Policy.fromYaml(ARCHIVE);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            try {
                data(client, guard, Common.uniqueName("archive"), mine);
                String rsa = Common.uniqueName("rsa");
                String ed25519 = Common.uniqueName("ed25519");
                make(client, guard, "archive-rsa", rsa, mine);
                make(client, guard, "archive-ed25519", ed25519, mine);
                signatures(client, guard, rsa, ed25519);
            } finally {
                mine.forEach(key -> Common.retire(client, key));
            }
        }
    }
}
