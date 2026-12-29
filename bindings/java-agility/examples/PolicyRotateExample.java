import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptCall;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Inventory;
import io.github.kmipkit.agility.InventoryKey;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.agility.Rotated;
import io.github.kmipkit.agility.RotationProblem;
import io.github.kmipkit.agility.RulesToday;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.State;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * A key asked for by its name, rotated, and the inventory: the program keeps
 * the identifier of the key with what it encrypts, so what was encrypted
 * before the rotation is still read. It destroys at the end only the two
 * keys it made. The server is named as for every example (Common.java).
 */
public final class PolicyRotateExample {
    private PolicyRotateExample() {}

    private static final String ORDERS = """
        format: 1
        name: orders
        recipes:
          orders-dek:
            object_type: Symmetric Key
            rotate_every: 90 days
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 256
              Cryptographic Usage Mask: [Encrypt, Decrypt]
        rules:
          - rule: aes-only
            operations: [Create]
            object_types: [Symmetric Key]
            field: Cryptographic Algorithm
            allow: AES
        """;

    private static String shown(Integer state) {
        if (state == null) {
            return "not known";
        }
        return switch (state) {
            case State.ACTIVE -> "Active";
            case State.DEACTIVATED -> "Deactivated";
            default -> "in the state " + state;
        };
    }

    /** {@code mine} receives each key made, for {@code main} to destroy. */
    private static void example(Client client, Guard guard, String name, List<Id> mine) {
        // [rotate]
        // A key is made Pre-Active: the program activates it, once.
        mine.add(guard.createKey(client, "orders-dek", name).uniqueIdentifier());
        client.activate(mine.get(0)).send();

        // The key in use, by its name. What is kept is the identifier of the
        // key with the data, not the name: the name will lead to another key.
        Id key = guard.key(client, name);
        byte[] order = "order 1: 3 pens".getBytes(StandardCharsets.UTF_8);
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
        EncryptResponse encrypted = client.encrypt(key, order).parameters(gcmRandomIv).send();

        // Just made, it is not due: nothing happens.
        Rotated due = guard.rotateIfDue(client, "orders-dek", name);
        System.out.println("rotated because it was due: " + (due != null));
        if (due != null) {
            mine.add(due.created().uniqueIdentifier());
        }

        // New material now, whatever its age.
        Rotated rotated = guard.rotate(client, "orders-dek", name);
        Id made = rotated.created().uniqueIdentifier();
        mine.add(made);
        System.out.println("rotated: the new key is " + shown(rotated.state())
            + ", the old one " + shown(rotated.replacedState()));
        // The new key was made all the same: whether the program can go on
        // with it depends on the kind of each problem.
        for (RotationProblem problem : rotated.problems()) {
            System.out.println("problem: " + problem.kind() + ": " + Common.escaped(problem.message()));
        }
        System.out.println("the name leads to the new key: " + guard.key(client, name).equals(made));

        // With the identifier kept, what the old key encrypted is still read.
        DecryptCall<DecryptResponse> decrypt = client.decrypt(key, encrypted.data()).parameters(gcm);
        if (encrypted.ivCounterNonce() != null) {
            decrypt.iv(encrypted.ivCounterNonce()).tag(encrypted.authenticatedEncryptionTag());
        }
        System.out.println("the old order is read: " + Arrays.equals(decrypt.send().data(), order));
        // [/rotate]

        // [inventory]
        // Every key this client can see; shown, only those of this example.
        Inventory inventory = guard.inventory(client);
        System.out.println("every page was read: " + inventory.complete());
        for (InventoryKey found : inventory.keys()) {
            if (!mine.contains(found.uniqueIdentifier())) {
                continue;
            }
            RulesToday today = found.today();
            String rules = today.answer() == RulesToday.Answer.ALLOWED
                ? "allowed today" : today.rule() + ": " + Common.escaped(today.why());
            System.out.println((found.names().isEmpty() ? "the old key, " : "the new key, ") + shown(found.state())
                + ": made under " + found.madeUnder() + ", " + rules + ", due: " + found.due());
        }
        // The same inventory as a CycloneDX CBOM, for tools that read one.
        String cbom = inventory.cbom();
        System.out.println("the CBOM is CycloneDX 1.6: " + cbom.contains("\"specVersion\": \"1.6\""));
        // [/inventory]
    }

    public static void main(String[] args) {
        List<Id> mine = new ArrayList<>();
        try (Policy policy = Policy.fromYaml(ORDERS);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            try {
                example(client, guard, Common.uniqueName("orders"), mine);
            } finally {
                mine.forEach(key -> Common.retire(client, key));
            }
        }
    }
}
