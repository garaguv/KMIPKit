import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import java.nio.file.Path;

/**
 * Make keys as a policy kept outside the program says, and see the policy
 * refuse what it forbids. The policy is docs/agility/samples/payments.yaml
 * (or the file given as the first argument): the program asks for a
 * "payments-dek" and names no algorithm; a DES key is refused before the
 * request leaves. The server is named as for every example (Common.java).
 */
public final class PolicyExample {
    private PolicyExample() {}

    // [example]
    static int example(Client client, Guard guard) {
        // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
        //    encrypt and decrypt. The program names no algorithm.
        Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
        System.out.println("made " + key.uniqueIdentifier() + " as the recipe payments-dek says");
        try {
            // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
            Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.DES, 64))
                .uniqueIdentifier();
            System.err.println("the policy did not refuse a DES key");
            Common.retire(client, made);
            return 1;
        } catch (KmipException refused) {
            if (refused.kind() != ErrorKind.REFUSED) {
                throw refused;
            }
            System.out.println("refused, as the policy says: " + refused.getMessage());
            return 0;
        } finally {
            Common.retire(client, key.uniqueIdentifier());
        }
    }
    // [/example]

    public static void main(String[] args) {
        // [guard]
        Path path = Path.of(args.length > 0 ? args[0] : "docs/agility/samples/payments.yaml");
        int outcome;
        try (Policy policy = Policy.fromFile(path);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             // The guard is the hook of the client: every request goes through it.
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            outcome = example(client, guard);
        }
        // [/guard]
        System.exit(outcome);
    }
}
