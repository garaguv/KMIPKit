import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.agility.Finding;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spec.CryptographicAlgorithm;

/**
 * Roll out a stricter policy without breaking a running program: first in
 * warn mode, where every request still goes out and what the policy would
 * refuse is reported; then enforced; then replaced while the program runs,
 * as a refresh from outside would. The server is named as for every example
 * (Common.java).
 */
public final class PolicyRolloutExample {
    private PolicyRolloutExample() {}

    /** The stricter policy: symmetric keys of 256 bits only. */
    private static final String STRICT = """
        format: 1
        name: strict
        rules:
          - rule: aes-256
            operations: [Create]
            object_types: [Symmetric Key]
            field: Cryptographic Length
            allow: {at_least: 256}
            reason: 128-bit keys are being retired
        """;

    /** What it is replaced with: 128 bits allowed again, and reported. */
    private static final String RELAXED = """
        format: 1
        name: relaxed
        rules:
          - rule: aes-128-reported
            operations: [Create]
            field: Cryptographic Length
            warn: 128
        """;

    // [report]
    /** What the policy found: on the thread that sends the request. */
    static void report(Finding finding) {
        String what = switch (finding.kind()) {
            case REFUSED -> "refused";
            case WARNED -> "warned";
            case FILLED -> "filled in";
            default -> "found";
        };
        String applied = finding.enforced() ? "" : " (would be, once enforced)";
        System.out.println("policy " + finding.policy() + ", rule " + finding.rule() + ": " + what + applied
            + ": " + finding.message());
    }
    // [/report]

    /** An AES key of 128 bits: what the stricter policy retires. */
    static Id shortKey(Client client) {
        return client.send(Common.symmetricKey(CryptographicAlgorithm.AES, 128)).uniqueIdentifier();
    }

    static int example(Client client, Guard guard) {
        // [rollout]
        // 1. Warn mode: the key is made, and the finding says what would be
        //    refused.
        guard.onFinding(PolicyRolloutExample::report);
        Id first = shortKey(client);
        System.out.println("warn mode: made " + first);
        Common.retire(client, first);

        // 2. Enforced: the same request is refused, and nothing is sent.
        guard.setMode(Mode.ENFORCE);
        try {
            Id made = shortKey(client);
            System.err.println("the enforced policy did not refuse a 128-bit key");
            Common.retire(client, made);
            return 1;
        } catch (KmipException refused) {
            if (refused.kind() != ErrorKind.REFUSED) {
                throw refused;
            }
            System.out.println("enforced: refused: " + refused.getMessage());
        }

        // 3. A new policy, put in force while the program runs: the requests
        //    sent from now on follow it.
        try (Policy relaxed = Policy.fromYaml(RELAXED)) {
            guard.setPolicy(relaxed);
        }
        Id last = shortKey(client);
        System.out.println("policy relaxed: made " + last);
        Common.retire(client, last);
        return 0;
        // [/rollout]
    }

    public static void main(String[] args) {
        int outcome;
        try (Policy strict = Policy.fromYaml(STRICT);
             // Warn mode: nothing is refused yet, everything is reported.
             Guard guard = Guard.of(strict, Mode.WARN);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            outcome = example(client, guard);
        }
        System.exit(outcome);
    }
}
