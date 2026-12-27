import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.agility.Admin;
import io.github.kmipkit.agility.AgilityException;
import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Store;
import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Deprecating a policy, and restoring it: whoever administers the central
 * server writes a new version that says {@code deprecated: true}
 * ({@code Admin.deprecate}, or {@code kmipkit-agility-server deprecate}); the
 * program stops applying it, its recipes are gone, and the server's status
 * says where the program stands. Nothing is deleted: {@code Admin.restore}
 * brings it back as it was.
 *
 * <p>The variables are those of {@code CentralExample}; the folder of the
 * server is one of the example's own.
 */
public final class PolicyDeprecateExample {
    private PolicyDeprecateExample() {}

    /** A key as the recipe says, removed at once. */
    static Id make(Client client, Guard guard) {
        Id key = guard.createKey(client, "payments-dek", Common.uniqueName("dek")).uniqueIdentifier();
        Common.retire(client, key);
        return key;
    }

    static void told(Change change) {
        System.out.println("the store: " + change.policy() + " " + change.kind());
    }

    static void run(Path folder) throws IOException, InterruptedException {
        Common.write(folder, "payments.yaml", Common.sample());
        Common.write(folder, "clients.yaml", "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n");
        BlockingQueue<Change> changes = new LinkedBlockingQueue<>();
        try (CentralServer central = Common.central(folder);
             Store store = Store.of(Common.source(central));
             Guard guard = store.guard(Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            store.onChange(changes::add);
            Common.waitListening(central);
            System.out.println("made " + make(client, guard) + " as the recipe payments-dek says");

            // [deprecate]
            // Deprecated: a new version of the file, serial raised, with
            // deprecated: true; its rules and recipes stay in it. The file is
            // not signed, so no key to sign it again with.
            System.out.println(Admin.deprecate(folder, "payments", null) + ": deprecated");
            told(Common.expect(changes, Change.Kind.DEPRECATED));
            try {
                make(client, guard);
                throw new IllegalStateException("a recipe of a deprecated policy was used");
            } catch (AgilityException refused) {
                if (refused.status() != AgilityException.REFUSED) {
                    throw refused;
                }
                System.out.println("refused: " + refused.getMessage());
            }
            // Where the program stands, once its answer is there.
            Thread.sleep(500);
            System.out.print("what the server knows:\n" + central.status());

            // Restored: the next version, as it was.
            Admin.restore(folder, "payments", null);
            told(Common.expect(changes, Change.Kind.APPLIED));
            System.out.println("made " + make(client, guard) + " again");
            // [/deprecate]
        }
    }

    public static void main(String[] args) throws IOException, InterruptedException {
        Common.inFolder("deprecate", PolicyDeprecateExample::run);
    }
}
