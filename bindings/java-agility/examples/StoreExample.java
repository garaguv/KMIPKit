import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * Policies kept in a folder, changed while the program runs: a store reads
 * them and puts each new version in force in its guard. A stricter version
 * refuses ChaCha20 from then on; a version with a mistake is reported, and
 * the previous one stays. The policy is docs/agility/samples/payments.yaml
 * (or the file given as the first argument), copied to a folder of the
 * example's own.
 */
public final class StoreExample {
    private StoreExample() {}

    // [told]
    /** What the store tells: on the thread that read the policy. */
    static void told(Change change) {
        if (change.kind() == Change.Kind.APPLIED) {
            System.out.println("the store put a new version of " + change.policy() + " in force");
        } else {
            System.out.println("the store says of " + change.policy() + ": " + change.message());
        }
    }
    // [/told]

    static void make(Client client, Guard guard) {
        Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
        System.out.println("made " + key.uniqueIdentifier() + " as the recipe payments-dek says");
        Common.retire(client, key.uniqueIdentifier());
    }

    /** Puts a new version in the folder as a whole: written apart, then renamed over the old one. */
    static void write(Path folder, String text) throws IOException {
        Path temporary = folder.resolve(".payments.yaml.new");
        Files.writeString(temporary, text);
        Files.move(temporary, folder.resolve("payments.yaml"), StandardCopyOption.REPLACE_EXISTING);
    }

    static int run(Path folder, String first) throws IOException {
        // [store]
        // 1. A store of the folder, and a guard that applies every policy in
        //    it. Without .every(...), no thread of its own: the program calls
        //    refresh. The first guard reads every policy, and fails if one is
        //    invalid.
        try (Store store = Store.of(Source.folder(folder))) {
            store.onChange(StoreExample::told);
            try (Guard guard = store.guard(Mode.ENFORCE);
                 Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
                // [/store]
                make(client, guard);

                // 2. A new version, which also refuses ChaCha20: in force at
                //    the next refresh, and the program has not changed.
                write(folder, first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"));
                store.refresh();
                try {
                    Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.CHACHA20, 256))
                        .uniqueIdentifier();
                    System.err.println("the new version did not refuse ChaCha20");
                    Common.retire(client, made);
                    return 1;
                } catch (KmipException refused) {
                    if (refused.kind() != ErrorKind.REFUSED) {
                        throw refused;
                    }
                    System.out.println("refused, as the new version says: " + refused.getMessage());
                }

                // 3. A version with a mistake: reported, and the previous one stays.
                write(folder, first.replace("[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"));
                store.refresh();
                make(client, guard);
                return 0;
            }
        }
    }

    public static void main(String[] args) throws IOException {
        String first = Files.readString(Path.of(args.length > 0 ? args[0] : "docs/agility/samples/payments.yaml"));
        // The folder the policies are kept in; a real program is given one.
        Path folder = Files.createTempDirectory("kmipkit-example-policies");
        write(folder, first);
        int outcome;
        try {
            outcome = run(folder, first);
        } finally {
            Files.deleteIfExists(folder.resolve("payments.yaml"));
            Files.deleteIfExists(folder);
        }
        System.exit(outcome);
    }
}
