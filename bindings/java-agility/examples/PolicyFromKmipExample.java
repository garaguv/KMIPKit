import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Connection;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Keep a policy on a KMIP server, as an <em>Opaque Object</em> found by its
 * name, and replace it: the store reads it from there, and puts the new
 * object in force at its next refresh. The program never reads the policy
 * itself. The policy is docs/agility/samples/payments.yaml, with another
 * name; the server keeps the keys too, and needs a client certificate
 * (KMIP_CERT, KMIP_KEY).
 */
public final class PolicyFromKmipExample {
    /**
     * The <em>Opaque Data Type</em> the policies are kept with: the
     * specification defines none, so one of the extension range.
     */
    private static final int POLICY_DATA_TYPE = 0x80000001;

    /** The object of the policy on the server, removed at the end; null if there is none. */
    private static Id kept;

    private PolicyFromKmipExample() {}

    // [publish]
    /** Keeps {@code text} on the server as an <em>Opaque Object</em> named {@code name}. */
    static Id publish(Client admin, String name, String text) {
        return admin.register(Item.structure(Tag.OPAQUE_OBJECT,
                Item.enumeration(Tag.OPAQUE_DATA_TYPE, POLICY_DATA_TYPE),
                Item.bytes(Tag.OPAQUE_DATA_VALUE, text.getBytes(StandardCharsets.UTF_8))))
            .name(name).send().uniqueIdentifier();
    }

    /**
     * Removes the object {@code id}, once its <em>Get Attributes</em> says it
     * is named {@code name}: never an object of someone else's.
     */
    static void retirePolicy(Client admin, Id id, String name) {
        if (name.equals(admin.getAttributes(id).attribute(Tag.NAME).send().attributes().name())) {
            Common.retire(admin, id);
        } else {
            System.err.println(id + " is not named \"" + name + "\": left as it is");
        }
    }
    // [/publish]

    // [store]
    /**
     * A store that reads the policy {@code name} from the server, with a
     * connection of its own. Without {@code every}, the program says when to
     * refresh.
     */
    static Store store(String name) {
        String host = Common.variable("KMIP_HOST");
        String port = Common.variable("KMIP_PORT");
        return Store.of(Source.kmip(new Connection(host != null ? host : "localhost")
            .port(port != null ? Integer.parseInt(port) : 0)
            .caFile(Common.required("KMIP_CA"))
            .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY")), List.of(name)));
    }
    // [/store]

    static void example(Client admin, String name, String first) {
        kept = publish(admin, name, first);
        try (Store store = store(name); Guard guard = store.guard(Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            System.out.println("the store read the policy from the object " + kept);
            Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
            System.out.println("made " + key.uniqueIdentifier() + " as the recipe payments-dek says");
            Common.retire(client, key.uniqueIdentifier());

            // [replace]
            // The new version, which also refuses ChaCha20. Names are unique
            // on a server, so the old object is removed first, then the new
            // one added. A refresh in between finds no policy, and keeps the
            // version in force (or refuses, with Store.Unavailable.REFUSE)
            // until the next.
            String second = first.replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
            Id old = kept;
            kept = null;
            retirePolicy(admin, old, name);
            kept = publish(admin, name, second);
            for (Change change : store.refresh()) {
                System.out.println("the store says of the policy: " + change.kind());
            }
            try {
                Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.CHACHA20, 256))
                    .uniqueIdentifier();
                Common.retire(client, made);
                throw new IllegalStateException("the new version did not refuse ChaCha20");
            } catch (KmipException refused) {
                if (refused.kind() != ErrorKind.REFUSED) {
                    throw refused;
                }
                System.out.println("refused, as the new version says: " + refused.getMessage());
            }
            // [/replace]
        }
    }

    public static void main(String[] args) throws IOException {
        // The policy's name is the object's: unique to this run here.
        String name = Common.uniqueName("policy");
        String first = Common.sample().replace("name: payments", "name: " + name);
        // The client that keeps the policies on the server: in a real
        // deployment, whoever administers them. An attribute it cannot read
        // is kept as it came, so that the Name of an object can be checked on
        // any server before it is removed.
        try (Client admin = Client.connect(Common.options().unreadableAttributes(UnreadableAttributes.KEEP))) {
            try {
                example(admin, name, first);
            } finally {
                if (kept != null) {
                    retirePolicy(admin, kept, name);
                }
            }
        }
    }
}
