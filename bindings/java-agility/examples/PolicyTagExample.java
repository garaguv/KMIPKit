import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.UnreadableAttributes;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Policy;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;

/**
 * Which policies each key was made under: the guard writes them in the key
 * (<em>Application Specific Information</em>, namespace
 * {@code kmipkit-agility}), the program reads them back, and a
 * <em>Locate</em> by the same text finds every key made under the same
 * versions. The policy is docs/agility/samples/payments.yaml.
 */
public final class PolicyTagExample {
    private PolicyTagExample() {}

    // [read]
    /** The mark of a key, as the server keeps it; null if it has none. */
    static String mark(Client client, Id key) {
        // A key may have several, each of a namespace: the guard's is one.
        for (Item information : client.getAttributes(key).attribute(Tag.APPLICATION_SPECIFIC_INFORMATION)
                .send().attributes().all(Tag.APPLICATION_SPECIFIC_INFORMATION)) {
            Item namespace = information.child(Tag.APPLICATION_NAMESPACE);
            Item data = information.child(Tag.APPLICATION_DATA);
            if (namespace != null && data != null && Guard.TAG_NAMESPACE.equals(namespace.textValue())) {
                return data.textValue();
            }
        }
        return null;
    }
    // [/read]

    static void example(Client client, Guard guard) {
        Id key = guard.createKey(client, "payments-dek", Common.uniqueName("dek")).uniqueIdentifier();
        try {
            String mark = mark(client, key);
            if (mark == null) {
                throw new IllegalStateException("the key has no mark");
            }
            System.out.println(key + " was made under " + Common.escaped(mark));
            // [locate]
            // Every key made under the same versions, by recipe.
            LocateResponse found = client.locate()
                .attribute(Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION,
                    Item.text(Tag.APPLICATION_NAMESPACE, Guard.TAG_NAMESPACE),
                    Item.text(Tag.APPLICATION_DATA, mark)))
                .send();
            System.out.println("a Locate by it finds " + found.uniqueIdentifiers().size() + " key(s), " + key
                + " among them: " + found.uniqueIdentifiers().contains(key));
            // [/locate]
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] args) throws IOException {
        try (Policy policy = Policy.fromYaml(Common.sample()); Guard guard = Guard.of(policy, Mode.ENFORCE);
             // An attribute the library cannot read, which a server may send
             // with the one asked for, is kept apart: it does not hide the mark.
             Client client = Client.connect(Common.options().requestHook(guard.hook())
                 .unreadableAttributes(UnreadableAttributes.KEEP))) {
            System.out.println("policy \"" + policy.name() + "\", version " + policy.version()
                + ", serial " + Long.toUnsignedString(policy.serial()));
            example(client, guard);
        }
    }
}
