import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Tag;
import java.util.List;

/**
 * The life of a key: create it, find it by name, put it in use, rotate it,
 * retire it and destroy it.
 *
 * <p>A key on a KMIP server has a <em>state</em>. It is created Pre-Active
 * (nobody can use it yet), becomes Active, and must be Deactivated or
 * Compromised before it can be destroyed: KMIP has the server enforce the
 * order, which not every server does every time. <em>Revoke</em> does it, and
 * in KMIP 3.0, where <em>Revoke</em> always says Compromised,
 * <em>Deactivate</em>: {@code client.retire} sends the right one.
 *
 * <p>Each request is started with a shortcut, the Rust client's call of the
 * same name ({@code client.createAesKey(256)} is Rust's
 * {@code client.create_aes_key(256)}), refined, and sent with {@code send()}.
 */
public final class KeyLifecycle {
    private KeyLifecycle() {}

    static void printState(Client client, String key) {
        // Ask for the attributes wanted, by tag; without any, the server
        // returns all of them.
        Attributes read = client.getAttributes(key).attribute(Tag.STATE).send().attributes();
        Item state = read.first(Tag.STATE);
        if (state != null) {
            System.out.println("state: " + Common.nameOf(Tag.STATE, state.enumerationValue()));
        }
    }

    static void example(Client client) {
        String name = Common.uniqueName("lifecycle");
        // The two keys of this example; null until the server has made them.
        String key = null;
        String rotated = null;
        try {
            // 1. Create. The server makes the key; it never has to leave it.
            //    The usage mask says what the key may do, and the server
            //    refuses the rest. createAesKey fills the algorithm and the
            //    length; name and usage add those attributes after them.
            key = client.createAesKey(256)
                .name(name)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .send()
                .uniqueIdentifier().text();
            System.out.println("created " + key);

            // 2. Find it again. A program usually keeps the name, not the
            //    identifier the server chose. Locate takes the attributes the
            //    objects wanted have.
            for (Id found : client.locate().name(name).send().uniqueIdentifiers()) {
                System.out.println("found by name: " + found.text());
            }

            // 3. Activate: from now on the key can be used.
            client.activate(key).send();
            printState(client, key);

            // 4. Rotate: a new key with the same attributes replaces this one.
            //    The server links the two, so the old one can still decrypt
            //    old data.
            rotated = client.reKey(key).send().uniqueIdentifier().text();
            System.out.println("rotated: " + key + " is replaced by " + rotated);

            // 5. Retire both. KMIP does not let an Active key be destroyed:
            //    it is taken out of use first, saying why. Some servers leave
            //    the old key Deactivated after the Re-key (Cosmian KMS 5.30.0
            //    does), and the new one may not be Active yet, so retire reads
            //    the state (Get Attributes), revokes or deactivates the key
            //    only if it is Active, and then destroys it.
            for (String identifier : List.of(key, rotated)) {
                client.retire(identifier, Common.revocationReason("the example is over")).send();
                System.out.println("destroyed " + identifier);
            }
            key = null;
            rotated = null;
        } finally {
            // If something failed on the way, leave nothing behind all the same.
            Common.retire(client, key);
            Common.retire(client, rotated);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(KeyLifecycle::example));
    }
}
