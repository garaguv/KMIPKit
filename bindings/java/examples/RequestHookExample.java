import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.List;

/**
 * A rule for the keys the program asks the server to create, in one place: a
 * function that sees each request before it leaves
 * ({@code ClientOptions.requestHook}). This one refuses a <em>Create</em> of
 * any algorithm but AES, or of none, and every <em>Create Key Pair</em>, and
 * puts the key of a <em>Create</em> in a group when the program did not name
 * one. <em>Register</em>, <em>Import</em>, <em>Derive Key</em>,
 * <em>Re-key</em>, <em>Re-key Key Pair</em>, <em>Create Split Key</em> and
 * <em>Join Split Key</em> also make keys, and it lets them through: a rule
 * that has to be complete looks at them too.
 */
public final class RequestHookExample {
    /** The group the rule puts new keys in. */
    static final String GROUP = "kmipkit-example-by-policy";

    private RequestHookExample() {}

    /** A copy of {@code item} with the group in every Attributes that has none. */
    static Item withGroup(Item item) {
        if (item.type() != ItemType.STRUCTURE) {
            return item;
        }
        List<Item> children = new ArrayList<>();
        for (Item child : item.children()) {
            children.add(withGroup(child));
        }
        Item copy = Item.structure(item.tag(), children);
        if (item.tag() == Tag.ATTRIBUTES && item.child(Tag.OBJECT_GROUP) == null) {
            copy = copy.with(Item.text(Tag.OBJECT_GROUP, GROUP));
        }
        return copy;
    }

    /**
     * The rule: given every request message (without the credentials of its
     * header), says to send it as it is, to refuse it, or to send another
     * message, the same with fields added. A batch is one message: every
     * request in it is looked at. An item cannot change: the message to send
     * is built anew.
     */
    static Verdict policy(Item message) {
        List<Item> filled = new ArrayList<>();
        for (Item item : message.children()) {
            Item operation = item.child(Tag.OPERATION);
            if (operation != null && operation.enumerationValue() == Operation.CREATE_KEY_PAIR) {
                return Verdict.refuse("key pairs are not allowed, only AES keys");
            }
            if (operation == null || operation.enumerationValue() != Operation.CREATE) {
                filled.add(item);
                continue;
            }
            Item algorithm = item.find(Tag.CRYPTOGRAPHIC_ALGORITHM);
            if (algorithm == null) {
                return Verdict.refuse("the request does not say the algorithm: only AES is allowed");
            }
            if (algorithm.enumerationValue() != CryptographicAlgorithm.AES) {
                // Refused, not changed: the program asked for this algorithm.
                String named = Common.nameOf(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.enumerationValue());
                return Verdict.refuse(named + " keys are not allowed, only AES");
            }
            filled.add(withGroup(item));
        }
        return Verdict.fill(Item.structure(message.tag(), filled));
    }

    static void example(Client client) {
        // 1. A key the rule lets through, filled with the group. What would
        //    be sent shows it, without sending anything.
        CreateRequest request = new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256));
        if (client.previewRequest(request).contains(GROUP)) {
            System.out.println("the request carries the group " + GROUP + ", which the program did not write");
        }
        Id key = client.create(request).uniqueIdentifier();
        System.out.println("created " + key);
        try {
            // 2. A key the rule refuses: nothing reaches the server.
            try {
                Id refused = client.createSymmetricKey(CryptographicAlgorithm._3DES, 192, KeyPurpose.ENCRYPT)
                    .send().uniqueIdentifier();
                System.err.println("the rule let a Triple DES key through");
                Common.retire(client, refused);
            } catch (KmipException error) {
                if (error.kind() != ErrorKind.REFUSED) {
                    throw error;
                }
                System.out.println("refused: " + error.getMessage());
            }

            // 3. Without the rule, requests go as the program wrote them.
            client.setRequestHook(null);
        } finally {
            Common.retire(client, key);
        }
        System.out.println("destroyed " + key);
    }

    public static void main(String[] arguments) {
        // Given where the client is made: every request of this client, and
        // of every client of a pool made with these options, passes through it.
        ClientOptions options = Common.options().requestHook(RequestHookExample::policy);
        try (Client client = Client.connect(options)) {
            example(client);
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
