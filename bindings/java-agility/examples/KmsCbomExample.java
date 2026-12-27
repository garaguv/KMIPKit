import io.github.kmipkit.Client;
import io.github.kmipkit.agility.Certificates;
import io.github.kmipkit.agility.Inventory;
import io.github.kmipkit.agility.InventoryKey;
import java.time.Duration;

/**
 * What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys
 * and its certificates on standard output, and on standard error the keys that
 * could not be read. It changes nothing. The server is named as for every
 * example (Common.java).
 */
public final class KmsCbomExample {
    private KmsCbomExample() {}

    // [cbom]
    private static String cbom(Client client) {
        Inventory keys = Inventory.read(client);
        for (InventoryKey key : keys.keys()) {
            if (key.error() != null) {
                System.err.println("not read: " + Common.escaped(key.uniqueIdentifier().toString()) + ": "
                    + Common.escaped(key.error()));
            }
        }
        // The time is for expiring(), which a CBOM does not say.
        return keys.cbom(Certificates.list(client, Duration.ZERO));
    }
    // [/cbom]

    public static void main(String[] args) {
        try (Client client = Client.connect(Common.options())) {
            System.out.println(cbom(client));
        }
    }
}
