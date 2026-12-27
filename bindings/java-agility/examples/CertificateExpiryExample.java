import io.github.kmipkit.Client;
import io.github.kmipkit.agility.CertificateInventory;
import io.github.kmipkit.agility.Certificates;
import io.github.kmipkit.agility.InventoryCertificate;
import io.github.kmipkit.agility.Renewed;
import io.github.kmipkit.agility.RotationProblem;
import java.time.Duration;

/**
 * The certificates of the server that end within 30 days and, if one is
 * named, its renewal for the same key pair. Without an argument it changes
 * nothing. No policy is needed. The server is named as for every example
 * (Common.java).
 */
public final class CertificateExpiryExample {
    private CertificateExpiryExample() {}

    // [expiring]
    private static void expiring(Client client) {
        CertificateInventory found = Certificates.list(client, Duration.ofDays(30));
        if (!found.complete()) {
            System.out.println("the server did not give every certificate it says it has");
        }
        for (InventoryCertificate one : found.certificates()) {
            String id = Common.escaped(one.uniqueIdentifier().toString());
            if (one.expiring() == null) {
                // Not a no: somebody has to look at it.
                System.out.println("not known: " + id + ": " + Common.escaped(String.valueOf(one.error())));
            } else if (one.expiring()) {
                System.out.println("expires: " + id + ", " + Common.escaped(String.valueOf(one.subject()))
                    + ", at " + one.notAfter());
            }
        }
    }
    // [/expiring]

    // [renew]
    private static void renew(Client client, String id) {
        // Of a new key: new RenewOptions().publicKey(...), or .certificateRequest(...).
        Renewed renewed = Certificates.renew(client, id);
        System.out.println("renewed: " + Common.escaped(renewed.created().uniqueIdentifier().toString()) + " replaces " + id);
        for (RotationProblem problem : renewed.problems()) {
            System.out.println("look at it before you install it: " + problem.kind() + ": "
                + Common.escaped(problem.message()));
        }
        // The old one is still in the server, and Active: revoke it once the
        // new one is installed everywhere.
    }
    // [/renew]

    public static void main(String[] args) {
        try (Client client = Client.connect(Common.options())) {
            if (args.length > 0) {
                renew(client, args[0]);
            } else {
                expiring(client);
            }
        }
    }
}
