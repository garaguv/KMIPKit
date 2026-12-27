import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.Connection;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A central server of policies and a program that listens to it: the
 * server reads the policies from its folder and pushes each new version to
 * the program, which puts it in force; the keys are still made on the KMS,
 * as the policy says.
 *
 * <p>The folder is the first argument: the server's own, with the policy
 * payments.yaml and its clients.yaml. Besides the variables of every example
 * (KMIP_HOST, KMIP_CA, KMIP_CERT, KMIP_KEY...), for the KMS: CENTRAL_CERT and
 * CENTRAL_KEY, the central server's certificate for localhost and its key,
 * signed by the authority of KMIP_CA, which also signed the program's
 * certificate (KMIP_CERT).
 */
public final class CentralExample {
    private CentralExample() {}

    public static void main(String[] args) throws IOException, InterruptedException {
        if (args.length < 1) {
            System.err.println("usage: CentralExample <the server's folder>");
            System.exit(2);
        }
        Path folder = Path.of(args[0]);
        // [server]
        // 1. The central server: its certificate, the authority the
        //    programs' certificates are signed by, and its folder. Port 0 is
        //    any free port.
        try (CentralServer central = CentralServer.builder(folder, Common.required("CENTRAL_CERT"),
                 Common.required("CENTRAL_KEY"), Common.required("KMIP_CA"))
                 .address("127.0.0.1:0").start();
             // 2. The program: a store of the central server, which reads
             //    each policy from it and listens to what it pushes, on a
             //    connection of its own.
             Store store = Store.of(Source.central(new Connection("localhost").port(central.port())
                 .caFile(Common.required("KMIP_CA"))
                 .identityFiles(Common.required("KMIP_CERT"), Common.required("KMIP_KEY"))));
             Guard guard = store.guard(Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            System.out.println("the central server listens on " + central.address());
            // [/server]
            Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
            System.out.println("made " + key.uniqueIdentifier() + " as the recipe says");
            Common.retire(client, key.uniqueIdentifier());

            // [push]
            // 3. Whoever administers the policies writes a new version, which
            //    also refuses ChaCha20, in the server's folder. The server
            //    reads it within a second and pushes it; here it is asked to now.
            String next = Files.readString(folder.resolve("payments.yaml")).replace("serial: 1", "serial: 2")
                .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
            // Written apart and renamed over the old one, so that nobody reads half of it.
            Common.write(folder, "payments.yaml", next);
            System.out.println("the server pushed " + central.refresh().size() + " new version(s)");
            // The program takes it as it arrives; a refresh makes sure it has.
            store.refresh();
            // [/push]

            try {
                Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.CHACHA20, 256))
                    .uniqueIdentifier();
                System.err.println("the new version did not refuse ChaCha20");
                Common.retire(client, made);
                System.exit(1);
            } catch (KmipException refused) {
                if (refused.kind() != ErrorKind.REFUSED) {
                    throw refused;
                }
                System.out.println("refused, as the new version says: " + refused.getMessage());
            }

            // 4. What the server knows: each program, and the state of each
            //    policy there (status.json in its state folder says the same).
            System.out.print("what the server knows:\n" + central.status());
        }
    }
}
