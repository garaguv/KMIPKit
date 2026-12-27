import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Created;
import io.github.kmipkit.agility.Guard;
import io.github.kmipkit.agility.Mode;
import io.github.kmipkit.agility.SigningKey;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.agility.Store;
import io.github.kmipkit.agility.TrustedKey;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;

/**
 * Accept only policies signed by whoever administers them: a store given a
 * public key refuses a version that is not signed with its private key, or
 * that was changed after it was signed, or that is older than the one in
 * force, and keeps the previous one. The policy is
 * docs/agility/samples/payments.yaml, copied to a folder of the example's
 * own.
 *
 * <p>The two keys are PEM files, of any algorithm OpenSSL signs with:
 *
 * <pre>
 * openssl genpkey -algorithm ed25519 -out signing.pem
 * openssl pkey -in signing.pem -pubout -out trusted.pem
 * java ... examples/PolicySignedExample.java signing.pem trusted.pem
 * </pre>
 *
 * <p>A real program has only the public key; whoever signs the policies has
 * the private one, and signs them elsewhere.
 */
public final class PolicySignedExample {
    private PolicySignedExample() {}

    /** Puts a new version in the folder as a whole: written apart, then renamed over the old one. */
    static void write(Path folder, String text) throws IOException {
        Path temporary = folder.resolve(".payments.yaml.new");
        Files.writeString(temporary, text);
        Files.move(temporary, folder.resolve("payments.yaml"), StandardCopyOption.REPLACE_EXISTING);
    }

    static int run(Path folder, String first, SigningKey signing, TrustedKey trusted) throws IOException {
        // [signed]
        // 1. The policy, signed: its last line is the signature.
        String signed = signing.sign(first);
        write(folder, signed);

        // 2. A store that takes only what the trusted key signed.
        try (Store store = Store.builder(Source.folder(folder)).signedBy(List.of(trusted)).build();
             Guard guard = store.guard(Mode.ENFORCE);
             Client client = Client.connect(Common.options().requestHook(guard.hook()))) {
            Created key = guard.createKey(client, "payments-dek", Common.uniqueName("dek"));
            System.out.println("made " + key.uniqueIdentifier() + " as the signed recipe says");
            Common.retire(client, key.uniqueIdentifier());

            // 3. Someone changes the file without the private key, to let
            //    128-bit AES keys in: refused, and the signed version stays.
            write(folder, signed.replace("at_least: 256", "at_least: 128"));
            List<Change> changes = store.refresh();
            if (changes.size() != 1 || changes.get(0).kind() != Change.Kind.INVALID) {
                System.err.println("an unsigned change was put in force");
                return 1;
            }
            System.out.println("the store says: " + changes.get(0).message());
            try {
                Id made = client.send(Common.symmetricKey(CryptographicAlgorithm.AES, 128))
                    .uniqueIdentifier();
                System.err.println("an unsigned change was put in force");
                Common.retire(client, made);
                return 1;
            } catch (KmipException refused) {
                if (refused.kind() != ErrorKind.REFUSED) {
                    throw refused;
                }
                System.out.println("AES-128 is still refused");
            }

            // 4. A new version, with a higher serial, signed with the
            //    private key: put in force. A signed version is replaced
            //    only by a later one.
            write(folder, signing.sign(first.replace("serial: 1", "serial: 2")
                .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]")));
            for (Change change : store.refresh()) {
                System.out.println("the store says of the new signed version: " + change.kind());
            }

            // 5. The first version again, as whoever took the folder over
            //    would put it back: its signature is good, its serial is
            //    not higher. Refused.
            write(folder, signed);
            for (Change change : store.refresh()) {
                System.out.println("the store says of the older signed version: " + change.message());
            }
            return 0;
        }
        // [/signed]
    }

    public static void main(String[] args) throws IOException {
        if (args.length != 2) {
            System.err.println("usage: PolicySignedExample <signing.pem> <trusted.pem>");
            System.exit(2);
        }
        String first = Files.readString(Path.of("docs/agility/samples/payments.yaml"));
        // The folder the policies are kept in; a real program is given one.
        Path folder = Files.createTempDirectory("kmipkit-example-signed");
        int outcome;
        try (SigningKey signing = SigningKey.fromPem(Files.readAllBytes(Path.of(args[0])));
             TrustedKey trusted = TrustedKey.fromPem(Files.readAllBytes(Path.of(args[1])))) {
            outcome = run(folder, first, signing, trusted);
        } finally {
            Files.deleteIfExists(folder.resolve("payments.yaml"));
            Files.deleteIfExists(folder);
        }
        System.exit(outcome);
    }
}
