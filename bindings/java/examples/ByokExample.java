import io.github.kmipkit.Byok;
import io.github.kmipkit.Client;
import io.github.kmipkit.Cloud;
import io.github.kmipkit.Id;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it
 * with the public key AWS gives, and the program writes the file that {@code aws
 * kms import-key-material} takes. For Azure and Google it is the same call with
 * another {@code Cloud} (docs/byok.md has the commands of each).
 *
 * <p>{@code WRAPPING_KEY} names the file with the public key; the result is written
 * beside it.
 */
public final class ByokExample {
    private ByokExample() {}

    private static void example(Client client, Id key, Path file) {
        try {
            byte[] wrappingKey = Files.readAllBytes(file);

            byte[] wrapped = Byok.wrap(client, key, Cloud.AWS, wrappingKey, null);

            Files.write(file.resolveSibling("EncryptedKeyMaterial.bin"), wrapped);
            System.out.println("wrote " + wrapped.length + " bytes for AWS KMS");
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    /** Runs the example. */
    public static void main(String[] args) {
        String file = Common.variable("WRAPPING_KEY");
        if (file == null) {
            System.err.println("WRAPPING_KEY is not set: the file with the public key the cloud gave");
            System.exit(1);
        }
        System.exit(Common.run(client -> {
            // The key to take to the cloud; yours is there already.
            Id key = Common.createAesKey(client, Common.uniqueName("byok"),
                CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
            try {
                example(client, key, Path.of(file));
            } finally {
                Common.retire(client, key);
            }
        }));
    }
}
