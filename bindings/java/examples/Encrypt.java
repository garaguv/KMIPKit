import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptCall;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipServerException;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Encrypt and decrypt with a key that never leaves the server.
 *
 * <p>The program sends the data and gets the ciphertext back; it never sees
 * the key. This is what a KMS is for: nothing that runs the program can leak
 * the key, and the server decides who may use it.
 */
public final class Encrypt {
    private Encrypt() {}

    /**
     * How to encrypt: AES in GCM mode, which also authenticates the data.
     * {@code CryptographicParameters} builds the structure from its fields,
     * set in any order: the library writes them as the specification orders
     * them.
     */
    static Item gcm() {
        return new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .randomIv(true) // the server makes the IV
            .item();
    }

    static void example(Client client, Id key) {
        Item parameters = gcm();
        byte[] plaintext = "the invoice of March".getBytes(StandardCharsets.UTF_8);
        // Data that is authenticated but not encrypted: decrypting with other
        // additional data fails.
        byte[] context = "customer 42".getBytes(StandardCharsets.UTF_8);

        EncryptResponse encrypted = client.encrypt(key, plaintext)
            .parameters(parameters)
            .additionalData(context)
            .send();
        // Three things come back, and all three are needed to decrypt: store
        // them together. None of them is secret.
        byte[] ciphertext = encrypted.data();
        byte[] iv = encrypted.ivCounterNonce();
        byte[] tag = encrypted.authenticatedEncryptionTag();
        if (ciphertext == null || iv == null || tag == null) {
            throw new IllegalStateException("the server did not return the ciphertext, an IV and a tag");
        }
        System.out.println(plaintext.length + " bytes encrypted to " + ciphertext.length
            + " (IV " + iv.length + " bytes, tag " + tag.length + " bytes)");

        DecryptCall<DecryptResponse> decrypt = client.decrypt(key, ciphertext)
            .parameters(parameters)
            .iv(iv)
            .tag(tag)
            .additionalData(context);
        DecryptResponse decrypted = decrypt.send();
        // The plaintext is a secret: a response does not print it (its
        // toString says only how many bytes), and the library erased its own
        // copy when it was read.
        if (!Arrays.equals(decrypted.data(), plaintext)) {
            throw new IllegalStateException("the server did not return the plaintext");
        }
        System.out.println("decrypted: " + new String(decrypted.data(), StandardCharsets.UTF_8));

        // With another context the server refuses: the data was tampered with.
        // A shortcut can be changed and sent again. Any other failure (the
        // connection, say) is not the server's refusal, and is not caught.
        try {
            decrypt.additionalData("customer 43".getBytes(StandardCharsets.UTF_8)).send();
            throw new IllegalStateException("with another context: accepted");
        } catch (KmipServerException refusal) {
            System.out.println("with another context: refused (" + refusal.getMessage() + ")");
        }
    }

    static void withKey(Client client) {
        Id key = Common.createAesKey(client, Common.uniqueName("encrypt"),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        try {
            client.activate(key).send();
            example(client, key);
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(Encrypt::withKey));
    }
}
