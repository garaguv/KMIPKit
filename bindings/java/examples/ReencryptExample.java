import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.OperationData;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Data;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Change the key under encrypted data without the plaintext reaching the
 * program: one batch that decrypts with the old key and encrypts with the
 * new one, on the server.
 *
 * <p>The <em>Decrypt</em> is marked <em>Ephemeral</em>
 * ({@code batch.ephemeral(receipt)}): the server keeps its output instead of
 * returning it, and the <em>Encrypt</em> after it in the batch names that
 * output instead of bytes ({@code OperationData.outputOf(Data.DECRYPT)}).
 * What comes back is only the new ciphertext. This is how data moves to a
 * new key, or a new algorithm, without the plaintext ever travelling.
 */
public final class ReencryptExample {
    private ReencryptExample() {}

    /** An active AES key that encrypts and decrypts. */
    static Id newKey(Client client, String what) {
        Id key = Common.createAesKey(client, Common.uniqueName(what),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        try {
            client.activate(key).send();
        } catch (RuntimeException error) {
            Common.retire(client, key);
            throw error;
        }
        return key;
    }

    static void example(Client client) {
        Id oldKey = newKey(client, "reencrypt-old");
        Id newKey = null;
        try {
            newKey = newKey(client, "reencrypt-new");
            reencrypt(client, oldKey, newKey);
        } finally {
            Common.retire(client, oldKey);
            Common.retire(client, newKey);
        }
    }

    static void reencrypt(Client client, Id oldKey, Id newKey) {
        // 1. Data encrypted some time ago with the old key: what a program
        //    has stored.
        byte[] plaintext = "the payroll of December".getBytes(StandardCharsets.UTF_8);
        Item gcm = new CryptographicParameters()
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .randomIv(true) // the server makes the IV
            .item();
        EncryptResponse stored = client.encrypt(oldKey, plaintext).parameters(gcm).send();

        // 2. One message: decrypt with the old key, and encrypt with the new
        //    one what that decrypt produced. OperationData.outputOf(Data.DECRYPT)
        //    names the output of the last Decrypt of the batch instead of bytes.
        //    The IV and the tag the server chose (AES-GCM has both) go back
        //    with the ciphertext.
        // [batch]
        BatchResults results;
        Receipt<DecryptResponse> decrypted;
        Receipt<EncryptResponse> encrypted;
        try (Batch batch = client.batch()) {
            decrypted = batch.add(new DecryptRequest().uniqueIdentifier(oldKey).data(stored.data())
                .cryptographicParameters(gcm)
                .ivCounterNonce(stored.ivCounterNonce())
                .authenticatedEncryptionTag(stored.authenticatedEncryptionTag()));
            encrypted = batch.add(new EncryptRequest().uniqueIdentifier(newKey)
                .cryptographicParameters(gcm)
                .data(OperationData.outputOf(Data.DECRYPT)));
            // The plaintext stays on the server: the answer to the decrypt
            // has no data.
            batch.ephemeral(decrypted);
            results = batch.send();
        }
        // [/batch]

        System.out.println("the plaintext came back: " + (results.get(decrypted).data() != null));
        // What decrypting it needs is kept: the ciphertext, its IV and its tag.
        EncryptResponse rewrapped = results.get(encrypted);
        System.out.println("encrypted again with the new key: " + rewrapped.data().length + " bytes");

        // 3. The new ciphertext opens with the new key; the old key can now be
        //    retired.
        byte[] opened = client.decrypt(newKey, rewrapped.data()).parameters(gcm)
            .with(request -> request.ivCounterNonce(rewrapped.ivCounterNonce())
                .authenticatedEncryptionTag(rewrapped.authenticatedEncryptionTag()))
            .send().data();
        if (!Arrays.equals(opened, plaintext)) {
            throw new IllegalStateException("the new key did not open it");
        }
        System.out.println("the new key opens it: " + new String(opened, StandardCharsets.UTF_8));
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(ReencryptExample::example));
    }
}
