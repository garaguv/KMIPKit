import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.Item;
import io.github.kmipkit.SignResponse;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.MaskGenerator;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.ValidityIndicator;
import java.nio.charset.StandardCharsets;

/** Sign with a private key that never leaves the server, and verify the signature. */
public final class Sign {
    private Sign() {}

    /**
     * RSASSA-PSS with SHA-256. Saying it in every request, instead of relying
     * on what the server does by default, gives the same signature scheme on
     * every server.
     */
    static Item pss() {
        return new CryptographicParameters()
            .paddingMethod(PaddingMethod.PSS)
            .hashingAlgorithm(HashingAlgorithm.SHA_256)
            .saltLength(32) // that of the digest
            .maskGenerator(MaskGenerator.MGF1)
            .maskGeneratorHashingAlgorithm(HashingAlgorithm.SHA_256)
            .cryptographicAlgorithm(CryptographicAlgorithm.RSA)
            .item();
    }

    /** Whether {@code signature} is the signature of {@code data}, as the server says. */
    static boolean verify(Client client, String publicKey, Item parameters, byte[] data, byte[] signature) {
        return client.signatureVerify(publicKey, data, signature)
            .parameters(parameters)
            .send()
            .validityIndicator() == ValidityIndicator.VALID;
    }

    static void example(Client client, String privateKey, String publicKey) {
        client.activate(privateKey).send();
        client.activate(publicKey).send();
        Item parameters = pss();
        byte[] document = "pay 100 to Ana".getBytes(StandardCharsets.UTF_8);

        SignResponse signed = client.sign(privateKey, document).parameters(parameters).send();
        if (signed.signatureData() == null) {
            throw new IllegalStateException("the server did not return the signature");
        }
        System.out.println("signature of " + signed.signatureData().length + " bytes");

        // Anyone with the public key can verify: here the server does. (The
        // public key can also be fetched with Get and used locally.)
        System.out.println("the document: valid = "
            + verify(client, publicKey, parameters, document, signed.signatureData()));
        System.out.println("another document: valid = " + verify(client, publicKey, parameters,
            "pay 900 to Ana".getBytes(StandardCharsets.UTF_8), signed.signatureData()));
    }

    static void withKeyPair(Client client) {
        // A key pair is two objects: the private key signs, the public key
        // verifies. Each gets its own usage mask (usage: the private key's,
        // then the public key's); the algorithm and the length go in the
        // common attributes, which both share.
        CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 2048)
            .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY)
            .send();
        String privateKey = pair.privateKeyUniqueIdentifier().text();
        String publicKey = pair.publicKeyUniqueIdentifier().text();
        try {
            example(client, privateKey, publicKey);
        } finally {
            Common.retire(client, privateKey);
            Common.retire(client, publicKey);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(Sign::withKeyPair));
    }
}
