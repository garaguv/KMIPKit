import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecapsulateRequest;
import io.github.kmipkit.DeriveKeyRequest;
import io.github.kmipkit.EncapsulateRequest;
import io.github.kmipkit.EncapsulateResponse;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.DerivationMethod;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KemAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

/**
 * Post-quantum keys that never leave the server: sign and verify with
 * ML-DSA, and agree on an AES key with ML-KEM.
 *
 * <p>It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
 * <em>Encapsulate</em> and <em>Decapsulate</em>, and the library then refuses
 * the first request without sending it. From 1.2.0 on.
 */
public final class PostQuantumExample {
    private PostQuantumExample() {}

    /** What was made, the last first, to remove it at the end whatever happens. */
    private static final Deque<Id> MADE = new ArrayDeque<>();

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static Id made(Id id) {
        MADE.push(id);
        return id;
    }

    /** The two keys of a pair. */
    record Pair(Id privateKey, Id publicKey) {}

    /**
     * A new key pair, Active. The algorithm says the parameter set, which
     * fixes the sizes: there is no <em>Cryptographic Length</em> to give, so
     * the request is written with its fields, and not with
     * {@code client.createKeyPair(algorithm, length, purpose)}.
     */
    static Pair activePair(Client client, int algorithm, int privateUsage, int publicUsage) {
        CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest()
            .commonAttributes(new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm))
            .privateKeyAttributes(new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, privateUsage))
            .publicKeyAttributes(new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, publicUsage)));
        Pair keys = new Pair(made(pair.privateKeyUniqueIdentifier()), made(pair.publicKeyUniqueIdentifier()));
        client.activate(keys.privateKey()).send();
        client.activate(keys.publicKey()).send();
        return keys;
    }

    /** ML-DSA (FIPS 204): the private key signs, the public key verifies. */
    static void signatures(Client client) {
        Pair pair = activePair(client, CryptographicAlgorithm.ML_DSA_65,
            CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY);
        byte[] document = utf8("pay 100 to Ana");
        byte[] signature = client.sign(pair.privateKey(), document).send().signatureData();
        if (signature == null) {
            throw new IllegalStateException("the server did not return the signature");
        }
        System.out.println("ML-DSA-65: a signature of " + signature.length + " bytes");
        System.out.println("the document: valid = " + verify(client, pair, document, signature));
        System.out.println("an altered document: valid = "
            + verify(client, pair, utf8("pay 900 to Ana"), signature));
    }

    static boolean verify(Client client, Pair pair, byte[] data, byte[] signature) {
        return client.signatureVerify(pair.publicKey(), data, signature).send()
            .validityIndicator() == ValidityIndicator.VALID;
    }

    /**
     * ML-KEM (FIPS 203): the sender, with the public key, and the receiver,
     * with the private key, end with the same secret, and an AES key from it.
     * Here one program is both.
     */
    static void keyAgreement(Client client) {
        Pair pair = activePair(client, CryptographicAlgorithm.ML_KEM_768,
            CryptographicUsageMask.KEY_AGREEMENT, CryptographicUsageMask.KEY_AGREEMENT);

        // The secret is a Secret Data object that other keys are derived from.
        Item kem = new CryptographicParameters().kemAlgorithm(KemAlgorithm.MLKEM).item();
        Attributes attributes = new Attributes()
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
            .addDateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000);

        EncapsulateResponse sent = client.encapsulate(new EncapsulateRequest()
            .uniqueIdentifier(pair.publicKey()).cryptographicParameters(kem).attributes(attributes));
        made(sent.uniqueIdentifier());
        System.out.println("ML-KEM-768: " + sent.data().length + " bytes to send");

        // Only sent.data() travels from one to the other.
        Id received = made(client.decapsulate(new DecapsulateRequest()
            .uniqueIdentifier(pair.privateKey()).cryptographicParameters(kem)
            .data(sent.data()).attributes(attributes)).uniqueIdentifier());

        Id senderKey = aesKey(client, sent.uniqueIdentifier());
        Id receiverKey = aesKey(client, received);

        // AES-GCM decrypts only with the key it was encrypted with. That is
        // also the check that both have the same secret: ML-KEM gives no
        // error, but another secret, when what was sent arrives changed.
        Item gcm = new CryptographicParameters()
            .cryptographicAlgorithm(CryptographicAlgorithm.AES)
            .blockCipherMode(BlockCipherMode.GCM)
            .ivLength(96) // in bits
            .tagLength(16) // in bytes: GCM needs both
            .randomIv(true) // the server makes the IV
            .item();
        EncryptResponse encrypted = client.encrypt(senderKey, utf8("hello, receiver")).parameters(gcm).send();
        byte[] text = client.decrypt(receiverKey, encrypted.data()).parameters(gcm)
            .iv(encrypted.ivCounterNonce()).tag(encrypted.authenticatedEncryptionTag()).send().data();
        System.out.println("the receiver reads: " + new String(text, StandardCharsets.UTF_8));
    }

    /**
     * How the AES key comes from the secret: HKDF (RFC 5869), as is usual with
     * ML-KEM. For a server without it, another that derives from a <em>Secret
     * Data</em>, such as HMAC: both sides use the same one.
     */
    static final int DERIVATION = DerivationMethod.HKDF;

    /**
     * An AES-256 key derived from a shared secret with {@link #DERIVATION} and
     * SHA-256. The same secret and the same <em>Derivation Data</em> give the
     * same key on both sides.
     */
    static Id aesKey(Client client, Id secret) {
        return made(client.deriveKey(new DeriveKeyRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .uniqueIdentifiers(List.of(secret))
            .derivationMethod(DERIVATION)
            .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS,
                new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item(),
                Item.bytes(Tag.DERIVATION_DATA, utf8("kmipkit example, messages"))))
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .addDateTime(Tag.ACTIVATION_DATE, System.currentTimeMillis() / 1000)))
            .uniqueIdentifier());
    }

    static void example(Client client) {
        try {
            signatures(client);
            keyAgreement(client);
        } finally {
            MADE.forEach(id -> Common.retire(client, id));
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(PostQuantumExample::example));
    }
}
