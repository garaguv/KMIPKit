import io.github.kmipkit.CertifyCall;
import io.github.kmipkit.CertifyResponse;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.Profile;
import io.github.kmipkit.vendors.Cosmian;
import java.util.Base64;

/**
 * Have the server issue an X.509 certificate for a key pair it holds, and
 * write it as PEM.
 *
 * <pre>
 * java ... Certificate.java
 * KMIP_PROFILE="Cosmian KMS 5.30.0" java ... Certificate.java
 * </pre>
 *
 * <p>The first form is KMIP and nothing else. With the profile of Cosmian
 * KMS, which reads the subject only from a structure of its own, the
 * example sends that structure instead: it shows how a
 * vendor's extension is used ({@code io.github.kmipkit.vendors}) with the
 * same methods as everything else.
 */
public final class Certificate {
    private Certificate() {}

    /** Whether the profile the environment names (KMIP_PROFILE) is Cosmian KMS's. */
    static boolean forCosmian() {
        Profile profile = Common.profile();
        return profile != null && profile.product().equalsIgnoreCase("Cosmian KMS");
    }

    /**
     * The subject as Cosmian KMS 5.30.0 reads it: its own Certificate
     * Attributes structure, which {@code Cosmian.CertificateAttributes} builds
     * with every field, the empty ones too.
     */
    static Item cosmianSubject(String commonName) {
        return new Cosmian.CertificateAttributes()
            .subjectCn(commonName)
            .subjectO("Example")
            .subjectC("ES")
            .item();
    }

    /** Writes DER bytes as a PEM certificate. */
    static void printPem(byte[] der) {
        System.out.println("-----BEGIN CERTIFICATE-----");
        System.out.println(Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der));
        System.out.println("-----END CERTIFICATE-----");
    }

    /** Gives the identifier of what was issued. */
    static Id example(Client client, Id privateKey, Id publicKey) {
        client.activate(privateKey).send();
        client.activate(publicKey).send();
        String commonName = Common.uniqueName("certificate");

        // Certify the public key. The request names no authority, and KMIP
        // leaves to the server which one signs then. Cosmian KMS 5.30.0
        // signs with the private key of the same pair (self-signed), which
        // is why that key was made with Certificate Sign.
        CertifyCall<CertifyResponse> certify = client.certify(publicKey);
        if (forCosmian()) {
            // A vendor's attribute is added as the item it is.
            certify.attribute(cosmianSubject(commonName));
        } else {
            // KMIP 2.x: the subject is one attribute per field.
            certify.attribute(Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509))
                .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_CN, commonName))
                .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_O, "Example"))
                .attribute(Item.text(Tag.CERTIFICATE_SUBJECT_C, "ES"));
        }
        Id certificate = certify.send().uniqueIdentifier();
        System.out.println("issued certificate " + certificate);
        return certificate;
    }

    static void show(Client client, Id certificate) {
        // A certificate is a managed object like a key: Get returns it, in DER.
        GetResponse got = client.get(certificate).send();
        if (got.objectType() != ObjectType.CERTIFICATE) {
            throw new IllegalStateException(certificate + " is not a certificate");
        }
        Item value = got.object().child(Tag.CERTIFICATE_VALUE);
        printPem(value != null ? value.bytesValue() : new byte[0]);
    }

    static void withKeyPair(Client client) {
        CreateKeyPairResponse pair = client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN)
            .usage(CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
                CryptographicUsageMask.VERIFY)
            .send();
        Id privateKey = pair.privateKeyUniqueIdentifier();
        Id publicKey = pair.publicKeyUniqueIdentifier();
        Id certificate = null;
        try {
            certificate = example(client, privateKey, publicKey);
            show(client, certificate);
        } finally {
            Common.retire(client, certificate);
            Common.retire(client, privateKey);
            Common.retire(client, publicKey);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(Certificate::withKeyPair));
    }
}
