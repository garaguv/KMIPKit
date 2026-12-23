import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * The first request: connect, have the server make a key, read it back and
 * destroy it.
 *
 * <p>This file is a whole program and uses nothing of the other examples, so
 * that it can be copied as the main class of a new project.
 *
 * <pre>
 * KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *     java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.2.0.jar Quickstart.java
 * </pre>
 *
 * <p>With a server this library has a profile for, name it in KMIP_PROFILE,
 * the product and then its version: {@code KMIP_PROFILE="Cosmian KMS 5.30.0"}.
 * Without one the client speaks standard KMIP.
 */
public final class Quickstart {
    private Quickstart() {}

    public static void main(String[] arguments) {
        try {
            run();
        } catch (KmipException error) {
            // An error says what happened; its hint, what may fix it.
            System.err.println("error: " + error.getMessage());
            if (error.hint() != null) {
                System.err.println("hint: " + error.hint());
            }
            System.exit(1);
        }
    }

    static void run() {
        // Where the server is, from the environment.
        String host = System.getenv().getOrDefault("KMIP_HOST", "localhost");
        int port = Integer.parseInt(System.getenv().getOrDefault("KMIP_PORT", "5696"));
        ClientOptions options = new ClientOptions().host(host).port(port);

        // Whom to trust (the authority that signed the server's certificate)
        // and who we are (a client certificate and its private key).
        String ca = System.getenv("KMIP_CA");
        if (ca != null) {
            options.caFile(Path.of(ca));
        }
        String certificate = System.getenv("KMIP_CERT");
        String key = System.getenv("KMIP_KEY");
        if (certificate != null && key != null) {
            options.certificateFile(Path.of(certificate)).keyFile(Path.of(key));
        }

        // The server's product and version, if it does not follow KMIP in
        // everything: its profile sets what the client must do for it. A
        // profile the library does not have is an error here, before
        // anything is sent. Without one the client speaks standard KMIP.
        //   options.profile(Profile.find("Cosmian KMS", "5.30.0"));
        String profile = System.getenv("KMIP_PROFILE");
        if (profile != null) {
            int space = profile.lastIndexOf(' ');
            options.profile(Profile.find(space < 0 ? profile : profile.substring(0, space),
                space < 0 ? "" : profile.substring(space + 1)));
        }

        // Connecting agrees on a KMIP version both ends speak. The
        // connection is closed when the try block ends.
        try (Client client = Client.connect(options)) {
            System.out.println("connected, speaking KMIP " + client.version());

            // The server makes a 256-bit AES key and answers with its
            // identifier. A shortcut starts the request, its methods add to
            // it, send() sends it: the same names as Rust's.
            Id id = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .send()
                .uniqueIdentifier();
            System.out.println("created " + id);

            try {
                // Get returns the object. The array is this program's copy of
                // the key: it erases it when it is done with it.
                GetResponse got = client.get(id).send();
                byte[] bytes = client.keyBytes(got.object());
                System.out.println("read it back: " + bytes.length + " bytes of key");
                Arrays.fill(bytes, (byte) 0);
            } finally {
                // Also if what is above fails.
                client.destroy(id).send();
                System.out.println("destroyed " + id);
            }
        }
    }
}
