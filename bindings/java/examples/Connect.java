import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.DiscoverVersionsRequest;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.ProtocolVersion;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.QueryResponse;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.List;

/**
 * Connect to a KMIP server with mutual TLS and ask it what it can do.
 *
 * <p>This is the first thing to run against a new server: if it works, the
 * certificates are right, and it prints which KMIP versions and operations
 * the server offers.
 *
 * <pre>
 * KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
 *     java --enable-native-access=ALL-UNNAMED -cp kmipkit.jar Connect.java
 * </pre>
 */
public final class Connect {
    private Connect() {}

    static void example() {
        String host = System.getenv().getOrDefault("KMIP_HOST", "localhost");

        // What is not set is the default of the library.
        ClientOptions options = new ClientOptions().host(host);

        // Mutual TLS: the client checks the server's certificate against an
        // authority, and proves who it is with a certificate of its own. Most
        // KMIP servers identify the user by that certificate.
        if (System.getenv("KMIP_CA") != null) {
            options.caFile(Path.of(System.getenv("KMIP_CA"))); // if not set, the authorities of the system
        }
        if (System.getenv("KMIP_CERT") != null && System.getenv("KMIP_KEY") != null) {
            options.certificateFile(Path.of(System.getenv("KMIP_CERT")))
                .keyFile(Path.of(System.getenv("KMIP_KEY")));
        }

        // TTLV over TLS on port 5696 is what every KMIP server offers. Others:
        //   options.port(9998).https(true)          messages in HTTPS requests
        //   options.encoding(Encoding.JSON)         JSON instead of TTLV
        //   options.version(KmipVersion.V2_1)      do not ask, speak this version
        //   options.credential(username, password)  a user name and password too
        //   options.groups("X25519MLKEM768:x25519")  a post-quantum key exchange first
        if (System.getenv("KMIP_PORT") != null) {
            options.port(Common.port(System.getenv("KMIP_PORT")));
        }

        // Connecting agrees on a KMIP version both ends speak. The
        // connection is closed when the try block ends.
        try (Client client = Client.connect(options)) {
            System.out.println("connected to " + host + ", speaking KMIP " + client.version());
            // What TLS agreed on: the group is a post-quantum one (X25519MLKEM768)
            // when both ends have OpenSSL 3.5 or something like it.
            client.tlsDetails().ifPresent(tls -> System.out.println("TLS: " + tls.version() + ", "
                + tls.cipherSuite().orElse("?") + ", group " + tls.group().orElse("none")));

            // A Protocol Version is a structure, read as an item;
            // ProtocolVersion reads it, and writes it as "2.1".
            List<ProtocolVersion> spoken = ProtocolVersion.all(
                client.discoverVersions(new DiscoverVersionsRequest()).protocolVersions());
            System.out.println("the server speaks KMIP "
                + String.join(", ", spoken.stream().map(ProtocolVersion::toString).toList()));

            QueryResponse answer = client.query(new QueryRequest().queryFunctions(List.of(
                QueryFunction.QUERY_SERVER_INFORMATION,
                QueryFunction.QUERY_OPERATIONS,
                QueryFunction.QUERY_OBJECTS)));
            if (answer.vendorIdentification() != null) {
                System.out.println("vendor: " + answer.vendorIdentification());
            }
            System.out.println("operations: " + Common.names(Tag.OPERATION, answer.operations()));
            System.out.println("object types: " + Common.names(Tag.OBJECT_TYPE, answer.objectTypes()));
        }
    }

    public static void main(String[] arguments) {
        try {
            example();
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
