import io.github.kmipkit.Attributes;
import io.github.kmipkit.Connection;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Handler;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Listener;
import io.github.kmipkit.ListenerOptions;
import io.github.kmipkit.NotifyRequest;
import io.github.kmipkit.PutRequest;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Be the end a KMIP server sends requests to: accept the connections it
 * opens and answer its <em>Put</em>, <em>Notify</em>, <em>Query</em> and
 * <em>Discover Versions</em>.
 *
 * <p>A server pushes objects (<em>Put</em>) and tells that attributes changed
 * (<em>Notify</em>) to clients that listen for it. The program says what to
 * do with those two; the library answers the rest and writes the responses.
 *
 * <pre>
 * KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
 *     java --enable-native-access=ALL-UNNAMED -cp kmipkit-1.6.1.jar ListenerExample.java
 * </pre>
 *
 * <pre>
 * KMIP_LISTEN            Address and port to listen on.        127.0.0.1:5696
 * KMIP_CERT, KMIP_KEY    PEM files with the certificate this   required
 *                        end presents and its key.
 * KMIP_CA                PEM file with the authority that      required
 *                        signed the certificates of the
 *                        servers to accept.
 * KMIP_SERVER_NAME       The name their certificate must be    any of that
 *                        for.                                  authority
 * </pre>
 *
 * <p>It runs until it is stopped. It uses nothing of the other examples.
 */
public final class ListenerExample {
    private ListenerExample() {}

    /**
     * What this program does with an object a server pushes: it prints it. A
     * real one would store it. Returning tells the server we have it;
     * throwing a KmipRefusal would refuse it.
     */
    static void onPut(PutRequest put) {
        // The object is an item: a Symmetric Key, with its Key Material
        // somewhere inside. The array is this program's copy of the key.
        Item material = put.object().find(Tag.KEY_MATERIAL);
        byte[] bytes = material != null ? material.bytesValue() : null;
        int length = bytes != null ? bytes.length : 0;
        System.out.println("put: " + put.uniqueIdentifier()
            + " (" + Kmip.valueName(Tag.PUT_FUNCTION, put.putFunction())
            + ", " + Kmip.tagName(put.object().tag())
            + ", " + length + " bytes of key)");
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** A real program would drop its copy of what changed. */
    static void onNotify(NotifyRequest notification) {
        // The new values; null if the server sent none.
        Attributes changed = notification.attributes();
        System.out.println("notify: " + notification.uniqueIdentifier()
            + " (" + (changed != null ? changed.size() : 0) + " attributes changed, "
            + notification.deletedAttributes().size() + " deleted)");
    }

    static Path required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isEmpty()) {
            System.err.println("error: " + name + " is not set");
            System.exit(1);
        }
        return Path.of(value);
    }

    static void example() {
        String address = System.getenv().getOrDefault("KMIP_LISTEN", "127.0.0.1:5696");

        // Like any TLS server, the listener presents a certificate. It accepts
        // only servers whose own certificate is signed by the authority given
        // and, if that authority signs others too, is for the name of the
        // server: what arrives here is key material to trust.
        ListenerOptions options = new ListenerOptions(address)
            .certificateFile(required("KMIP_CERT"))
            .keyFile(required("KMIP_KEY"))
            .caFile(required("KMIP_CA"));
        String serverName = System.getenv("KMIP_SERVER_NAME");
        if (serverName != null) {
            options.serverNames(serverName);
        }
        Handler handler = new Handler()
            .onPut(ListenerExample::onPut)
            .onNotify(ListenerExample::onNotify);

        try (Listener listener = Listener.bind(options)) {
            String host = address.substring(0, address.lastIndexOf(':'));
            System.out.println("listening on " + host + ":" + listener.port());
            while (true) {
                Connection connection;
                try {
                    connection = listener.accept();
                } catch (KmipException error) {
                    if (error.kind() == ErrorKind.TIMEOUT) {
                        // Nobody connected in the accept timeout (5 minutes
                        // unless told otherwise): accept again.
                        continue;
                    }
                    if (error.kind() == ErrorKind.LISTENER_CLOSED) {
                        // Another thread closed it: the end of accepting.
                        return;
                    }
                    if (error.kind() != ErrorKind.TLS) {
                        throw error;
                    }
                    // A peer that was not accepted: the listener is still usable.
                    System.err.println("not accepted: " + error.getMessage());
                    continue;
                }
                try (connection) {
                    System.out.println("connection from " + connection.peer());
                    // Answers every request until the server closes the connection.
                    System.out.println("the connection ended: " + connection.serve(handler));
                } catch (KmipException error) {
                    System.err.println("the connection failed: " + error.getMessage());
                }
            }
        }
    }

    public static void main(String[] arguments) {
        try {
            example();
        } catch (KmipException error) {
            System.err.println("error: " + error.getMessage());
            System.exit(1);
        }
    }
}
