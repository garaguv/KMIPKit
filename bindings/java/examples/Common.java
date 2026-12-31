import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.ConnectionMode;
import io.github.kmipkit.Event;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Profile;
import io.github.kmipkit.Structures;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * What every example shares: where the server is, and what to do when a
 * call fails. Not an example itself.
 *
 * <p>The server is named with environment variables, so that the examples
 * run against any KMIP server without editing them:
 *
 * <pre>
 * KMIP_HOST              Host name of the server.            localhost
 * KMIP_PORT              Port.                               5696
 * KMIP_CA                PEM file with the authority that    the system's
 *                        signed the server's certificate.
 * KMIP_CERT, KMIP_KEY    PEM files with the client           none
 *                        certificate and its key.
 * KMIP_CONNECTION        "per-request" opens a connection    one that
 *                        for each request, for a server      stays open
 *                        that closes it after each answer.
 * KMIP_TRACE             Set to anything to print every      off
 *                        message exchanged.
 * KMIP_PROFILE           The server's profile: the product,  none
 *                        then its version ("Cosmian KMS
 *                        5.30.0"). None: standard KMIP.
 * </pre>
 */
final class Common {
    private Common() {}

    /** An example: what it does with a connected client. */
    interface Example {
        void run(Client client);
    }

    /** A variable of the environment, or null if it is not set or is empty. */
    static String variable(String name) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** The trace function of KMIP_TRACE: every event, as text, to stderr. */
    static void trace(Event event) {
        System.err.println(event.text());
    }

    /**
     * How to connect to the server the environment names. Connect.java does
     * the same step by step.
     */
    static ClientOptions options() {
        return standardOptions().profile(profile());
    }

    /** {@link #options()} without a profile, whatever KMIP_PROFILE says: standard KMIP. */
    static ClientOptions standardOptions() {
        String host = variable("KMIP_HOST");
        ClientOptions options = new ClientOptions().host(host != null ? host : "localhost");
        String ca = variable("KMIP_CA");
        if (ca != null) {
            options.caFile(Path.of(ca));
        }
        String certificate = variable("KMIP_CERT");
        String key = variable("KMIP_KEY");
        if (certificate != null && key != null) {
            options.certificateFile(Path.of(certificate)).keyFile(Path.of(key));
        }
        String port = variable("KMIP_PORT");
        if (port != null) {
            options.port(port(port));
        }
        String connection = variable("KMIP_CONNECTION");
        if ("per-request".equals(connection)) {
            options.connection(ConnectionMode.PER_REQUEST);
        } else if (connection != null && !connection.equals("persistent")) {
            System.err.println("KMIP_CONNECTION is persistent or per-request, not " + connection);
            System.exit(2);
        }
        if (variable("KMIP_TRACE") != null) {
            options.trace(Common::trace);
        }
        return options;
    }

    /**
     * The profile KMIP_PROFILE names, or null if it is not set. A profile the
     * library does not have is a {@link KmipException} that says why.
     */
    static Profile profile() {
        String named = variable("KMIP_PROFILE");
        if (named == null) {
            return null;
        }
        int space = named.lastIndexOf(' ');
        return Profile.find(space < 0 ? named : named.substring(0, space),
            space < 0 ? "" : named.substring(space + 1));
    }

    /** KMIP_PORT as a number, or the program ends saying why. */
    static int port(String text) {
        try {
            int port = Integer.parseInt(text);
            if (port > 0 && port < 65536) {
                return port;
            }
        } catch (NumberFormatException notANumber) {
            // Said below.
        }
        System.err.println("KMIP_PORT is not a port number: " + text);
        System.exit(2);
        return 0;
    }

    /**
     * The name the specification gives to a value of the enumeration that
     * the tag holds ("Create" for Tag.OPERATION and Operation.CREATE), or "?"
     * for a value the standard does not define (a vendor's own).
     */
    static String nameOf(int tag, int value) {
        String name = Kmip.valueName(tag, value);
        return name != null ? name : "?";
    }

    /** The names of the values of a list, separated by commas. */
    static String names(int tag, List<Integer> values) {
        List<String> names = new ArrayList<>();
        for (int value : values == null ? List.<Integer>of() : values) {
            names.add(nameOf(tag, value));
        }
        return String.join(", ", names);
    }

    /**
     * Says why a call failed: the kind of error, what happened, what the
     * server gave as its reason if it was the server that refused, and, when
     * the library knows, what may fix it. Gives the exit code.
     */
    static int report(KmipException error) {
        System.err.println("error (" + error.kind() + "): " + error.getMessage());
        if (error.resultReason() != 0) {
            System.err.println("result reason: " + nameOf(Tag.RESULT_REASON, error.resultReason()));
        }
        if (error.hint() != null) {
            System.err.println("hint: " + error.hint());
        }
        return 1;
    }

    /** Connects and runs an example, reporting its error if it fails; the exit code. */
    static int run(Example example) {
        try (Client client = Client.connect(options())) {
            example.run(client);
        } catch (KmipException error) {
            return report(error);
        }
        return 0;
    }

    /** A name no other run of the examples uses. */
    static String uniqueName(String what) {
        return "kmipkit-example-" + what + "-" + ProcessHandle.current().pid();
    }

    /**
     * Why an object is revoked: the <em>Revocation Reason</em> structure,
     * which {@code Structures} builds from its code and message. The
     * examples always give the same code.
     */
    static Item revocationReason(String message) {
        return Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, message);
    }

    /**
     * Creates an AES key of 256 bits called {@code name} that may do what
     * {@code usage} says (CryptographicUsageMask), and gives its identifier.
     * KeyLifecycle.java does the same step by step.
     */
    static Id createAesKey(Client client, String name, int usage) {
        return client.createAesKey(256, KeyPurpose.ENCRYPT).name(name).usage(usage).send().uniqueIdentifier();
    }

    /**
     * Removes an object from the server whatever state it is in, so that an
     * example leaves nothing behind: {@code client.retire} revokes it if it
     * is Active, then destroys it. KeyLifecycle.java shows it too. If the
     * server refuses that, it is asked again without a reason, which KMIP 3.0
     * lets a <em>Deactivate</em> leave out. Null is accepted: an object that
     * was never created.
     */
    static void retire(Client client, Id identifier) {
        if (identifier == null) {
            return;
        }
        try {
            client.retire(identifier, revocationReason(null)).send();
        } catch (KmipException error) {
            try {
                client.deactivate(identifier).send();
            } catch (KmipException refused) {
                // It may be out of use already: Destroy says it.
            }
            try {
                client.destroy(identifier).send();
            } catch (KmipException refused) {
                System.err.println("could not destroy " + identifier + ": " + error.getMessage());
            }
        }
    }
}
