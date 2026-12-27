import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Structures;
import io.github.kmipkit.agility.CentralServer;
import io.github.kmipkit.agility.Change;
import io.github.kmipkit.agility.Connection;
import io.github.kmipkit.agility.Source;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * What the examples share: how to connect to the server the environment
 * names, as the examples of the core do (KMIP_HOST, KMIP_PORT, KMIP_CA,
 * KMIP_CERT, KMIP_KEY), a unique name, how to leave nothing behind, and the
 * central server of the examples that have one.
 */
final class Common {
    private Common() {}

    /** A variable of the environment, or null if it is not set or is empty. */
    static String variable(String name) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? null : value;
    }

    /** A variable that must be set, as a path; the program ends if it is not. */
    static Path required(String name) {
        String value = variable(name);
        if (value == null) {
            System.err.println("error: " + name + " is not set");
            System.exit(1);
        }
        return Path.of(value);
    }

    /** How to connect to the server the environment names. */
    static ClientOptions options() {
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
            options.port(Integer.parseInt(port));
        }
        return options;
    }

    /**
     * {@code text} with its control and format characters escaped: text of
     * another program or of a KMS may hold anything, and it goes to a
     * terminal.
     */
    static String escaped(String text) {
        return Pattern.compile("[\\p{C}\\p{Zl}\\p{Zp}]").matcher(text)
            .replaceAll(found -> String.format("\\\\u{%x}", found.group().codePointAt(0)));
    }

    /** A name no other run of the example has. */
    static String uniqueName(String what) {
        return "kmipkit-example-" + what + "-" + ProcessHandle.current().pid();
    }

    /** A symmetric key of {@code algorithm}, written by the program, not by a recipe. */
    static CreateRequest symmetricKey(int algorithm, int length) {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length));
    }

    /** Removes an object from the server whatever state it is in; null is accepted. */
    static void retire(Client client, Id identifier) {
        if (identifier == null) {
            return;
        }
        try {
            client.retire(identifier, Structures.revocationReason(
                RevocationReasonCode.CESSATION_OF_OPERATION, null)).send();
        } catch (KmipException error) {
            System.err.println("could not destroy " + identifier + ": " + error.getMessage());
        }
    }

    /** The sample policy: the examples run from the root of the repository. */
    static String sample() throws IOException {
        return Files.readString(Path.of("docs/agility/samples/payments.yaml"));
    }

    /**
     * Puts {@code text} in {@code file} of the folder as a whole: written
     * apart, then renamed over the old one, so that nobody reads half of it.
     * Windows refuses that while someone reads the old one, as a central
     * server does every second: it is tried again for a second.
     */
    static void write(Path folder, String file, String text) throws IOException, InterruptedException {
        Path temporary = folder.resolve("." + file + ".new");
        Files.writeString(temporary, text);
        for (int tries = 0; ; tries++) {
            try {
                Files.move(temporary, folder.resolve(file), StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (FileSystemException inUse) {
                if (tries == 100) {
                    throw inUse;
                }
                Thread.sleep(10);
            }
        }
    }

    /** What an example does in a folder. */
    interface InFolder {
        void run(Path folder) throws IOException, InterruptedException;
    }

    /** Runs {@code example} with a new folder, removed after; a real central server is given one. */
    static void inFolder(String name, InFolder example) throws IOException, InterruptedException {
        Path folder = Files.createTempDirectory("kmipkit-example-" + name);
        try {
            example.run(folder);
        } finally {
            List<Path> left;
            try (Stream<Path> files = Files.walk(folder)) {
                left = files.sorted(Comparator.reverseOrder()).toList();
            }
            for (Path path : left) {
                Files.deleteIfExists(path);
            }
        }
    }

    /**
     * A central server of {@code folder} on a free port, which reads it five
     * times a second. Its certificate, for localhost, is that of CENTRAL_CERT
     * and CENTRAL_KEY; it asks the programs for one signed by the authority
     * of KMIP_CA.
     */
    static CentralServer central(Path folder) {
        return CentralServer.builder(folder, required("CENTRAL_CERT"), required("CENTRAL_KEY"), required("KMIP_CA"))
            .address("127.0.0.1:0").every(Duration.ofMillis(200)).start();
    }

    /** What the program reads its policies from: {@code central}, with the certificate of KMIP_CERT. */
    static Source source(CentralServer central) {
        return Source.central(new Connection("localhost").port(central.port())
            .caFile(required("KMIP_CA")).identityFiles(required("KMIP_CERT"), required("KMIP_KEY")));
    }

    /** Waits until the program listens to the server. */
    static void waitListening(CentralServer central) throws InterruptedException {
        for (int tries = 0; tries < 100; tries++) {
            if (central.status().contains("\"connected\": true")) {
                return;
            }
            Thread.sleep(100);
        }
        throw new IllegalStateException("the program does not listen");
    }

    /** Waits for the next change the store tells, which must be of {@code kind}. */
    static Change expect(BlockingQueue<Change> changes, Change.Kind kind) throws InterruptedException {
        Change change = changes.poll(10, TimeUnit.SECONDS);
        if (change == null || change.kind() != kind) {
            throw new IllegalStateException("expected " + kind + ", and the store told " + change);
        }
        return change;
    }
}
