import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.EventKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.RewrapReport;
import io.github.kmipkit.SealedInfo;
import io.github.kmipkit.spec.CryptographicUsageMask;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Envelope encryption: seal data here with a key of its own, used once,
 * that a key of the KMS protects. The KMS sees 32 bytes per message, never
 * the data, and its key never leaves it.
 *
 * <p>The context ("table=users;column=iban") is not stored: data opens only
 * with the context it was sealed with. Many values then share a data key,
 * for fewer calls to the KMS. Then the KMS key is rotated: a folder of
 * sealed files moves to a new KMS key with {@code rewrapFiles}.
 * docs/envelope.md says when to use this, and how.
 */
public final class EnvelopeExample {
    private EnvelopeExample() {}

    static void example(Client client, Id key) {
        byte[] iban = "ES91 2100 0418 4502 0005 1332".getBytes(StandardCharsets.UTF_8);
        byte[] context = "table=users;column=iban".getBytes(StandardCharsets.UTF_8);
        try (Envelope envelope = new Envelope(key)) {
            // One Encrypt of the KMS: it encrypts the data key, not the data.
            byte[] sealed = envelope.seal(client, iban, context);
            // What the sealed data says of itself, without the KMS.
            SealedInfo info = Envelope.info(sealed);
            String named = info.key().equals(key.text()) ? "created here" : info.key();
            System.out.println(iban.length + " bytes sealed to " + sealed.length + ", under the KMS key " + named);

            // One Decrypt of the KMS. The array is the program's to erase.
            byte[] opened = envelope.open(client, sealed, context);
            System.out.println("opened: " + new String(opened, StandardCharsets.UTF_8));
            Arrays.fill(opened, (byte) 0);

            // The suite 2: the nonces are made inside the cryptographic module.
            // Any envelope reads both suites. docs/envelope.md says when to use it.
            try (Envelope second = new Envelope(key).suite(2)) {
                opened = envelope.open(client, second.seal(client, iban, context), context);
            }
            System.out.println("with suite 2: " + opened.length + " bytes open too");
            Arrays.fill(opened, (byte) 0);

            // With another context it does not open.
            try {
                envelope.open(client, sealed, "table=users;column=name".getBytes(StandardCharsets.UTF_8));
                throw new IllegalStateException("sealed data opened with another context");
            } catch (KmipException moved) {
                if (moved.kind() != ErrorKind.INTEGRITY) {
                    throw moved;
                }
                System.out.println("with another context: " + moved.kind());
            }
        }
    }

    /**
     * A program that seals many values: they share a data key for up to 1000
     * values, 16 MiB or 5 minutes, and the keys it opened are kept as long.
     * What that costs in safety is in docs/envelope.md.
     */
    static void manyValues(Client client, Id key) {
        try (Envelope envelope = new Envelope(key)
                .reuseDataKey(1000, Duration.ofMinutes(5))
                .reuseDataKeyBytes(16 * 1024 * 1024)
                .cacheDataKeys(100, Duration.ofMinutes(5))) {
            AtomicInteger calls = new AtomicInteger();
            client.setTrace(event -> {
                if (event.kind() == EventKind.CALL) {
                    calls.incrementAndGet();
                }
            });
            byte[] iban = "ES91 2100 0418".getBytes(StandardCharsets.UTF_8);
            for (int row = 0; row < 100; row++) {
                // Each value still has its own context, and a key derived for it.
                byte[] context = ("users.iban." + row).getBytes(StandardCharsets.UTF_8);
                envelope.open(client, envelope.seal(client, iban, context), context);
            }
            System.out.println("100 values sealed and opened with " + calls + " calls to the KMS");
            // When the KMS key is revoked, do not wait the 5 minutes.
            envelope.clearDataKeys();
        }
    }

    /**
     * After a rotation of the KMS key: sealed files move from the {@code old}
     * key to the {@code newKey}, in place. Only the data keys are encrypted
     * again.
     */
    static void rotateFiles(Client client, Id old, Id newKey) throws IOException {
        Path folder = Files.createTempDirectory("kmipkit-envelope-files");
        List<Path> files = List.of(folder.resolve("a.sealed"), folder.resolve("b.sealed"));
        try {
            try (Envelope sealing = new Envelope(old)) {
                for (Path file : files) {
                    Files.write(file, sealing.seal(client, "a backup".getBytes(StandardCharsets.UTF_8),
                        "backups".getBytes(StandardCharsets.UTF_8)));
                }
            }
            // The new key seals; the old one is still accepted, to open what it sealed.
            try (Envelope envelope = new Envelope(newKey).accept(old)) {
                RewrapReport report = envelope.rewrapFiles(client, files);
                System.out.println("rewrap_files: " + report.rewrapped() + " rewrapped, "
                    + report.failed().size() + " failed");
                // A second run (as after a stop) finds by their header that they are done.
                RewrapReport again = envelope.rewrapFiles(client, files);
                System.out.println("again: " + again.rewrapped() + " rewrapped, " + again.already()
                    + " already done");
            }
        } finally {
            for (Path file : files) {
                Files.deleteIfExists(file);
            }
            Files.deleteIfExists(folder);
        }
    }

    /** An Active AES key that may Encrypt and Decrypt: a KMS key. */
    static Id kmsKey(Client client, String what) {
        Id key = Common.createAesKey(client, Common.uniqueName(what),
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT);
        try {
            client.activate(key).send();
        } catch (RuntimeException e) {
            Common.retire(client, key);
            throw e;
        }
        return key;
    }

    static void withKey(Client client) {
        Id key = kmsKey(client, "envelope");
        try {
            example(client, key);
            manyValues(client, key);
            Id newKey = kmsKey(client, "envelope-new");
            try {
                rotateFiles(client, key, newKey);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } finally {
                Common.retire(client, newKey);
            }
        } finally {
            Common.retire(client, key);
        }
    }

    public static void main(String[] arguments) {
        System.exit(Common.run(EnvelopeExample::withKey));
    }
}
