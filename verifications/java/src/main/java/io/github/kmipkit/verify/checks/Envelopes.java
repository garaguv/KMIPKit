package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.RewrapReport;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Session;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Envelope encryption ({@link Envelope}, docs/envelope.md) against the
 * server: data sealed here with a data key that a KMS key protects with
 * Encrypt and Decrypt in AES-GCM, opened again, refused when changed, and
 * moved to another KMS key, one message or a folder of files at once. The
 * library does the work: a check that does not pass says what a program that
 * seals data cannot do on this server.
 *
 * <p>The counterpart of verifications/rust/src/checks/envelope.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */
public final class Envelopes {
    private Envelopes() {}

    private static final Area AREA = Area.AGILITY;

    /** The data the checks seal. */
    private static final byte[] PLAINTEXT = Kit.text("kmipkit envelope");
    /** The context the data is sealed with. */
    private static final byte[] CONTEXT = Kit.text("table=users;column=iban");

    public static void run(Session s) {
        s.check(AREA, "Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", s1 -> {
                try (Envelope envelope = new Envelope(kmsKey(s1))) {
                    byte[] sealed = seal(s1, envelope);
                    byte[] opened = step(s1, "Open", c -> envelope.open(c, sealed, CONTEXT));
                    Session.ensure(Arrays.equals(opened, PLAINTEXT), "the data opened is not the data sealed");
                }
            });
        s.check(AREA, "Envelope: a changed byte or another context is refused", "an Active AES-256 key",
            "Create; Activate; Encrypt; Decrypt (twice)", s1 -> {
                try (Envelope envelope = new Envelope(kmsKey(s1))) {
                    byte[] sealed = seal(s1, envelope);
                    refused(s1, "Open with another context", c -> envelope.open(c, sealed, Kit.text("another context")));
                    sealed[sealed.length - 1] ^= 1;
                    refused(s1, "Open of a changed byte", c -> envelope.open(c, sealed, CONTEXT));
                }
            });
        s.check(AREA, "Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt", s1 -> {
                String firstKey = kmsKey(s1);
                String secondKey = kmsKey(s1);
                try (Envelope first = new Envelope(firstKey); Envelope second = new Envelope(secondKey)) {
                    byte[] sealed = seal(s1, first);
                    byte[] rewrapped = step(s1, "Rewrap", c -> first.rewrap(c, sealed, secondKey));
                    byte[] opened = step(s1, "Open with the second key", c -> second.open(c, rewrapped, CONTEXT));
                    Session.ensure(Arrays.equals(opened, PLAINTEXT),
                        "the data opened after the rewrap is not the data sealed");
                }
            });
        s.check(AREA, "Envelope: rewrap of files, resumable with its journal",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); Decrypt", s1 -> {
                Path folder = Path.of(System.getProperty("java.io.tmpdir")).resolve(s1.name());
                try {
                    rewrapFiles(s1, folder);
                } finally {
                    delete(folder);
                }
            });
    }

    /**
     * Seals three files with one key, rewraps them to another, and runs the
     * rewrap again with the same journal.
     */
    private static void rewrapFiles(Session s, Path folder) throws Fail {
        String oldKey = kmsKey(s);
        String newKey = kmsKey(s);
        try (Envelope first = new Envelope(oldKey); Envelope moving = new Envelope(newKey).accept(oldKey)) {
            List<Path> files = new ArrayList<>();
            try {
                Files.createDirectories(folder);
                for (int index = 0; index < 3; index++) {
                    Path file = folder.resolve(index + ".sealed");
                    Files.write(file, seal(s, first));
                    files.add(file);
                }
            } catch (IOException e) {
                throw Fail.wrong("a sealed file: " + e.getMessage());
            }
            Path journal = folder.resolve("journal.txt");
            RewrapReport report = step(s, "Rewrap the files", c -> moving.rewrapFiles(c, files, journal));
            if (!report.failed().isEmpty()) {
                Map.Entry<Path, KmipException> one = report.failed().entrySet().iterator().next();
                throw Fail.wrong(report.failed().size() + " of the files failed, " + one.getKey() + ": "
                    + one.getValue().getMessage());
            }
            Session.ensure(report.rewrapped() == files.size(),
                () -> report.rewrapped() + " files rewrapped of " + files.size());
            RewrapReport again = step(s, "Rewrap the files again", c -> moving.rewrapFiles(c, files, journal));
            Session.ensure(again.rewrapped() == 0 && again.failed().isEmpty(),
                () -> "the second run rewrapped " + again.rewrapped() + " files and failed " + again.failed().size());
            byte[] sealed;
            try {
                sealed = Files.readAllBytes(files.get(0));
            } catch (IOException e) {
                throw Fail.wrong("a rewrapped file: " + e.getMessage());
            }
            byte[] opened = step(s, "Open with the new key", c -> moving.open(c, sealed, CONTEXT));
            Session.ensure(Arrays.equals(opened, PLAINTEXT), "a file opened after the rewrap is not the data sealed");
        }
    }

    private static void delete(Path folder) {
        if (!Files.exists(folder)) {
            return;
        }
        try (Stream<Path> paths = Files.walk(folder)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        } catch (IOException e) {
            // Only a temporary folder is left behind.
        }
    }

    /** An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends. */
    private static String kmsKey(Session s) throws Fail {
        return Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
    }

    private static byte[] seal(Session s, Envelope envelope) throws Fail {
        return step(s, "Seal", c -> envelope.seal(c, PLAINTEXT, CONTEXT));
    }

    @FunctionalInterface
    private interface Step<T> {
        T run(Client client);
    }

    /** A step of the envelope on the session's client. */
    private static <T> T step(Session s, String step, Step<T> call) throws Fail {
        Client client = s.client();
        try {
            return call.run(client);
        } catch (KmipException e) {
            throw Session.fail(step, s.keep(e));
        }
    }

    /** What must be refused as not authentic, and not for another reason. */
    private static void refused(Session s, String step, Step<byte[]> call) throws Fail {
        Client client = s.client();
        try {
            call.run(client);
        } catch (KmipException e) {
            if (s.keep(e).kind() == ErrorKind.INTEGRITY) {
                return;
            }
            throw Session.fail(step, e);
        }
        throw Fail.wrong(step + " was not refused");
    }
}
