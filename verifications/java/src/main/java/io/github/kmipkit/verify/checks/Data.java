package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Id;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Session;
import java.util.Arrays;
import java.util.List;

/**
 * What a program does with the envelope besides sealing: the columns of a
 * database, the index to find them by (docs/field-encryption.md,
 * docs/blind-index.md), and a secret of its configuration read from the server
 * (docs/config-secrets.md). The converter of JPA and the secrets of a
 * configuration are of the Spring Boot starter, which this program has not:
 * the columns are tried as docs/java/envelope.md seals them.
 *
 * <p>The counterpart of verifications/rust/src/checks/data.rs.
 */
public final class Data {
    private Data() {}

    private static final byte[] IBAN = Kit.text("ES9121000418450200051332");
    private static final byte[] COLUMN = Kit.text("users.iban");
    private static final byte[] PASSWORD = Kit.text("contraseña de la base de datos");

    public static void run(Session s) {
        s.checkIf(Area.FIELDS, "Columns: a value opens in its column and in no other", "a text in users.iban",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.NEEDS, Data::columnsOnlyTheirs);
        s.checkIf(Area.FIELDS, "Columns: values moved to another KMS key", "a value of the old key, and one of the new",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
            Envelopes.NEEDS, Data::columnsMoved);
        // The common case blind_index_with_a_new_key.
        s.checkIf(Area.BLIND_INDEX, "Blind index: a new key, opened twice", "the bytes 61 00 ff, and 61",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.NEEDS, Data::indexOpenedTwice);
        s.checkIf(Area.BLIND_INDEX, "Blind index: its key moved to another KMS key", "the fingerprints do not change",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt (twice)",
            Envelopes.NEEDS, Data::indexMoved);
        s.checkIf(Area.SECRETS, "Secrets: one by its Name", "a password",
            "Register (Secret Data, Name); Locate (Name); Get", List.of("Register", "Locate", "Get"), s1 -> {
                String name = s1.name();
                registerPassword(s1, name);
                List<Id> found =
                    s1.go("Locate", new LocateRequest().attributes(new Attributes().addName(name))).uniqueIdentifiers();
                Session.ensure(found.size() == 1,
                    () -> "Locate found " + found.size() + " objects of a name that one has");
                isThePassword(s1, Kit.text(found.get(0)));
            });
        s.checkIf(Area.SECRETS, "Secrets: one by its identifier", "a password", "Register (Secret Data, Name); Get",
            List.of("Register", "Get"), s1 -> isThePassword(s1, registerPassword(s1, s1.name())));
        s.notRun(Area.SECRETS, "Secrets: a revoked one is refused", "a password",
            "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
            "the Spring Boot starter does it, which is not in this program");
    }

    // ---- Columns

    private static void columnsOnlyTheirs(Session s) throws Fail {
        try (Envelope envelope = new Envelope(Envelopes.kmsKey(s))) {
            byte[] stored = Envelopes.step(s, "Seal", c -> envelope.seal(c, IBAN, COLUMN));
            reads(s, "Open", envelope, stored, "read");
            Envelopes.refused(s, "Open in another column", c -> envelope.open(c, stored, Kit.text("users.phone")));
        }
    }

    private static void columnsMoved(Session s) throws Fail {
        String oldKey = Envelopes.kmsKey(s);
        String newKey = Envelopes.kmsKey(s);
        // While they are moved, the program reads both and writes the new.
        try (Envelope before = new Envelope(oldKey); Envelope during = new Envelope(newKey).accept(oldKey);
                Envelope after = new Envelope(newKey)) {
            byte[] stored = Envelopes.step(s, "Seal", c -> before.seal(c, IBAN, COLUMN));
            reads(s, "Open with either key", during, stored, "read");
            byte[] moved = Envelopes.step(s, "Rewrap", c -> before.rewrap(c, stored, newKey));
            reads(s, "Open with the new key", after, moved, "moved");
        }
    }

    private static void reads(Session s, String step, Envelope envelope, byte[] stored, String what) throws Fail {
        byte[] read = Envelopes.step(s, step, c -> envelope.open(c, stored, COLUMN));
        Session.ensure(Arrays.equals(read, IBAN), () -> "the value " + what + " is not the one written");
    }

    // ---- The blind index

    private static byte[] newIndexKey(Session s, Envelope envelope) throws Fail {
        return Envelopes.step(s, "Make the key of the index", c -> BlindIndex.newKey(envelope, c));
    }

    private static BlindIndex openIndex(Session s, Envelope envelope, byte[] sealed) throws Fail {
        return Envelopes.step(s, "Open the key of the index", c -> new BlindIndex(envelope, c, sealed, COLUMN));
    }

    private static void indexOpenedTwice(Session s) throws Fail {
        try (Envelope envelope = new Envelope(Envelopes.kmsKey(s))) {
            byte[] sealed = newIndexKey(s, envelope);
            try (BlindIndex one = openIndex(s, envelope, sealed); BlindIndex again = openIndex(s, envelope, sealed)) {
                byte[] value = {0x61, 0, (byte) 0xff};
                String made = one.fingerprint(value);
                Session.ensure(made.length() == 64, () -> "a fingerprint of " + made.length() + " characters, not 64");
                Session.ensure(made.equals(again.fingerprint(value)), "the same value has two fingerprints");
                Session.ensure(!made.equals(one.fingerprint(new byte[] {0x61})),
                    "two values have the same fingerprint");
            }
        }
    }

    private static void indexMoved(Session s) throws Fail {
        String oldKey = Envelopes.kmsKey(s);
        String newKey = Envelopes.kmsKey(s);
        try (Envelope old = new Envelope(oldKey); Envelope envelope = new Envelope(newKey)) {
            byte[] sealed = newIndexKey(s, old);
            byte[] moved = Envelopes.step(s, "Rewrap", c -> old.rewrap(c, sealed, newKey));
            try (BlindIndex before = openIndex(s, old, sealed); BlindIndex after = openIndex(s, envelope, moved)) {
                Session.ensure(before.fingerprint(IBAN).equals(after.fingerprint(IBAN)),
                    "the fingerprint is another with the key moved");
            }
        }
    }

    // ---- Secrets of the configuration

    /** A password in the server, by this name. */
    private static String registerPassword(Session s, String name) throws Fail {
        String id = Kit.text(s.go("Register", new RegisterRequest().objectType(ObjectType.SECRET_DATA)
            .attributes(new Attributes().addName(name).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.DERIVE_KEY))
            .object(Objects.passwordObject(KeyFormatType.RAW, PASSWORD))).uniqueIdentifier());
        s.track(id);
        return id;
    }

    private static void isThePassword(Session s, String id) throws Fail {
        Session.ensure(Arrays.equals(Kit.bytesOf(s, id, ObjectType.SECRET_DATA), PASSWORD),
            "the secret read is not the one registered");
    }
}
