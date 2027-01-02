package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.RegisterRequest;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Session;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * What a program does with the envelope besides sealing: the columns of a
 * database, the index to find them by (docs/field-encryption.md,
 * docs/blind-index.md), and a secret of its configuration read from the server
 * (docs/config-secrets.md). The converter of JPA is of the Spring Boot
 * starter, which this program has not: the columns are tried as
 * docs/java/envelope.md seals them.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/data.rs.
 */
public final class Data {
    private Data() {}

    private static final byte[] IBAN = Kit.text("ES9121000418450200051332");
    private static final byte[] COLUMN = Kit.text("users.iban");
    private static final byte[] PASSWORD = Kit.text("contraseña de la base de datos");

    public static void run(Session s) {
        // [data-field-encryption/a-value-opens-in-its-column-and-in-no]
        // A value that is encrypted for a column is decrypted for it, and is refused if it is moved
        // to another one.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(Area.FIELDS, "Columns: a value opens in its column and in no other", "a text in users.iban",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.NEEDS, Data::columnsOnlyTheirs);
        // [data-field-encryption/values-moved-to-another-kms-key]
        // Values of the old key and of the new one are decrypted after the column moves to another
        // key of the KMS.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(Area.FIELDS, "Columns: values moved to another KMS key", "a value of the old key, and one of the new",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
            Envelopes.NEEDS, Data::columnsMoved);
        // The common case blind_index_with_a_new_key.
        // [data-blind-index/a-new-key-opened-twice]
        // The same value has the same fingerprint when the key of the index is opened again, and
        // another value has another.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(Area.BLIND_INDEX, "Blind index: a new key, opened twice", "the bytes 61 00 ff, and 61",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.NEEDS, Data::indexOpenedTwice);
        // [data-blind-index/its-key-moved-to-another-kms-key]
        // The fingerprints do not change when the key of the index is protected by another key of
        // the KMS.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <IVLength type="Integer" value="96"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString"
        //         value="4B4B45560101000000010000"/>
        //   </RequestPayload>
        s.checkIf(Area.BLIND_INDEX, "Blind index: its key moved to another KMS key", "the fingerprints do not change",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt (twice)",
            Envelopes.NEEDS, Data::indexMoved);
        // [data-secrets/one-by-its-name]
        // A setting that names a secret by its Name has the value of the KMS.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.checkIf(Area.SECRETS, "Secrets: one by its Name", "a password",
            "Register (Secret Data, Name); Locate (Name); Get", List.of("Register", "Locate", "Get"), s1 -> {
                String name = s1.name();
                registerPassword(s1, name);
                List<Id> found = Operations.listOf(
                    s1.go("Locate", new LocateRequest().attributes(new Attributes().addName(name))).uniqueIdentifiers());
                Session.ensure(found.size() == 1,
                    () -> "Locate found " + found.size() + " objects of a name that one has");
                isThePassword(s1, Kit.text(found.get(0)));
            });
        // [data-secrets/one-by-its-identifier]
        // A setting that names a secret by its identifier has the value of the KMS.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.checkIf(Area.SECRETS, "Secrets: one by its identifier", "a password", "Register (Secret Data, Name); Get",
            List.of("Register", "Get"), s1 -> isThePassword(s1, registerPassword(s1, s1.name())));
        // [data-secrets/a-revoked-one-is-refused]
        // A secret that was revoked is not given, and the error says why.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //   </RequestPayload>
        s.checkIf(Area.SECRETS, "Secrets: a revoked one is refused", "a password",
            "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
            List.of("Register", "Activate", "Revoke", "Locate", "Get Attributes"), Data::revoked);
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
        return Envelopes.step(s, "Make the key of the index", c -> BlindIndex.newKeyForAnyColumn(envelope, c));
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

    private static final String REVOKED = ": it was revoked or destroyed";

    private static void revoked(Session s) throws Fail {
        String name = s.name();
        String id = registerPassword(s, name);
        Kit.activate(s, id);
        Kit.revoke(s, id, RevocationReasonCode.CESSATION_OF_OPERATION);
        String reference = "name=" + name;
        try {
            secret(s.client(), reference);
        } catch (IllegalStateException refused) {
            if (refused.getCause() instanceof KmipException failure) {
                throw Session.fail("Read the secret", s.keep(failure));
            }
            Session.ensure((reference + REVOKED).equals(refused.getMessage()), refused::getMessage);
            return;
        }
        throw Fail.wrong("a secret that was revoked was read");
    }

    /** The method that docs/java/keys.md gives to copy (bindings/java/examples/ConfigSecret.java). */
    private static String secret(Client client, String reference) {
        byte[] value;
        try {
            Id id = Id.of(reference);
            if (reference.startsWith("name=")) {
                List<Id> found = client.locate().name(reference.substring("name=".length())).send().uniqueIdentifiers();
                int count = found == null ? 0 : found.size();
                if (count != 1) {
                    throw new IllegalStateException(reference + ": the KMS has " + count + " objects with that name");
                }
                id = found.get(0);
            }
            var read = client.getAttributes(id).attribute(Tag.STATE).send();
            // Set apart, and not an error, with UnreadableAttributes.KEEP or a profile that has it.
            if (read.unreadAttributes().stream().anyMatch(item -> item.tag() == Tag.STATE)) {
                throw new IllegalStateException(reference + ": its state cannot be read");
            }
            Attributes attributes = read.attributes();
            Item said = attributes == null ? null : attributes.first(Tag.STATE);
            Integer state = said == null ? null : said.enumerationValue();
            if (state != null && state != State.PRE_ACTIVE && state != State.ACTIVE) {
                throw new IllegalStateException(reference + REVOKED);
            }
            Item object = client.get(id).send().object();
            if (object.tag() != Tag.SECRET_DATA) {
                throw new IllegalStateException(reference + ": it is not a Secret Data");
            }
            value = client.keyBytes(object);
        } catch (KmipException failure) {
            throw new IllegalStateException(reference + ": " + failure.getMessage(), failure);
        }
        if (value.length == 0) {
            throw new IllegalStateException(reference + ": it is empty");
        }
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value)).toString();
        } catch (CharacterCodingException failure) {
            throw new IllegalStateException(reference + ": it is not text in UTF-8", failure);
        } finally {
            Arrays.fill(value, (byte) 0);
        }
    }
}
