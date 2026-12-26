package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateKeyPairRequest;
import io.github.kmipkit.CreateKeyPairResponse;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CreateResponse;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.LocateResponse;
import io.github.kmipkit.OperationData;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Data;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.ProtectionLevel;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Session;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * What changing keys and algorithms over time needs of a server: where the
 * Name of a key goes when it is re-keyed, whether the old key still opens
 * what it encrypted, how the key in use is found again, whether a batch can
 * re-encrypt without the plaintext leaving the server, and the attributes
 * that say how safe a key must be. Each row measures something a later
 * choice of the library depends on
 * (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
 *
 * <p>The counterpart of verifications/rust/src/checks/agility.rs: the same
 * checks, in the same order, with the same rows, variants and texts.
 */
public final class Agility {
    private Agility() {}

    private static final Area AREA = Area.ROTATION;

    /** The plaintext the checks encrypt. */
    private static final byte[] PLAINTEXT = Kit.text("kmipkit crypto-agility");

    public static void run(Session s) {
        reKey(s);
        findingTheKeyInUse(s);
        reEncrypting(s);
        replacing(s);
        protection(s);
        policyObjects(s);
        enforcing(s);
        marks(s);
    }

    // ---- What the checks of this file share

    /**
     * What Encrypt returns that Decrypt needs back: the ciphertext, and the IV
     * and the tag the server chose (the server's default mode may be GCM).
     */
    private record Sealed(byte[] data, byte[] iv, byte[] tag) {
        static Sealed of(EncryptResponse encrypted) throws Fail {
            if (encrypted.data() == null) {
                throw Fail.wrong("Encrypt returned no data");
            }
            return new Sealed(encrypted.data(), encrypted.ivCounterNonce(), encrypted.authenticatedEncryptionTag());
        }

        /** A Decrypt of it with {@code id}. */
        DecryptRequest decrypt(String id) {
            DecryptRequest request = new DecryptRequest().uniqueIdentifier(id).data(data)
                .cryptographicParameters(Operations.gcmRandomIv());
            if (iv != null) {
                request.ivCounterNonce(iv);
            }
            if (tag != null) {
                request.authenticatedEncryptionTag(tag);
            }
            return request;
        }
    }

    private static EncryptRequest encryptRequest(String id) {
        return new EncryptRequest().uniqueIdentifier(id).data(PLAINTEXT)
            .cryptographicParameters(Operations.gcmRandomIv());
    }

    /** An Active AES key and what it encrypted. */
    private record KeyWithCiphertext(String id, Sealed sealed) {}

    private static KeyWithCiphertext keyWithCiphertext(Session s, int bits) throws Fail {
        String id = Kit.activeAes(s, bits, Kit.CIPHER_USAGE);
        EncryptResponse encrypted = s.go("Encrypt", encryptRequest(id));
        return new KeyWithCiphertext(id, Sealed.of(encrypted));
    }

    private static byte[] decrypt(Session s, String step, String id, Sealed sealed) throws Fail {
        DecryptResponse decrypted = s.go(step, sealed.decrypt(id));
        if (decrypted.data() == null) {
            throw Fail.wrong(step + " returned no data");
        }
        return decrypted.data();
    }

    /** The names of an object, as text. */
    private static List<String> names(Session s, String id) throws Fail {
        List<String> names = new ArrayList<>();
        for (Item item : Kit.attributes(s, id, Tag.NAME)) {
            String name = Kit.nameText(item);
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    /** A number that may be absent, as Rust prints an Option: Some(1) or None. */
    private static String maybe(Long value) {
        return value == null ? "None" : "Some(" + value + ")";
    }

    // ---- Re-key

    private static void reKey(Session s) {
        s.check(AREA, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
            "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both", Agility::nameMoves);
        s.check(AREA, "Re-key: the old key still decrypts", "what it encrypted before",
            "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
            Agility::oldKeyDecrypts);
        s.check(AREA, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
            "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key",
            Agility::newLength);
    }

    private static void nameMoves(Session s) throws Fail {
        String old = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        List<String> before = names(s, old);
        if (before.isEmpty()) {
            throw Fail.wrong("the key has no Name before Re-key");
        }
        String name = before.get(0);
        String created = Kit.reKey(s, old);
        List<String> onNew = names(s, created);
        List<String> onOld = names(s, old);
        s.note("Names of the new key: " + Operations.quoted(onNew) + "; of the old key: "
            + Operations.quoted(onOld));
        // 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of
        // the existing key; all name attributes are removed from the existing
        // key".
        Session.ensure(onNew.contains(name), () -> "the new key does not have the Name " + name);
        Session.ensure(onOld.isEmpty(), () -> "the old key still has the Name: " + Operations.quoted(onOld));
    }

    private static void oldKeyDecrypts(Session s) throws Fail {
        KeyWithCiphertext old = keyWithCiphertext(s, 256);
        Kit.reKey(s, old.id());
        int state = Kit.state(s, old.id());
        s.note("State of the old key after Re-key: " + Kit.enumName(Tag.STATE, state));
        byte[] opened = decrypt(s, "Decrypt with the old key", old.id(), old.sealed());
        Session.ensure(Arrays.equals(opened, PLAINTEXT), "the old key decrypted to something else");
    }

    private static void newLength(Session s) throws Fail {
        String old = Kit.activeAes(s, 128, Kit.CIPHER_USAGE);
        String created = Kit.reKey(s, old,
            new ReKeyRequest().attributes(new Attributes().addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)));
        byte[] key = Kit.getBytes(s, created);
        Session.ensure(key.length == 32, () -> "the new key has " + key.length * 8 + " bits");
    }

    // ---- Finding the key in use

    private static void findingTheKeyInUse(Session s) {
        s.check(AREA, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
            "Create (with a Name); Activate; Re-key; Locate (Name, State Active)", Agility::byNameAndState);
        s.check(AREA, "Locate by Rotate Name and Rotate Latest", "after Re-key",
            "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate "
                + "Name, Rotate Latest true)",
            Agility::byRotateName);
    }

    private static void locateTheOne(Session s, Attributes attributes, String expected, String what) throws Fail {
        LocateResponse found = s.go("Locate", new LocateRequest().attributes(attributes));
        List<Id> ids = Operations.listOf(found.uniqueIdentifiers());
        Session.ensure(Operations.onlyId(ids, expected),
            () -> "Locate found " + Operations.idsLine(ids) + "; " + what + " is " + expected);
    }

    private static void byNameAndState(Session s) throws Fail {
        String name = s.name();
        String old = Operations.createAes(s, 256, name, null);
        Kit.activate(s, old);
        String created = Kit.reKey(s, old);
        locateTheOne(s, new Attributes().addName(name).addEnumeration(Tag.STATE, State.ACTIVE), created,
            "the key in use");
    }

    private static void byRotateName(Session s) throws Fail {
        // The library refuses it too, in other words: the check says it as
        // the Rust one does.
        Versions.since(s, KmipVersion.V2_1, "Rotate Name");
        // As the test case TC-REKEY-4: Rotate Latest is the server's to keep
        // for a key that rotates (2.1 Table 134), and with no interval the
        // server rotates nothing itself.
        Item rotate = io.github.kmipkit.verify.checks.Attributes.rotateName(s, s.name());
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE)
            .addItem(rotate).addBoolean(Tag.ROTATE_AUTOMATIC, true);
        String old = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(old);
        Kit.activate(s, old);
        String created = Kit.reKey(s, old);
        locateTheOne(s, new Attributes().addItem(rotate).addBoolean(Tag.ROTATE_LATEST, true), created,
            "the latest key");
    }

    // ---- Re-encrypting

    private static void reEncrypting(Session s) {
        s.check(AREA, "Batch: Decrypt with Ephemeral, then Encrypt of its output", "from one AES key to another",
            "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) "
                + "with another; Decrypt with that one",
            Agility::ephemeralBatch);
    }

    private static void ephemeralBatch(Session s) throws Fail {
        KeyWithCiphertext old = keyWithCiphertext(s, 256);
        String created = Kit.activeAes(s, 256, Kit.CIPHER_USAGE);
        BatchResults results;
        Receipt<DecryptResponse> decrypted;
        Receipt<EncryptResponse> encrypted;
        try (Batch batch = s.client().batch()) {
            try {
                decrypted = batch.add(old.sealed().decrypt(old.id()));
                encrypted = batch.add(new EncryptRequest().uniqueIdentifier(created)
                    .cryptographicParameters(Operations.gcmRandomIv()).data(OperationData.outputOf(Data.DECRYPT)));
                batch.ephemeral(decrypted);
            } catch (KmipException e) {
                throw Session.fail("Batch", e);
            }
            try {
                results = batch.send();
            } catch (KmipException e) {
                throw Session.fail("Batch", s.keep(e));
            }
        }
        byte[] cameBack;
        try {
            cameBack = results.get(decrypted).data();
        } catch (KmipException e) {
            throw Session.fail("Decrypt (Ephemeral)", e);
        }
        Sealed rewrapped;
        try {
            rewrapped = Sealed.of(results.get(encrypted));
        } catch (KmipException e) {
            throw Session.fail("Encrypt (the output of the Decrypt)", e);
        }
        Session.ensure(cameBack == null, "the server returned the plaintext of the ephemeral Decrypt");
        byte[] opened = decrypt(s, "Decrypt with the new key", created, rewrapped);
        Session.ensure(Arrays.equals(opened, PLAINTEXT),
            () -> "the new key decrypted to " + opened.length + " bytes, not the " + PLAINTEXT.length
                + " of the plaintext: " + Kit.hex(Arrays.copyOf(opened, Math.min(opened.length, 32))));
    }

    // ---- Replacing

    private static void replacing(Session s) {
        s.check(AREA, "Replacement links written by the client", "Replacement Object and Replaced Object",
            "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) "
                + "to the second; Get Attributes (Link)",
            Agility::replacementLinks);
        s.check(AREA, "Rotate Automatic: a short interval rotates the key",
            "Rotate Interval of 3 seconds, 4 seconds later",
            "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: "
                + "Replacement Object, Rotate Generation) of it and of each replacement",
            Agility::rotateAutomatic);
    }

    private static void replacementLinks(Session s) throws Fail {
        String old = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        String created = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Operations.addAttribute(s, old, Kit.makeLinkAttribute(s, LinkType.REPLACEMENT_OBJECT_LINK, created));
        Operations.addAttribute(s, created, Kit.makeLinkAttribute(s, LinkType.REPLACED_OBJECT_LINK, old));
        Operations.expectLink(s, old, LinkType.REPLACEMENT_OBJECT_LINK, created);
        Operations.expectLink(s, created, LinkType.REPLACED_OBJECT_LINK, old);
    }

    /** The objects {@code id} links to as its replacement. */
    private static List<String> replacements(Session s, String id) throws Fail {
        List<String> linked = new ArrayList<>();
        for (Item item : Kit.attributes(s, id, Kit.linkTag(s, LinkType.REPLACEMENT_OBJECT_LINK))) {
            if (item.tag() == Tag.LINK) {
                if (Kit.childEnumeration(item, Tag.LINK_TYPE) == LinkType.REPLACEMENT_OBJECT_LINK) {
                    String text = Kit.childText(item, Tag.LINKED_OBJECT_IDENTIFIER);
                    if (text != null) {
                        linked.add(text);
                    }
                }
            } else if (item.tag() == Tag.REPLACEMENT_OBJECT_LINK && item.textValue() != null) {
                linked.add(item.textValue());
            }
        }
        return linked;
    }

    private static void rotateAutomatic(Session s) throws Fail {
        Versions.since(s, KmipVersion.V2_1, "Rotate Automatic");
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE)
            .addBoolean(Tag.ROTATE_AUTOMATIC, true).addInterval(Tag.ROTATE_INTERVAL, 3);
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        Kit.activate(s, id);
        sleep(4000);
        // A key the server rotated links to its replacement (2.1 §4.48:
        // Rotate Automatic). The replacement rotates in turn (Re-key copies
        // Rotate Automatic and Rotate Interval), so every generation is
        // followed and destroyed with the rest; with an interval of 3 seconds
        // the next is not due before the cleanup.
        List<String> replacements = replacements(s, id);
        List<String> pending = new ArrayList<>(replacements);
        List<String> seen = new ArrayList<>(List.of(id));
        while (!pending.isEmpty()) {
            String next = pending.remove(pending.size() - 1);
            if (seen.contains(next)) {
                continue;
            }
            s.track(next);
            pending.addAll(replacements(s, next));
            seen.add(next);
        }
        Item generation = Kit.attribute(s, id, Tag.ROTATE_GENERATION);
        s.note("Rotate Generation of the key: " + Kit.itemLine(generation) + "; its replacements: "
            + Operations.quoted(replacements));
        // More than the key itself, which it may link to.
        Session.ensure(seen.size() > 1, "the key has no replacement 4 seconds later");
    }

    private static void sleep(long milliseconds) {
        try {
            Thread.sleep(milliseconds);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ---- Protection

    private static void protection(Session s) {
        s.check(AREA, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
            "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
            "Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with "
                + "Quantum Safe true: the test case QS-M-2 expects Operation Failed",
            Agility::quantumSafe);
    }

    /**
     * Create: an AES-128 key that must stay safe for 13 years at Protection
     * Level High, with Quantum Safe true or without it.
     */
    private static CreateRequest protectedKey(boolean quantumSafe) {
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, 128, Kit.CIPHER_USAGE)
            .addEnumeration(Tag.PROTECTION_LEVEL, ProtectionLevel.HIGH)
            .addInterval(Tag.PROTECTION_PERIOD, 409_968_000);
        if (quantumSafe) {
            attributes.addBoolean(Tag.QUANTUM_SAFE, true);
        }
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes);
    }

    private static void quantumSafe(Session s) throws Fail {
        // The same request without Quantum Safe first: a refusal of the
        // second is then about Quantum Safe, not about how it was written.
        s.track(s.go("Create without Quantum Safe", protectedKey(false)).uniqueIdentifier());
        Client client = s.client();
        CreateResponse created;
        try {
            created = client.send(protectedKey(true));
        } catch (KmipException e) {
            if (e.kind() != ErrorKind.SERVER) {
                throw Session.fail("Create", s.keep(e));
            }
            s.note("refused: " + Kit.enumName(Tag.RESULT_REASON, e.resultReason()) + " "
                + (e.resultMessage() == null ? "None" : "\"" + e.resultMessage() + "\""));
            return;
        }
        s.track(created.uniqueIdentifier());
        throw Fail.wrong(
            "the server created a 128-bit key that must stay safe for 13 years against a quantum computer");
    }

    // ---- Policy objects

    private static void policyObjects(Session s) {
        s.check(AREA, "Opaque Object: Last Change Date follows a change", "a Name added",
            "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get "
                + "Attributes (Last Change Date)",
            Agility::opaqueLastChange);
    }

    private static Long lastChange(Session s, String id) throws Fail {
        Item found = Kit.attribute(s, id, Tag.LAST_CHANGE_DATE);
        return found != null ? found.dateTimeValue() : null;
    }

    private static void opaqueLastChange(Session s) throws Fail {
        byte[] value = Kit.bytes(42, 64);
        Item opaque = Item.structure(Tag.OPAQUE_OBJECT,
            Item.enumeration(Tag.OPAQUE_DATA_TYPE, io.github.kmipkit.verify.checks.Attributes.OPAQUE_DATA_TYPE),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, value));
        String id = Kit.register(s, opaque, null);
        Item got = Kit.get(s, id);
        if (got == null || got.tag() != Tag.OPAQUE_OBJECT) {
            throw Fail.wrong("Get returned " + Kit.describe(got));
        }
        Session.ensure(Arrays.equals(Kit.childBytes(got, Tag.OPAQUE_DATA_VALUE), value), "Get returned other bytes");
        Item digest = Kit.attribute(s, id, Tag.DIGEST);
        s.note("Digest: " + (digest != null ? "present" : "absent"));
        // 2.1 Table 87: it "SHALL always have a value", set at Register.
        Long before = lastChange(s, id);
        if (before == null) {
            throw Fail.wrong("Register left no Last Change Date");
        }
        sleep(1100);
        Operations.addAttribute(s, id, Kit.makeName(s.name()));
        Long after = lastChange(s, id);
        s.note("Last Change Date before: " + before + "; after: " + maybe(after));
        Session.ensure(after != null && after > before, "Last Change Date did not move after the change");
    }

    // ---- Enforcing

    private static void enforcing(Session s) {
        s.check(AREA, "Protect Stop Date: past it, Encrypt is refused", "5 seconds after Create, 7 seconds later",
            "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
            Agility::protectStopDate);
        s.check(AREA, "Set Constraints: a Create outside them is refused", "symmetric keys of 256 bits only",
            "Create (AES-128), which must work; Set Constraints (Object Types: Symmetric Key; Attributes: "
                + "Cryptographic Length 256); Create (AES-128); "
                + "Create (AES-256); Set Constraints (none, or else empty)",
            Agility::createOutsideConstraints);
    }

    /** Passes the check if the server refused; otherwise fails it with the error. */
    private static void refused(Session s, String step, KmipException e) throws Fail {
        if (e.kind() != ErrorKind.SERVER) {
            throw Session.fail(step, s.keep(e));
        }
        s.note("refused: " + Kit.enumName(Tag.RESULT_REASON, e.resultReason()) + " "
            + (e.resultMessage() == null ? "None" : "\"" + e.resultMessage() + "\""));
    }

    private static void protectStopDate(Session s) throws Fail {
        long now = System.currentTimeMillis() / 1000;
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE)
            .addDateTime(Tag.PROTECT_STOP_DATE, now + 5);
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        Kit.activate(s, id);
        s.go("Encrypt before the date", encryptRequest(id));
        // The margins allow the clocks of the two sides to differ by a second
        // or two.
        sleep(7000);
        Client client = s.client();
        // 2.1 §4.41: after it the key "SHALL NOT be used for applying
        // cryptographic protection (e.g., encryption or wrapping)".
        try {
            client.send(encryptRequest(id));
        } catch (KmipException e) {
            refused(s, "Encrypt after the date", e);
            return;
        }
        throw Fail.wrong("the server encrypted after the Protect Stop Date");
    }

    /** A Create sent as it is: the identifier of the key, or the error. */
    private record Sent(String id, KmipException error) {}

    private static Sent sendCreate(Session s, int bits) throws Fail {
        Client client = s.client();
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, bits, Kit.CIPHER_USAGE);
        try {
            CreateResponse created =
                client.send(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes));
            return new Sent(Kit.text(created.uniqueIdentifier()), null);
        } catch (KmipException e) {
            return new Sent(null, s.keep(e));
        }
    }

    private static void createOutsideConstraints(Session s) throws Fail {
        // Without the constraints first: the refusal is then theirs.
        Kit.createAes(s, 128, Kit.CIPHER_USAGE);
        Item constraints = Item.structure(Tag.CONSTRAINTS, Item.structure(Tag.CONSTRAINT,
            Item.structure(Tag.OBJECT_TYPES, Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)),
            Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))));
        Operations.setConstraints(s, "Set Constraints", constraints);
        // 2.1 §6.1.52 says what the constraints are, not how a server applies
        // them: this row measures whether it refuses a Create that does not
        // meet them.
        Sent outside = null;
        Sent inside = null;
        Fail first = null;
        try {
            outside = sendCreate(s, 128);
            inside = sendCreate(s, 256);
        } catch (Fail f) {
            first = f;
        }
        // Whatever happened, the server must not keep the constraints.
        try {
            Operations.clearConstraints(s);
        } catch (Fail f) {
            if (first == null) {
                first = f;
            }
        }
        for (Sent sent : Arrays.asList(outside, inside)) {
            if (sent != null && sent.id() != null) {
                s.track(sent.id());
            }
        }
        if (first != null) {
            // The first of the failures is the one that counts.
            throw first;
        }
        if (inside.error() != null) {
            throw Session.fail("Create (AES-256)", inside.error());
        }
        if (outside.error() != null) {
            refused(s, "Create (AES-128)", outside.error());
            return;
        }
        throw Fail.wrong("the server created an AES-128 key under a constraint of 256 bits");
    }

    // ---- Marks

    /**
     * The namespace of the marks the checks write: the one of the package
     * kmipkit-agility, which writes in each object the policies it was made
     * under (docs/agility.md).
     */
    private static final String NAMESPACE = "kmipkit-agility";

    private static Item mark(String namespace, String data) {
        return Item.structure(Tag.APPLICATION_SPECIFIC_INFORMATION, Item.text(Tag.APPLICATION_NAMESPACE, namespace),
            Item.text(Tag.APPLICATION_DATA, data));
    }

    private static Item mark(String data) {
        return mark(NAMESPACE, data);
    }

    /**
     * The Application Data of each Application Specific Information of the
     * object, of any namespace, as Get Attributes returns them.
     */
    private static List<String> marksOf(Session s, String id) throws Fail {
        List<String> found = new ArrayList<>();
        for (Item item : Kit.attributes(s, id, Tag.APPLICATION_SPECIFIC_INFORMATION)) {
            if (item.tag() == Tag.APPLICATION_SPECIFIC_INFORMATION) {
                String data = Kit.childText(item, Tag.APPLICATION_DATA);
                found.add(Kit.childText(item, Tag.APPLICATION_NAMESPACE) + ": " + (data != null ? data : ""));
            }
        }
        return found;
    }

    private static void hasMark(Session s, String id, String data, String which) throws Fail {
        List<String> found = marksOf(s, id);
        s.note(which + ": " + Operations.quoted(found));
        Session.ensure(found.contains(NAMESPACE + ": " + data),
            () -> which + " does not have the Application Specific Information written");
    }

    /** Create: an AES-256 key, with no Name, and these attributes besides. */
    private static String createMarked(Session s, Item... marks) throws Fail {
        Attributes attributes = Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE);
        for (Item item : marks) {
            attributes.addItem(item);
        }
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        return id;
    }

    /**
     * Where the mark of the policies can go, past the one instance in a
     * Create the table of attributes measures: what the package
     * kmipkit-agility writes, and where a server may lose it.
     */
    private static void marks(Session s) {
        s.check(AREA, "Application Specific Information: two instances in one Create", "two namespaces",
            "Create (AES-256, two Application Specific Information); Get Attributes", Agility::twoMarks);
        s.check(AREA, "Application Specific Information: 1024 characters of Application Data",
            "a JSON text of 1024 characters", "Create (AES-256, Application Specific Information); Get Attributes",
            Agility::longMark);
        s.check(AREA, "Application Specific Information: in the common attributes of Create Key Pair", "RSA-2048",
            "Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys",
            Agility::pairMark);
        s.check(AREA, "Application Specific Information: kept by Register", "an AES-256 key",
            "Register (Symmetric Key, Application Specific Information); Get Attributes", Agility::registeredMark);
        s.check(AREA, "Application Specific Information: Re-key gives it to the new key", "an Active AES key with one",
            "Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key",
            Agility::reKeyedMark);
    }

    private static void twoMarks(Session s) throws Fail {
        String id = createMarked(s, mark("one"), mark("kmipkit-verify", "the program's"));
        List<String> found = marksOf(s, id);
        s.note(Operations.quoted(found));
        Session.ensure(found.contains(NAMESPACE + ": one") && found.contains("kmipkit-verify: the program's"),
            "the key does not have both instances");
    }

    private static void longMark(Session s) throws Fail {
        String data = "{\"policies\":[],\"pad\":\"" + "x".repeat(1024 - 24) + "\"}";
        String id = createMarked(s, mark(data));
        List<String> found = marksOf(s, id);
        Session.ensure(found.contains(NAMESPACE + ": " + data), () -> {
            List<Integer> lengths = new ArrayList<>();
            for (String text : found) {
                lengths.add(text.length());
            }
            return "the Application Data read back is not the one written: " + lengths;
        });
    }

    private static void pairMark(Session s) throws Fail {
        String name = s.name();
        Attributes common = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048).addItem(mark("pair"));
        Attributes privateAttributes = new Attributes().addName(name + "-private")
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN);
        Attributes publicAttributes = new Attributes().addName(name + "-public")
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY);
        CreateKeyPairResponse pair = s.go("Create Key Pair", new CreateKeyPairRequest().commonAttributes(common)
            .privateKeyAttributes(privateAttributes).publicKeyAttributes(publicAttributes));
        s.track(pair.publicKeyUniqueIdentifier());
        s.track(pair.privateKeyUniqueIdentifier());
        hasMark(s, Kit.text(pair.privateKeyUniqueIdentifier()), "pair", "the private key");
        hasMark(s, Kit.text(pair.publicKeyUniqueIdentifier()), "pair", "the public key");
    }

    private static void registeredMark(Session s) throws Fail {
        byte[] material = Kit.bytes(7, 32);
        String id = Kit.register(s, Kit.symmetricKey(material, CryptographicAlgorithm.AES, 256),
            Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE).addItem(mark("registered")));
        hasMark(s, id, "registered", "the key");
    }

    private static void reKeyedMark(Session s) throws Fail {
        String id = createMarked(s, mark("rotated"));
        Kit.activate(s, id);
        String created = Kit.reKey(s, id);
        // 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key
        // Pair and Re-certify.
        hasMark(s, created, "rotated", "the new key");
    }
}
