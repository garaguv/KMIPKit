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
import io.github.kmipkit.verify.Settings;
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
 * <p>The counterpart of verifications/runners/rust/src/checks/agility.rs: the same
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
        // [rotation/re-key-the-name-moves-to-the-new-key]
        // After a Re-key the new key has the Name, and the old one has none.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1,
        // 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(AREA, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
            "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both", Agility::nameMoves);
        // [rotation/re-key-the-old-key-still-decrypts]
        // What the old key encrypted before the Re-key can still be decrypted with it.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and
        // 2.1, 6.1.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(22 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        s.check(AREA, "Re-key: the old key still decrypts", "what it encrypted before",
            "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
            Agility::oldKeyDecrypts);
        // [rotation/re-key-a-new-cryptographic-length]
        // A Re-key that asks for another length gives a key of that length: 32 bytes in place of
        // 16.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in
        // 2.0 and 2.1, 4.17 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Attributes>
        //       <CryptographicLength type="Integer" value="256"/>
        //     </Attributes>
        //   </RequestPayload>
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
        // [rotation/locate-by-name-and-state-the-key-in-use]
        // After a Re-key, the Name and the State Active find the new key and nothing else.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
        // in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <State type="Enumeration" value="Active"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(AREA, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
            "Create (with a Name); Activate; Re-key; Locate (Name, State Active)", Agility::byNameAndState);
        // [rotation/locate-by-rotate-name-and-rotate-latest]
        // After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
        // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0);
        // Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Locate"/>
        //   <RequestPayload>
        //     <Attributes>
        //       <RotateName>
        //         <RotateNameValue type="TextString" value="$NAME_0"/>
        //         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
        //       </RotateName>
        //       <RotateLatest type="Boolean" value="true"/>
        //     </Attributes>
        //   </RequestPayload>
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
        // [rotation/batch-decrypt-with-ephemeral-then]
        // Data go from one key to another without leaving the server: the Decrypt, which is
        // Ephemeral, does not give them, and the Encrypt of the same message takes them.
        // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
        // 6.1.23 in 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration
        // (11.13).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="2"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Decrypt"/>
        //       <Ephemeral type="Boolean" value="true"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="GCM"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <RandomIV type="Boolean" value="true"/>
        //           <TagLength type="Integer" value="16"/>
        //         </CryptographicParameters>
        //         <Data type="ByteString" value="(22 bytes)"/>
        //         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //       </RequestPayload>
        //     </BatchItem>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Encrypt"/>
        //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
        //       <RequestPayload>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="GCM"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <RandomIV type="Boolean" value="true"/>
        //           <TagLength type="Integer" value="16"/>
        //         </CryptographicParameters>
        //         <Data type="Enumeration" value="Decrypt"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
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
        // [rotation/replacement-links-written-by-the-client]
        // The server keeps the links that a client writes between a key and the one that takes its
        // place.
        // KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="AddAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Link>
        //         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
        //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //       </Link>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(AREA, "Replacement links written by the client", "Replacement Object and Replaced Object",
            "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) "
                + "to the second; Get Attributes (Link)",
            Agility::replacementLinks);
        // [rotation/rotate-automatic-a-short-interval]
        // The server makes a new key by itself when the interval has passed, and links it to the
        // old one.
        // KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in
        // 3.0); Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <RotateAutomatic type="Boolean" value="true"/>
        //       <RotateInterval type="Interval" value="3"/>
        //     </Attributes>
        //   </RequestPayload>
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

    /** The objects {@code id} links to as its replacement, or as the one it replaced. */
    private static List<String> links(Session s, String id, int kind) throws Fail {
        int tag = Kit.linkTag(s, kind);
        List<String> linked = new ArrayList<>();
        for (Item item : Kit.attributes(s, id, tag)) {
            if (item.tag() == Tag.LINK) {
                if (Kit.childEnumeration(item, Tag.LINK_TYPE) == kind) {
                    String text = Kit.childText(item, Tag.LINKED_OBJECT_IDENTIFIER);
                    if (text != null) {
                        linked.add(text);
                    }
                }
            } else if (item.tag() == tag && item.textValue() != null) {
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
        // A server that has rotated a key links both ways, and only then is it of this check.
        List<String> replacements = links(s, id, LinkType.REPLACEMENT_OBJECT_LINK);
        List<String[]> pending = new ArrayList<>();
        replacements.forEach(next -> pending.add(new String[] {id, next}));
        List<String> seen = new ArrayList<>(List.of(id));
        while (!pending.isEmpty()) {
            String[] link = pending.remove(pending.size() - 1);
            String before = link[0];
            String next = link[1];
            if (seen.contains(next)) {
                continue;
            }
            if (!links(s, next, LinkType.REPLACED_OBJECT_LINK).contains(before)) {
                s.note(next + " has no Link to " + before + ", which it would replace: it is left as it was");
                continue;
            }
            s.track(next);
            links(s, next, LinkType.REPLACEMENT_OBJECT_LINK)
                .forEach(more -> pending.add(new String[] {next, more}));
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
        // [rotation/quantum-safe-aes-128-for-13-years]
        // Asked for a key that a quantum computer must not break in 13 years, the server refuses
        // one of 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it
        // makes it.
        // KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and
        // 2.1, 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ProtectionLevel type="Enumeration" value="High"/>
        //       <ProtectionPeriod type="Interval" value="409968000"/>
        //       <QuantumSafe type="Boolean" value="true"/>
        //     </Attributes>
        //   </RequestPayload>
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
        // [rotation/opaque-object-last-change-date-follows]
        // An object has a later Last Change Date after a Name is added to it.
        // KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and
        // 2.1, 2.2.3 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="OpaqueObject"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <OpaqueObject>
        //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
        //       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
        //     </OpaqueObject>
        //   </RequestPayload>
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
        // [rotation/protect-stop-date-past-it-encrypt]
        // A key encrypts before its Protect Stop Date, and is refused after it.
        // KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and
        // 2.1, 6.1.23 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ProtectStopDate type="DateTime" value="$NOW+10"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(AREA, "Protect Stop Date: past it, Encrypt is refused", "5 seconds after Create, 7 seconds later",
            "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
            Agility::protectStopDate);
        // [rotation/set-constraints-a-create-outside-them]
        // With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only
        // with --server-settings: it changes what every client gets.
        // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0);
        // Create (6.1.8).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SetConstraints"/>
        //   <RequestPayload>
        //     <Constraints>
        //       <Constraint>
        //         <ObjectTypes>
        //           <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         </ObjectTypes>
        //         <Attributes>
        //           <CryptographicLength type="Integer" value="256"/>
        //         </Attributes>
        //       </Constraint>
        //     </Constraints>
        //   </RequestPayload>
        s.checkIf(AREA, "Set Constraints: a Create outside them is refused", "symmetric keys of 256 bits only",
            "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; "
                + "Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those "
                + "of before, none or else empty); Get Constraints",
            Operations.OF_THE_SERVER, Agility::createOutsideConstraints);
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
        // 2.1 §6.1.52 says what the constraints are, not how a server applies
        // them: this row measures whether it refuses a Create that does not
        // meet them.
        List<Sent> sent = s.keeping(Settings.CONSTRAINTS, () -> {
            Operations.setConstraints(s, constraints);
            Sent small = sendCreate(s, 128);
            s.track(small.id());
            Sent large = sendCreate(s, 256);
            s.track(large.id());
            return List.of(small, large);
        });
        Sent outside = sent.get(0);
        Sent inside = sent.get(1);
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
        // [rotation/application-specific-information-two]
        // A key keeps two of them, of two namespaces, given in one Create.
        // KMIP: Application Specific Information (4.4); Create (6.1.8).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString" value="one"/>
        //       </ApplicationSpecificInformation>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
        //         <ApplicationData type="TextString" value="the program's"/>
        //       </ApplicationSpecificInformation>
        //     </Attributes>
        //   </RequestPayload>
        s.check(AREA, "Application Specific Information: two instances in one Create", "two namespaces",
            "Create (AES-256, two Application Specific Information); Get Attributes", Agility::twoMarks);
        // [rotation/application-specific-information-1024]
        // The server keeps 1024 characters of Application Data, whole.
        // KMIP: Application Specific Information (4.4); Create (6.1.8).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString"
        //             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
        //       </ApplicationSpecificInformation>
        //     </Attributes>
        //   </RequestPayload>
        s.check(AREA, "Application Specific Information: 1024 characters of Application Data",
            "a JSON text of 1024 characters", "Create (AES-256, Application Specific Information); Get Attributes",
            Agility::longMark);
        // [rotation/application-specific-information]
        // Given in the attributes that both keys share, both keys have it.
        // KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1,
        // 6.1.11 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString" value="pair"/>
        //       </ApplicationSpecificInformation>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-private"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.check(AREA, "Application Specific Information: in the common attributes of Create Key Pair", "RSA-2048",
            "Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys",
            Agility::pairMark);
        // [rotation/application-specific-information-kept]
        // A key that is registered with one keeps it.
        // KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
        // 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString" value="registered"/>
        //       </ApplicationSpecificInformation>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(AREA, "Application Specific Information: kept by Register", "an AES-256 key",
            "Register (Symmetric Key, Application Specific Information); Get Attributes", Agility::registeredMark);
        // [rotation/application-specific-information-re-key]
        // The key that takes the place of another has the one of the old key.
        // KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1,
        // 6.1.53 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <ApplicationSpecificInformation>
        //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
        //         <ApplicationData type="TextString" value="rotated"/>
        //       </ApplicationSpecificInformation>
        //     </Attributes>
        //   </RequestPayload>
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
