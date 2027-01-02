#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What changing keys and algorithms over time needs of a server: where the
/// Name of a key goes when it is re-keyed, whether the old key still opens
/// what it encrypted, how the key in use is found again, whether a batch can
/// re-encrypt without the plaintext leaving the server, and the attributes
/// that say how safe a key must be. Each row measures something a later
/// choice of the library depends on
/// (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
///
/// The counterpart of verifications/runners/rust/src/checks/agility.rs: the same
/// checks, in the same order, with the same rows, variants and texts.
/// </summary>
public static class Agility
{
    private const Area TableArea = Area.Rotation;

    /// <summary>The plaintext the checks encrypt.</summary>
    private static readonly byte[] Plaintext = Kit.Text("kmipkit crypto-agility");

    public static void Run(Session s)
    {
        ReKey(s);
        FindingTheKeyInUse(s);
        ReEncrypting(s);
        Replacing(s);
        Protection(s);
        PolicyObjects(s);
        Enforcing(s);
        Marks(s);
    }

    // ---- What the checks of this file share

    /// <summary>
    /// What Encrypt returns that Decrypt needs back: the ciphertext, and the IV
    /// and the tag the server chose (the server's default mode may be GCM).
    /// </summary>
    private sealed record Sealed(byte[] Data, byte[]? Iv, byte[]? Tag)
    {
        public static Sealed Of(EncryptResponse encrypted) =>
            new(encrypted.Data ?? throw Fail.Wrong("Encrypt returned no data"), encrypted.IvCounterNonce,
                encrypted.AuthenticatedEncryptionTag);

        /// <summary>A Decrypt of it with <paramref name="id"/>.</summary>
        public DecryptRequest Decrypt(string id)
        {
            DecryptRequest request = new DecryptRequest().WithUniqueIdentifier(id).WithData(Data)
                .WithCryptographicParameters(Kit.Gcm());
            if (Iv is not null)
            {
                request.WithIvCounterNonce(Iv);
            }
            if (Tag is not null)
            {
                request.WithAuthenticatedEncryptionTag(Tag);
            }
            return request;
        }
    }

    private static EncryptRequest EncryptOf(string id) => new EncryptRequest().WithUniqueIdentifier(id)
        .WithCryptographicParameters(Kit.Gcm()).WithData(Plaintext);

    /// <summary>An Active AES key and what it encrypted.</summary>
    private static (string Id, Sealed Sealed) KeyWithCiphertext(Session s, int bits)
    {
        string id = Kit.ActiveAes(s, bits, Kit.CipherUsage);
        return (id, Sealed.Of(s.Go("Encrypt", EncryptOf(id))));
    }

    private static byte[] Decrypt(Session s, string step, string id, Sealed what) =>
        s.Go(step, what.Decrypt(id)).Data ?? throw Fail.Wrong(step + " returned no data");

    /// <summary>Create: an AES key with these attributes, destroyed with the rest.</summary>
    private static string Create(Session s, KmipAttributes attributes)
    {
        string id = Kit.TextOf(s.Go("Create", CreateOf(attributes)).UniqueIdentifier)!;
        s.Track(id);
        return id;
    }

    private static CreateRequest CreateOf(KmipAttributes attributes) =>
        new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes);

    private static KmipAttributes AesAttributes(int bits) =>
        Kit.KeyAttributes(CryptographicAlgorithm.Aes, bits, Kit.CipherUsage);

    /// <summary>The names of an object, as text.</summary>
    private static List<string> Names(Session s, string id) =>
        Kit.GetAttributes(s, id, Tag.Name).Select(Kit.NameText).OfType<string>().ToList();

    /// <summary>Passes the check if the server refused; otherwise fails it with the error.</summary>
    private static void Refused(Session s, string step, KmipException e)
    {
        if (e.Kind != ErrorKind.Server)
        {
            throw Session.FailFrom(step, s.Keep(e));
        }
        s.Note("refused: " + Kit.EnumName(Tag.ResultReason, e.ResultReason) + " "
            + (e.ResultMessage is null ? "None" : "\"" + e.ResultMessage + "\""));
    }

    // ---- Re-key

    private static void ReKey(Session s)
    {
        // [rotation/re-key-the-name-moves-to-the-new-key]
        // After a Re-key the new key has the Name, and the old one has none.
        // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1,
        // 4.36 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="ReKey"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(TableArea, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
            "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both", NameMoves);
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
        s.Check(TableArea, "Re-key: the old key still decrypts", "what it encrypted before",
            "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
            OldKeyDecrypts);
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
        s.Check(TableArea, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
            "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key",
            NewLength);
    }

    private static void NameMoves(Session s)
    {
        string old = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        string name = Names(s, old).FirstOrDefault() ?? throw Fail.Wrong("the key has no Name before Re-key");
        string created = Kit.ReKey(s, old);
        List<string> onNew = Names(s, created);
        List<string> onOld = Names(s, old);
        s.Note("Names of the new key: " + Operations.Quoted(onNew) + "; of the old key: "
            + Operations.Quoted(onOld));
        // 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of
        // the existing key; all name attributes are removed from the existing
        // key".
        Session.Ensure(onNew.Contains(name), () => "the new key does not have the Name " + name);
        Session.Ensure(onOld.Count == 0, () => "the old key still has the Name: " + Operations.Quoted(onOld));
    }

    private static void OldKeyDecrypts(Session s)
    {
        (string old, Sealed what) = KeyWithCiphertext(s, 256);
        Kit.ReKey(s, old);
        s.Note("State of the old key after Re-key: " + Kit.EnumName(Tag.State, Kit.GetState(s, old)));
        Session.Ensure(Decrypt(s, "Decrypt with the old key", old, what).SequenceEqual(Plaintext),
            "the old key decrypted to something else");
    }

    private static void NewLength(Session s)
    {
        string old = Kit.ActiveAes(s, 128, Kit.CipherUsage);
        string created = Kit.ReKey(s, old,
            new ReKeyRequest().WithAttributes(new KmipAttributes().AddInteger(Tag.CryptographicLength, 256)));
        byte[] key = Kit.GetBytes(s, created);
        Session.Ensure(key.Length == 32, () => $"the new key has {key.Length * 8} bits");
    }

    // ---- Finding the key in use

    private static void FindingTheKeyInUse(Session s)
    {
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
        s.Check(TableArea, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
            "Create (with a Name); Activate; Re-key; Locate (Name, State Active)", ByNameAndState);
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
        s.Check(TableArea, "Locate by Rotate Name and Rotate Latest", "after Re-key",
            "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate "
                + "Name, Rotate Latest true)",
            ByRotateName);
    }

    private static void LocateTheOne(Session s, KmipAttributes attributes, string expected, string what)
    {
        LocateResponse found = s.Go("Locate", new LocateRequest().WithAttributes(attributes));
        IReadOnlyList<Id> ids = Operations.ListOf(found.UniqueIdentifiers);
        Session.Ensure(Operations.OnlyId(ids, expected),
            () => "Locate found " + Operations.IdsLine(ids) + "; " + what + " is " + expected);
    }

    private static void ByNameAndState(Session s)
    {
        string name = s.Name();
        string old = Operations.CreateAes(s, 256, name, null);
        Kit.Activate(s, old);
        string created = Kit.ReKey(s, old);
        LocateTheOne(s, new KmipAttributes().AddName(name).AddEnumeration(Tag.State, State.Active), created,
            "the key in use");
    }

    private static void ByRotateName(Session s)
    {
        // The library refuses it too, in other words: the check says it as
        // the Rust one does.
        Versions.Since(s, KmipVersion.V2_1, "Rotate Name");
        // As the test case TC-REKEY-4: Rotate Latest is the server's to keep
        // for a key that rotates (2.1 Table 134), and with no interval the
        // server rotates nothing itself.
        Item rotate = Attributes.RotateName(s, s.Name());
        string old = Create(s, AesAttributes(256).AddItem(rotate).AddBoolean(Tag.RotateAutomatic, true));
        Kit.Activate(s, old);
        string created = Kit.ReKey(s, old);
        LocateTheOne(s, new KmipAttributes().AddItem(rotate).AddBoolean(Tag.RotateLatest, true), created,
            "the latest key");
    }

    // ---- Re-encrypting

    private static void ReEncrypting(Session s)
    {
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
        s.Check(TableArea, "Batch: Decrypt with Ephemeral, then Encrypt of its output", "from one AES key to another",
            "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) "
                + "with another; Decrypt with that one",
            EphemeralBatch);
    }

    private static void EphemeralBatch(Session s)
    {
        (string old, Sealed what) = KeyWithCiphertext(s, 256);
        string created = Kit.ActiveAes(s, 256, Kit.CipherUsage);
        BatchResults results;
        Receipt<DecryptResponse> decrypted;
        Receipt<EncryptResponse> encrypted;
        using (Batch batch = s.Client().Batch())
        {
            try
            {
                decrypted = batch.Add(what.Decrypt(old));
                encrypted = batch.Add(new EncryptRequest().WithUniqueIdentifier(created)
                    .WithCryptographicParameters(Kit.Gcm())
                    .WithData(OperationData.OutputOf(Data.Decrypt)));
                batch.Ephemeral(decrypted);
                results = batch.Send();
            }
            catch (KmipException e)
            {
                throw Session.FailFrom("Batch", s.Keep(e));
            }
        }
        byte[]? cameBack;
        try
        {
            cameBack = results.Get(decrypted).Data;
        }
        catch (KmipException e)
        {
            throw Session.FailFrom("Decrypt (Ephemeral)", e);
        }
        Sealed rewrapped;
        try
        {
            rewrapped = Sealed.Of(results.Get(encrypted));
        }
        catch (KmipException e)
        {
            throw Session.FailFrom("Encrypt (the output of the Decrypt)", e);
        }
        Session.Ensure(cameBack is null, "the server returned the plaintext of the ephemeral Decrypt");
        byte[] opened = Decrypt(s, "Decrypt with the new key", created, rewrapped);
        Session.Ensure(opened.SequenceEqual(Plaintext),
            () => $"the new key decrypted to {opened.Length} bytes, not the {Plaintext.Length} of the plaintext: "
                + Kit.Hex(opened[..Math.Min(opened.Length, 32)]));
    }

    // ---- Replacing

    private static void Replacing(Session s)
    {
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
        s.Check(TableArea, "Replacement links written by the client", "Replacement Object and Replaced Object",
            "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) "
                + "to the second; Get Attributes (Link)",
            ReplacementLinks);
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
        s.Check(TableArea, "Rotate Automatic: a short interval rotates the key",
            "Rotate Interval of 3 seconds, 4 seconds later",
            "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: "
                + "Replacement Object, Rotate Generation) of it and of each replacement",
            RotateAutomatic);
    }

    private static void ReplacementLinks(Session s)
    {
        string old = Kit.CreateAes(s, 256, Kit.CipherUsage);
        string created = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Operations.AddAttribute(s, old, Kit.MakeLinkAttribute(s, LinkType.ReplacementObjectLink, created));
        Operations.AddAttribute(s, created, Kit.MakeLinkAttribute(s, LinkType.ReplacedObjectLink, old));
        Operations.ExpectLink(s, old, LinkType.ReplacementObjectLink, created);
        Operations.ExpectLink(s, created, LinkType.ReplacedObjectLink, old);
    }

    /// <summary>The objects <paramref name="id"/> links to as its replacement, or as the one it replaced.</summary>
    private static List<string> Links(Session s, string id, uint kind)
    {
        uint tag = Kit.LinkTag(s, kind);
        var linked = new List<string>();
        foreach (Item item in Kit.GetAttributes(s, id, tag))
        {
            string? text = null;
            if (item.Tag == Tag.Link)
            {
                if (Kit.ChildEnumeration(item, Tag.LinkType) == kind)
                {
                    text = Kit.ChildText(item, Tag.LinkedObjectIdentifier);
                }
            }
            else if (item.Tag == tag)
            {
                text = item.TextValue;
            }
            if (text is not null)
            {
                linked.Add(text);
            }
        }
        return linked;
    }

    private static void RotateAutomatic(Session s)
    {
        Versions.Since(s, KmipVersion.V2_1, "Rotate Automatic");
        string id = Create(s, AesAttributes(256).AddBoolean(Tag.RotateAutomatic, true)
            .AddInterval(Tag.RotateInterval, 3));
        Kit.Activate(s, id);
        Thread.Sleep(4000);
        // A key the server rotated links to its replacement (2.1 §4.48:
        // Rotate Automatic). The replacement rotates in turn (Re-key copies
        // Rotate Automatic and Rotate Interval), so every generation is
        // followed and destroyed with the rest; with an interval of 3 seconds
        // the next is not due before the cleanup.
        // A server that has rotated a key links both ways, and only then is it of this check.
        List<string> replacements = Links(s, id, LinkType.ReplacementObjectLink);
        var pending = new Stack<(string Before, string Next)>(replacements.Select(next => (id, next)));
        var seen = new HashSet<string>(StringComparer.Ordinal) { id };
        while (pending.TryPop(out (string Before, string Next) link))
        {
            (string before, string next) = link;
            if (seen.Contains(next))
            {
                continue;
            }
            if (!Links(s, next, LinkType.ReplacedObjectLink).Contains(before))
            {
                s.Note($"{next} has no Link to {before}, which it would replace: it is left as it was");
                continue;
            }
            s.Track(next);
            seen.Add(next);
            foreach (string one in Links(s, next, LinkType.ReplacementObjectLink))
            {
                pending.Push((next, one));
            }
        }
        Item? generation = Kit.GetAttribute(s, id, Tag.RotateGeneration);
        s.Note("Rotate Generation of the key: " + Kit.ItemLine(generation) + "; its replacements: "
            + Operations.Quoted(replacements));
        // More than the key itself, which it may link to.
        Session.Ensure(seen.Count > 1, "the key has no replacement 4 seconds later");
    }

    // ---- Protection

    private static void Protection(Session s)
    {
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
        s.Check(TableArea, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
            "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
            "Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with "
                + "Quantum Safe true: the test case QS-M-2 expects Operation Failed",
            QuantumSafe);
    }

    /// <summary>The attributes of an AES-128 key that must stay safe for 13 years at Protection Level High.</summary>
    private static KmipAttributes ProtectedKey() =>
        AesAttributes(128).AddEnumeration(Tag.ProtectionLevel, ProtectionLevel.High)
            .AddInterval(Tag.ProtectionPeriod, 409_968_000);

    private static void QuantumSafe(Session s)
    {
        // The same request without Quantum Safe first: a refusal of the
        // second is then about Quantum Safe, not about how it was written.
        s.Track(s.Go("Create without Quantum Safe", CreateOf(ProtectedKey())).UniqueIdentifier);
        Client client = s.Client();
        try
        {
            s.Track(client.Send(CreateOf(ProtectedKey().AddBoolean(Tag.QuantumSafe, true))).UniqueIdentifier);
        }
        catch (KmipException e)
        {
            Refused(s, "Create", e);
            return;
        }
        throw Fail.Wrong(
            "the server created a 128-bit key that must stay safe for 13 years against a quantum computer");
    }

    // ---- Policy objects

    private static void PolicyObjects(Session s)
    {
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
        s.Check(TableArea, "Opaque Object: Last Change Date follows a change", "a Name added",
            "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get "
                + "Attributes (Last Change Date)",
            OpaqueLastChange);
    }

    private static long? LastChange(Session s, string id) =>
        Kit.GetAttribute(s, id, Tag.LastChangeDate)?.DateTimeValue;

    private static void OpaqueLastChange(Session s)
    {
        byte[] value = Kit.Bytes(42, 64);
        string id = Kit.Register(s, Item.Structure(Tag.OpaqueObject,
            Item.Enumeration(Tag.OpaqueDataType, Attributes.OpaqueDataType),
            Item.Bytes(Tag.OpaqueDataValue, value)), null);
        Item? got = Kit.Get(s, id);
        if (got is null || got.Tag != Tag.OpaqueObject)
        {
            throw Fail.Wrong("Get returned " + Kit.Describe(got));
        }
        Session.Ensure(Kit.ChildBytes(got, Tag.OpaqueDataValue) is { } bytes && bytes.SequenceEqual(value),
            "Get returned other bytes");
        s.Note("Digest: " + (Kit.GetAttribute(s, id, Tag.Digest) is not null ? "present" : "absent"));
        // 2.1 Table 87: it "SHALL always have a value", set at Register.
        long before = LastChange(s, id) ?? throw Fail.Wrong("Register left no Last Change Date");
        Thread.Sleep(1100);
        Operations.AddAttribute(s, id, Kit.MakeName(s.Name()));
        long? after = LastChange(s, id);
        // The date as Rust prints an Option: Some(1) or None.
        s.Note($"Last Change Date before: {before}; after: {(after is null ? "None" : $"Some({after})")}");
        Session.Ensure(after > before, "Last Change Date did not move after the change");
    }

    // ---- Enforcing

    private static void Enforcing(Session s)
    {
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
        s.Check(TableArea, "Protect Stop Date: past it, Encrypt is refused", "5 seconds after Create, 7 seconds later",
            "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
            ProtectStopDate);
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
        s.CheckIf(TableArea, "Set Constraints: a Create outside them is refused", "symmetric keys of 256 bits only",
            "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; "
                + "Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of "
                + "before, none or else empty); Get Constraints",
            Operations.OfTheServer, CreateOutsideConstraints);
    }

    private static void ProtectStopDate(Session s)
    {
        string id = Create(s, AesAttributes(256)
            .AddDateTime(Tag.ProtectStopDate, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 5));
        Kit.Activate(s, id);
        s.Go("Encrypt before the date", EncryptOf(id));
        // The margins allow the clocks of the two sides to differ by a second
        // or two.
        Thread.Sleep(7000);
        Client client = s.Client();
        // 2.1 §4.41: after it the key "SHALL NOT be used for applying
        // cryptographic protection (e.g., encryption or wrapping)".
        try
        {
            client.Send(EncryptOf(id));
        }
        catch (KmipException e)
        {
            Refused(s, "Encrypt after the date", e);
            return;
        }
        throw Fail.Wrong("the server encrypted after the Protect Stop Date");
    }

    /// <summary>A Create sent as it is: the error, or null once the key is there to be destroyed.</summary>
    private static KmipException? SendCreate(Session s, int bits)
    {
        Client client = s.Client();
        try
        {
            s.Track(client.Send(CreateOf(AesAttributes(bits))).UniqueIdentifier);
            return null;
        }
        catch (KmipException e)
        {
            return s.Keep(e);
        }
    }

    private static void CreateOutsideConstraints(Session s)
    {
        // Without the constraints first: the refusal is then theirs.
        Kit.CreateAes(s, 128, Kit.CipherUsage);
        Item constraints = Item.Structure(Tag.Constraints, Item.Structure(Tag.Constraint,
            Item.Structure(Tag.ObjectTypes, Item.Enumeration(Tag.ObjectType, ObjectType.SymmetricKey)),
            Item.Structure(Tag.Attributes, Item.Integer(Tag.CryptographicLength, 256))));
        // 2.1 §6.1.52 says what the constraints are, not how a server applies
        // them: this row measures whether it refuses a Create that does not
        // meet them.
        (KmipException? outside, KmipException? inside) = Setting.Constraints.Keeping(s, () =>
        {
            Operations.SetConstraints(s, constraints);
            return (SendCreate(s, 128), SendCreate(s, 256));
        });
        if (inside is not null)
        {
            throw Session.FailFrom("Create (AES-256)", inside);
        }
        if (outside is not null)
        {
            Refused(s, "Create (AES-128)", outside);
            return;
        }
        throw Fail.Wrong("the server created an AES-128 key under a constraint of 256 bits");
    }

    // ---- Marks

    /// <summary>
    /// The namespace of the marks the checks write: the one of the package
    /// kmipkit-agility, which writes in each object the policies it was made
    /// under (docs/agility.md).
    /// </summary>
    private const string Namespace = "kmipkit-agility";

    private static Item Mark(string data, string name = Namespace) =>
        Item.Structure(Tag.ApplicationSpecificInformation, Item.Text(Tag.ApplicationNamespace, name),
            Item.Text(Tag.ApplicationData, data));

    /// <summary>
    /// The Application Data of each Application Specific Information of the
    /// object, of any namespace, as Get Attributes returns them.
    /// </summary>
    private static List<string> MarksOf(Session s, string id) =>
        Kit.GetAttributes(s, id, Tag.ApplicationSpecificInformation)
            .Where(item => item.Tag == Tag.ApplicationSpecificInformation)
            .Select(item => Kit.ChildText(item, Tag.ApplicationNamespace) + ": "
                + Kit.ChildText(item, Tag.ApplicationData))
            .ToList();

    private static void HasMark(Session s, string id, string data, string which)
    {
        List<string> found = MarksOf(s, id);
        s.Note(which + ": " + Operations.Quoted(found));
        Session.Ensure(found.Contains(Namespace + ": " + data),
            () => which + " does not have the Application Specific Information written");
    }

    /// <summary>Create: an AES-256 key, with no Name, and these attributes besides.</summary>
    private static string CreateMarked(Session s, params Item[] marks)
    {
        KmipAttributes attributes = AesAttributes(256);
        foreach (Item mark in marks)
        {
            attributes.AddItem(mark);
        }
        return Create(s, attributes);
    }

    /// <summary>
    /// Where the mark of the policies can go, past the one instance in a
    /// Create the table of attributes measures: what the package
    /// kmipkit-agility writes, and where a server may lose it.
    /// </summary>
    private static void Marks(Session s)
    {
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
        s.Check(TableArea, "Application Specific Information: two instances in one Create", "two namespaces",
            "Create (AES-256, two Application Specific Information); Get Attributes", TwoMarks);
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
        s.Check(TableArea, "Application Specific Information: 1024 characters of Application Data",
            "a JSON text of 1024 characters", "Create (AES-256, Application Specific Information); Get Attributes",
            LongMark);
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
        s.Check(TableArea, "Application Specific Information: in the common attributes of Create Key Pair", "RSA-2048",
            "Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys",
            PairMark);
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
        s.Check(TableArea, "Application Specific Information: kept by Register", "an AES-256 key",
            "Register (Symmetric Key, Application Specific Information); Get Attributes", RegisteredMark);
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
        s.Check(TableArea, "Application Specific Information: Re-key gives it to the new key",
            "an Active AES key with one",
            "Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key",
            ReKeyedMark);
    }

    private static void TwoMarks(Session s)
    {
        string id = CreateMarked(s, Mark("one"), Mark("the program's", "kmipkit-verify"));
        List<string> found = MarksOf(s, id);
        s.Note(Operations.Quoted(found));
        Session.Ensure(found.Contains(Namespace + ": one") && found.Contains("kmipkit-verify: the program's"),
            "the key does not have both instances");
    }

    private static void LongMark(Session s)
    {
        string data = "{\"policies\":[],\"pad\":\"" + new string('x', 1024 - 24) + "\"}";
        List<string> found = MarksOf(s, CreateMarked(s, Mark(data)));
        Session.Ensure(found.Contains(Namespace + ": " + data),
            () => "the Application Data read back is not the one written: ["
                + string.Join(", ", found.Select(text => text.Length)) + "]");
    }

    private static void PairMark(Session s)
    {
        string name = s.Name();
        KmipAttributes common = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Rsa)
            .AddInteger(Tag.CryptographicLength, 2048).AddItem(Mark("pair"));
        KmipAttributes privateAttributes = new KmipAttributes().AddName(name + "-private")
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Sign);
        KmipAttributes publicAttributes = new KmipAttributes().AddName(name + "-public")
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Verify);
        CreateKeyPairResponse pair = s.Go("Create Key Pair", new CreateKeyPairRequest().WithCommonAttributes(common)
            .WithPrivateKeyAttributes(privateAttributes).WithPublicKeyAttributes(publicAttributes));
        s.Track(pair.PublicKeyUniqueIdentifier);
        s.Track(pair.PrivateKeyUniqueIdentifier);
        HasMark(s, Kit.TextOf(pair.PrivateKeyUniqueIdentifier)!, "pair", "the private key");
        HasMark(s, Kit.TextOf(pair.PublicKeyUniqueIdentifier)!, "pair", "the public key");
    }

    private static void RegisteredMark(Session s)
    {
        string id = Kit.Register(s, Kit.SymmetricKey(Kit.Bytes(7, 32), CryptographicAlgorithm.Aes, 256),
            AesAttributes(256).AddItem(Mark("registered")));
        HasMark(s, id, "registered", "the key");
    }

    private static void ReKeyedMark(Session s)
    {
        string id = CreateMarked(s, Mark("rotated"));
        Kit.Activate(s, id);
        // 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key
        // Pair and Re-certify.
        HasMark(s, Kit.ReKey(s, id), "rotated", "the new key");
    }
}
