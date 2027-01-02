#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit;
using KmipKit.Examples;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What a program does with the envelope besides sealing: the columns of a
/// database, the index to find them by (docs/field-encryption.md,
/// docs/blind-index.md), and a secret of its configuration read from the server
/// (docs/config-secrets.md).
///
/// The counterpart of verifications/runners/rust/src/checks/data.rs. The columns of Entity
/// Framework Core and the secrets of IConfiguration are in the package KmipKit.AspNetCore,
/// which has its own tests: here the column is the context of the envelope, and a revoked
/// secret is asked for with the function to copy of docs/csharp/keys.md.
/// </summary>
public static class DataChecks
{
    private static readonly byte[] Column = Kit.Text("users.iban");
    private static readonly byte[] Iban = Kit.Text("ES9121000418450200051332");
    private static readonly byte[] Password = Kit.Text("contraseña de la base de datos");

    public static void Run(Session s)
    {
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
        s.CheckIf(Area.Fields, "Columns: a value opens in its column and in no other", "a text in users.iban",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.Needs, OneColumn);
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
        s.CheckIf(Area.Fields, "Columns: values moved to another KMS key",
            "a value of the old key, and one of the new",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
            Envelopes.Needs, ColumnMoved);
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
        s.CheckIf(Area.BlindIndex, "Blind index: a new key, opened twice", "the bytes 61 00 ff, and 61",
            "Create; Activate; Encrypt; Decrypt (twice)", Envelopes.Needs, IndexTwice);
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
        s.CheckIf(Area.BlindIndex, "Blind index: its key moved to another KMS key", "the fingerprints do not change",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt (twice)",
            Envelopes.Needs, IndexMoved);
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
        s.CheckIf(Area.Secrets, "Secrets: one by its Name", "a password",
            "Register (Secret Data, Name); Locate (Name); Get", ["Register", "Locate", "Get"],
            s1 => IsThePassword(s1, IdOf(s1, NewSecret(s1).Name)));
        // [data-secrets/one-by-its-identifier]
        // A setting that names a secret by its identifier has the value of the KMS.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.CheckIf(Area.Secrets, "Secrets: one by its identifier", "a password",
            "Register (Secret Data, Name); Get", ["Register", "Get"], s1 => IsThePassword(s1, NewSecret(s1).Id));
        // [data-secrets/a-revoked-one-is-refused]
        // A secret that was revoked is not given, and the error says why.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="State"/>
        //   </RequestPayload>
        s.CheckIf(Area.Secrets, "Secrets: a revoked one is refused", "a password",
            "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
            ["Register", "Activate", "Revoke", "Locate", "Get Attributes"], Revoked);
    }

    // ---- Columns

    private static void OneColumn(Session s)
    {
        using var envelope = new Envelope(Envelopes.KmsKey(s));
        byte[] sealedData = Envelopes.Step(s, "Seal", c => envelope.Seal(c, Iban, Column));
        byte[] opened = Envelopes.Step(s, "Open", c => envelope.Open(c, sealedData, Column));
        Session.Ensure(opened.AsSpan().SequenceEqual(Iban), "the value read is not the one written");
        Envelopes.Refused(s, "Open in another column",
            c => envelope.Open(c, sealedData, Kit.Text("users.phone")));
    }

    private static void ColumnMoved(Session s)
    {
        (string old, string next) = (Envelopes.KmsKey(s), Envelopes.KmsKey(s));
        using var before = new Envelope(old);
        byte[] sealedData = Envelopes.Step(s, "Seal", c => before.Seal(c, Iban, Column));
        // While they are moved, the program reads both and writes the new.
        using var during = new Envelope(next).Accept(old);
        byte[] opened = Envelopes.Step(s, "Open with either key", c => during.Open(c, sealedData, Column));
        Session.Ensure(opened.AsSpan().SequenceEqual(Iban), "the value read is not the one written");
        byte[] moved = Envelopes.Step(s, "Rewrap", c => before.Rewrap(c, sealedData, next));
        using var after = new Envelope(next);
        opened = Envelopes.Step(s, "Open with the new key", c => after.Open(c, moved, Column));
        Session.Ensure(opened.AsSpan().SequenceEqual(Iban), "the value moved is not the one written");
    }

    // ---- The blind index

    /// <summary>The common case blind_index_with_a_new_key.</summary>
    private static void IndexTwice(Session s)
    {
        using var envelope = new Envelope(Envelopes.KmsKey(s));
        byte[] sealedKey = Envelopes.Step(s, "Make the key of the index", c => BlindIndex.NewKeyForAnyColumn(envelope, c));
        using BlindIndex one = OpenIndex(s, envelope, sealedKey);
        using BlindIndex again = OpenIndex(s, envelope, sealedKey);
        string value = one.Fingerprint([0x61, 0, 0xff])!;
        Session.Ensure(value.Length == 64, () => $"a fingerprint of {value.Length} characters, not 64");
        Session.Ensure(again.Fingerprint([0x61, 0, 0xff]) == value, "the same value has two fingerprints");
        Session.Ensure(one.Fingerprint([0x61]) != value, "two values have the same fingerprint");
    }

    private static void IndexMoved(Session s)
    {
        using var old = new Envelope(Envelopes.KmsKey(s));
        string key = Envelopes.KmsKey(s);
        byte[] sealedKey = Envelopes.Step(s, "Make the key of the index", c => BlindIndex.NewKeyForAnyColumn(old, c));
        using BlindIndex before = OpenIndex(s, old, sealedKey);
        byte[] moved = Envelopes.Step(s, "Rewrap", c => old.Rewrap(c, sealedKey, key));
        using var next = new Envelope(key);
        using BlindIndex after = OpenIndex(s, next, moved);
        Session.Ensure(before.Fingerprint(Iban) == after.Fingerprint(Iban),
            "the fingerprint is another with the key moved");
    }

    private static BlindIndex OpenIndex(Session s, Envelope envelope, byte[] sealedKey) =>
        Envelopes.Step(s, "Open the key of the index", c => new BlindIndex(envelope, c, sealedKey, Column));

    // ---- Secrets of the configuration

    /// <summary>A password in the server, and its name.</summary>
    private static (string Id, string Name) NewSecret(Session s)
    {
        string name = s.Name();
        Id? id = s.Go("Register", new RegisterRequest().WithObjectType(ObjectType.SecretData)
            .WithAttributes(new KmipAttributes()
                .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey).AddName(name))
            .WithObject(Objects.PasswordObject(KeyFormatType.Raw, Password))).UniqueIdentifier;
        s.Track(id);
        return (Kit.TextOf(id)!, name);
    }

    private static string IdOf(Session s, string name)
    {
        IReadOnlyList<Id> found = s.Go("Locate",
            new LocateRequest().WithAttributes(new KmipAttributes().AddName(name))).UniqueIdentifiers ?? [];
        Session.Ensure(found.Count == 1, () => $"Locate found {found.Count} objects of a name that one has");
        return Kit.TextOf(found[0])!;
    }

    private static void IsThePassword(Session s, string id) =>
        Session.Ensure(Kit.BytesOf(s, id, ObjectType.SecretData).AsSpan().SequenceEqual(Password),
            "the secret read is not the one registered");

    private static void Revoked(Session s)
    {
        (string id, string name) = NewSecret(s);
        Kit.Activate(s, id);
        Kit.Revoke(s, id, RevocationReasonCode.CessationOfOperation);
        Client client = s.Client();
        try
        {
            ConfigSecretExample.Secret(client, "name=" + name);
        }
        catch (InvalidOperationException e)
        {
            Session.Ensure(e.Message.Contains("it was revoked", StringComparison.Ordinal),
                () => $"refused, but for another reason: {e.Message}");
            return;
        }
        throw Fail.Wrong("a revoked secret was given");
    }
}
