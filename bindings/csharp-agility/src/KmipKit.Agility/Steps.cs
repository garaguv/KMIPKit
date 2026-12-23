#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;

using KmipKit.Spec;

namespace KmipKit.Agility;

/// <summary>
/// Keys by name, rotation, the inventory, the migration and the certificates: the library says each request and what the
/// answers mean, and the program's client sends it (decisions 0039, 0040 and 0059).
/// </summary>
internal static unsafe class Steps
{
    internal const uint Key = 1;
    internal const uint Rotate = 2;
    internal const uint RotateIfDue = 3;
    internal const uint Inventory = 4;
    internal const uint Migrate = 5;
    internal const uint Reencrypt = 6;
    internal const uint SignDual = 7;
    internal const uint VerifyDual = 8;

    /// <summary>Writes the other fields of a task.</summary>
    internal delegate void Fill(MarshalArena arena, KmipAgilityTask* task);

    /// <summary>What a task gave: each field, of the tasks that have it.</summary>
    internal sealed record Done(
        string? Key,
        string? Json,
        Encrypted? Encrypted,
        IReadOnlyList<KeySignature>? Signatures,
        IReadOnlyList<SignatureCheck> Checks)
    {
        internal Rotated? Rotated => Json is null ? null : Agility.Json.Read(Json, Agility.Rotated.Of);

        internal Inventory? Inventory => Json is null ? null : Agility.Json.Read(Json, Agility.Inventory.Of);
    }

    /// <summary>
    /// Does a task with <paramref name="client"/>. Whatever a request throws is told to the library, which knows whether a
    /// new key was made: only then does it not end the task, and otherwise it is thrown as it is.
    /// </summary>
    internal static Done Run(Guard guard, Client client, uint kind, string? recipe, string? name, Fill? fill = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        return Run(
            guard, client.Version, request => client.SendRaw(request), client.Batch, kind, recipe, name, fill);
    }

    /// <summary>
    /// The same, with <paramref name="send"/> and <paramref name="batch"/> for a client of KMIP
    /// <paramref name="version"/>.
    /// </summary>
    internal static Done Run(
        Guard guard,
        KmipVersion version,
        Func<Request, Item> send,
        Func<Batch> batch,
        uint kind,
        string? recipe,
        string? name,
        Fill? fill = null)
    {
        // Until the end, for its listener to be told every finding.
        using var holds = new Holds();
        holds.Pointer(guard);
        return Run(send, batch, makes: kind is Rotate or RotateIfDue or Migrate, arena =>
        {
            KmipAgilityTask task = default;
            task.Size = (nuint)sizeof(KmipAgilityTask);
            task.Kind = kind;
            task.Recipe = arena.WriteText(recipe, nameof(recipe));
            task.Name = arena.WriteText(name, nameof(name));
            fill?.Invoke(arena, &task);
            AgilityException.Check(
                AgilityNative.kmip_agility_guard_start(guard.Handle, (nint)(&task), (uint)version, out nint steps, out nint error),
                error);
            return steps;
        });
    }

    /// <summary>
    /// Does the task <paramref name="start"/> begins, which needs no guard; <paramref name="makes"/> says whether it makes an
    /// object that must not be lost.
    /// </summary>
    internal static Done Run(Client client, bool makes, Func<MarshalArena, nint> start) =>
        Run(request => client.SendRaw(request), client.Batch, makes, start);

    private static Done Run(Func<Request, Item> send, Func<Batch> batch, bool makes, Func<MarshalArena, nint> start)
    {
        nint steps;
        // The arena wipes what is signed, which may be secret.
        using (var arena = new MarshalArena())
        {
            steps = start(arena);
        }
        try
        {
            ExceptionDispatchInfo? failure = null;
            ExceptionDispatchInfo? stopped = null;
            while (true)
            {
                KmipAgilityStep step = default;
                step.Size = (nuint)sizeof(KmipAgilityStep);
                uint status = AgilityNative.kmip_agility_steps_next(steps, (nint)(&step), out nint error);
                try
                {
                    if (status == (uint)AgilityException.Sending && failure is not null)
                    {
                        AgilityNative.kmip_agility_error_free(error);
                        failure.Throw();
                    }
                    if (status != 0 && stopped is not null)
                    {
                        // The library may take the failure for less than it is.
                        AgilityNative.kmip_agility_error_free(error);
                        stopped.Throw();
                    }
                    AgilityException.Check(status, error);
                    if (step.Operation == 0)
                    {
                        return Read(step);
                    }
                    Exception? why = Exchange(steps, &step, send, batch);
                    failure = why is null ? null : ExceptionDispatchInfo.Capture(why);
                    // Not an answer of the client's: out of memory, a mistake of the program.
                    if (why is not (null or KmipException or ObjectDisposedException))
                    {
                        if (!makes)
                        {
                            failure!.Throw();
                        }
                        stopped = failure;
                    }
                }
                finally
                {
                    AgilityNative.kmip_agility_step_free((nint)(&step));
                }
            }
        }
        finally
        {
            AgilityNative.kmip_agility_steps_free(steps);
        }
    }

    /// <summary>
    /// Sends the request of <paramref name="step"/>, or all in one message if there are several, and tells the library
    /// their answers, or what was thrown instead: the first of these is returned, or null.
    /// </summary>
    private static Exception? Exchange(nint steps, KmipAgilityStep* step, Func<Request, Item> send, Func<Batch> batch)
    {
        var answers = new List<(byte[]? Payload, Exception? Failure)>();
        try
        {
            if (step->Next == 0 && step->Ephemeral == 0)
            {
                answers.Add((send(Request(*step)).Encode(Encoding.Ttlv), null));
            }
            else
            {
                Together(step, batch, answers);
            }
        }
        catch (Exception why)
        {
            answers.ForEach(answer => CryptographicOperations.ZeroMemory(answer.Payload));
            Tell(steps, null, why);
            return why;
        }
        Exception? first = null;
        foreach ((byte[]? payload, Exception? failure) in answers)
        {
            Tell(steps, payload, failure);
            first ??= failure;
        }
        return first;
    }

    /// <summary>
    /// Sends <paramref name="step"/> and those that follow it in one message: of each, its payload or its failure.
    /// </summary>
    private static void Together(
        KmipAgilityStep* step, Func<Batch> batches, List<(byte[]? Payload, Exception? Failure)> answers)
    {
        using Batch batch = batches();
        var receipts = new List<Receipt>();
        for (KmipAgilityStep* part = step; part is not null; part = (KmipAgilityStep*)part->Next)
        {
            Receipt receipt = Request(*part) switch
            {
                DecryptRequest decrypt => batch.Add(decrypt),
                EncryptRequest encrypt => batch.Add(encrypt),
                _ => throw Unknown(part->Operation),
            };
            receipts.Add(receipt);
            if (part->Ephemeral != 0)
            {
                batch.Ephemeral(receipt);
            }
        }
        BatchResults results = batch.Send();
        foreach (Receipt receipt in receipts)
        {
            try
            {
                answers.Add((Payload(results, receipt), null));
            }
            catch (KmipException why)
            {
                answers.Add((null, why));
            }
        }
    }

    /// <summary>
    /// The answer of a <i>Decrypt</i> or an <i>Encrypt</i> of a batch as a payload: what the library reads of it, which is
    /// all but the identifier it asked with.
    /// </summary>
    private static byte[] Payload(BatchResults results, Receipt receipt)
    {
        var fields = new List<Item>();
        void Add(uint tag, byte[]? value)
        {
            if (value is not null)
            {
                fields.Add(Item.Bytes(tag, value));
            }
        }
        if (receipt is Receipt<DecryptResponse> decrypt)
        {
            byte[]? data = results.Get(decrypt).Data;
            Add(Tag.Data, data);
            CryptographicOperations.ZeroMemory(data);
        }
        else
        {
            EncryptResponse encrypted = results.Get((Receipt<EncryptResponse>)receipt);
            Add(Tag.Data, encrypted.Data);
            Add(Tag.IvCounterNonce, encrypted.IvCounterNonce);
            Add(Tag.AuthenticatedEncryptionTag, encrypted.AuthenticatedEncryptionTag);
        }
        return Item.Structure(Tag.ResponsePayload, fields).Encode(Encoding.Ttlv);
    }

    /// <summary>Gives the library an answer, whose bytes are wiped, or why there is none.</summary>
    private static void Tell(nint steps, byte[]? payload, Exception? failure)
    {
        using var arena = new MarshalArena();
        nint told = failure is null ? 0 : arena.WriteMessage(failure.Message);
        fixed (byte* answer = payload)
        {
            AgilityNative.kmip_agility_steps_answer(
                steps, (nint)answer, (nuint)(payload?.Length ?? 0), told, failure is KmipException { IsConnectionFailure: true });
        }
        CryptographicOperations.ZeroMemory(payload);
    }

    /// <summary><i>Cryptographic Parameters</i> in TTLV; absent for null.</summary>
    internal static KmipBytes Parameters(MarshalArena arena, Item? parameters)
    {
        byte[]? encoded = parameters?.Encode(Encoding.Ttlv);
        KmipBytes written = arena.WriteBytes(encoded);
        CryptographicOperations.ZeroMemory(encoded);
        return written;
    }

    internal static Item? Parameters(KmipBytes lent) => lent.Data == 0 ? null : Guard.Decoded(lent.Data, lent.Len);

    /// <summary>What a task gave, copied: the step is freed.</summary>
    private static Done Read(in KmipAgilityStep step) => new(
        NativeRead.Text(step.UniqueIdentifier),
        NativeRead.Text(step.Json),
        step.Encrypted == 0 ? null : Encrypted.Read(AgilityNative.Lent<KmipAgilityEncrypted>(step.Encrypted)),
        step.Signatures0 == 0 || step.Signatures1 == 0 ? null
            :
            [
                KeySignature.Read(AgilityNative.Lent<KmipAgilitySignature>(step.Signatures0)),
                KeySignature.Read(AgilityNative.Lent<KmipAgilitySignature>(step.Signatures1)),
            ],
        [SignatureCheck.Of(step.Checks0, step.CheckWhys0), SignatureCheck.Of(step.Checks1, step.CheckWhys1)]);

    /// <summary>
    /// The request of <paramref name="step"/>, typed. A field this package does not know is an error: without it the
    /// request would ask for something else.
    /// </summary>
    internal static Request Request(in KmipAgilityStep step)
    {
        string? key = NativeRead.Text(step.UniqueIdentifier);
        uint? offset = step.HasOffset != 0 ? step.Offset : null;
        IReadOnlyList<Item> items = Guard.Decoded(step.Items, step.ItemsLen).Children;
        var fields = new Dictionary<uint, Item>();
        foreach (Item field in Guard.Decoded(step.Fields, step.FieldsLen).Children)
        {
            fields[field.Tag] = field;
        }
        Item? Take(uint tag) => fields.Remove(tag, out Item? field) ? field : null;
        Attributes? List(uint tag) => Take(tag) is { } list ? new Attributes(list.Children) : null;
        // One of another type is left, and so is not known.
        byte[]? Bytes(uint tag)
        {
            byte[]? value = fields.GetValueOrDefault(tag)?.BytesValue;
            if (value is not null)
            {
                fields.Remove(tag);
            }
            return value;
        }
        uint Enumeration(uint tag)
        {
            uint? value = fields.GetValueOrDefault(tag)?.EnumerationValue;
            if (value is not null)
            {
                fields.Remove(tag);
            }
            return value ?? 0;
        }
        // Bytes, or what an earlier request of the message gives.
        OperationData? Data()
        {
            if (fields.GetValueOrDefault(Tag.Data)?.EnumerationValue is { } of)
            {
                fields.Remove(Tag.Data);
                return OperationData.OutputOf(of);
            }
            return Bytes(Tag.Data) is { } data ? OperationData.Owning(data) : null;
        }
        Request? request = step.Operation switch
        {
            Operation.Locate => new LocateRequest
            {
                MaximumItems = step.MaximumItems == 0 ? null : step.MaximumItems,
                OffsetItems = step.OffsetItems == 0 ? null : step.OffsetItems,
                Attributes = new Attributes(items),
            },
            Operation.GetAttributes => new GetAttributesRequest { UniqueIdentifier = key, AttributeReferences = items },
            Operation.Activate => new ActivateRequest { UniqueIdentifier = key },
            Operation.ReKey => new ReKeyRequest { UniqueIdentifier = key, Offset = offset },
            Operation.ReKeyKeyPair => new ReKeyKeyPairRequest { PrivateKeyUniqueIdentifier = key, Offset = offset },
            Operation.AddAttribute => new AddAttributeRequest { UniqueIdentifier = key, NewAttribute = items[0] },
            Operation.ModifyAttribute => new ModifyAttributeRequest
            {
                UniqueIdentifier = key,
                NewAttribute = items[0],
                CurrentAttribute = items[1],
            },
            Operation.DeleteAttribute => new DeleteAttributeRequest { UniqueIdentifier = key, CurrentAttribute = items[0] },
            Operation.Create => Take(Tag.ObjectType)?.EnumerationValue is { } type
                ? new CreateRequest { ObjectType = type, Attributes = new Attributes(items) }
                : null,
            Operation.CreateKeyPair => new CreateKeyPairRequest
            {
                CommonAttributes = List(Tag.CommonAttributes),
                PrivateKeyAttributes = List(Tag.PrivateKeyAttributes),
                PublicKeyAttributes = List(Tag.PublicKeyAttributes),
            },
            Operation.Encrypt => new EncryptRequest
            {
                UniqueIdentifier = key,
                CryptographicParameters = Take(Tag.CryptographicParameters),
                Data = Data(),
                IvCounterNonce = Bytes(Tag.IvCounterNonce),
                AuthenticatedEncryptionAdditionalData = Bytes(Tag.AuthenticatedEncryptionAdditionalData),
            },
            Operation.Decrypt => new DecryptRequest
            {
                UniqueIdentifier = key,
                CryptographicParameters = Take(Tag.CryptographicParameters),
                Data = Data(),
                IvCounterNonce = Bytes(Tag.IvCounterNonce),
                AuthenticatedEncryptionAdditionalData = Bytes(Tag.AuthenticatedEncryptionAdditionalData),
                AuthenticatedEncryptionTag = Bytes(Tag.AuthenticatedEncryptionTag),
            },
            Operation.Sign => new SignRequest
            {
                UniqueIdentifier = key,
                CryptographicParameters = Take(Tag.CryptographicParameters),
                Data = Data(),
            },
            Operation.SignatureVerify => new SignatureVerifyRequest
            {
                UniqueIdentifier = key,
                CryptographicParameters = Take(Tag.CryptographicParameters),
                Data = Data(),
                SignatureData = Bytes(Tag.SignatureData),
            },
            Operation.Get => new GetRequest { UniqueIdentifier = key },
            Operation.Certify => new CertifyRequest
            {
                CertificateRequestType = Enumeration(Tag.CertificateRequestType),
                CertificateRequestValue = Bytes(Tag.CertificateRequestValue),
                Attributes = List(Tag.Attributes),
            }.WithUniqueIdentifier(key),
            Operation.ReCertify => new ReCertifyRequest
            {
                UniqueIdentifier = key,
                CertificateRequestType = Enumeration(Tag.CertificateRequestType),
                CertificateRequestValue = Bytes(Tag.CertificateRequestValue),
                Offset = offset,
                Attributes = List(Tag.Attributes),
            },
            _ => null,
        };
        return request is not null && fields.Count == 0 ? request : throw Unknown(step.Operation);
    }

    private static AgilityException Unknown(uint operation) => new(
        AgilityStatus.Internal, $"kmipkit-agility: a request this package does not know ({operation})");
}
