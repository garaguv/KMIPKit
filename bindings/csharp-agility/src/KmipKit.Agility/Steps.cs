#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

using KmipKit.Spec;

namespace KmipKit.Agility;

/// <summary>
/// Keys by name, rotation, the inventory, the migration and the certificates: the library says each request and what the
/// answers mean, and the program's client sends it (decisions 0039, 0040 and 0059).
/// </summary>
internal static unsafe partial class Steps
{
    internal const uint Key = 1;
    internal const uint Rotate = 2;
    internal const uint RotateIfDue = 3;
    internal const uint Inventory = 4;
    internal const uint Migrate = 5;
    internal const uint Reencrypt = 6;
    internal const uint SignDual = 7;
    internal const uint VerifyDual = 8;
    internal const uint KeyOrCreate = 9;
    internal const uint PlanMigration = 10;

    /// <summary>Writes the other fields of a task.</summary>
    internal delegate void Fill(MarshalArena arena, KmipAgilityTask* task);

    /// <summary>What a task gave: each field, of the tasks that have it.</summary>
    internal sealed record Done(
        Id? Key,
        string? Json,
        Encrypted? Encrypted,
        IReadOnlyList<KeySignature>? Signatures,
        IReadOnlyList<SignatureCheck> Checks,
        bool Created,
        IReadOnlyList<Left> Left)
    {
        internal Rotated? Rotated => Json is null ? null : Agility.Json.Read(Json, Agility.Rotated.Of);

        internal MigrationPlan? Plan => Json is null ? null : Agility.Json.Read(Json, MigrationPlan.Of);

        internal Inventory? Inventory => Json is null ? null : Agility.Json.Read(Json, Agility.Inventory.Of);
    }

    /// <summary>
    /// <see cref="Start(Guard, Sender, uint, string?, string?, Fill?)"/>, with <paramref name="send"/> and
    /// <paramref name="batch"/> for a client of KMIP <paramref name="version"/>.
    /// </summary>
    internal static Done Run(
        Guard guard,
        KmipVersion version,
        Func<Request, Item> send,
        Func<Batch> batch,
        uint kind,
        string? recipe,
        string? name,
        Fill? fill = null) =>
        Now(Start(guard, Sender.Now(version, (request, _) => send(request), batch), kind, recipe, name, fill));

    /// <summary>
    /// Does a task. Whatever a request throws is told to the library, which knows whether a new key was made: only then does
    /// it not end the task, and otherwise it is thrown as it is.
    /// </summary>
    internal static Task<Done> Start(
        Guard guard, Sender sender, uint kind, string? recipe, string? name, Fill? fill = null)
    {
        // Until the end, for its listener to be told every finding.
        var holds = new Holds();
        holds.Pointer(guard);
        return Start(sender, makes: kind is Rotate or RotateIfDue or Migrate or KeyOrCreate, holds, arena =>
        {
            KmipAgilityTask task = default;
            task.Size = (nuint)sizeof(KmipAgilityTask);
            task.Kind = kind;
            task.Recipe = arena.WriteText(recipe, nameof(recipe));
            task.Name = arena.WriteText(name, nameof(name));
            fill?.Invoke(arena, &task);
            AgilityException.Check(
                AgilityNative.kmip_agility_guard_start(
                    guard.Handle, (nint)(&task), (uint)sender.Version, out nint steps, out nint error),
                error);
            return steps;
        });
    }

    /// <summary>How an inventory, or the certificates of a server, are read.</summary>
    internal static KmipAgilityInventoryOptions Listing(int pageSize, TimeSpan timeLimit)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(pageSize);
        return new()
        {
            Size = (nuint)sizeof(KmipAgilityInventoryOptions),
            PageSize = (uint)pageSize,
            TimeLimitMs = Given.Limit(timeLimit),
        };
    }

    /// <summary>The inventory of <paramref name="guard"/> or, if it is null, one without policies.</summary>
    internal static Task<Inventory> ReadInventory(Guard? guard, Sender sender, int pageSize, TimeSpan timeLimit)
    {
        KmipAgilityInventoryOptions options = Listing(pageSize, timeLimit);
        var holds = new Holds();
        nint its = holds.Pointer(guard);
        return Start(sender, makes: false, holds, _ =>
        {
            KmipAgilityInventoryOptions given = options;
            AgilityException.Check(
                AgilityNative.kmip_agility_inventory_start_with(
                    its, (nint)(&given), (uint)sender.Version, out nint steps, out nint error),
                error);
            return steps;
        }).Then(done => done.Inventory!);
    }

    /// <summary>
    /// The next request, sent, or what the task gave if it ended. What one of <paramref name="failures"/> threw is thrown if
    /// the task ends with it.
    /// </summary>
    private static (Done? Done, Task<List<Answer>> Answers) Next(
        nint steps, Sender sender, bool makes, List<ExceptionDispatchInfo> failures, ExceptionDispatchInfo? stopped)
    {
        KmipAgilityStep step = default;
        step.Size = (nuint)sizeof(KmipAgilityStep);
        uint status = AgilityNative.kmip_agility_steps_next(steps, (nint)(&step), out nint error);
        try
        {
            // Counted from the last one.
            int cause = (int)AgilityNative.kmip_agility_error_cause(error);
            ExceptionDispatchInfo? failure = cause > 0 && cause <= failures.Count ? failures[^cause] : null;
            if (status == (uint)AgilityException.Sending && failure is not null)
            {
                AgilityNative.kmip_agility_error_free(error);
                failure.Throw();
            }
            // What is left in the server is told, but it does not hide what is worse than an order to stop.
            bool isLeft = AgilityNative.kmip_agility_error_left(error, 0) != 0
                && stopped?.SourceException is OperationCanceledException;
            if (status != 0 && stopped is not null && !isLeft)
            {
                // The library may take the failure for less than it is.
                AgilityNative.kmip_agility_error_free(error);
                stopped.Throw();
            }
            AgilityException.Check(status, error, failure?.SourceException);
            return step.Operation == 0 ? (Read(step), Task.FromResult(new List<Answer>())) : (null, Send(&step, sender, makes));
        }
        finally
        {
            AgilityNative.kmip_agility_step_free((nint)(&step));
        }
    }

    /// <summary>
    /// Sends the request of <paramref name="step"/>, or all in one message if there are several. The step can be freed once
    /// this returns.
    /// </summary>
    private static Task<List<Answer>> Send(KmipAgilityStep* step, Sender sender, bool makes)
    {
        try
        {
            if (sender.Cancelled.IsCancellationRequested)
            {
                var stopped = new OperationCanceledException(sender.Cancelled);
                stopped.Data[NotSent] = true;
                throw stopped;
            }
            // The answer that names a new object is waited for: without it the object is lost.
            CancellationToken during = makes ? default : sender.Cancelled;
            if (sender.Ask is { } ask)
            {
                var asked = new List<Step>();
                for (KmipAgilityStep* part = step; part is not null; part = (KmipAgilityStep*)part->Next)
                {
                    asked.Add(new(Request(*part), part->Ephemeral != 0, part->SendOnce != 0));
                }
                return ask(asked);
            }
            return step->Next == 0 && step->Ephemeral == 0
                ? Then(
                    sender.Send(Request(*step), step->SendOnce != 0 ? new Call { SendOnce = true } : null, during),
                    answer => new List<Answer> { new(answer.Encode(Encoding.Ttlv), null) })
                : Together(step, sender, during);
        }
        catch (Exception why)
        {
            return Task.FromException<List<Answer>>(why);
        }
    }

    /// <summary>
    /// Sends <paramref name="step"/> and those that follow it in one message: of each, its payload or its failure.
    /// </summary>
    private static Task<List<Answer>> Together(KmipAgilityStep* step, Sender sender, CancellationToken during)
    {
        Batch batch = sender.Batch();
        try
        {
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
                if (part->SendOnce != 0)
                {
                    batch.SendOnce();
                }
            }
            return Payloads(batch, sender.Together(batch, during), receipts);
        }
        catch
        {
            batch.Dispose();
            throw;
        }
    }

    /// <summary>What the library reads of the answer of <paramref name="receipt"/>, or it throws why there is none.</summary>
    private static byte[] Payload(BatchResults results, Receipt receipt) => receipt is Receipt<DecryptResponse> decrypt
        ? Payload(results.Get(decrypt))
        : Payload(results.Get((Receipt<EncryptResponse>)receipt));

    /// <summary>
    /// The answer of a <i>Decrypt</i> of a batch as a payload: what the library reads of it, which is all but the identifier
    /// it asked with.
    /// </summary>
    internal static byte[] Payload(DecryptResponse decrypted)
    {
        byte[] payload = Payload((Tag.Data, decrypted.Data));
        CryptographicOperations.ZeroMemory(decrypted.Data);
        return payload;
    }

    /// <summary>The same of an <i>Encrypt</i>.</summary>
    internal static byte[] Payload(EncryptResponse encrypted) => Payload(
        (Tag.Data, encrypted.Data),
        (Tag.IvCounterNonce, encrypted.IvCounterNonce),
        (Tag.AuthenticatedEncryptionTag, encrypted.AuthenticatedEncryptionTag));

    private static byte[] Payload(params (uint Tag, byte[]? Value)[] given)
    {
        var fields = new List<Item>();
        foreach ((uint tag, byte[]? value) in given)
        {
            if (value is not null)
            {
                fields.Add(Item.Bytes(tag, value));
            }
        }
        return Item.Structure(Tag.ResponsePayload, fields).Encode(Encoding.Ttlv);
    }

    /// <summary>Of an <see cref="OperationCanceledException"/>: the task was told to stop before its request was sent.</summary>
    private const string NotSent = "KmipKit.Agility.NotSent";

    /// <summary>Gives the library an answer, whose bytes are wiped, or why there is none.</summary>
    private static void Tell(nint steps, byte[]? payload, Exception? failure)
    {
        using var arena = new MarshalArena();
        KmipAgilityFailure told = default;
        if (failure is not null)
        {
            var kmip = failure as KmipException;
            byte[]? value = kmip?.CorrelationValue;
            told = new()
            {
                Size = (nuint)sizeof(KmipAgilityFailure),
                Message = arena.WriteMessage(failure.Message),
                CorrelationValue = arena.WriteBytes(value is { Length: > 0 } ? value : null),
                Status = (uint?)kmip?.Kind ?? 0,
                ResultStatus = kmip?.ResultStatus ?? 0,
                ResultReason = kmip?.ResultReason ?? 0,
                // Nor is anything else asked once it is cancelled.
                ConnectionLost = failure is OperationCanceledException || kmip is { IsConnectionFailure: true } ? (byte)1 : (byte)0,
                NothingWasSent = kmip is { NothingWasSent: true } || failure.Data.Contains(NotSent) ? (byte)1 : (byte)0,
            };
        }
        fixed (byte* answer = payload)
        {
            AgilityNative.kmip_agility_steps_answer(
                steps, (nint)answer, (nuint)(payload?.Length ?? 0), failure is null ? 0 : (nint)(&told));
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
        NativeRead.Id(step.UniqueIdentifier),
        NativeRead.Text(step.Json),
        step.Encrypted == 0 ? null : Encrypted.Read(*(KmipAgilityEncrypted*)step.Encrypted),
        step.Signatures0 == 0 || step.Signatures1 == 0 ? null
            :
            [
                KeySignature.Read(*(KmipAgilitySignature*)step.Signatures0),
                KeySignature.Read(*(KmipAgilitySignature*)step.Signatures1),
            ],
        [SignatureCheck.Of(step.Checks0, step.CheckWhys0), SignatureCheck.Of(step.Checks1, step.CheckWhys1)],
        step.Created != 0,
        Left.List(new KmipLeftList { Items = step.Left, Count = step.LeftCount }));

    /// <summary>
    /// The request of <paramref name="step"/>, typed. A field this package does not know is an error: without it the
    /// request would ask for something else.
    /// </summary>
    internal static Request Request(in KmipAgilityStep step)
    {
        Id? key = NativeRead.Id(step.UniqueIdentifier);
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
                StorageStatusMask = (uint?)Take(Tag.StorageStatusMask)?.IntegerValue,
                MaximumItems = step.MaximumItems == 0 ? null : step.MaximumItems,
                OffsetItems = step.OffsetItems == 0 ? null : step.OffsetItems,
                Attributes = new Attributes(items),
            },
            Operation.GetAttributes => new GetAttributesRequest { UniqueIdentifier = key, AttributeReferences = items },
            Operation.Query => new QueryRequest { QueryFunctions = [Enumeration(Tag.QueryFunction)] },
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

/// <summary>What waits, which an unsafe context cannot.</summary>
internal static partial class Steps
{
    /// <summary>The payload of the answer of a request, or why there is none.</summary>
    internal readonly record struct Answer(byte[]? Payload, Exception? Failure);

    /// <summary>
    /// How the requests of a task are sent: each has its answer at once, from a client, or later, from an asynchronous pool.
    /// </summary>
    internal sealed record Sender(
        KmipVersion Version,
        Func<Request, Call?, CancellationToken, Task<Item>> Send,
        Func<Batch> Batch,
        Func<Batch, CancellationToken, Task<BatchResults>> Together,
        CancellationToken Cancelled = default)
    {
        /// <summary>
        /// In place of the three functions, gives the requests of a step to the program, who has them answered; null if it
        /// does not send them itself.
        /// </summary>
        internal Func<IReadOnlyList<Step>, Task<List<Answer>>>? Ask { get; init; }

        internal static Sender Of(Client client)
        {
            ArgumentNullException.ThrowIfNull(client);
            return Now(client.Version, client.SendRaw, client.Batch);
        }

        internal static Sender Of(AsyncPool pool, CancellationToken cancelled)
        {
            ArgumentNullException.ThrowIfNull(pool);
            return new(
                pool.Version,
                pool.SendRawAsync,
                pool.Batch,
                (batch, during) => batch.SendAsync(during),
                cancelled);
        }

        internal static Sender Now(KmipVersion version, Func<Request, Call?, Item> send, Func<Batch> batch) => new(
            version, (request, call, _) => Task.FromResult(send(request, call)), batch, (requests, _) => Task.FromResult(requests.Send()));
    }

    /// <summary>What <paramref name="task"/> gives, whose sender answers at once: it has ended.</summary>
    internal static T Now<T>(Task<T> task) => task.GetAwaiter().GetResult();

    /// <summary>What <paramref name="read"/> makes of what <paramref name="task"/> gives.</summary>
    internal static async Task<TResult> Then<T, TResult>(this Task<T> task, Func<T, TResult> read) =>
        read(await task.ConfigureAwait(false));

    /// <summary>
    /// Does the task <paramref name="start"/> begins, which needs no guard; <paramref name="makes"/> says whether it makes an
    /// object that must not be lost.
    /// </summary>
    internal static Task<Done> Start(Sender sender, bool makes, Func<MarshalArena, nint> start) =>
        Start(sender, makes, null, start);

    private static async Task<Done> Start(Sender sender, bool makes, Holds? holds, Func<MarshalArena, nint> start)
    {
        using Holds? held = holds;
        nint steps;
        // The arena wipes what is signed, which may be secret.
        using (var arena = new MarshalArena())
        {
            steps = start(arena);
        }
        try
        {
            var failures = new List<ExceptionDispatchInfo>();
            ExceptionDispatchInfo? stopped = null;
            // Whether the server may have a request of the task.
            bool reached = false;
            while (true)
            {
                (Done? done, Task<List<Answer>> sent) = Next(steps, sender, makes, failures, stopped);
                if (done is not null)
                {
                    return done;
                }
                List<Answer> answers;
                try
                {
                    answers = await sent.ConfigureAwait(false);
                }
                catch (Exception why)
                {
                    answers = [new(null, why)];
                }
                ExceptionDispatchInfo? failure = null;
                foreach (Answer answer in answers)
                {
                    Tell(steps, answer.Payload, answer.Failure);
                    if (answer.Failure is not null)
                    {
                        failures.Add(ExceptionDispatchInfo.Capture(answer.Failure));
                        failure ??= failures[^1];
                    }
                }
                if (failure?.SourceException is KmipException { NothingWasSent: true } unsent)
                {
                    unsent.NothingWasSent = !reached;
                }
                else
                {
                    reached = true;
                }
                ExceptionDispatchInfo? serious = failure?.SourceException switch
                {
                    null => null,
                    // What the program says of a request it sent itself is an answer, whatever it is.
                    not (OperationCanceledException or OutOfMemoryException)
                        when sender.Ask is not null && !sender.Cancelled.IsCancellationRequested => null,
                    KmipException or ObjectDisposedException when !sender.Cancelled.IsCancellationRequested => null,
                    // It was stopped, whatever else its last request failed with.
                    KmipException or ObjectDisposedException => ExceptionDispatchInfo.Capture(new OperationCanceledException(
                        "the task was cancelled", failure.SourceException, sender.Cancelled)),
                    // Not an answer of the client's: out of memory, a mistake of the program, an order to stop.
                    _ => failure,
                };
                if (serious is not null)
                {
                    if (!makes)
                    {
                        serious.Throw();
                    }
                    stopped = serious;
                }
            }
        }
        finally
        {
            AgilityNative.kmip_agility_steps_free(steps);
        }
    }

    private static async Task<List<Answer>> Payloads(Batch batch, Task<BatchResults> sent, List<Receipt> receipts)
    {
        using Batch sending = batch;
        BatchResults results = await sent.ConfigureAwait(false);
        var answers = new List<Answer>();
        try
        {
            foreach (Receipt receipt in receipts)
            {
                try
                {
                    answers.Add(new(Payload(results, receipt), null));
                }
                catch (KmipException why)
                {
                    answers.Add(new(null, why));
                }
            }
        }
        catch
        {
            answers.ForEach(answer => CryptographicOperations.ZeroMemory(answer.Payload));
            throw;
        }
        return answers;
    }
}
