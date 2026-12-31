#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace KmipKit;

/// <summary>Base handle identifying an operation added to a <see cref="Batch"/>.</summary>
public abstract class Receipt
{
    /// <summary>It does not refer to the request, which may have secrets, nor to the batch: results are kept for long.</summary>
    internal Receipt(int number, nuint given, uint operation)
    {
        Number = (nuint)number;
        Given = given;
        Operation = operation;
    }

    /// <summary>Zero-based position of this request in the batch.</summary>
    public nuint Number { get; }

    /// <summary>What the library is given back: it says which batch it is of.</summary>
    internal nuint Given { get; }

    /// <summary>The KMIP Operation code (<see cref="Spec.Operation"/>).</summary>
    public uint Operation { get; }

    internal abstract object ReadOutcome(nint resultsPtr);

    /// <summary>The payload of the answer as an <see cref="Item"/>, or the error there is instead.</summary>
    internal unsafe object ReadPayload(nint resultsPtr)
    {
        try
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_get_payload(resultsPtr, Given, outPtr, errPtr), errPtr);
            nint itemPtr = *(nint*)outPtr;
            try
            {
                return Item.FromNative(itemPtr);
            }
            finally
            {
                Native.kmip_item_free(itemPtr);
            }
        }
        catch (KmipException failure)
        {
            return failure;
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"Receipt[#{Number}, operation=0x{Operation:X8}]";
}

/// <summary>Typed receipt returned by <see cref="Batch.Add{TResponse}"/> to retrieve <typeparamref name="TResponse"/>.</summary>
public sealed class Receipt<TResponse> : Receipt where TResponse : Response
{
    private readonly nuint _size;
    private readonly Func<nint, TResponse> _read;

    internal Receipt(int number, nuint given, Request<TResponse> request)
        : base(number, given, request.Operation)
    {
        _size = request.ResponseSize;
        _read = request.ReadResponse;
    }

    internal override unsafe object ReadOutcome(nint resultsPtr)
    {
        try
        {
            using var arena = new MarshalArena();
            nint respPtr = arena.Alloc(_size);
            *(nuint*)respPtr = _size;
            nint errPtr = arena.AllocPointer();
            uint status = Native.kmip_batch_get(resultsPtr, Given, Operation, respPtr, errPtr);
            try
            {
                KmipException.Check(status, errPtr);
                return _read(respPtr);
            }
            finally
            {
                Native.kmip_response_free(respPtr);
            }
        }
        catch (KmipException failure)
        {
            return failure;
        }
    }
}

/// <summary>The receipt of an operation added by its number (<see cref="Batch.AddOperation"/>): its answer is read with <see cref="BatchResults.Payload"/>.</summary>
public sealed class OperationReceipt : Receipt
{
    internal OperationReceipt(int number, nuint given, uint operation)
        : base(number, given, operation)
    {
    }

    internal override object ReadOutcome(nint resultsPtr) => ReadPayload(resultsPtr);
}

/// <summary>
/// Several KMIP operations sent in a single message (<c>kmip_batch</c> in C).
/// Each <see cref="Add{TResponse}"/> returns a <see cref="Receipt{TResponse}"/> used to retrieve
/// its outcome from <see cref="BatchResults"/> after sending.
/// </summary>
/// <remarks>
/// It is sent once: after that, adding to it, changing it and sending it again throw, and another has to be made. If the
/// exception says that nothing was sent (<see cref="KmipException.NothingWasSent"/>), it stays as it was, and can be
/// sent again.
/// </remarks>
public sealed class Batch : IDisposable
{
    private readonly HandleLock _lock;
    private readonly Client? _client;
    private readonly AsyncPool? _pool;
    private readonly List<Receipt> _added = new();
    private bool _keepPayloads;

    internal Batch(nint handle, Client? client, AsyncPool? pool)
    {
        _client = client;
        _pool = pool;
        _lock = new HandleLock(handle, Native.kmip_batch_free, "batch", oneAtATime: true);
    }

    ~Batch() => _lock.FreeFromFinalizer(this);

    /// <summary>Sets how the server proceeds after a failing item (<see cref="Spec.BatchErrorContinuationOption"/>).</summary>
    public Batch WithOnError(uint option)
    {
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_set_error_continuation(h, option, errPtr), errPtr);
        });
        return this;
    }

    /// <summary>Sets whether the server may process the batch asynchronously (<see cref="Spec.AsynchronousIndicator"/>).</summary>
    public Batch WithAsynchronous(uint indicator)
    {
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_set_asynchronous(h, indicator, errPtr), errPtr);
        });
        return this;
    }

    private Batch ApplyCall(Call call)
    {
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_set_call(h, arena.WriteCall(call), errPtr), errPtr);
        });
        return this;
    }

    /// <summary>As <see cref="Call.SendOnce"/>, of the whole message. For KmipKit.Agility.</summary>
    internal Batch SendOnce() => ApplyCall(new Call { SendOnce = true });

    /// <summary>Overrides <see cref="TagNames"/> for this batch message.</summary>
    public Batch WithTagNames(TagNames names) => ApplyCall(new Call().WithTagNames(names));

    /// <summary>Overrides <see cref="EnumerationNames"/> for this batch message.</summary>
    public Batch WithEnumerationNames(EnumerationNames names) => ApplyCall(new Call().WithEnumerationNames(names));

    /// <summary>Overrides <see cref="MaskNames"/> for this batch message.</summary>
    public Batch WithMaskNames(MaskNames names) => ApplyCall(new Call().WithMaskNames(names));

    /// <summary>Overrides <see cref="ExtensionNames"/> for this batch message.</summary>
    public Batch WithExtensionNames(ExtensionNames names) => ApplyCall(new Call().WithExtensionNames(names));

    /// <summary>Overrides <see cref="JsonNumbers"/> for this batch message.</summary>
    public Batch WithJsonNumbers(JsonNumbers numbers) => ApplyCall(new Call().WithJsonNumbers(numbers));

    /// <summary>Overrides <see cref="JsonDateTimes"/> for this batch message.</summary>
    public Batch WithJsonDateTimes(JsonDateTimes dateTimes) => ApplyCall(new Call().WithJsonDateTimes(dateTimes));

    /// <summary>Overrides <see cref="StructureTypes"/> for this batch message.</summary>
    public Batch WithStructureTypes(StructureTypes types) => ApplyCall(new Call().WithStructureTypes(types));

    /// <summary>Overrides <see cref="XmlNamespace"/> for this batch message.</summary>
    public Batch WithXmlNamespace(XmlNamespace xmlNamespace) => ApplyCall(new Call().WithXmlNamespace(xmlNamespace));

    /// <summary>Overrides <see cref="TextReading"/> for this batch message.</summary>
    public Batch WithTextReading(TextReading reading) => ApplyCall(new Call().WithTextReading(reading));

    /// <summary>Overrides <see cref="UnreadableAttributes"/> for this batch message.</summary>
    public Batch WithUnreadableAttributes(UnreadableAttributes what) => ApplyCall(new Call().WithUnreadableAttributes(what));

    /// <summary>Overrides how many bytes of an unreadable response are kept in the exception.</summary>
    public Batch WithKeepUnreadAnswer(int bytes) => ApplyCall(new Call().WithKeepUnreadAnswer(bytes));

    /// <summary>Overrides <see cref="IdentifierCheck"/> for this batch message.</summary>
    public Batch WithIdentifierCheck(IdentifierCheck check) => ApplyCall(new Call().WithIdentifierCheck(check));

    /// <summary>Overrides the total exchange timeout for this batch message.</summary>
    public Batch WithExchangeTimeout(TimeSpan? timeout) => ApplyCall(new Call().WithExchangeTimeout(timeout));

    /// <summary>The <em>Client Correlation Value</em> of the header of the batch (<see cref="Call.ClientCorrelationValue"/>).</summary>
    public Batch WithClientCorrelationValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return ApplyCall(new Call().WithClientCorrelationValue(value));
    }

    /// <summary>Other fields of the header of the batch (<see cref="Call.HeaderFields"/>). From 1.4.0 on.</summary>
    public Batch WithHeaderFields(HeaderFields fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        return ApplyCall(new Call().WithHeaderFields(fields));
    }

    /// <summary>
    /// Lets the server perform the requests in any order, and not in the one they were added in (the <em>Batch Order
    /// Option</em>, false): for requests that do not depend on one another. None of them may name the object of another
    /// by an ID placeholder. KMIP 2.0 and 2.1 only: in 3.0, where the field does not exist, sending the batch fails
    /// with <see cref="ErrorKind.InvalidRequest"/> and nothing is sent. From 1.4.0 on.
    /// </summary>
    public Batch WithAnyOrder()
    {
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_set_any_order(h, true, errPtr), errPtr);
        });
        return this;
    }

    /// <summary>
    /// Takes back what was said of how the batch is sent, as if nothing had been. Its requests stay, and so do
    /// <see cref="WithValuesAsGiven"/>, which is of them, and <see cref="WithKeepPayloads"/>, which is of the answer. For a
    /// batch that is sent again, and in another way, after an attempt that sent nothing. From 1.6.0 on.
    /// </summary>
    public Batch ClearSettings()
    {
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_clear_settings(h, errPtr), errPtr);
        });
        return this;
    }

    /// <summary>
    /// Sends the values of enumerations as the numbers given, without checking that the version of KMIP in use defines
    /// them, in the requests added after (<see cref="Call.ValuesAsGiven"/>). From 1.5.0 on.
    /// </summary>
    public Batch WithValuesAsGiven() => ApplyCall(new Call().WithValuesAsGiven());

    /// <summary>
    /// Whether <see cref="BatchResults.Payload"/> gives the payload of every answer of the batch, those
    /// <see cref="BatchResults.Get"/> reads too. Off by default, as each is then kept twice: without it, only that of an
    /// operation given by its number and of an answer that could not be read. From 1.5.0 on.
    /// </summary>
    public Batch WithKeepPayloads(bool keep)
    {
        // Nothing to set, but refused as any other setting of one that is disposed of or was sent.
        ApplyCall(new Call());
        _keepPayloads = keep;
        return this;
    }

    /// <summary>Applies all non-null settings from <paramref name="settings"/> to this batch message.</summary>
    public Batch WithSettings(Settings settings) => ApplyCall(new Call().WithSettings(settings));

    /// <summary>
    /// Adds a request to the batch and returns a <see cref="Receipt{TResponse}"/> for its result. One that the version of
    /// the connection does not have, or that cannot be written, is refused, and the batch keeps the others.
    /// </summary>
    public unsafe Receipt<TResponse> Add<TResponse>(Request<TResponse> request) where TResponse : Response
    {
        ArgumentNullException.ThrowIfNull(request);
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint receiptPtr = arena.Alloc((nuint)sizeof(nuint));
            nint errPtr = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_batch_add(h, request.Operation, request.Write(arena), receiptPtr, errPtr),
                errPtr);
            var added = new Receipt<TResponse>(_added.Count, *(nuint*)receiptPtr, request);
            _added.Add(added);
            return added;
        });
    }

    /// <summary>
    /// Adds a request of an operation by its number, of a vendor or of KMIP, with the fields of its payload, as
    /// <see cref="Client.SendOperation"/> takes it. Its answer is read with <see cref="BatchResults.Payload"/>. An
    /// operation the version of the connection does not have is refused, as <see cref="Add"/> does. From 1.4.0 on; the number of an operation of KMIP, from 1.5.0 on.
    /// </summary>
    public unsafe OperationReceipt AddOperation(uint operation, IReadOnlyList<Item> payload)
    {
        return _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint receiptPtr = arena.Alloc((nuint)sizeof(nuint));
            nint errPtr = arena.AllocPointer();
            KmipException.Check(
                Native.kmip_batch_add_operation(h, operation, arena.WriteVendorPayload(payload), receiptPtr, errPtr),
                errPtr);
            var added = new OperationReceipt(_added.Count, *(nuint*)receiptPtr, operation);
            _added.Add(added);
            return added;
        });
    }

    /// <summary>
    /// Asks the server not to return the <i>Data</i> output of the request <paramref name="receipt"/> was given for
    /// (<i>Ephemeral</i>): what it makes stays on the server, for a later request of the batch to name
    /// (<see cref="OperationData.OutputOf"/>). So a key can be changed under encrypted data without the plaintext
    /// reaching the program. The response of that request then has no data.
    /// </summary>
    /// <exception cref="ArgumentException">The receipt is not of a request of this batch.</exception>
    public Batch Ephemeral(Receipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        _lock.Use(h =>
        {
            RequireOwn(receipt);
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_set_ephemeral(h, receipt.Given, errPtr), errPtr);
        });
        return this;
    }

    /// <summary>
    /// Adds fields of a vendor to the request <paramref name="receipt"/> was given for, after the fields it has: what
    /// <see cref="Call.WithExtension"/> is for a request sent alone. No other request of the batch has them. Called
    /// again for the same request, it adds after those of before. From 1.4.0 on.
    /// </summary>
    /// <exception cref="ArgumentException">The receipt is not of a request of this batch.</exception>
    public Batch Extensions(Receipt receipt, IReadOnlyList<Item> fields)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(fields);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            var given = arena.WriteItems(fields);
            RequireOwn(receipt);
            KmipException.Check(
                Native.kmip_batch_set_extensions(h, receipt.Given, given.Items, given.Count, errPtr), errPtr);
        });
        return this;
    }

    /// <summary>
    /// Adds <em>Message Extensions</em> to the request <paramref name="receipt"/> was given for: what
    /// <see cref="Call.WithMessageExtension"/> is for a request sent alone, with the rules of <see cref="Extensions"/>.
    /// From 1.5.0 on.
    /// </summary>
    /// <exception cref="ArgumentException">The receipt is not of a request of this batch.</exception>
    public Batch MessageExtensions(Receipt receipt, IReadOnlyList<Types.MessageExtension> extensions)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(extensions);
        _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint errPtr = arena.AllocPointer();
            var given = arena.WriteMessageExtensions(extensions);
            RequireOwn(receipt);
            KmipException.Check(
                Native.kmip_batch_set_message_extensions(h, receipt.Given, given.Items, given.Count, errPtr), errPtr);
        });
        return this;
    }

    private void RequireOwn(Receipt receipt)
    {
        if (!_added.Contains(receipt))
        {
            throw new ArgumentException("the receipt is not of a request of this batch", nameof(receipt));
        }
    }

    /// <summary>Sends the batch synchronously on its <see cref="Client"/>.</summary>
    public unsafe BatchResults Send()
    {
        if (_client is null)
        {
            throw new InvalidOperationException("a batch of an asynchronous pool is sent with SendAsync");
        }
        return _client.WithHandle(_ => _lock.Use(h =>
        {
            using var arena = new MarshalArena();
            nint outPtr = arena.AllocPointer();
            nint errPtr = arena.AllocPointer();
            KmipException.Check(Native.kmip_batch_send(h, outPtr, errPtr), errPtr);
            nint resultsPtr = *(nint*)outPtr;
            try
            {
                return BatchResults.Read(resultsPtr, _added, _keepPayloads);
            }
            finally
            {
                Native.kmip_batch_results_free(resultsPtr);
            }
        }));
    }

    /// <summary>
    /// Sends the batch asynchronously on its <see cref="AsyncPool"/>. It can be disposed at once; until the task ends it
    /// cannot be changed.
    /// </summary>
    public Task<BatchResults> SendAsync() => SendAsync(CancellationToken.None);

    /// <summary>
    /// <see cref="SendAsync()"/>, cancelled with <paramref name="cancellationToken"/> as
    /// <see cref="AsyncPool.SendAsync{TResponse}(Request{TResponse}, CancellationToken)"/> is. If the token is cancelled
    /// already nothing is sent and the batch keeps its requests. From 1.3.0 on.
    /// </summary>
    public Task<BatchResults> SendAsync(CancellationToken cancellationToken)
    {
        if (_pool is null)
        {
            throw new InvalidOperationException("a batch of a client is sent with Send");
        }
        return _lock.Use(h => _pool.SendBatchAsync(h, _added, _keepPayloads, cancellationToken));
    }

    /// <summary>Frees the native batch resources.</summary>
    public void Dispose()
    {
        _lock.Close();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public override string ToString() => $"Batch[{_added.Count} requests]";
}

/// <summary>
/// The results of a sent <see cref="Batch"/>: holds managed copies of every item's response or <see cref="KmipException"/>
/// and the raw encoded message bytes.
/// </summary>
public sealed class BatchResults
{
    private readonly Dictionary<Receipt, object> _outcomes;
    /// <summary>Of the responses that could not be read, and of all with <see cref="Batch.WithKeepPayloads"/>.</summary>
    private readonly Dictionary<Receipt, object> _payloads;
    private readonly byte[]? _rawTtlv;
    private readonly byte[]? _rawJson;
    private readonly byte[]? _rawXml;

    private BatchResults(
        Dictionary<Receipt, object> outcomes,
        Dictionary<Receipt, object> payloads,
        int count,
        byte[]? rawTtlv,
        byte[]? rawJson,
        byte[]? rawXml)
    {
        _outcomes = outcomes;
        _payloads = payloads;
        Count = count;
        _rawTtlv = rawTtlv;
        _rawJson = rawJson;
        _rawXml = rawXml;
    }

    internal static BatchResults Read(nint resultsPtr, IReadOnlyList<Receipt> receipts, bool keepPayloads)
    {
        var outcomes = new Dictionary<Receipt, object>(receipts.Count);
        var payloads = new Dictionary<Receipt, object>();
        foreach (var receipt in receipts)
        {
            object outcome = outcomes[receipt] = receipt.ReadOutcome(resultsPtr);
            if ((keepPayloads || outcome is KmipException) && receipt is not OperationReceipt)
            {
                payloads[receipt] = receipt.ReadPayload(resultsPtr);
            }
        }
        return new BatchResults(
            outcomes,
            payloads,
            checked((int)Native.kmip_batch_results_count(resultsPtr)),
            NativeRead.Bytes(Native.kmip_batch_results_raw(resultsPtr, (uint)Encoding.Ttlv)),
            NativeRead.Bytes(Native.kmip_batch_results_raw(resultsPtr, (uint)Encoding.Json)),
            NativeRead.Bytes(Native.kmip_batch_results_raw(resultsPtr, (uint)Encoding.Xml)));
    }

    /// <summary>Number of requests in the batch.</summary>
    public int Count { get; }

    /// <summary>Whether the batch had no requests.</summary>
    public bool IsEmpty => Count == 0;

    /// <summary>Retrieves the response for <paramref name="receipt"/>, or throws its <see cref="KmipException"/>.</summary>
    public TResponse Get<TResponse>(Receipt<TResponse> receipt) where TResponse : Response
    {
        return (TResponse)Of(_outcomes, receipt);
    }

    /// <summary>
    /// The payload of the answer to a request of <see cref="Batch.AddOperation"/>, or of a response that
    /// <see cref="Get"/> cannot read, as the server sent it: a <em>Response Payload</em> item with every field it has.
    /// With <see cref="Batch.WithKeepPayloads"/>, of any answer. Throws the <see cref="KmipException"/> of a request the
    /// server refused, as <see cref="Get"/>. From 1.4.0 on.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The receipt is of another batch, or the response was read and the batch was not told to keep the payloads.
    /// </exception>
    public Item Payload(Receipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        return Of(_payloads.ContainsKey(receipt) ? _payloads : _outcomes, receipt) as Item
            ?? throw new ArgumentException(
                $"the response of {receipt} was read: Get gives it; to have its payload too, Batch.WithKeepPayloads before sending",
                nameof(receipt));
    }

    private static object Of(Dictionary<Receipt, object> all, Receipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (!all.TryGetValue(receipt, out object? outcome))
        {
            throw new ArgumentException($"{receipt} is not of these results", nameof(receipt));
        }
        if (outcome is KmipException failure)
        {
            throw failure;
        }
        return outcome;
    }

    /// <summary>
    /// The error of the request of <paramref name="receipt"/>, which <see cref="Get"/> would throw, or null if it has a
    /// response. From 1.5.0 on.
    /// </summary>
    /// <exception cref="ArgumentException">The receipt is of another batch.</exception>
    public KmipException? Error(Receipt receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        return _outcomes.TryGetValue(receipt, out object? outcome)
            ? outcome as KmipException
            : throw new ArgumentException($"{receipt} is not of these results", nameof(receipt));
    }

    /// <summary>Whether the operation for <paramref name="receipt"/> succeeded.</summary>
    public bool Succeeded(Receipt receipt) =>
        receipt is not null && _outcomes.TryGetValue(receipt, out object? outcome) && outcome is not KmipException;

    /// <summary>The raw response message in TTLV, or null.</summary>
    public byte[]? RawTtlv => Raw(Encoding.Ttlv);

    /// <summary>The raw response message in JSON, or null.</summary>
    public byte[]? RawJson => Raw(Encoding.Json);

    /// <summary>The raw response message in XML, or null.</summary>
    public byte[]? RawXml => Raw(Encoding.Xml);

    /// <summary>The raw response message in <paramref name="encoding"/>, or null.</summary>
    public byte[]? Raw(Encoding encoding)
    {
        byte[]? raw = encoding switch
        {
            Encoding.Ttlv => _rawTtlv,
            Encoding.Json => _rawJson,
            Encoding.Xml => _rawXml,
            _ => null,
        };
        return raw is null ? null : (byte[])raw.Clone();
    }

    /// <inheritdoc />
    public override string ToString() => $"BatchResults[{Count} requests]";
}
