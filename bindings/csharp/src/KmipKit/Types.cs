#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// A KMIP Unique Identifier: server-assigned text, batch ID Placeholder, batch index,
/// or KMIP 3.0 Reference / Name reference.
/// </summary>
public sealed class Id : IEquatable<Id>
{
    private Id(IdKind kind, string? text, int number)
    {
        Kind = kind;
        Text = text;
        Number = number;
    }

    /// <summary>The form of this identifier.</summary>
    public IdKind Kind { get; }

    /// <summary>The text value for <see cref="IdKind.Text"/>, <see cref="IdKind.Reference"/>, or <see cref="IdKind.Name"/>.</summary>
    public string? Text { get; }

    /// <summary>The numeric value for <see cref="IdKind.Placeholder"/> or <see cref="IdKind.Index"/>.</summary>
    public int Number { get; }

    /// <summary>A server-assigned text identifier.</summary>
    public static Id Of(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new Id(IdKind.Text, text, 0);
    }

    /// <summary>An ID Placeholder enumeration value (default: <see cref="Spec.UniqueIdentifier.IdPlaceholder"/>).</summary>
    public static Id Placeholder(uint enumeration = Spec.UniqueIdentifier.IdPlaceholder) =>
        new(IdKind.Placeholder, null, unchecked((int)enumeration));

    /// <summary>An index referencing an earlier item in a KMIP 3.0 batch.</summary>
    public static Id Index(int index) => new(IdKind.Index, null, index);

    /// <summary>A KMIP 3.0 Reference identifier.</summary>
    public static Id Reference(string reference)
    {
        ArgumentNullException.ThrowIfNull(reference);
        return new Id(IdKind.Reference, reference, 0);
    }

    /// <summary>A KMIP 3.0 Name identifier.</summary>
    public static Id Name(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new Id(IdKind.Name, name, 0);
    }

    /// <summary>Implicit conversion from a string identifier to <see cref="Id"/>.</summary>
    [return: NotNullIfNotNull(nameof(text))]
    public static implicit operator Id?(string? text) => text is null ? null : Of(text);

    /// <inheritdoc />
    public bool Equals(Id? other) =>
        other is not null && Kind == other.Kind && Text == other.Text && Number == other.Number;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is Id other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(Kind, Text, Number);

    /// <summary>Whether they are the same identifier, as <see cref="Equals(Id)"/>. From 1.5.0 on.</summary>
    public static bool operator ==(Id? left, Id? right) => left?.Equals(right) ?? right is null;

    /// <summary>Whether they are not the same identifier. From 1.5.0 on.</summary>
    public static bool operator !=(Id? left, Id? right) => !(left == right);

    /// <inheritdoc />
    public override string ToString() => Kind switch
    {
        IdKind.Text => Text ?? string.Empty,
        IdKind.Placeholder => $"Id.Placeholder(0x{(uint)Number:X8})",
        IdKind.Index => $"Id.Index({Number})",
        IdKind.Reference => $"Id.Reference({Text})",
        IdKind.Name => $"Id.Name({Text})",
        _ => $"Id({Kind})",
    };
}

/// <summary>
/// Data passed to a cryptographic operation: raw bytes, or a KMIP 3.0 reference / batch index / name.
/// </summary>
public sealed class OperationData : IEquatable<OperationData>
{
    private readonly byte[]? _bytes;

    private OperationData(DataKind kind, byte[]? bytes, int number)
    {
        Kind = kind;
        _bytes = bytes;
        Number = number;
    }

    /// <summary>The form of this data.</summary>
    public DataKind Kind { get; }

    /// <summary>The underlying bytes (a copy).</summary>
    public byte[]? Bytes => _bytes is null ? null : (byte[])_bytes.Clone();

    /// <summary>The bytes themselves, not to be changed.</summary>
    internal byte[]? Own => _bytes;

    /// <summary>The batch index when <see cref="Kind"/> is <see cref="DataKind.Index"/>.</summary>
    public int Number { get; }

    /// <summary>Raw bytes.</summary>
    public static OperationData Of(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return new OperationData(DataKind.Bytes, (byte[])bytes.Clone(), 0);
    }

    /// <summary>Raw bytes, not copied: nobody else has <paramref name="bytes"/>.</summary>
    internal static OperationData Owning(byte[] bytes) => new(DataKind.Bytes, bytes, 0);

    /// <summary>The output of an earlier operation in the batch (<see cref="Spec.Data"/>).</summary>
    public static OperationData OutputOf(uint enumeration) =>
        new(DataKind.OutputOf, null, unchecked((int)enumeration));

    /// <summary>The nth data item in a batch.</summary>
    public static OperationData Index(int index) => new(DataKind.Index, null, index);

    /// <summary>Implicit conversion from raw bytes.</summary>
    public static implicit operator OperationData?(byte[]? bytes) => bytes is null ? null : Of(bytes);

    /// <inheritdoc />
    public bool Equals(OperationData? other) =>
        other is not null && Kind == other.Kind && Number == other.Number && Show.Same(_bytes, other._bytes);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is OperationData other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => Show.Hash(Kind, Number, _bytes);

    /// <inheritdoc />
    public override string ToString() => Kind switch
    {
        DataKind.Bytes => $"OperationData(<{_bytes?.Length ?? 0} bytes>)",
        DataKind.Index => $"OperationData.Index({Number})",
        DataKind.OutputOf => $"OperationData.OutputOf({unchecked((uint)Number)})",
        _ => $"OperationData.{Kind}(<{_bytes?.Length ?? 0} bytes>)",
    };
}

/// <summary>A KMIP protocol version pair (major.minor).</summary>
public readonly record struct ProtocolVersion(int Major, int Minor)
{
    /// <inheritdoc />
    public override string ToString() => $"{Major}.{Minor}";

    /// <summary>The item a request takes, such as <c>ProtocolVersions</c> of Discover Versions.</summary>
    public Item ToItem() => Item.Structure(
        Tag.ProtocolVersion,
        Item.Integer(Tag.ProtocolVersionMajor, Major),
        Item.Integer(Tag.ProtocolVersionMinor, Minor));
}

/// <summary>Identifies a server product and optional version for vendor extensions.</summary>
public sealed class Vendor : IEquatable<Vendor>
{
    public string Product { get; }
    public bool Versioned { get; }
    public ushort Major { get; }
    public ushort Minor { get; }
    public ushort Patch { get; }

    public Vendor(string product)
    {
        ArgumentNullException.ThrowIfNull(product);
        Product = product;
    }

    public Vendor(string product, ushort major, ushort minor, ushort patch)
    {
        ArgumentNullException.ThrowIfNull(product);
        Product = product;
        Versioned = true;
        Major = major;
        Minor = minor;
        Patch = patch;
    }

    public static Vendor Of(string product) => new(product);
    public static Vendor Of(string product, ushort major, ushort minor, ushort patch) =>
        new(product, major, minor, patch);

    public bool Equals(Vendor? other) =>
        other is not null && Product == other.Product && Versioned == other.Versioned
        && Major == other.Major && Minor == other.Minor && Patch == other.Patch;

    public override bool Equals(object? obj) => obj is Vendor other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Product, Versioned, Major, Minor, Patch);
    public override string ToString() => Versioned ? $"{Product} {Major}.{Minor}.{Patch}" : Product;
}

/// <summary>A trace event emitted by a client or pool.</summary>
public sealed record Event(
    EventKind Kind,
    string? Text,
    string? Message,
    ulong ElapsedUs,
    string? Host,
    ushort Port,
    uint Attempt,
    uint Attempts,
    string? Error,
    string? Hint)
{
    /// <summary>The operation of the call as KMIP names it, <c>Batch</c> for a batch, <c>Message</c> for one already encoded
    /// (<see cref="EventKind.Call"/>), or null. From 1.2.0 on.</summary>
    public string? Operation { get; init; }

    /// <summary>How long the whole call took (<see cref="EventKind.Call"/>), or how long it
    /// waited for a connection (<see cref="EventKind.PoolWaited"/>), in microseconds. From 1.2.0 on.</summary>
    public ulong DurationUs { get; init; }

    /// <summary>The kind of error the call failed with, or null if it succeeded
    /// (<see cref="EventKind.Call"/>). From 1.2.0 on.</summary>
    public ErrorKind? ErrorKind { get; init; }

    /// <summary>The server's Result Reason as KMIP names it (<c>Item Not Found</c>), or null
    /// (<see cref="EventKind.Call"/>). From 1.2.0 on.</summary>
    public string? ResultReason { get; init; }

    /// <summary>
    /// Of a call that was cancelled (<see cref="EventKind.Call"/>, with an <see cref="ErrorKind"/> of
    /// <see cref="KmipKit.ErrorKind.Cancelled"/>), whether it is certain that nothing of it was sent: false if the server
    /// may have done it. In every other event it is false, and says nothing. From 1.6.0 on.
    /// </summary>
    public bool NothingWasSent { get; init; }
}

/// <summary>Retry policy for lost connections or initial connection attempts.</summary>
public sealed class Retry
{
    private readonly List<uint> _also = new();

    private Retry(uint attempts)
    {
        Attempts = attempts;
    }

    /// <summary>Number of retry attempts.</summary>
    public uint Attempts { get; }

    /// <summary>Initial delay before the first retry, in milliseconds.</summary>
    public ulong DelayMs { get; private set; }

    /// <summary>By how much the wait is multiplied each time: 2 by default, and 1 waits the same every time.</summary>
    public uint Backoff { get; private set; } = 2;

    /// <summary>Maximum delay between retries, in milliseconds. Null uses the default, 30 seconds; zero is no wait.</summary>
    public ulong? MaxDelayMs { get; private set; }

    /// <summary>Additional operations allowed to be retried beyond read-only operations.</summary>
    public IReadOnlyList<uint>? Also => _also.Count == 0 ? null : _also;

    /// <summary>Never retry.</summary>
    public static Retry Never() => new(0);

    /// <summary>
    /// Retry up to <paramref name="attempts"/> times. Zero is never; if anything else is said then, connecting refuses it.
    /// </summary>
    public static Retry Times(uint attempts) => new(attempts);

    /// <summary>Retry up to <paramref name="attempts"/> times starting with <paramref name="delay"/>.</summary>
    public static Retry Of(uint attempts, TimeSpan delay) => new Retry(attempts).Delay(delay);

    /// <summary>Sets the initial wait before the first retry. Less than a millisecond is one.</summary>
    /// <exception cref="ArgumentOutOfRangeException">It is negative.</exception>
    public Retry Delay(TimeSpan delay)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(delay, TimeSpan.Zero);
        DelayMs = delay == TimeSpan.Zero ? 0 : Math.Max(1, (ulong)delay.TotalMilliseconds);
        return this;
    }

    /// <summary>Sets the backoff multiplier.</summary>
    /// <exception cref="ArgumentOutOfRangeException">It is 0.</exception>
    public Retry WithBackoff(uint multiplier)
    {
        ArgumentOutOfRangeException.ThrowIfZero(multiplier);
        Backoff = multiplier;
        return this;
    }

    /// <summary>Caps the wait between retries. Zero is no wait; less than a millisecond is one.</summary>
    /// <exception cref="ArgumentOutOfRangeException">It is negative.</exception>
    public Retry MaxDelay(TimeSpan maxDelay)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxDelay, TimeSpan.Zero);
        MaxDelayMs = maxDelay == TimeSpan.Zero ? 0 : Math.Max(1, (ulong)maxDelay.TotalMilliseconds);
        return this;
    }

    /// <summary>Allows retrying the given operations (<see cref="Spec.Operation"/>).</summary>
    public Retry WithAlso(params uint[] operations)
    {
        _also.AddRange(operations);
        return this;
    }
}

/// <summary>
/// Fields of the <em>Request Header</em> that only the program can say, for every request of a connection
/// (<see cref="ClientOptions.HeaderFields"/>), for a call (<see cref="Call.HeaderFields"/>) or for a batch
/// (<see cref="Batch.WithHeaderFields"/>). The nearest that says a field is heard, field by field. The library writes
/// none by itself, but the <em>Time Stamp</em> of a <em>Put</em> or a <em>Notify</em>. The rest of the header is not
/// the program's: the version, the credentials and the number of requests are the library's to write. From 1.4.0 on.
/// </summary>
public sealed class HeaderFields
{
    /// <summary>
    /// <em>Maximum Response Size</em>: the most bytes of TTLV the program is able to receive in the response. A server
    /// that would answer with more refuses instead, with <em>Response Too Large</em>. It is never said from
    /// <see cref="ClientOptions.MaxMessageSize"/>, which is what the library reads and not what the server writes.
    /// </summary>
    public int? MaximumResponseSize { get; set; }

    /// <summary><em>Attestation Capable Indicator</em>: whether the client is able to produce an attestation, should the server ask for one.</summary>
    public bool? AttestationCapable { get; set; }

    /// <summary><em>Attestation Type</em> (<see cref="Spec.AttestationType"/>): the kinds of attestation the client supports.</summary>
    public IReadOnlyList<uint>? AttestationTypes { get; set; }

    /// <summary><em>Server Correlation Value</em>: the text a server gave for its logs, in a request that goes with an earlier answer of it.</summary>
    public string? ServerCorrelationValue { get; set; }

    /// <summary>
    /// Whether the header has a <em>Time Stamp</em>. Null, the default: none but in a <em>Put</em> or a <em>Notify</em>,
    /// where KMIP requires it.
    /// </summary>
    public TimeStamp? TimeStamp { get; set; }

    /// <summary>The time of <see cref="KmipKit.TimeStamp.At"/>, to the second.</summary>
    public DateTimeOffset TimeStampAt { get; set; } = DateTimeOffset.UnixEpoch;

    /// <summary>
    /// These fields, and those of <paramref name="fallback"/> for what these do not say, as the fields of a call over
    /// those of its connection. From 1.6.0 on.
    /// </summary>
    public HeaderFields Or(HeaderFields fallback)
    {
        ArgumentNullException.ThrowIfNull(fallback);
        return new HeaderFields
        {
            MaximumResponseSize = MaximumResponseSize ?? fallback.MaximumResponseSize,
            AttestationCapable = AttestationCapable ?? fallback.AttestationCapable,
            AttestationTypes = AttestationTypes is null or [] ? fallback.AttestationTypes : AttestationTypes,
            ServerCorrelationValue = ServerCorrelationValue ?? fallback.ServerCorrelationValue,
            TimeStamp = TimeStamp ?? fallback.TimeStamp,
            TimeStampAt = TimeStamp is null ? fallback.TimeStampAt : TimeStampAt,
        };
    }
}

/// <summary>Wire compatibility and decoding settings for a connection or profile.</summary>
public sealed class Settings
{
    public TagNames? TagNames { get; set; }
    public EnumerationNames? EnumerationNames { get; set; }
    public MaskNames? MaskNames { get; set; }
    public ExtensionNames? ExtensionNames { get; set; }
    public JsonNumbers? JsonNumbers { get; set; }
    public JsonDateTimes? JsonDateTimes { get; set; }
    public StructureTypes? StructureTypes { get; set; }
    public XmlNamespace? XmlNamespace { get; set; }
    public TextReading? TextReading { get; set; }
    public UnreadableAttributes? UnreadableAttributes { get; set; }
    public IdentifierCheck? IdentifierCheck { get; set; }

    private int? _keepUnreadAnswer;
    private bool _keepUnreadAnswerDisabled;

    /// <summary>Maximum bytes kept for an unread server answer, or null if not set.</summary>
    public int? KeepUnreadAnswer => _keepUnreadAnswer;

    internal long KeepUnreadAnswerValue =>
        _keepUnreadAnswerDisabled ? -1 : (_keepUnreadAnswer ?? 0);

    /// <summary>Fluent setter for <see cref="TagNames"/>.</summary>
    public Settings WithTagNames(TagNames v) { TagNames = v; return this; }
    /// <summary>Fluent setter for <see cref="EnumerationNames"/>.</summary>
    public Settings WithEnumerationNames(EnumerationNames v) { EnumerationNames = v; return this; }
    /// <summary>Fluent setter for <see cref="MaskNames"/>.</summary>
    public Settings WithMaskNames(MaskNames v) { MaskNames = v; return this; }
    /// <summary>Fluent setter for <see cref="ExtensionNames"/>.</summary>
    public Settings WithExtensionNames(ExtensionNames v) { ExtensionNames = v; return this; }
    /// <summary>Fluent setter for <see cref="JsonNumbers"/>.</summary>
    public Settings WithJsonNumbers(JsonNumbers v) { JsonNumbers = v; return this; }
    /// <summary>Fluent setter for <see cref="JsonDateTimes"/>.</summary>
    public Settings WithJsonDateTimes(JsonDateTimes v) { JsonDateTimes = v; return this; }
    /// <summary>Fluent setter for <see cref="StructureTypes"/>.</summary>
    public Settings WithStructureTypes(StructureTypes v) { StructureTypes = v; return this; }
    /// <summary>Fluent setter for <see cref="XmlNamespace"/>.</summary>
    public Settings WithXmlNamespace(XmlNamespace v) { XmlNamespace = v; return this; }
    /// <summary>Fluent setter for <see cref="TextReading"/>.</summary>
    public Settings WithTextReading(TextReading v) { TextReading = v; return this; }
    /// <summary>Fluent setter for <see cref="UnreadableAttributes"/>.</summary>
    public Settings WithUnreadableAttributes(UnreadableAttributes v) { UnreadableAttributes = v; return this; }
    /// <summary>Fluent setter for <see cref="IdentifierCheck"/>.</summary>
    public Settings WithIdentifierCheck(IdentifierCheck v) { IdentifierCheck = v; return this; }

    /// <summary>Keeps up to <paramref name="bytes"/> of an unreadable answer; 0 disables keeping it.</summary>
    public Settings WithKeepUnreadAnswer(int? bytes)
    {
        if (bytes is null)
        {
            _keepUnreadAnswer = null;
            _keepUnreadAnswerDisabled = false;
        }
        else if (bytes.Value < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytes), "KeepUnreadAnswer cannot be negative");
        }
        else if (bytes.Value == 0)
        {
            _keepUnreadAnswer = 0;
            _keepUnreadAnswerDisabled = true;
        }
        else
        {
            _keepUnreadAnswer = bytes.Value;
            _keepUnreadAnswerDisabled = false;
        }
        return this;
    }

    /// <summary>Returns a new <see cref="Settings"/> taking fields from this instance, falling back to <paramref name="fallback"/>.</summary>
    public Settings Or(Settings fallback)
    {
        ArgumentNullException.ThrowIfNull(fallback);
        var merged = new Settings
        {
            TagNames = TagNames ?? fallback.TagNames,
            EnumerationNames = EnumerationNames ?? fallback.EnumerationNames,
            MaskNames = MaskNames ?? fallback.MaskNames,
            ExtensionNames = ExtensionNames ?? fallback.ExtensionNames,
            JsonNumbers = JsonNumbers ?? fallback.JsonNumbers,
            JsonDateTimes = JsonDateTimes ?? fallback.JsonDateTimes,
            StructureTypes = StructureTypes ?? fallback.StructureTypes,
            XmlNamespace = XmlNamespace ?? fallback.XmlNamespace,
            TextReading = TextReading ?? fallback.TextReading,
            UnreadableAttributes = UnreadableAttributes ?? fallback.UnreadableAttributes,
            IdentifierCheck = IdentifierCheck ?? fallback.IdentifierCheck,
        };
        if (_keepUnreadAnswerDisabled) merged.WithKeepUnreadAnswer(0);
        else if (_keepUnreadAnswer.HasValue) merged.WithKeepUnreadAnswer(_keepUnreadAnswer);
        else if (fallback._keepUnreadAnswerDisabled) merged.WithKeepUnreadAnswer(0);
        else if (fallback._keepUnreadAnswer.HasValue) merged.WithKeepUnreadAnswer(fallback._keepUnreadAnswer);
        return merged;
    }

    /// <summary>
    /// How a client with these settings writes and reads JSON and XML, the standard for what they do not say: for an
    /// item (<see cref="Item.Encode(Encoding, Naming)"/>) or a listener (<see cref="ListenerOptions.Naming"/>) that
    /// should do as the client does. From 1.6.0 on.
    /// </summary>
    /// <param name="products">
    /// The products whose names are understood, which are not in the settings (<see cref="Naming.WithVendor"/>).
    /// </param>
    public Naming ToNaming(params string[] products)
    {
        ArgumentNullException.ThrowIfNull(products);
        var naming = new Naming
        {
            VendorNames = ExtensionNames == KmipKit.ExtensionNames.ByName,
            HexadecimalEnumerations = EnumerationNames == KmipKit.EnumerationNames.Hexadecimal,
            HexadecimalTags = TagNames == KmipKit.TagNames.Hexadecimal,
            MaskNumbers = MaskNames == KmipKit.MaskNames.Number,
            HexadecimalNumbers = JsonNumbers == KmipKit.JsonNumbers.Hexadecimal,
            HexadecimalDateTimes = JsonDateTimes == KmipKit.JsonDateTimes.Hexadecimal,
            StructureTypes = StructureTypes == KmipKit.StructureTypes.Written,
            XmlNamespace = XmlNamespace == KmipKit.XmlNamespace.Written,
            StrictReading = TextReading == KmipKit.TextReading.Strict,
        };
        foreach (string product in products)
        {
            naming.WithVendor(product);
        }
        return naming;
    }

    internal static Settings FromNative(KmipSettings s)
    {
        var r = new Settings
        {
            TagNames = s.TagNames == 0 ? null : (TagNames)s.TagNames,
            EnumerationNames = s.EnumerationNames == 0 ? null : (EnumerationNames)s.EnumerationNames,
            MaskNames = s.MaskNames == 0 ? null : (MaskNames)s.MaskNames,
            ExtensionNames = s.ExtensionNames == 0 ? null : (ExtensionNames)s.ExtensionNames,
            JsonNumbers = s.JsonNumbers == 0 ? null : (JsonNumbers)s.JsonNumbers,
            JsonDateTimes = s.JsonDateTimes == 0 ? null : (JsonDateTimes)s.JsonDateTimes,
            StructureTypes = s.StructureTypes == 0 ? null : (StructureTypes)s.StructureTypes,
            XmlNamespace = s.XmlNamespace == 0 ? null : (XmlNamespace)s.XmlNamespace,
            TextReading = s.TextReading == 0 ? null : (TextReading)s.TextReading,
            UnreadableAttributes = s.UnreadableAttributes == 0 ? null : (UnreadableAttributes)s.UnreadableAttributes,
            IdentifierCheck = s.IdentifierCheck == 0 ? null : (IdentifierCheck)s.IdentifierCheck,
        };
        if (s.KeepUnreadAnswer < 0)
        {
            r.WithKeepUnreadAnswer(0);
        }
        else if (s.KeepUnreadAnswer > 0)
        {
            r.WithKeepUnreadAnswer(checked((int)s.KeepUnreadAnswer));
        }
        return r;
    }
}

/// <summary>JSON/XML formatting and vendor naming options for standalone encoding/decoding or listeners.</summary>
public sealed class Naming
{
    private readonly List<string> _vendors = new();

    public IReadOnlyList<string> Vendors => _vendors;
    public bool VendorNames { get; set; }
    public bool HexadecimalEnumerations { get; set; }
    public bool HexadecimalTags { get; set; }
    public bool MaskNumbers { get; set; }
    public bool HexadecimalNumbers { get; set; }
    public bool HexadecimalDateTimes { get; set; }
    public bool StructureTypes { get; set; }
    public bool XmlNamespace { get; set; }
    public bool StrictReading { get; set; }

    public Naming WithVendor(string product) { _vendors.Add(product); return this; }
    public Naming WithVendorNames(bool v = true) { VendorNames = v; return this; }
    public Naming WithHexadecimalEnumerations(bool v = true) { HexadecimalEnumerations = v; return this; }
    public Naming WithHexadecimalTags(bool v = true) { HexadecimalTags = v; return this; }
    public Naming WithMaskNumbers(bool v = true) { MaskNumbers = v; return this; }
    public Naming WithHexadecimalNumbers(bool v = true) { HexadecimalNumbers = v; return this; }
    public Naming WithHexadecimalDateTimes(bool v = true) { HexadecimalDateTimes = v; return this; }
    public Naming WithStructureTypes(bool v = true) { StructureTypes = v; return this; }
    public Naming WithXmlNamespace(bool v = true) { XmlNamespace = v; return this; }
    public Naming WithStrictReading(bool v = true) { StrictReading = v; return this; }
}

/// <summary>Per-call overrides for a single KMIP request or batch.</summary>
public sealed class Call
{
    private readonly List<Item> _extensions = new();
    private readonly List<Types.MessageExtension> _messageExtensions = new();
    private int? _keepUnreadAnswer;
    private bool _keepUnreadAnswerDisabled;
    private long _exchangeTimeoutMs;

    public uint? Asynchronous { get; set; }
    public IReadOnlyList<Item>? Extensions => _extensions.Count == 0 ? null : _extensions;

    /// <summary>The <em>Message Extensions</em> of the request (<see cref="WithMessageExtension"/>), or null.</summary>
    public IReadOnlyList<Types.MessageExtension>? MessageExtensions =>
        _messageExtensions.Count == 0 ? null : _messageExtensions;

    public bool ValuesAsGiven { get; set; }
    public TagNames? TagNames { get; set; }
    public EnumerationNames? EnumerationNames { get; set; }
    public MaskNames? MaskNames { get; set; }
    public ExtensionNames? ExtensionNames { get; set; }
    public JsonNumbers? JsonNumbers { get; set; }
    public JsonDateTimes? JsonDateTimes { get; set; }
    public StructureTypes? StructureTypes { get; set; }
    public XmlNamespace? XmlNamespace { get; set; }
    public TextReading? TextReading { get; set; }
    public UnreadableAttributes? UnreadableAttributes { get; set; }
    public IdentifierCheck? IdentifierCheck { get; set; }

    /// <summary>
    /// The <em>Client Correlation Value</em> of the request header: a text of the program's own, which a server may
    /// write in its logs, to find there what this call did. Not the correlation value of an asynchronous operation.
    /// Null, the default: none is sent. From 1.2.0 on.
    /// </summary>
    public string? ClientCorrelationValue { get; set; }

    /// <summary>
    /// Other fields of the request header, before those of <see cref="ClientOptions.HeaderFields"/>, field by field.
    /// Null, the default: those of the connection. From 1.4.0 on.
    /// </summary>
    public HeaderFields? HeaderFields { get; set; }

    internal long KeepUnreadAnswerValue =>
        _keepUnreadAnswerDisabled ? -1 : (_keepUnreadAnswer ?? 0);

    internal long ExchangeTimeoutMs => _exchangeTimeoutMs;

    /// <summary>
    /// Whether the request is not sent again once it may have reached the server, whatever <see cref="Retry"/> says of
    /// its operation. For KmipKit.Agility.
    /// </summary>
    internal bool SendOnce { get; set; }

    public Call WithAsynchronous(uint indicator) { Asynchronous = indicator; return this; }
    public Call WithExtension(Item item) { ArgumentNullException.ThrowIfNull(item); _extensions.Add(item); return this; }

    /// <summary>
    /// Adds a <em>Message Extension</em>: what a vendor lets a client say beside the payload. A server that does not
    /// know a critical one refuses the request, and ignores one that is not critical. From 1.5.0 on.
    /// </summary>
    public Call WithMessageExtension(Types.MessageExtension extension)
    {
        ArgumentNullException.ThrowIfNull(extension);
        _messageExtensions.Add(extension);
        return this;
    }

    public Call WithValuesAsGiven(bool v = true) { ValuesAsGiven = v; return this; }
    public Call WithTagNames(TagNames v) { TagNames = v; return this; }
    public Call WithEnumerationNames(EnumerationNames v) { EnumerationNames = v; return this; }
    public Call WithMaskNames(MaskNames v) { MaskNames = v; return this; }
    public Call WithExtensionNames(ExtensionNames v) { ExtensionNames = v; return this; }
    public Call WithJsonNumbers(JsonNumbers v) { JsonNumbers = v; return this; }
    public Call WithJsonDateTimes(JsonDateTimes v) { JsonDateTimes = v; return this; }
    public Call WithStructureTypes(StructureTypes v) { StructureTypes = v; return this; }
    public Call WithXmlNamespace(XmlNamespace v) { XmlNamespace = v; return this; }
    public Call WithTextReading(TextReading v) { TextReading = v; return this; }
    public Call WithUnreadableAttributes(UnreadableAttributes v) { UnreadableAttributes = v; return this; }
    public Call WithIdentifierCheck(IdentifierCheck v) { IdentifierCheck = v; return this; }
    public Call WithClientCorrelationValue(string? v) { ClientCorrelationValue = v; return this; }
    public Call WithHeaderFields(HeaderFields? v) { HeaderFields = v; return this; }

    public Call WithKeepUnreadAnswer(int? bytes)
    {
        if (bytes is null)
        {
            _keepUnreadAnswer = null;
            _keepUnreadAnswerDisabled = false;
        }
        else if (bytes.Value < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytes), "KeepUnreadAnswer cannot be negative");
        }
        else if (bytes.Value == 0)
        {
            _keepUnreadAnswer = 0;
            _keepUnreadAnswerDisabled = true;
        }
        else
        {
            _keepUnreadAnswer = bytes.Value;
            _keepUnreadAnswerDisabled = false;
        }
        return this;
    }

    /// <summary>Overrides the total exchange timeout for this call; negative disables the bound, null uses the connection default.</summary>
    public Call WithExchangeTimeout(TimeSpan? timeout)
    {
        ClientOptions.NotZero(timeout, nameof(timeout));
        _exchangeTimeoutMs = ClientOptions.ToMillis(timeout);
        return this;
    }

    /// <summary>This call, for which an attribute that cannot be read is no error, if it does not say.</summary>
    internal static Call Keeping(Call? call)
    {
        if (call?.UnreadableAttributes is not null)
        {
            return call;
        }
        var own = (Call)(call ?? new Call()).MemberwiseClone();
        return own.WithUnreadableAttributes(KmipKit.UnreadableAttributes.Keep);
    }

    /// <summary>Applies all fields from <paramref name="settings"/>.</summary>
    public Call WithSettings(Settings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.TagNames.HasValue) TagNames = settings.TagNames;
        if (settings.EnumerationNames.HasValue) EnumerationNames = settings.EnumerationNames;
        if (settings.MaskNames.HasValue) MaskNames = settings.MaskNames;
        if (settings.ExtensionNames.HasValue) ExtensionNames = settings.ExtensionNames;
        if (settings.JsonNumbers.HasValue) JsonNumbers = settings.JsonNumbers;
        if (settings.JsonDateTimes.HasValue) JsonDateTimes = settings.JsonDateTimes;
        if (settings.StructureTypes.HasValue) StructureTypes = settings.StructureTypes;
        if (settings.XmlNamespace.HasValue) XmlNamespace = settings.XmlNamespace;
        if (settings.TextReading.HasValue) TextReading = settings.TextReading;
        if (settings.UnreadableAttributes.HasValue) UnreadableAttributes = settings.UnreadableAttributes;
        if (settings.IdentifierCheck.HasValue) IdentifierCheck = settings.IdentifierCheck;
        if (settings.KeepUnreadAnswerValue < 0) WithKeepUnreadAnswer(0);
        else if (settings.KeepUnreadAnswerValue > 0) WithKeepUnreadAnswer((int)settings.KeepUnreadAnswerValue);
        return this;
    }
}

/// <summary>Base type of all KMIP operation requests.</summary>
public abstract class Request
{
    /// <summary>The KMIP Operation code (<see cref="Spec.Operation"/>).</summary>
    public abstract uint Operation { get; }

    internal abstract nint Write(MarshalArena arena);

    /// <summary>
    /// The payload of this request as an item (<em>Request Payload</em>), as <paramref name="version"/> writes it: what
    /// goes in the <em>Batch Item</em> of a message the program writes itself (<see cref="Client.Exchange"/>).
    /// Nothing is sent. The <c>FromItem</c> of each request reads one. From 1.6.0 on.
    /// </summary>
    /// <exception cref="KmipException">
    /// Of kind <see cref="ErrorKind.InvalidRequest"/>: that version cannot say the request.
    /// </exception>
    public unsafe Item ToItem(KmipVersion version)
    {
        using var arena = new MarshalArena();
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_request_to_item(Operation, Write(arena), (uint)version, made, error), error);
        return Item.TakeNative(*(nint*)made, $"invalid {GetType().Name}");
    }

    /// <summary>Reads the payload of a request of <paramref name="operation"/>.</summary>
    private protected static unsafe T FromItem<T>(
        Item payload, uint operation, KmipVersion version, nuint size, Func<nint, T> read)
    {
        ArgumentNullException.ThrowIfNull(payload);
        using var arena = new MarshalArena();
        nint request = arena.Alloc(size);
        *(nuint*)request = size;
        nint owner = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_request_from_item(operation, arena.WriteItem(payload), (uint)version, request, owner, error),
            error);
        try
        {
            return read(request);
        }
        finally
        {
            Native.kmip_owner_free(*(nint*)owner);
        }
    }
}

/// <summary>Base type of a KMIP operation request expecting <typeparamref name="TResponse"/>.</summary>
public abstract class Request<TResponse> : Request where TResponse : Response
{
    internal abstract nuint ResponseSize { get; }
    /// <summary>What reads the response. It does not refer to this request, which may have secrets.</summary>
    internal abstract Func<nint, TResponse> ReadResponse { get; }
}

/// <summary>Base type of all KMIP operation responses.</summary>
public abstract class Response
{
    private protected readonly byte[]? _rawTtlv;
    private protected readonly byte[]? _rawJson;
    private protected readonly byte[]? _rawXml;

    /// <summary>Reads the answer of a <em>Poll</em> as the response of <paramref name="operation"/>, in
    /// <paramref name="version"/>.</summary>
    private protected static unsafe T FromPoll<T>(
        PollResponse polled, uint operation, KmipVersion version, nuint size, Func<nint, T> read)
        where T : Response
    {
        ArgumentNullException.ThrowIfNull(polled);
        using var arena = new MarshalArena();
        nuint given = (nuint)sizeof(PollResponse.NativeStruct);
        var c = (PollResponse.NativeStruct*)arena.Alloc(given);
        c->Size = given;
        polled.Write(arena, (nint)c);
        c->UnreadAttributes = arena.WriteItems(polled.UnreadAttributes);
        c->MessageExtensions = arena.WriteMessageExtensions(polled.MessageExtensions);
        c->RawTtlv = arena.WriteBytes(polled._rawTtlv);
        c->RawJson = arena.WriteBytes(polled._rawJson);
        c->RawXml = arena.WriteBytes(polled._rawXml);
        nint response = arena.Alloc(size);
        *(nuint*)response = size;
        nint error = arena.AllocPointer();
        uint status = Native.kmip_from_poll((nint)c, operation, (uint)version, response, error);
        try
        {
            KmipException.Check(status, error);
            return read(response);
        }
        finally
        {
            Native.kmip_response_free(response);
        }
    }

    /// <summary>Reads the payload of a response of <paramref name="operation"/>.</summary>
    private protected static unsafe T FromItem<T>(
        Item payload, uint operation, KmipVersion version, nuint size, Func<nint, T> read)
        where T : Response
    {
        ArgumentNullException.ThrowIfNull(payload);
        using var arena = new MarshalArena();
        nint response = arena.Alloc(size);
        *(nuint*)response = size;
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_response_from_item(operation, arena.WriteItem(payload), (uint)version, response, error),
            error);
        try
        {
            return read(response);
        }
        finally
        {
            Native.kmip_response_free(response);
        }
    }

    /// <summary>The payload of a response of <paramref name="operation"/>, which <paramref name="write"/> writes.</summary>
    private protected static unsafe Item ToItem(
        uint operation, KmipVersion version, nuint size, Action<MarshalArena, nint> write)
    {
        using var arena = new MarshalArena();
        nint response = arena.Alloc(size);
        *(nuint*)response = size;
        write(arena, response);
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_response_to_item(operation, response, (uint)version, made, error), error);
        return Item.TakeNative(*(nint*)made, "invalid response");
    }

    protected Response(
        byte[]? rawTtlv,
        byte[]? rawJson,
        byte[]? rawXml,
        IReadOnlyList<Item>? extensions,
        IReadOnlyList<Item>? unreadAttributes,
        IReadOnlyList<Types.MessageExtension>? messageExtensions = null)
    {
        _rawTtlv = rawTtlv;
        _rawJson = rawJson;
        _rawXml = rawXml;
        Extensions = Show.List(extensions);
        UnreadAttributes = Show.List(unreadAttributes);
        MessageExtensions = Show.List(messageExtensions);
    }

    /// <summary>Erases the message as it arrived, for a response the program never sees.</summary>
    internal void WipeRaw()
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_rawTtlv);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_rawJson);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(_rawXml);
    }

    /// <summary>The raw response message in TTLV, or null if another encoding was used.</summary>
    public byte[]? RawTtlv => _rawTtlv is null ? null : (byte[])_rawTtlv.Clone();

    /// <summary>The raw response message in JSON, or null.</summary>
    public byte[]? RawJson => _rawJson is null ? null : (byte[])_rawJson.Clone();

    /// <summary>The raw response message in XML, or null.</summary>
    public byte[]? RawXml => _rawXml is null ? null : (byte[])_rawXml.Clone();

    /// <summary>Vendor extension items returned alongside standard fields.</summary>
    public IReadOnlyList<Item> Extensions { get; }

    /// <summary>Attributes that could not be decoded when <see cref="UnreadableAttributes.Keep"/> is active.</summary>
    public IReadOnlyList<Item> UnreadAttributes { get; }

    /// <summary>
    /// The <em>Message Extensions</em> of the answer that are not critical, what a vendor says beside the payload. An
    /// answer with a critical one is an error.
    /// </summary>
    public IReadOnlyList<Types.MessageExtension> MessageExtensions { get; }
}

/// <summary>
/// Custom transport for <see cref="Client.Over(ITransport, KmipVersion?)"/>:
/// carries request messages and returns response messages, in TTLV or in its <see cref="Encoding"/>. One that is also
/// an <see cref="IResponder"/> carries the requests of the server too, for <see cref="Client.Serve"/>.
/// </summary>
public interface ITransport : IDisposable
{
    /// <summary>
    /// Sends one request message, in TTLV or in <see cref="Encoding"/>, and returns the complete response message, in
    /// the same.
    /// </summary>
    /// <remarks>
    /// An exception, or a null, fails the call and closes the transport. Only one says that nothing was sent: a
    /// <see cref="KmipException"/> with <see cref="ErrorKind.Configuration"/>, for what the transport finds before it
    /// writes anything. The call fails with that kind, <see cref="KmipException.NothingWasSent"/> is true, and the
    /// transport is kept for the next call. From 1.5.0 on.
    /// <para>
    /// The kind of the failure is <see cref="ErrorKind.Connection"/>, but for a <see cref="KmipException"/> of one of the
    /// other kinds a connection fails with, which is that of the call too: <see cref="ErrorKind.Timeout"/>,
    /// <see cref="ErrorKind.Tls"/> (the handshake failed, so that nothing was sent), <see cref="ErrorKind.Http"/> and
    /// <see cref="ErrorKind.InvalidResponse"/>; and for a time-out of .NET (<see cref="TimeoutException"/>, or a
    /// <c>SocketException</c> of <c>TimedOut</c>), which is <see cref="ErrorKind.Timeout"/>. From 1.6.0 on.
    /// </para>
    /// <para>
    /// If its connection is lost it fails, and does not open another by itself: the library cannot see that, and
    /// <see cref="Client.Purge"/> would destroy an object through a connection on which nobody looked at it.
    /// </para>
    /// </remarks>
    byte[] Exchange(byte[] request);

    /// <summary>
    /// What the messages are written in: TTLV by default. With JSON or XML, the bytes given to this transport are
    /// that text, and what it returns is read as it: the library translates. Asked once, by <see cref="Client.Over(ITransport, KmipVersion?)"/>. From
    /// 1.4.0 on.
    /// </summary>
    Encoding Encoding => Encoding.Ttlv;

    /// <summary>
    /// What TLS agreed on for the connection the messages travel on, for <see cref="Client.TlsDetails"/>, if this
    /// transport opened one. Asked each time that is, on its thread. Null by default: not TLS, or not said.
    /// </summary>
    TlsDetails? TlsDetails => null;

    /// <summary>
    /// Called before <see cref="Exchange"/> for a call with a time limit of its own
    /// (<see cref="Call.WithExchangeTimeout"/>): what the next exchange, and only that one, may take; negative is no
    /// limit. The transport keeps it: the library cannot interrupt <see cref="Exchange"/>. Returns whether it can.
    /// False, the default: the call fails with <see cref="ErrorKind.Configuration"/> and nothing is sent. From 1.4.0
    /// on.
    /// </summary>
    bool LimitNextExchange(TimeSpan timeout) => false;

    /// <summary>Closes the transport. Default implementation does nothing.</summary>
    void IDisposable.Dispose() { }
}

/// <summary>
/// An <see cref="ITransport"/> on which the server can send requests, once the two ends have exchanged roles: what
/// <see cref="Client.Serve"/> asks of the transport of the program. The messages are in the transport's
/// <see cref="ITransport.Encoding"/>.
/// </summary>
/// <remarks>
/// What either method throws ends <see cref="Client.Serve"/> with <see cref="ErrorKind.Connection"/> and its message.
/// From 1.4.0 on.
/// </remarks>
public interface IResponder
{
    /// <summary>Waits for the next request message of the server; null if it closed the connection.</summary>
    byte[]? Receive();

    /// <summary>
    /// Sends the response to the request just received. The array is filled with zeros as soon as this returns.
    /// </summary>
    void Reply(byte[] response);

    /// <summary>
    /// The largest message <see cref="Receive"/> may give, in bytes: a larger one ends <see cref="Client.Serve"/>. 0,
    /// the default: 16 MiB. Asked once, by <see cref="Client.Over(ITransport, KmipVersion?)"/>. From 1.5.0 on.
    /// </summary>
    nuint MaxMessageSize => 0;

    /// <summary>
    /// The deepest nesting of such a message, in levels. 0, the default: 64; more than 128 is 128. Asked once, by
    /// <see cref="Client.Over(ITransport, KmipVersion?)"/>. From 1.5.0 on.
    /// </summary>
    nuint MaxDepth => 0;

    /// <summary>
    /// The most items of such a message, counting each structure and each field. 0, the default: 262,144, or one for
    /// each 64 bytes of <see cref="MaxMessageSize"/> if that is more. Asked once, by
    /// <see cref="Client.Over(ITransport, KmipVersion?)"/>. From 1.6.0 on.
    /// </summary>
    nuint MaxMessageItems => 0;
}

/// <summary>
/// What carries the messages of an asynchronous pool (<see cref="AsyncPool.Over"/>) instead of TLS: what
/// <see cref="ITransport"/> is for a client, without blocking a thread.
/// </summary>
/// <remarks>
/// The library calls it on the pool's thread, one exchange at a time. <see cref="IDisposable.Dispose"/> is called
/// once: when an exchange has failed or run out of time, before the task of its request ends, or else when the pool
/// is closed. It runs on the pool's thread, or on the one that closes the pool: it must not block, and must not close
/// the pool.
/// </remarks>
public interface IAsyncTransport : IDisposable
{
    /// <summary>
    /// Starts sending one request message, in TTLV or in <see cref="Encoding"/>, and returns at once with the task of
    /// the complete response message, in the same. It must not block: every answer of the pool waits for the thread it
    /// runs on.
    /// </summary>
    /// <remarks>
    /// An exception, a task that fails or is cancelled, or a null fails the request with
    /// <see cref="ErrorKind.Connection"/>, or with the kind of a <see cref="KmipException"/>, as
    /// <see cref="ITransport.Exchange"/> says. An exchange not answered in <see cref="ExchangeTimeout"/>, or in the
    /// <see cref="Call.WithExchangeTimeout"/> of its request, fails with <see cref="ErrorKind.Timeout"/>; what the task
    /// gives later is dropped. A <see cref="KmipException"/> with <see cref="ErrorKind.Configuration"/>, thrown or from
    /// the task, says that nothing was sent: the request fails with that kind,
    /// <see cref="KmipException.NothingWasSent"/> is true, and the transport is kept for the next one. From 1.5.0 on.
    /// </remarks>
    /// <param name="request">
    /// The message, key material included. It is filled with zeros as soon as the task ends, this throws, or the
    /// transport is closed: copy what is to be kept after it (erasing that copy is then the program's).
    /// </param>
    Task<byte[]> ExchangeAsync(byte[] request);

    /// <summary>
    /// What the messages are written in: TTLV by default. With JSON or XML, the bytes given to this transport are
    /// that text, and what it returns is read as it: the library translates. Asked once, by <see cref="AsyncPool.Over"/>. From
    /// 1.4.0 on.
    /// </summary>
    Encoding Encoding => Encoding.Ttlv;

    /// <summary>
    /// What TLS agreed on for the connection the messages travel on, for <see cref="AsyncPool.TlsDetails"/>, if this
    /// transport opened one. Asked each time that is while no request is under way, on its thread, and once by
    /// <see cref="AsyncPool.Over"/>. Null by default: not TLS, or not said.
    /// </summary>
    TlsDetails? TlsDetails => null;

    /// <summary>
    /// Told, before <see cref="ExchangeAsync"/> of a call with a time limit of its own
    /// (<see cref="Call.WithExchangeTimeout"/>), what that exchange may take; negative is no limit. For a transport that
    /// passes it on: the pool ends the exchange by itself when the time is over. It runs on the pool's thread and must
    /// not block. By default nothing. From 1.5.0 on.
    /// </summary>
    void LimitNextExchange(TimeSpan timeout) { }

    /// <summary>
    /// How long an exchange may take if its call does not say. Null, the default: 120 seconds; negative: no limit. Asked
    /// once, by <see cref="AsyncPool.Over"/>. From 1.6.0 on.
    /// </summary>
    TimeSpan? ExchangeTimeout => null;

    /// <summary>
    /// How long a request waits for the transport while another has it, as <see cref="ClientOptions.PoolWait"/>. Null, the
    /// default: until 30 seconds pass without the end of any; negative: no limit; zero: it does not wait. Asked once, by
    /// <see cref="AsyncPool.Over"/>. From 2.0.0 on.
    /// </summary>
    TimeSpan? PoolWait => null;

    /// <summary>Closes the transport. Default implementation does nothing.</summary>
    void IDisposable.Dispose() { }
}

/// <summary>Cryptographic Parameters: how a key is used. Every property is optional.</summary>
public sealed class CryptographicParameters : KmipStructure
{
    public uint BlockCipherMode { get; set; }
    public uint PaddingMethod { get; set; }
    public uint HashingAlgorithm { get; set; }
    public uint KeyRoleType { get; set; }
    public uint DigitalSignatureAlgorithm { get; set; }
    public uint CryptographicAlgorithm { get; set; }
    public bool? RandomIv { get; set; }
    public int? IvLength { get; set; }
    public int? TagLength { get; set; }
    public int? FixedFieldLength { get; set; }
    public int? InvocationFieldLength { get; set; }
    public int? CounterLength { get; set; }
    public int? InitialCounterValue { get; set; }
    public int? SaltLength { get; set; }
    public uint MaskGenerator { get; set; }
    public uint MaskGeneratorHashingAlgorithm { get; set; }
    public byte[]? PSource { get; set; }
    public int? TrailerField { get; set; }
    public uint KemAlgorithm { get; set; }
    public bool? Deterministic { get; set; }
    public byte[]? ContextString { get; set; }
    public byte[]? InputKeyMaterial { get; set; }
    public bool? Internal { get; set; }
    public bool? ExternalMu { get; set; }
    public byte[]? Random { get; set; }

    public CryptographicParameters WithBlockCipherMode(uint v) { BlockCipherMode = v; return this; }
    public CryptographicParameters WithPaddingMethod(uint v) { PaddingMethod = v; return this; }
    public CryptographicParameters WithHashingAlgorithm(uint v) { HashingAlgorithm = v; return this; }
    public CryptographicParameters WithKeyRoleType(uint v) { KeyRoleType = v; return this; }
    public CryptographicParameters WithDigitalSignatureAlgorithm(uint v) { DigitalSignatureAlgorithm = v; return this; }
    public CryptographicParameters WithCryptographicAlgorithm(uint v) { CryptographicAlgorithm = v; return this; }
    public CryptographicParameters WithRandomIv(bool v) { RandomIv = v; return this; }
    public CryptographicParameters WithIvLength(int v) { IvLength = v; return this; }
    public CryptographicParameters WithTagLength(int v) { TagLength = v; return this; }
    public CryptographicParameters WithFixedFieldLength(int v) { FixedFieldLength = v; return this; }
    public CryptographicParameters WithInvocationFieldLength(int v) { InvocationFieldLength = v; return this; }
    public CryptographicParameters WithCounterLength(int v) { CounterLength = v; return this; }
    public CryptographicParameters WithInitialCounterValue(int v) { InitialCounterValue = v; return this; }
    public CryptographicParameters WithSaltLength(int v) { SaltLength = v; return this; }
    public CryptographicParameters WithMaskGenerator(uint v) { MaskGenerator = v; return this; }
    public CryptographicParameters WithMaskGeneratorHashingAlgorithm(uint v) { MaskGeneratorHashingAlgorithm = v; return this; }
    public CryptographicParameters WithPSource(byte[] v) { PSource = (byte[])v.Clone(); return this; }
    public CryptographicParameters WithTrailerField(int v) { TrailerField = v; return this; }
    public CryptographicParameters WithKemAlgorithm(uint v) { KemAlgorithm = v; return this; }
    public CryptographicParameters WithDeterministic(bool v) { Deterministic = v; return this; }
    public CryptographicParameters WithContextString(byte[] v) { ContextString = (byte[])v.Clone(); return this; }
    public CryptographicParameters WithInputKeyMaterial(byte[] v) { InputKeyMaterial = (byte[])v.Clone(); return this; }
    public CryptographicParameters WithInternal(bool v) { Internal = v; return this; }
    public CryptographicParameters WithExternalMu(bool v) { ExternalMu = v; return this; }
    public CryptographicParameters WithRandom(byte[] v) { Random = (byte[])v.Clone(); return this; }

    /// <summary>What an item says: a field of a response, or an attribute.</summary>
    /// <exception cref="KmipException">The item is another structure, or has a field this class has no
    /// place for: the message names it.</exception>
    public static CryptographicParameters Of(Item item) => Read(new CryptographicParameters(), item);

    private protected override uint StructureType => 7; // KMIP_TYPE_CRYPTOGRAPHIC_PARAMETERS

    private protected override unsafe nuint NativeSize => (nuint)sizeof(KmipCryptographicParameters);

    private protected override unsafe void WriteFields(MarshalArena arena, nint pointer)
    {
        var c = (KmipCryptographicParameters*)pointer;
        c->BlockCipherMode = BlockCipherMode;
        c->PaddingMethod = PaddingMethod;
        c->HashingAlgorithm = HashingAlgorithm;
        c->KeyRoleType = KeyRoleType;
        c->DigitalSignatureAlgorithm = DigitalSignatureAlgorithm;
        c->CryptographicAlgorithm = CryptographicAlgorithm;
        c->RandomIv = arena.WriteOptionalBool(RandomIv);
        c->IvLength = arena.WriteOptionalInt(IvLength);
        c->TagLength = arena.WriteOptionalInt(TagLength);
        c->FixedFieldLength = arena.WriteOptionalInt(FixedFieldLength);
        c->InvocationFieldLength = arena.WriteOptionalInt(InvocationFieldLength);
        c->CounterLength = arena.WriteOptionalInt(CounterLength);
        c->InitialCounterValue = arena.WriteOptionalInt(InitialCounterValue);
        c->SaltLength = arena.WriteOptionalInt(SaltLength);
        c->MaskGenerator = MaskGenerator;
        c->MaskGeneratorHashingAlgorithm = MaskGeneratorHashingAlgorithm;
        c->PSource = arena.WriteBytes(PSource);
        c->TrailerField = arena.WriteOptionalInt(TrailerField);
        c->KemAlgorithm = KemAlgorithm;
        c->Deterministic = arena.WriteOptionalBool(Deterministic);
        c->ContextString = arena.WriteBytes(ContextString);
        c->InputKeyMaterial = arena.WriteBytes(InputKeyMaterial);
        c->Internal = arena.WriteOptionalBool(Internal);
        c->ExternalMu = arena.WriteOptionalBool(ExternalMu);
        c->Random = arena.WriteBytes(Random);
    }

    private protected override unsafe void ReadFields(nint pointer)
    {
        var c = (KmipCryptographicParameters*)pointer;
        BlockCipherMode = c->BlockCipherMode;
        PaddingMethod = c->PaddingMethod;
        HashingAlgorithm = c->HashingAlgorithm;
        KeyRoleType = c->KeyRoleType;
        DigitalSignatureAlgorithm = c->DigitalSignatureAlgorithm;
        CryptographicAlgorithm = c->CryptographicAlgorithm;
        RandomIv = NativeRead.OptionalBool(c->RandomIv);
        IvLength = NativeRead.OptionalInt(c->IvLength);
        TagLength = NativeRead.OptionalInt(c->TagLength);
        FixedFieldLength = NativeRead.OptionalInt(c->FixedFieldLength);
        InvocationFieldLength = NativeRead.OptionalInt(c->InvocationFieldLength);
        CounterLength = NativeRead.OptionalInt(c->CounterLength);
        InitialCounterValue = NativeRead.OptionalInt(c->InitialCounterValue);
        SaltLength = NativeRead.OptionalInt(c->SaltLength);
        MaskGenerator = c->MaskGenerator;
        MaskGeneratorHashingAlgorithm = c->MaskGeneratorHashingAlgorithm;
        PSource = NativeRead.Bytes(c->PSource);
        TrailerField = NativeRead.OptionalInt(c->TrailerField);
        KemAlgorithm = c->KemAlgorithm;
        Deterministic = NativeRead.OptionalBool(c->Deterministic);
        ContextString = NativeRead.Bytes(c->ContextString);
        InputKeyMaterial = NativeRead.Bytes(c->InputKeyMaterial);
        Internal = NativeRead.OptionalBool(c->Internal);
        ExternalMu = NativeRead.OptionalBool(c->ExternalMu);
        Random = NativeRead.Bytes(c->Random);
    }

    private protected override (string Name, object? Value, object? Shown)[] Fields =>
    [
        (nameof(BlockCipherMode), BlockCipherMode, Number(BlockCipherMode)),
        (nameof(PaddingMethod), PaddingMethod, Number(PaddingMethod)),
        (nameof(HashingAlgorithm), HashingAlgorithm, Number(HashingAlgorithm)),
        (nameof(KeyRoleType), KeyRoleType, Number(KeyRoleType)),
        (nameof(DigitalSignatureAlgorithm), DigitalSignatureAlgorithm, Number(DigitalSignatureAlgorithm)),
        (nameof(CryptographicAlgorithm), CryptographicAlgorithm, Number(CryptographicAlgorithm)),
        (nameof(RandomIv), RandomIv, RandomIv),
        (nameof(IvLength), IvLength, IvLength),
        (nameof(TagLength), TagLength, TagLength),
        (nameof(FixedFieldLength), FixedFieldLength, FixedFieldLength),
        (nameof(InvocationFieldLength), InvocationFieldLength, InvocationFieldLength),
        (nameof(CounterLength), CounterLength, CounterLength),
        (nameof(InitialCounterValue), InitialCounterValue, InitialCounterValue),
        (nameof(SaltLength), SaltLength, SaltLength),
        (nameof(MaskGenerator), MaskGenerator, Number(MaskGenerator)),
        (nameof(MaskGeneratorHashingAlgorithm), MaskGeneratorHashingAlgorithm, Number(MaskGeneratorHashingAlgorithm)),
        (nameof(PSource), PSource, PSource),
        (nameof(TrailerField), TrailerField, TrailerField),
        (nameof(KemAlgorithm), KemAlgorithm, Number(KemAlgorithm)),
        (nameof(Deterministic), Deterministic, Deterministic),
        (nameof(ContextString), ContextString, ContextString),
        (nameof(InputKeyMaterial), InputKeyMaterial, InputKeyMaterial),
        (nameof(Internal), Internal, Internal),
        (nameof(ExternalMu), ExternalMu, ExternalMu),
        (nameof(Random), Random, Random),
    ];
}

/// <summary>
/// Whether OpenSSL's FIPS module is in use by the library, and which (<see cref="Kmip.FipsState"/>): facts that OpenSSL
/// gives. It does not say that the program complies with FIPS 140, which no program can know of itself: a certificate
/// is of one version of a module, on the platforms it was tested on (docs/fips.md).
/// </summary>
/// <param name="InUse">
/// Whether what the library asks of OpenSSL goes to the FIPS module: both <paramref name="FipsByDefault"/> and
/// <paramref name="ProviderLoaded"/>.
/// </param>
/// <param name="OpenSslVersion">
/// The OpenSSL that this is about (<see cref="Kmip.OpenSslVersion"/>). Its version is not that of the module.
/// </param>
/// <param name="FipsByDefault">Whether the default properties of OpenSSL ask for <c>fips=yes</c>.</param>
/// <param name="ProviderLoaded">Whether a provider with the name <c>fips</c> is loaded and active.</param>
/// <param name="ProviderName">
/// The name that provider gives itself (<c>"OpenSSL FIPS Provider"</c>). Null if it is not loaded, or does not say.
/// </param>
/// <param name="ProviderVersion">
/// The version that provider gives itself (<c>"3.5.9"</c>), the one to look for in a certificate. Null if it is not
/// loaded, or does not say.
/// </param>
public sealed record FipsState(
    bool InUse,
    string OpenSslVersion,
    bool FipsByDefault,
    bool ProviderLoaded,
    string? ProviderName,
    string? ProviderVersion);

/// <summary>
/// What TLS agreed on for a connection (<see cref="Client.TlsDetails"/>, <see cref="AsyncPool.TlsDetails"/>): a program checks with it that a server
/// accepted what was asked of it, such as a post-quantum group (<see cref="ClientOptions.Groups"/>).
/// </summary>
/// <param name="Version">The version, as OpenSSL names it: <c>"TLSv1.3"</c>, <c>"TLSv1.2"</c>.</param>
/// <param name="CipherSuite">The cipher suite, by its OpenSSL name (<c>"TLS_AES_256_GCM_SHA384"</c>).</param>
/// <param name="Group">
/// The key exchange group, by its name in the IANA registry of TLS Supported Groups (<c>"X25519MLKEM768"</c>,
/// <c>"x25519"</c>), the name <see cref="ClientOptions.Groups"/> takes; a group without a name there is its number
/// (<c>"0x11ee"</c>). Null when the key exchange used no group (TLS 1.2 with RSA key transport or finite-field
/// Diffie-Hellman).
/// </param>
public sealed record TlsDetails(string Version, string? CipherSuite, string? Group)
{
    /// <summary>The details the library gave as texts, which are freed; null without a version.</summary>
    internal static TlsDetails? Of(nint version, nint cipherSuite, nint group)
    {
        string? agreed = NativeRead.OwnedText(version);
        string? suite = NativeRead.OwnedText(cipherSuite);
        string? name = NativeRead.OwnedText(group);
        return agreed is null ? null : new TlsDetails(agreed, suite, name);
    }

    /// <summary>What a transport of the program says when it is asked.</summary>
    internal static void Give(TlsDetails? details, nint to)
    {
        if (details is not null)
        {
            using var arena = new MarshalArena();
            Native.kmip_tls_details_set(
                to,
                arena.WriteText(details.Version, "TlsDetails.Version"),
                arena.WriteText(details.CipherSuite, "TlsDetails.CipherSuite"),
                arena.WriteText(details.Group, "TlsDetails.Group"));
        }
    }
}
