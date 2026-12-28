#nullable enable

using System;

namespace KmipKit;

/// <summary>KMIP protocol versions supported by KMIPKit.</summary>
public enum KmipVersion : uint
{
    /// <summary>KMIP 2.0.</summary>
    V2_0 = Abi.Version2_0,
    /// <summary>KMIP 2.1.</summary>
    V2_1 = Abi.Version2_1,
    /// <summary>KMIP 3.0.</summary>
    V3_0 = Abi.Version3_0,
}

/// <summary>Helpers for <see cref="KmipVersion"/>.</summary>
public static class KmipVersionExtensions
{
    /// <summary>All KMIP versions known to the library, oldest first.</summary>
    public static readonly KmipVersion[] All = [KmipVersion.V2_0, KmipVersion.V2_1, KmipVersion.V3_0];

    /// <summary>Human-readable version text ("2.0", "2.1", "3.0").</summary>
    public static string Label(this KmipVersion version) => version switch
    {
        KmipVersion.V2_0 => "2.0",
        KmipVersion.V2_1 => "2.1",
        KmipVersion.V3_0 => "3.0",
        _ => $"{((uint)version >> 8) & 0xFF}.{(uint)version & 0xFF}",
    };

    /// <summary>Converts a numeric ABI version constant to <see cref="KmipVersion"/>.</summary>
    public static KmipVersion FromNumber(uint number) => number switch
    {
        Abi.Version2_0 => KmipVersion.V2_0,
        Abi.Version2_1 => KmipVersion.V2_1,
        Abi.Version3_0 => KmipVersion.V3_0,
        _ => (KmipVersion)number,
    };
}

/// <summary>Wire encoding of KMIP messages.</summary>
public enum Encoding : uint
{
    /// <summary>TTLV binary encoding (default).</summary>
    Ttlv = Abi.EncodingTtlv,
    /// <summary>KMIP JSON encoding.</summary>
    Json = Abi.EncodingJson,
    /// <summary>KMIP XML encoding.</summary>
    Xml = Abi.EncodingXml,
}

/// <summary>TLS protocol version bounds.</summary>
public enum TlsVersion : uint
{
    /// <summary>TLS 1.2.</summary>
    Tls1_2 = Abi.Tls1_2,
    /// <summary>TLS 1.3.</summary>
    Tls1_3 = Abi.Tls1_3,
}

/// <summary>Connection reuse mode.</summary>
public enum ConnectionMode : uint
{
    /// <summary>Keep the connection open between requests (default).</summary>
    Persistent = Abi.ConnectionPersistent,
    /// <summary>Open a new connection for each message and close it after the response.</summary>
    PerRequest = Abi.ConnectionPerRequest,
}

/// <summary>How tags are written in JSON and XML.</summary>
public enum TagNames : uint
{
    /// <summary>Standard normalized names (default).</summary>
    ByName = Abi.TagNamesByName,
    /// <summary>Hexadecimal tags (0x4200XX).</summary>
    Hexadecimal = Abi.TagNamesHexadecimal,
}

/// <summary>How enumeration values are written in JSON and XML.</summary>
public enum EnumerationNames : uint
{
    /// <summary>Standard names (default).</summary>
    ByName = Abi.EnumerationNamesByName,
    /// <summary>Hexadecimal values.</summary>
    Hexadecimal = Abi.EnumerationNamesHexadecimal,
}

/// <summary>How bit masks are written in JSON and XML.</summary>
public enum MaskNames : uint
{
    /// <summary>Names of their bits (default).</summary>
    ByName = Abi.MaskNamesByName,
    /// <summary>Numeric values.</summary>
    Number = Abi.MaskNamesNumber,
}

/// <summary>How vendor extension tags and values are written in JSON and XML.</summary>
public enum ExtensionNames : uint
{
    /// <summary>Vendor-defined names when known.</summary>
    ByName = Abi.ExtensionNamesByName,
    /// <summary>Hexadecimal values (default).</summary>
    Hexadecimal = Abi.ExtensionNamesHexadecimal,
}

/// <summary>How numbers are written in JSON.</summary>
public enum JsonNumbers : uint
{
    /// <summary>JSON numbers and booleans (default).</summary>
    Number = Abi.JsonNumbersNumber,
    /// <summary>Hexadecimal strings.</summary>
    Hexadecimal = Abi.JsonNumbersHexadecimal,
}

/// <summary>How Date-Time items are written in JSON.</summary>
public enum JsonDateTimes : uint
{
    /// <summary>ISO-8601 text (default).</summary>
    Text = Abi.JsonDateTimesText,
    /// <summary>Hexadecimal strings.</summary>
    Hexadecimal = Abi.JsonDateTimesHexadecimal,
}

/// <summary>Whether Structure items carry an explicit type field in JSON and XML.</summary>
public enum StructureTypes : uint
{
    /// <summary>Omit type on structures (default).</summary>
    Omitted = Abi.StructureTypesOmitted,
    /// <summary>Write explicit Structure type.</summary>
    Written = Abi.StructureTypesWritten,
}

/// <summary>Whether XML messages carry the KMIP XML namespace.</summary>
public enum XmlNamespace : uint
{
    /// <summary>Omit the namespace (default).</summary>
    Omitted = Abi.XmlNamespaceOmitted,
    /// <summary>Write the KMIP namespace.</summary>
    Written = Abi.XmlNamespaceWritten,
}

/// <summary>How strictly JSON and XML responses are parsed.</summary>
public enum TextReading : uint
{
    /// <summary>Accept common server variations (default).</summary>
    Lenient = Abi.TextReadingLenient,
    /// <summary>Strict conformance to the KMIP Profiles.</summary>
    Strict = Abi.TextReadingStrict,
}

/// <summary>What to do with response attributes that cannot be decoded.</summary>
public enum UnreadableAttributes : uint
{
    /// <summary>Fail the call with InvalidResponse (default).</summary>
    Fail = Abi.UnreadableAttributesFail,
    /// <summary>Keep them in Response.UnreadAttributes.</summary>
    Keep = Abi.UnreadableAttributesKeep,
}

/// <summary>What is wrong with the TTLV of a message (<see cref="ErrorValues.TtlvProblem"/>). From 1.4.0 on.</summary>
public enum TtlvProblem : uint
{
    /// <summary>The bytes end in the middle of an item.</summary>
    Truncated = Abi.TtlvProblemTruncated,
    /// <summary>Bytes remain after the message.</summary>
    TrailingBytes = Abi.TtlvProblemTrailingBytes,
    /// <summary>The message is larger than <see cref="ClientOptions.MaxMessageSize"/>, or an item to send than 4 GiB.</summary>
    TooLarge = Abi.TtlvProblemTooLarge,
    /// <summary>Structures are nested deeper than <see cref="ClientOptions.MaxDepth"/>.</summary>
    TooDeep = Abi.TtlvProblemTooDeep,
    /// <summary>The tag is in a range KMIP leaves unused.</summary>
    InvalidTag = Abi.TtlvProblemInvalidTag,
    /// <summary>The type is not one of KMIP.</summary>
    UnknownItemType = Abi.TtlvProblemUnknownItemType,
    /// <summary>The type of the item cannot have that length.</summary>
    InvalidLength = Abi.TtlvProblemInvalidLength,
    /// <summary>A boolean is neither 0 nor 1.</summary>
    InvalidBoolean = Abi.TtlvProblemInvalidBoolean,
    /// <summary>A text is not UTF-8.</summary>
    InvalidUtf8 = Abi.TtlvProblemInvalidUtf8,
    /// <summary>What a structure contains does not end where it does.</summary>
    StructureOverrun = Abi.TtlvProblemStructureOverrun,
    /// <summary>The message does not start with a structure.</summary>
    NotAStructure = Abi.TtlvProblemNotAStructure,
    /// <summary>The message has more items than <see cref="ClientOptions.MaxMessageItems"/>. From 1.6.0 on.</summary>
    TooManyItems = Abi.TtlvProblemTooManyItems,
}

/// <summary>Whether responses must echo the Unique Identifier requested.</summary>
public enum IdentifierCheck : uint
{
    /// <summary>Verify the response names the requested object (default).</summary>
    Match = Abi.IdentifierCheckMatch,
    /// <summary>Disable identifier comparison.</summary>
    Off = Abi.IdentifierCheckOff,
}

/// <summary>Whether the header of a request has a <em>Time Stamp</em> (<see cref="HeaderFields.TimeStamp"/>). From 1.4.0 on.</summary>
public enum TimeStamp : uint
{
    /// <summary>The header has none.</summary>
    Omitted = Abi.TimeStampOmitted,
    /// <summary>The time of this machine when the message is made.</summary>
    Now = Abi.TimeStampNow,
    /// <summary>The time of <see cref="HeaderFields.TimeStampAt"/>.</summary>
    At = Abi.TimeStampAt,
}

/// <summary>How version negotiation handles unreadable responses.</summary>
public enum Negotiation : uint
{
    /// <summary>Treat an unreadable answer during negotiation as a version refusal (default).</summary>
    UnreadableIsRefusal = Abi.NegotiationUnreadableIsRefusal,
    /// <summary>Only explicit server refusals try an older version.</summary>
    OnlyRefusals = Abi.NegotiationOnlyRefusals,
}

/// <summary>The form of a KMIP Unique Identifier.</summary>
public enum IdKind : uint
{
    /// <summary>A server-assigned text identifier.</summary>
    Text = Abi.IdText,
    /// <summary>A KMIP 3.0 Reference.</summary>
    Reference = Abi.IdReference,
    /// <summary>A KMIP 3.0 Name reference.</summary>
    Name = Abi.IdName,
    /// <summary>An ID Placeholder enumeration value (e.g., in a batch).</summary>
    Placeholder = Abi.IdPlaceholder,
    /// <summary>An index into an earlier batch item (KMIP 3.0).</summary>
    Index = Abi.IdIndex,
}

/// <summary>The form of data in a cryptographic request.</summary>
public enum DataKind : uint
{
    /// <summary>Raw bytes.</summary>
    Bytes = Abi.DataBytes,
    /// <summary>The output of an earlier operation in the batch (Data enumeration value).</summary>
    OutputOf = Abi.DataOutputOf,
    /// <summary>The nth data item in the batch.</summary>
    Index = Abi.DataIndex,
}

/// <summary>Where a KMIPKit error originated.</summary>
public enum Origin : uint
{
    /// <summary>The library failed without a KMIP answer to act on.</summary>
    Library = Abi.OriginLibrary,
    /// <summary>The KMIP server answered with a non-success result.</summary>
    Server = Abi.OriginServer,
}

/// <summary>How a server-to-client serving loop ended.</summary>
public enum ServeEnd : uint
{
    /// <summary>The server closed the connection.</summary>
    Closed = Abi.ServeEndClosed,
    /// <summary>The server restored the client role.</summary>
    RolesRestored = Abi.ServeEndRolesRestored,
}

/// <summary>The kind of a trace event.</summary>
public enum EventKind : uint
{
    /// <summary>A request is about to be sent.</summary>
    Request = Abi.EventRequest,
    /// <summary>A response was received.</summary>
    Response = Abi.EventResponse,
    /// <summary>The client is reconnecting.</summary>
    Reconnecting = Abi.EventReconnecting,
    /// <summary>The client is retrying a request or connection.</summary>
    Retrying = Abi.EventRetrying,
    /// <summary>An operation failed.</summary>
    Failed = Abi.EventFailed,
    /// <summary>A call ended, once per call, after its <see cref="Failed"/>: what metrics are
    /// made of. From 1.2.0 on.</summary>
    Call = Abi.EventCall,
    /// <summary>A call waited for a connection of a pool that had all of them in use. From
    /// 1.2.0 on.</summary>
    PoolWaited = Abi.EventPoolWaited,
}

/// <summary>Log verbosity levels for the native KMIPKit logger.</summary>
public enum LogLevel : uint
{
    /// <summary>Logging disabled (default).</summary>
    Off = Abi.LogOff,
    /// <summary>Errors only.</summary>
    Error = Abi.LogError,
    /// <summary>Warnings and errors.</summary>
    Warn = Abi.LogWarn,
    /// <summary>Informational messages.</summary>
    Info = Abi.LogInfo,
    /// <summary>Debug details.</summary>
    Debug = Abi.LogDebug,
    /// <summary>Most detailed trace logs.</summary>
    Trace = Abi.LogTrace,
}

/// <summary>Where a profile reads the product version in a server's Query response.</summary>
public enum VersionFrom : uint
{
    /// <summary>From the Server Version field of Server Information.</summary>
    ServerVersion = Abi.VersionFromServerVersion,
}

/// <summary>Transport/encoding pairs tested by the profile probe.</summary>
public enum ProbeTransport : uint
{
    /// <summary>TTLV over TLS.</summary>
    TtlvTls = Abi.ProbeTransportTtlvTls,
    /// <summary>TTLV over HTTPS.</summary>
    TtlvHttps = Abi.ProbeTransportTtlvHttps,
    /// <summary>JSON over HTTPS.</summary>
    JsonHttps = Abi.ProbeTransportJsonHttps,
    /// <summary>XML over HTTPS.</summary>
    XmlHttps = Abi.ProbeTransportXmlHttps,
}

/// <summary>Outcome exit code of a probe run.</summary>
public enum ProbeExit : uint
{
    /// <summary>Every setting was decided and no usable probe objects remain on the server.</summary>
    Done = Abi.ProbeExitDone,
    /// <summary>The run could not be completed, was stopped, or may have left usable objects.</summary>
    Failed = Abi.ProbeExitFailed,
    /// <summary>Human judgment is required (e.g., conflicting transports or no value worked).</summary>
    NeedsPerson = Abi.ProbeExitNeedsPerson,
}

/// <summary>Outcome of measuring one setting in a probe run.</summary>
public enum ProbeOutcome : uint
{
    /// <summary>The standard value worked everywhere it was tried.</summary>
    StandardWorks = Abi.ProbeOutcomeStandardWorks,
    /// <summary>The server requires a non-standard value.</summary>
    Needs = Abi.ProbeOutcomeNeeds,
    /// <summary>No tested value worked somewhere.</summary>
    NoValueWorks = Abi.ProbeOutcomeNoValueWorks,
    /// <summary>A reading setting where no response required non-standard handling.</summary>
    NotObserved = Abi.ProbeOutcomeNotObserved,
    /// <summary>Not measured.</summary>
    NotProbed = Abi.ProbeOutcomeNotProbed,
    /// <summary>Different transports required conflicting values.</summary>
    Conflict = Abi.ProbeOutcomeConflict,
}

/// <summary>What became of an object created by the probe.</summary>
public enum ProbeRemains : uint
{
    /// <summary>The server knows nothing of the object.</summary>
    Nothing = Abi.ProbeRemainsNothing,
    /// <summary>Destroyed record only, no usable material.</summary>
    Record = Abi.ProbeRemainsRecord,
    /// <summary>Get returns nothing; object is unusable.</summary>
    Unusable = Abi.ProbeRemainsUnusable,
    /// <summary>Object may still be usable; retry cleanup.</summary>
    Left = Abi.ProbeRemainsLeft,
}

/// <summary>Verdict of a probe observation.</summary>
public enum ProbeVerdict : uint
{
    /// <summary>Matches the KMIP specification.</summary>
    AsStandard = Abi.ProbeVerdictAsStandard,
    /// <summary>Departs from the KMIP specification.</summary>
    Deviates = Abi.ProbeVerdictDeviates,
    /// <summary>Operation or feature not supported by the server.</summary>
    NotSupported = Abi.ProbeVerdictNotSupported,
    /// <summary>Inconclusive (e.g., missing permission or connection error).</summary>
    Unclear = Abi.ProbeVerdictUnclear,
}
