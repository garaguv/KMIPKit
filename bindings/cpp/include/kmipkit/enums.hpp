#pragma once

#include <cstdint>
#include <string_view>

namespace kmipkit {

/// Wire encoding of KMIP messages.
enum class Encoding : std::uint32_t {
    Ttlv = 0u,
    Json = 1u,
    Xml = 2u,
};

/// KMIP protocol version.
enum class Version : std::uint32_t {
    V2_0 = 512u,
    V2_1 = 513u,
    V3_0 = 768u,
};

/// TLS protocol version floor/ceiling.
enum class TlsVersion : std::uint32_t {
    Tls1_2 = 12u,
    Tls1_3 = 13u,
};

/// How connections are reused for requests.
enum class ConnectionMode : std::uint32_t {
    Persistent = 1u,
    PerRequest = 2u,
};

/// Whether an error originated in the KMIPKit library or was returned by the server.
enum class ErrorOrigin : std::uint32_t {
    Library = 1u,
    Server = 2u,
};

/// Native library log level.
enum class LogLevel : std::uint32_t {
    Off = 0u,
    Error = 1u,
    Warn = 2u,
    Info = 3u,
    Debug = 4u,
    Trace = 5u,
};

/// Kind of event delivered to a trace callback.
enum class EventKind : std::uint32_t {
    Request = 1u,
    Response = 2u,
    Reconnecting = 3u,
    Retrying = 4u,
    Failed = 5u,
    /// A call ended, once per call, after its `Failed`: what metrics are made of. From 1.2.0 on.
    Call = 6u,
    /// A call waited for a connection of a pool that had all of them in use. From 1.2.0 on.
    PoolWaited = 7u,
};

/// How tags are written in JSON/XML.
enum class TagNames : std::uint32_t {
    ByName = 1u,
    Hexadecimal = 2u,
};

/// How enumeration values are written in JSON/XML.
enum class EnumerationNames : std::uint32_t {
    ByName = 1u,
    Hexadecimal = 2u,
};

/// How bitmasks are written in JSON/XML.
enum class MaskNames : std::uint32_t {
    ByName = 1u,
    Number = 2u,
};

/// How vendor extension tags and values are written in JSON/XML.
enum class ExtensionNames : std::uint32_t {
    ByName = 1u,
    Hexadecimal = 2u,
};

/// How numeric values are written in JSON.
enum class JsonNumbers : std::uint32_t {
    Number = 1u,
    Hexadecimal = 2u,
};

/// How date-time values are written in JSON.
enum class JsonDateTimes : std::uint32_t {
    Text = 1u,
    Hexadecimal = 2u,
};

/// Whether JSON/XML structures carry an explicit type field/attribute.
enum class StructureTypes : std::uint32_t {
    Omitted = 1u,
    Written = 2u,
};

/// Whether XML requests declare the KMIP namespace.
enum class XmlNamespace : std::uint32_t {
    Omitted = 1u,
    Written = 2u,
};

/// How leniently JSON/XML responses are parsed.
enum class TextReading : std::uint32_t {
    Lenient = 1u,
    Strict = 2u,
};

/// How attributes the library cannot parse are handled.
enum class UnreadableAttributes : std::uint32_t {
    Fail = 1u,
    Keep = 2u,
};

/// How KMIP protocol version negotiation treats unreadable replies.
enum class Negotiation : std::uint32_t {
    UnreadableIsRefusal = 1u,
    OnlyRefusals = 2u,
};

/// What is wrong with the TTLV of a message (`ErrorValues::ttlv_problem`). From 1.4.0 on.
enum class TtlvProblem : std::uint32_t {
    /// The bytes end in the middle of an item.
    Truncated = 1u,
    /// Bytes remain after the message.
    TrailingBytes = 2u,
    /// The message is larger than `max_message_size`, or an item to send than 4 GiB.
    TooLarge = 3u,
    /// Structures are nested deeper than `max_depth`.
    TooDeep = 4u,
    /// The tag is in a range KMIP leaves unused.
    InvalidTag = 5u,
    /// The type is not one of KMIP.
    UnknownItemType = 6u,
    /// The type of the item cannot have that length.
    InvalidLength = 7u,
    /// A boolean is neither 0 nor 1.
    InvalidBoolean = 8u,
    /// A text is not UTF-8.
    InvalidUtf8 = 9u,
    /// What a structure contains does not end where it does.
    StructureOverrun = 10u,
    /// The message does not start with a structure.
    NotAStructure = 11u,
    /// The message has more items than `max_message_items`. From 1.6.0 on.
    TooManyItems = 12u,
};

/// Whether response Unique Identifiers are checked against request Unique Identifiers.
enum class IdentifierCheck : std::uint32_t {
    Match = 1u,
    Off = 2u,
};

/// Whether the header of a request has a *Time Stamp* (`HeaderFields::time_stamp`). From 1.4.0 on.
enum class TimeStamp : std::uint32_t {
    /// The header has none.
    Omitted = 1u,
    /// The time of this machine when the message is made.
    Now = 2u,
    /// The time of `HeaderFields::time_stamp_at`.
    At = 3u,
};

/// How a key is wrapped with an AES one (`get_wrapped_key`). From 2.0.0 on.
enum class WrapMode : std::uint32_t {
    /// AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what
    /// `create_aes_key` gives a key to wrap.
    Padded = 0u,
    /// AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.
    Unpadded = 1u,
    /// It is not said, and the server takes what the wrapping key says: for a key that is not of
    /// AES, or a server that refuses the other two.
    OfTheKey = 2u,
};

/// What is not as it should be after a key was rotated (`KeyProblem::kind`). From 2.0.0 on.
enum class KeyProblemKind : std::uint32_t {
    /// The new key has not a name of the one it replaces, or not alone: another program rotated that
    /// one first, or the server does not move names.
    NameNotMoved = 1u,
    /// The new key is not *Active*.
    NotActive = 2u,
    /// The *Protect Stop Date* or the *Deactivation Date* of the new key has passed.
    Dates = 3u,
    /// Something could not be read, so it is not known to be right.
    Unread = 4u,
    /// The new key is not of the type, the algorithm, the length or the usage of the one it replaces;
    /// or it may leave the server, and that one could not; or the server answered with the one to
    /// replace. It was not activated.
    NotAsReplaced = 5u,
};

/// What a new key is for, which decides its Cryptographic Usage Mask: what that needs, and
/// nothing else.
enum class KeyPurpose : std::uint32_t {
    /// To encrypt and decrypt data. Of a pair, the public key encrypts and the private one
    /// decrypts.
    Encrypt = 1u,
    /// To wrap and unwrap other keys. Of a pair, the public key wraps and the private one
    /// unwraps.
    Wrap = 2u,
    /// To sign, with the private key, and to verify, with the public one.
    Sign = 3u,
    /// To agree on a secret with the key of another: Key Agreement, and Derive Key, the operation
    /// of KMIP that does it.
    KeyAgreement = 4u,
};

/// The cloud a key is wrapped for (`Byok`). From 1.3.0 on.
enum class Cloud : std::uint32_t {
    /// AWS KMS: the encrypted key material of `aws kms import-key-material`.
    Aws = 1u,
    /// Azure Key Vault and Managed HSM: the key transfer blob of `az keyvault key import --byok-file`.
    Azure = 2u,
    /// Google Cloud KMS: the wrapped key of `gcloud kms keys versions import`.
    Google = 3u,
};

/// The format of a tape (`Tape`): which *Application Namespace* its key is in, and how long its KAD can
/// be. From 1.6.0 on.
enum class TapeFormat : std::uint32_t {
    /// `LIBRARY-LTO`: any format. The profile gives it no limits.
    Lto = 1u,
    /// `LIBRARY-LTO4`: at most 32 unauthenticated and 12 authenticated bytes.
    Lto4 = 2u,
    /// `LIBRARY-LTO5`: at most 32 unauthenticated and 60 authenticated bytes.
    Lto5 = 3u,
    /// `LIBRARY-LTO6`: at most 32 unauthenticated and 60 authenticated bytes.
    Lto6 = 4u,
    /// `LIBRARY-LTO7`. The profile gives it no limits.
    Lto7 = 5u,
};

/// What happened to an object of a `Transfer`. From 1.3.0 on, as the two after it.
enum class TransferOutcome : std::uint32_t {
    /// This run put the object in the target, and both servers say the same of it.
    Moved = 1u,
    /// It was there already, by an earlier run, and both servers say the same of it.
    AlreadyThere = 2u,
    /// Only in a rehearsal: it would be moved.
    WouldMove = 3u,
    /// It is in the target, and the servers do not say the same of it or it could not be compared:
    /// the reason says which.
    Differs = 4u,
    /// It is not in the target, or it is not known.
    NotMoved = 5u,
};

/// How a `Transfer` makes an object in the target.
enum class TransferWay : std::uint32_t {
    /// With *Import*, which takes the state, the dates and the identifier.
    Import = 1u,
    /// With *Register*, and its state rebuilt with other operations.
    Register = 2u,
};

/// How the material of an object travels in a `Transfer`.
enum class TransferMaterial : std::uint32_t {
    /// Wrapped by the source with the key both servers have.
    Wrapped = 1u,
    /// Wrapped with another key, as the source keeps it.
    AsStored = 2u,
    /// Not secret: a certificate, a public key.
    Public = 3u,
    /// In clear through the memory of this process.
    Clear = 4u,
};

/// How a server-request loop ended.
enum class ServeEnd : std::uint32_t {
    Closed = 1u,
    RolesRestored = 2u,
};

/// Error status codes mirroring `kmip_status`.
enum class ErrorKind : std::uint32_t {
    Ok = 0u,
    Configuration = 1u,
    Connection = 2u,
    Timeout = 3u,
    Tls = 4u,
    InvalidRequest = 5u,
    InvalidResponse = 6u,
    Server = 7u,
    Pending = 8u,
    NotPerformed = 9u,
    PoolTimeout = 10u,
    NoCommonVersion = 11u,
    Http = 12u,
    ListenerClosed = 13u,
    Refused = 14u,
    Integrity = 15u,
    /// What a plan says is not so any more (`PlanChangedError`). From 2.0.0 on.
    PlanChanged = 16u,
    InvalidArgument = 100u,
    Internal = 101u,
    /// The `std::stop_token` of the call was stopped (`CancelledError`). From 1.4.0 on.
    Cancelled = 102u,
};

/// TTLV item type codes.
enum class ItemType : std::uint32_t {
    Structure = 0x01u,
    Integer = 0x02u,
    LongInteger = 0x03u,
    BigInteger = 0x04u,
    Enumeration = 0x05u,
    Boolean = 0x06u,
    TextString = 0x07u,
    ByteString = 0x08u,
    DateTime = 0x09u,
    Interval = 0x0Au,
    DateTimeExtended = 0x0Bu,
    Identifier = 0x0Cu,    ///< KMIP 3.0
    Reference = 0x0Du,     ///< KMIP 3.0
    NameReference = 0x0Eu, ///< KMIP 3.0
};

/// Kind of KMIP identifier in `Id`.
enum class IdKind : std::uint32_t {
    Text = 0u,
    Reference = 1u,
    Name = 2u,
    Placeholder = 3u,
    Index = 4u,
};

/// Kind of data in `OperationData`.
enum class DataKind : std::uint32_t {
    Bytes = 0u,
    OutputOf = 1u,
    Index = 2u,
};

/// Transport channel measured by the probe.
enum class ProbeTransport : std::uint32_t {
    TtlvTls = 1u,
    TtlvHttps = 2u,
    JsonHttps = 3u,
    XmlHttps = 4u,
};

/// Verdict for a single probe observation.
enum class ProbeVerdict : std::uint32_t {
    AsStandard = 1u,
    Deviates = 2u,
    NotSupported = 3u,
    Unclear = 4u,
};

/// Outcome of probing a single setting.
enum class ProbeOutcome : std::uint32_t {
    StandardWorks = 1u,
    Needs = 2u,
    NoValueWorks = 3u,
    NotObserved = 4u,
    NotProbed = 5u,
    Conflict = 6u,
};

/// State of an object created by the probe after cleanup.
enum class ProbeRemains : std::uint32_t {
    Nothing = 1u,
    Record = 2u,
    Unusable = 3u,
    Left = 4u,
};

/// Exit classification of a probe run.
enum class ProbeExit : std::uint32_t {
    Done = 0u,
    Failed = 1u,
    NeedsPerson = 2u,
};

/// Where a profile extracts the server version from when identifying a product.
enum class VersionFrom : std::uint32_t {
    None = 0u,
    ServerVersion = 1u,
};

std::string_view to_string(ErrorKind kind) noexcept;
std::string_view to_string(ErrorOrigin origin) noexcept;
std::string_view to_string(Encoding encoding) noexcept;
std::string_view to_string(Version version) noexcept;

} // namespace kmipkit
