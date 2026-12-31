#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"
#include "kmipkit/generated/message_extension.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/secret.hpp"

namespace kmipkit {

/// A KMIP Unique Identifier, or a batch/KMIP 3.0 reference (placeholder, name, index). `Id{}` is
/// none; an empty text (`Id::of("")`) is one, which the server refuses.
struct Id {
    std::string text{};
    IdKind kind{IdKind::Text};
    std::int32_t number{0};

    [[nodiscard]] static Id of(std::string text) {
        // The number tells an empty text from no identifier.
        const std::int32_t number = text.empty() ? -1 : 0;
        return Id{std::move(text), IdKind::Text, number};
    }

    [[nodiscard]] static Id reference(std::string name) {
        return Id{std::move(name), IdKind::Reference, 0};
    }

    [[nodiscard]] static Id by_name(std::string name) {
        return Id{std::move(name), IdKind::Name, 0};
    }

    /// The object an earlier item of the batch made or found.
    [[nodiscard]] static Id placeholder(
        spec::UniqueIdentifier which = spec::UniqueIdentifier::IDPlaceholder) noexcept {
        return Id{{}, IdKind::Placeholder, static_cast<std::int32_t>(which)};
    }

    [[nodiscard]] static Id at_index(std::int32_t index) noexcept {
        return Id{{}, IdKind::Index, index};
    }

    [[nodiscard]] bool empty() const noexcept {
        return kind == IdKind::Text && text.empty();
    }

    bool operator==(const Id& other) const noexcept = default;
};

/// Input data for cryptographic operations: literal bytes, or a batch reference.
struct OperationData {
    Secret bytes{};
    DataKind kind{DataKind::Bytes};
    std::int32_t number{0};

    [[nodiscard]] static OperationData of(std::span<const std::uint8_t> data) {
        return OperationData{Secret(data), DataKind::Bytes, 0};
    }

    [[nodiscard]] static OperationData of(Secret data) noexcept {
        return OperationData{std::move(data), DataKind::Bytes, 0};
    }

    [[nodiscard]] static OperationData of(std::string_view text) {
        return OperationData{Secret(text), DataKind::Bytes, 0};
    }

    /// What the last `operation` of the batch gave.
    [[nodiscard]] static OperationData output_of(spec::Data operation) noexcept {
        return OperationData{{}, DataKind::OutputOf, static_cast<std::int32_t>(operation)};
    }

    /// The nth data of the batch.
    [[nodiscard]] static OperationData output_of(std::int32_t batch_index) noexcept {
        return OperationData{{}, DataKind::Index, batch_index};
    }

    void wipe() noexcept { bytes.wipe(); }
};

namespace detail {
/// An `OperationData` where bytes are taken too: made of one, but not of `{}`, which are no bytes.
struct GivenData : OperationData {
    GivenData(OperationData data) noexcept : OperationData(std::move(data)) {}
};
} // namespace detail

/// Vendor table registration for a client connection.
struct Vendor {
    std::string product{};
    bool versioned{false};
    std::uint16_t major{0};
    std::uint16_t minor{0};
    std::uint16_t patch{0};

    [[nodiscard]] static Vendor of(std::string product) {
        return Vendor{std::move(product), false, 0, 0, 0};
    }

    [[nodiscard]] static Vendor of(
        std::string product, std::uint16_t major, std::uint16_t minor, std::uint16_t patch) {
        return Vendor{std::move(product), true, major, minor, patch};
    }
};

/// Naming rules for encoding/decoding standalone items and server-request listeners.
struct Naming {
    std::vector<std::string> vendors{};
    bool vendor_names{false};
    bool hexadecimal_enumerations{false};
    bool hexadecimal_tags{false};
    bool mask_numbers{false};
    bool hexadecimal_numbers{false};
    bool hexadecimal_date_times{false};
    bool structure_types{false};
    bool xml_namespace{false};
    bool strict_reading{false};
};

/// Server-compatibility settings that can be applied to a connection, call, or batch.
struct Settings {
    std::optional<TagNames> tag_names{};
    std::optional<EnumerationNames> enumeration_names{};
    std::optional<MaskNames> mask_names{};
    std::optional<ExtensionNames> extension_names{};
    std::optional<JsonNumbers> json_numbers{};
    std::optional<JsonDateTimes> json_date_times{};
    std::optional<StructureTypes> structure_types{};
    std::optional<XmlNamespace> xml_namespace{};
    std::optional<TextReading> text_reading{};
    std::optional<UnreadableAttributes> unreadable_attributes{};
    std::optional<std::int64_t> keep_unread_answer{};
    std::optional<IdentifierCheck> identifier_check{};

    /// Combines this `Settings` with `fallback`: any unset field takes the value from `fallback`.
    [[nodiscard]] Settings or_else(const Settings& fallback) const noexcept {
        Settings out = *this;
        if (!out.tag_names) out.tag_names = fallback.tag_names;
        if (!out.enumeration_names) out.enumeration_names = fallback.enumeration_names;
        if (!out.mask_names) out.mask_names = fallback.mask_names;
        if (!out.extension_names) out.extension_names = fallback.extension_names;
        if (!out.json_numbers) out.json_numbers = fallback.json_numbers;
        if (!out.json_date_times) out.json_date_times = fallback.json_date_times;
        if (!out.structure_types) out.structure_types = fallback.structure_types;
        if (!out.xml_namespace) out.xml_namespace = fallback.xml_namespace;
        if (!out.text_reading) out.text_reading = fallback.text_reading;
        if (!out.unreadable_attributes) out.unreadable_attributes = fallback.unreadable_attributes;
        if (!out.keep_unread_answer) out.keep_unread_answer = fallback.keep_unread_answer;
        if (!out.identifier_check) out.identifier_check = fallback.identifier_check;
        return out;
    }

    /// How a client with these settings writes and reads JSON and XML, the standard for what they do
    /// not say: for an item (`Item::encode`) or a listener (`ListenerOptions::naming`) that should do
    /// as the client does. `products` are those whose names are understood (`Naming::vendors`), which
    /// are not in the settings. From 1.6.0 on.
    [[nodiscard]] Naming naming(std::vector<std::string> products = {}) const {
        Naming names{};
        names.vendors = std::move(products);
        names.vendor_names = extension_names == ExtensionNames::ByName;
        names.hexadecimal_enumerations = enumeration_names == EnumerationNames::Hexadecimal;
        names.hexadecimal_tags = tag_names == TagNames::Hexadecimal;
        names.mask_numbers = mask_names == MaskNames::Number;
        names.hexadecimal_numbers = json_numbers == JsonNumbers::Hexadecimal;
        names.hexadecimal_date_times = json_date_times == JsonDateTimes::Hexadecimal;
        names.structure_types = structure_types == StructureTypes::Written;
        names.xml_namespace = xml_namespace == XmlNamespace::Written;
        names.strict_reading = text_reading == TextReading::Strict;
        return names;
    }

    bool operator==(const Settings&) const noexcept = default;
};

/// Fields of the *Request Header* that only the program can say, for every request of a connection
/// (`ClientOptions::header_fields`), for a call or for a batch (`CallOptions::header_fields`). The
/// nearest that says a field is heard, field by field. The library writes none by itself, but the
/// *Time Stamp* of a *Put* or a *Notify*. The rest of the header is not the program's: the
/// version, the credentials and the number of requests are the library's to write. From 1.4.0 on.
struct HeaderFields {
    /// *Maximum Response Size*: the most bytes of TTLV the program is able to receive in the
    /// response, above 0. A server that would answer with more refuses instead
    /// (`ResultReason::ResponseTooLarge`). It is never said from `ClientOptions::max_message_size`,
    /// which is what the library reads and not what the server writes.
    std::optional<std::int32_t> maximum_response_size{};
    /// *Attestation Capable Indicator*: whether the client is able to produce an attestation,
    /// should the server ask for one.
    std::optional<bool> attestation_capable{};
    /// *Attestation Type*: the kinds of attestation the client supports.
    std::vector<spec::AttestationType> attestation_types{};
    /// *Server Correlation Value*: the text a server gave for its logs, in a request that goes
    /// with an earlier answer of it.
    std::optional<std::string> server_correlation_value{};
    /// Whether the header has a *Time Stamp*. Not said: none but in a *Put* or a *Notify*, where
    /// KMIP requires it.
    std::optional<TimeStamp> time_stamp{};
    /// The time of `TimeStamp::At`.
    std::chrono::sys_seconds time_stamp_at{};

    /// These fields, and those of `fallback` for what these do not say, as the fields of a call over
    /// those of its connection. From 1.6.0 on.
    [[nodiscard]] HeaderFields or_else(const HeaderFields& fallback) const {
        HeaderFields out = *this;
        if (!out.maximum_response_size) out.maximum_response_size = fallback.maximum_response_size;
        if (!out.attestation_capable) out.attestation_capable = fallback.attestation_capable;
        if (out.attestation_types.empty()) out.attestation_types = fallback.attestation_types;
        if (!out.server_correlation_value) out.server_correlation_value = fallback.server_correlation_value;
        if (!out.time_stamp) {
            out.time_stamp = fallback.time_stamp;
            out.time_stamp_at = fallback.time_stamp_at;
        }
        return out;
    }

    bool operator==(const HeaderFields&) const = default;
};

/// Per-call options overriding connection defaults for a single request or batch.
struct CallOptions {
    /// Whether the server may answer later: Optional lets it, Mandatory requires it, Prohibited
    /// forbids it.
    std::optional<spec::AsynchronousIndicator> asynchronous{};
    std::vector<Item> extensions{};
    bool values_as_given{false};
    std::optional<TagNames> tag_names{};
    std::optional<EnumerationNames> enumeration_names{};
    std::optional<MaskNames> mask_names{};
    std::optional<ExtensionNames> extension_names{};
    std::optional<JsonNumbers> json_numbers{};
    std::optional<JsonDateTimes> json_date_times{};
    std::optional<StructureTypes> structure_types{};
    std::optional<XmlNamespace> xml_namespace{};
    std::optional<TextReading> text_reading{};
    std::optional<UnreadableAttributes> unreadable_attributes{};
    std::optional<std::int64_t> keep_unread_answer{};
    std::optional<IdentifierCheck> identifier_check{};
    std::optional<std::chrono::milliseconds> exchange_timeout{};
    /// The *Client Correlation Value* of the request header: a text of the program's own, which a
    /// server may write in its logs, to find there what this call did. Not the correlation value
    /// of an asynchronous operation. From 1.2.0 on.
    std::optional<std::string> client_correlation_value{};
    /// Other fields of the request header, before those of `ClientOptions::header_fields`, field
    /// by field. From 1.4.0 on.
    std::optional<HeaderFields> header_fields{};
    /// The *Message Extensions* of the request: what a vendor lets a client say beside the
    /// payload. A server that does not know a critical one refuses the request, and ignores one
    /// that is not critical. From 1.5.0 on.
    std::vector<types::MessageExtension> message_extensions{};
    /// The request, or the batch, is not sent again once it may have reached the server, whatever
    /// `Retry` says of its operation. For another library of KMIPKit (`kmipkit::agility`): not for
    /// programs.
    bool internal_send_once{false};

    CallOptions& with_settings(const Settings& s) noexcept {
        if (s.tag_names) tag_names = s.tag_names;
        if (s.enumeration_names) enumeration_names = s.enumeration_names;
        if (s.mask_names) mask_names = s.mask_names;
        if (s.extension_names) extension_names = s.extension_names;
        if (s.json_numbers) json_numbers = s.json_numbers;
        if (s.json_date_times) json_date_times = s.json_date_times;
        if (s.structure_types) structure_types = s.structure_types;
        if (s.xml_namespace) xml_namespace = s.xml_namespace;
        if (s.text_reading) text_reading = s.text_reading;
        if (s.unreadable_attributes) unreadable_attributes = s.unreadable_attributes;
        if (s.keep_unread_answer) keep_unread_answer = s.keep_unread_answer;
        if (s.identifier_check) identifier_check = s.identifier_check;
        return *this;
    }
};

/// How a wait for a deferred answer goes (`Client::wait_for`). From 2.0.0 on.
struct WaitOptions {
    /// The pause between two *Poll*s. Not given: 200 ms, doubling up to 5 seconds.
    std::optional<std::chrono::milliseconds> every{};
    /// How long without any answer of the server before it gives up, counted from the last one;
    /// `std::nullopt`, never.
    std::optional<std::chrono::milliseconds> silence{std::chrono::seconds(60)};
    /// What each *Poll* is sent with: settings, a time limit and fields of the header. What is of
    /// one request alone is refused.
    CallOptions call{};
};

/// Metadata present on every KMIP response: raw wire bytes, vendor extensions,
/// and attributes that could not be parsed (when `UnreadableAttributes::Keep` is set).
struct ResponseInfo {
    Secret raw_ttlv{};
    Secret raw_json{};
    Secret raw_xml{};
    std::vector<Item> extensions{};
    std::vector<Item> unread_attributes{};
    /// The *Message Extensions* of the answer that are not critical: what a vendor says beside
    /// the payload. An answer with a critical one is an error.
    std::vector<types::MessageExtension> message_extensions{};

    void wipe() noexcept;
};

/// When to send a request again after the connection failed, or to try to
/// connect again.
struct RetryPolicy {
    /// How many times more, at most. 0: never; with another field said, connecting refuses it.
    std::uint32_t attempts{0};
    /// How long to wait before the first.
    std::chrono::milliseconds delay{0};
    /// By how much the wait is multiplied each time; 1 waits the same every time. 0 is refused.
    std::uint32_t backoff{2};
    /// The longest wait. Zero is no wait.
    std::chrono::milliseconds max_delay{30'000};
    /// Operations to repeat besides the ones that only read.
    std::vector<spec::Operation> also{};
};

/// Decoded KMIP protocol version pair (major, minor).
struct ProtocolVersion {
    std::int32_t major{0};
    std::int32_t minor{0};

    bool operator==(const ProtocolVersion&) const noexcept = default;
};

} // namespace kmipkit
