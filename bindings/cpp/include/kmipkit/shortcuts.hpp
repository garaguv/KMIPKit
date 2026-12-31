#pragma once

#include <chrono>
#include <concepts>
#include <cstdint>
#include <functional>
#include <future>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "kmipkit/attributes.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/structures.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {

/// A line of the logs, at `Error`, for what a function of the program threw: `message: what`.
void log_failure(const char* message, const char* what) noexcept;

/// What the first argument of a generated shortcut is when it names an object: an `Id`, or its text.
template <typename Given>
concept GivenId = std::convertible_to<Given, Id> || std::convertible_to<Given, std::string_view>;

template <GivenId Given>
[[nodiscard]] Id given_id(Given&& id) {
    if constexpr (std::convertible_to<Given, Id>) {
        return std::forward<Given>(id);
    } else {
        return Id::of(std::string(std::string_view(id)));
    }
}

/// The *Object Type* of a managed object, read from it; throws if it is not one.
[[nodiscard]] spec::ObjectType type_of(const Item& object);

/// What a `Client` or an `AsyncPool` is open on, for a later call: the object itself may be
/// destroyed by then, which is then closed, or open on another server. Copies are the same.
template <typename Owner>
class Bound {
public:
    /// An `Owner` that does not close what it is open on.
    class Lock {
    public:
        explicit Lock(const Bound& bound) : owner_(bound.state_.lock()) {}
        Lock(const Lock&) = delete;
        Lock& operator=(const Lock&) = delete;
        ~Lock() noexcept { owner_.state_.reset(); }

        Owner* operator->() const noexcept { return &owner_; }

    private:
        mutable Owner owner_;
    };

    explicit Bound(const Owner& owner) noexcept : state_(owner.state_) {}

    [[nodiscard]] Lock lock() const { return Lock(*this); }

private:
    typename decltype(Owner::state_)::weak_type state_;
};

} // namespace detail

/// Base CRTP fluent call returned by shortcut methods on `Client` and `AsyncPool`. It is sent
/// where that object was open when the call was made, and throws if that is closed by then.
///
/// `Sender` is an internal callable taking `(const Request&, const CallOptions&, std::stop_token)`
/// and returning either `Response` (for `Client`) or `std::future<Response>` (for `AsyncPool`).
template <typename Derived, typename Request, typename Result>
class ShortcutCall {
public:
    using SendFn = std::function<Result(const Request&, const CallOptions&, std::stop_token)>;
    using ValidateFn = std::function<void(const Request&, const CallOptions&)>;
    using PreviewFn = std::function<std::string(const Request&, const CallOptions&)>;

    ShortcutCall(Request request, SendFn send_fn, ValidateFn validate_fn, PreviewFn preview_fn)
        : request_(std::move(request)),
          send_fn_(std::move(send_fn)),
          validate_fn_(std::move(validate_fn)),
          preview_fn_(std::move(preview_fn)) {}

    /// Of what makes an object, says for how many years, 1 to 136, what it protects has to be safe,
    /// and how well, also against a quantum computer (`Attributes::protection`). Of a pair, of both
    /// keys. KMIP does not say what the server does with it: it may refuse the key, which is its error
    /// as it came, keep what it was told, or drop it. `get_protection` says what it kept.
    /// From 2.0.0 on.
    Derived& protected_for(std::int32_t years, spec::ProtectionLevel level) {
        if constexpr (std::is_same_v<Request, CreateKeyPairRequest>) {
            present(request_.common_attributes).protection(years, level);
        } else {
            present(request_.attributes).protection(years, level);
        }
        return self();
    }

    /// Sets per-call options (settings, timeout, extensions).
    Derived& call(CallOptions options) {
        call_ = std::move(options);
        return self();
    }

    /// Sets server-compatibility settings for this call.
    Derived& settings(const Settings& s) {
        call_.with_settings(s);
        return self();
    }

    Derived& tag_names(TagNames v) {
        call_.tag_names = v;
        return self();
    }

    Derived& enumeration_names(EnumerationNames v) {
        call_.enumeration_names = v;
        return self();
    }

    Derived& mask_names(MaskNames v) {
        call_.mask_names = v;
        return self();
    }

    Derived& extension_names(ExtensionNames v) {
        call_.extension_names = v;
        return self();
    }

    Derived& json_numbers(JsonNumbers v) {
        call_.json_numbers = v;
        return self();
    }

    Derived& json_date_times(JsonDateTimes v) {
        call_.json_date_times = v;
        return self();
    }

    Derived& structure_types(StructureTypes v) {
        call_.structure_types = v;
        return self();
    }

    Derived& xml_namespace(XmlNamespace v) {
        call_.xml_namespace = v;
        return self();
    }

    Derived& text_reading(TextReading v) {
        call_.text_reading = v;
        return self();
    }

    /// Sends the enumeration values and masks of the request as they are, without checking
    /// that the version of KMIP has them.
    Derived& values_as_given(bool value = true) {
        call_.values_as_given = value;
        return self();
    }

    Derived& unreadable_attributes(UnreadableAttributes v) {
        call_.unreadable_attributes = v;
        return self();
    }

    Derived& identifier_check(IdentifierCheck v) {
        call_.identifier_check = v;
        return self();
    }

    Derived& keep_unread_answer(std::int64_t bytes) {
        call_.keep_unread_answer = bytes;
        return self();
    }

    Derived& exchange_timeout(std::chrono::milliseconds timeout) {
        call_.exchange_timeout = timeout;
        return self();
    }

    Derived& client_correlation_value(std::string value) {
        call_.client_correlation_value = std::move(value);
        return self();
    }

    Derived& header_fields(HeaderFields fields) {
        call_.header_fields = std::move(fields);
        return self();
    }

    Derived& asynchronous(spec::AsynchronousIndicator indicator) {
        call_.asynchronous = indicator;
        return self();
    }

    Derived& extension(Item item) {
        call_.extensions.push_back(std::move(item));
        return self();
    }

    /// Adds a *Message Extension* (`CallOptions::message_extensions`).
    Derived& message_extension(types::MessageExtension extension) {
        call_.message_extensions.push_back(std::move(extension));
        return self();
    }

    /// Returns the built request payload (usable in `Batch::add`, `Client::send`, etc.).
    /// Changes any field of the request, for what no method of this shortcut covers:
    /// `client.check(id).with([](auto& request) { request.usage_limits_count = 1; })`. From 1.6.0 on.
    template <std::invocable<Request&> Change>
    Derived& with(Change&& change) {
        std::forward<Change>(change)(request_);
        return self();
    }

    [[nodiscard]] const Request& request() const noexcept { return request_; }
    [[nodiscard]] Request into_request() { return std::move(request_); }

    /// Sends the request and returns the response (or `std::future<Response>` on `AsyncPool`).
    /// `stop` cancels it on an `AsyncPool`; a `Client` looks at it only before sending.
    Result send(std::stop_token stop = {}) {
        return send_fn_(request_, call_, std::move(stop));
    }

    /// Validates the request locally without sending it.
    void validate() const { validate_fn_(request_, call_); }

    /// Returns a human-readable preview of the wire message without sending it.
    [[nodiscard]] std::string preview() const { return preview_fn_(request_, call_); }

protected:
    Derived& self() noexcept { return static_cast<Derived&>(*this); }

    /// The attributes of a field that may have none, made if it has.
    static Attributes& present(std::optional<Attributes>& list) {
        return list ? *list : list.emplace();
    }
    static Attributes& present(Attributes& list) noexcept { return list; }

    Request request_;
    CallOptions call_{};
    SendFn send_fn_;
    ValidateFn validate_fn_;
    PreviewFn preview_fn_;
};

/// Plain shortcut call for operations without extra refinement methods beyond `ShortcutCall`.
template <typename Request, typename Result>
class OperationCall : public ShortcutCall<OperationCall<Request, Result>, Request, Result> {
public:
    using Base = ShortcutCall<OperationCall<Request, Result>, Request, Result>;
    using Base::Base;
};

/// Fluent call for *Create* (`create`, `create_symmetric_key`, `create_aes_key`).
template <typename Result>
class CreateCall : public ShortcutCall<CreateCall<Result>, CreateRequest, Result> {
public:
    using Base = ShortcutCall<CreateCall<Result>, CreateRequest, Result>;
    using Base::Base;

    CreateCall& name(std::string_view value,
                     spec::NameType type = spec::NameType::UninterpretedTextString) {
        this->request_.attributes.name(value, type);
        return *this;
    }

    CreateCall& usage(spec::CryptographicUsageMask mask) {
        this->request_.attributes.usage(mask);
        return *this;
    }

    CreateCall& object_group(std::string_view group) {
        this->request_.attributes.object_group(group);
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`).
    CreateCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    CreateCall& attribute(Item item) {
        this->request_.attributes.say(std::move(item));
        return *this;
    }

    CreateCall& attributes(Attributes attrs) {
        this->request_.attributes.say(std::move(attrs));
        return *this;
    }

    CreateCall& protection_storage_masks(std::vector<spec::ProtectionStorageMask> masks) {
        this->request_.protection_storage_masks = std::move(masks);
        return *this;
    }

    /// Makes the new object Active, ready to use, in this one request, without an Activate: its
    /// Activation Date is one that has passed. The answer does not have the state. If a server
    /// does not take the date as one that has passed, the object is there and is Pre-Active: its
    /// attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is
    /// made then, and the program asks again without it and sends an Activate.
    CreateCall& active() {
        this->request_.attributes.active();
        return *this;
    }
};

/// Fluent call for *Create Key Pair*.
template <typename Result>
class CreateKeyPairCall
    : public ShortcutCall<CreateKeyPairCall<Result>, CreateKeyPairRequest, Result> {
public:
    using Base = ShortcutCall<CreateKeyPairCall<Result>, CreateKeyPairRequest, Result>;
    using Base::Base;

    /// The pair comes from `seed`, and the same seed makes the same pair: of 32 bytes for ML-DSA; of
    /// 64 for ML-KEM, *d* and then *z*; and of 48, 72 or 96 for SLH-DSA. One of another size is
    /// refused before it is sent. KMIP 3.0.
    ///
    /// Warning: the seed is the private key. Who has it has the key, wherever the server keeps it.
    /// From 2.0.0 on.
    CreateKeyPairCall& seed(std::span<const std::uint8_t> value) {
        this->request_.seed = Secret(std::vector<std::uint8_t>(value.begin(), value.end()));
        return *this;
    }

    /// A name for each key: in KMIP a name is of one object only.
    CreateKeyPairCall& name(std::string_view private_name, std::string_view public_name) {
        this->present(this->request_.private_key_attributes).name(private_name);
        this->present(this->request_.public_key_attributes).name(public_name);
        return *this;
    }

    CreateKeyPairCall& curve(spec::RecommendedCurve value, std::int32_t q_length = 0) {
        this->present(this->request_.common_attributes).cryptographic_domain_parameters(value, q_length);
        return *this;
    }

    CreateKeyPairCall& usage(
        spec::CryptographicUsageMask private_usage, spec::CryptographicUsageMask public_usage) {
        this->present(this->request_.private_key_attributes).usage(private_usage);
        this->present(this->request_.public_key_attributes).usage(public_usage);
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`): of both keys.
    CreateKeyPairCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    /// An attribute of both keys: `common_attribute`.
    CreateKeyPairCall& attribute(Item item) { return common_attribute(std::move(item)); }

    /// Of both keys. A *Cryptographic Usage Mask* takes the place of those that each key has, which
    /// would win over it.
    CreateKeyPairCall& common_attribute(Item item) {
        if (item.tag() == Tag::CryptographicUsageMask) {
            for (auto* own : {&this->request_.private_key_attributes, &this->request_.public_key_attributes}) {
                if (*own && (*own)->without_usage().empty()) {
                    own->reset();
                }
            }
        }
        this->present(this->request_.common_attributes).say(std::move(item));
        return *this;
    }

    CreateKeyPairCall& private_attribute(Item item) {
        this->present(this->request_.private_key_attributes).say(std::move(item));
        return *this;
    }

    CreateKeyPairCall& public_attribute(Item item) {
        this->present(this->request_.public_key_attributes).say(std::move(item));
        return *this;
    }

    /// Makes the new object Active, ready to use, in this one request, without an Activate: its
    /// Activation Date is one that has passed. The answer does not have the state. If a server
    /// does not take the date as one that has passed, the object is there and is Pre-Active: its
    /// attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is
    /// made then, and the program asks again without it and sends an Activate. Of both keys.
    CreateKeyPairCall& active() {
        this->present(this->request_.common_attributes).active();
        return *this;
    }
};

/// Fluent call for *Register*.
template <typename Result>
class RegisterCall : public ShortcutCall<RegisterCall<Result>, RegisterRequest, Result> {
public:
    using Base = ShortcutCall<RegisterCall<Result>, RegisterRequest, Result>;
    using Base::Base;

    RegisterCall& object_type(spec::ObjectType type) {
        this->request_.object_type = type;
        return *this;
    }

    RegisterCall& name(std::string_view value,
                       spec::NameType type = spec::NameType::UninterpretedTextString) {
        this->request_.attributes.name(value, type);
        return *this;
    }

    RegisterCall& usage(spec::CryptographicUsageMask mask) {
        this->request_.attributes.usage(mask);
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`).
    RegisterCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    RegisterCall& attribute(Item item) {
        this->request_.attributes.say(std::move(item));
        return *this;
    }

    RegisterCall& attributes(Attributes attrs) {
        this->request_.attributes.say(std::move(attrs));
        return *this;
    }

    /// Makes the new object Active, ready to use, in this one request, without an Activate: its
    /// Activation Date is one that has passed. The answer does not have the state. If a server
    /// does not take the date as one that has passed, the object is there and is Pre-Active: its
    /// attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is
    /// made then, and the program asks again without it and sends an Activate.
    RegisterCall& active() {
        this->request_.attributes.active();
        return *this;
    }
};

/// Fluent call for *Locate*.
template <typename Result>
class LocateCall : public ShortcutCall<LocateCall<Result>, LocateRequest, Result> {
public:
    using Base = ShortcutCall<LocateCall<Result>, LocateRequest, Result>;
    using Base::Base;

    LocateCall& name(std::string_view value,
                     spec::NameType type = spec::NameType::UninterpretedTextString) {
        this->request_.attributes.name(value, type);
        return *this;
    }

    LocateCall& object_type(spec::ObjectType type) {
        this->request_.attributes.object_type(type);
        return *this;
    }

    LocateCall& state(spec::State value) {
        this->request_.attributes.state(value);
        return *this;
    }

    LocateCall& cryptographic_algorithm(spec::CryptographicAlgorithm alg) {
        this->request_.attributes.cryptographic_algorithm(alg);
        return *this;
    }

    LocateCall& object_group(std::string_view group) {
        this->request_.attributes.object_group(group);
        return *this;
    }

    LocateCall& maximum_items(std::int32_t max_items) {
        this->request_.maximum_items = max_items;
        return *this;
    }

    LocateCall& offset_items(std::int32_t offset) {
        this->request_.offset_items = offset;
        return *this;
    }

    LocateCall& storage_status_mask(spec::StorageStatusMask mask) {
        this->request_.storage_status_mask = mask;
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`).
    LocateCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    LocateCall& attribute(Item item) {
        this->request_.attributes.add_item(std::move(item));
        return *this;
    }
};

/// Fluent call for *Get*.
template <typename Result>
class GetCall : public ShortcutCall<GetCall<Result>, GetRequest, Result> {
public:
    using Base = ShortcutCall<GetCall<Result>, GetRequest, Result>;
    using Base::Base;

    GetCall& key_format_type(spec::KeyFormatType format) {
        this->request_.key_format_type = format;
        return *this;
    }

    GetCall& key_wrap_type(spec::KeyWrapType type) {
        this->request_.key_wrap_type = type;
        return *this;
    }

    GetCall& key_compression_type(spec::KeyCompressionType type) {
        this->request_.key_compression_type = type;
        return *this;
    }

    GetCall& key_wrapping_specification(Item spec_item) {
        this->request_.key_wrapping_specification = std::move(spec_item);
        return *this;
    }
};

/// Fluent call for *Get Attributes*.
template <typename Result>
class GetAttributesCall
    : public ShortcutCall<GetAttributesCall<Result>, GetAttributesRequest, Result> {
public:
    using Base = ShortcutCall<GetAttributesCall<Result>, GetAttributesRequest, Result>;
    using Base::Base;

    GetAttributesCall& attribute(Tag tag) {
        this->request_.attribute_references.push_back(Structures::attribute_reference(tag));
        return *this;
    }

    GetAttributesCall& attribute(Item reference) {
        this->request_.attribute_references.push_back(std::move(reference));
        return *this;
    }

    /// A vendor attribute, by its name: `attribute({"example", "tier"})`.
    GetAttributesCall& attribute(VendorAttributeName name) {
        this->request_.attribute_references.push_back(Structures::attribute_reference(name));
        return *this;
    }
};

/// Fluent call for *Revoke*.
template <typename Result>
class RevokeCall : public ShortcutCall<RevokeCall<Result>, RevokeRequest, Result> {
public:
    using Base = ShortcutCall<RevokeCall<Result>, RevokeRequest, Result>;
    using Base::Base;

    RevokeCall& compromise_occurrence_date(std::int64_t unix_seconds) {
        this->request_.compromise_occurrence_date = unix_seconds;
        return *this;
    }

    /// Since when the object may be compromised: its *Compromise Occurrence Date*.
    RevokeCall& compromised_at(std::chrono::system_clock::time_point when) {
        return compromise_occurrence_date(
            std::chrono::floor<std::chrono::seconds>(when).time_since_epoch().count());
    }
};

/// Fluent call for *Modify Attribute*.
template <typename Result>
class ModifyAttributeCall
    : public ShortcutCall<ModifyAttributeCall<Result>, ModifyAttributeRequest, Result> {
public:
    using Base = ShortcutCall<ModifyAttributeCall<Result>, ModifyAttributeRequest, Result>;
    using Base::Base;

    ModifyAttributeCall& current_attribute(Item attr) {
        this->request_.current_attribute = std::move(attr);
        return *this;
    }
};

/// Fluent call for *Re-key*.
template <typename Result>
class ReKeyCall : public ShortcutCall<ReKeyCall<Result>, ReKeyRequest, Result> {
public:
    using Base = ShortcutCall<ReKeyCall<Result>, ReKeyRequest, Result>;
    using Base::Base;

    ReKeyCall& offset(std::uint32_t seconds) {
        this->request_.offset = seconds;
        return *this;
    }

    ReKeyCall& name(std::string_view value,
                    spec::NameType type = spec::NameType::UninterpretedTextString) {
        this->present(this->request_.attributes).name(value, type);
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`).
    ReKeyCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    ReKeyCall& attribute(Item item) {
        this->present(this->request_.attributes).add_item(std::move(item));
        return *this;
    }
};

/// Fluent call for *Certify*.
template <typename Result>
class CertifyCall : public ShortcutCall<CertifyCall<Result>, CertifyRequest, Result> {
public:
    using Base = ShortcutCall<CertifyCall<Result>, CertifyRequest, Result>;
    using Base::Base;

    CertifyCall& certificate_request_type(spec::CertificateRequestType type) {
        this->request_.certificate_request_type = type;
        return *this;
    }

    CertifyCall& certificate_request(std::span<const std::uint8_t> bytes) {
        this->request_.certificate_request_value =
            std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return *this;
    }

    CertifyCall& name(std::string_view value,
                      spec::NameType type = spec::NameType::UninterpretedTextString) {
        this->present(this->request_.attributes).name(value, type);
        return *this;
    }

    /// A vendor attribute, by its name and its value (`Attributes::vendor_attribute`).
    CertifyCall& vendor_attribute(VendorAttributeName name, VendorAttributeValue value) {
        return attribute(Structures::vendor_attribute(name, std::move(value)));
    }

    CertifyCall& attribute(Item item) {
        this->present(this->request_.attributes).add_item(std::move(item));
        return *this;
    }
};

/// Fluent call for *Derive Key*. From 2.0.0 on.
template <typename Result>
class DeriveKeyCall : public ShortcutCall<DeriveKeyCall<Result>, DeriveKeyRequest, Result> {
public:
    using Base = ShortcutCall<DeriveKeyCall<Result>, DeriveKeyRequest, Result>;
    using Base::Base;

    DeriveKeyCall& name(std::string text) {
        this->request_.attributes.name(std::move(text));
        return *this;
    }

    DeriveKeyCall& attribute(Item item) {
        this->request_.attributes.add(std::move(item));
        return *this;
    }

    /// Makes the new key *Active*, ready to use, in this one request, as `RegisterCall::active`.
    DeriveKeyCall& active() {
        this->request_.attributes.active();
        return *this;
    }
};

/// Fluent call for *Import*. From 2.0.0 on.
template <typename Result>
class ImportCall : public ShortcutCall<ImportCall<Result>, ImportRequest, Result> {
public:
    using Base = ShortcutCall<ImportCall<Result>, ImportRequest, Result>;
    using Base::Base;

    ImportCall& name(std::string text) {
        this->request_.attributes.name(std::move(text));
        return *this;
    }

    ImportCall& attribute(Item item) {
        this->request_.attributes.add(std::move(item));
        return *this;
    }

    /// Makes the new key *Active*, ready to use, in this one request, as `RegisterCall::active`.
    ImportCall& active() {
        this->request_.attributes.active();
        return *this;
    }
};

/// Fluent call for *Encrypt*.
template <typename Result>
class EncryptCall : public ShortcutCall<EncryptCall<Result>, EncryptRequest, Result> {
public:
    using Base = ShortcutCall<EncryptCall<Result>, EncryptRequest, Result>;
    using Base::Base;

    EncryptCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    EncryptCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    EncryptCall& iv(std::span<const std::uint8_t> bytes) {
        this->request_.iv_counter_nonce = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return *this;
    }

    EncryptCall& authenticated_encryption_additional_data(std::span<const std::uint8_t> aad) {
        this->request_.authenticated_encryption_additional_data =
            std::vector<std::uint8_t>(aad.begin(), aad.end());
        return *this;
    }

    EncryptCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    EncryptCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    EncryptCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

/// Fluent call for *Decrypt*.
template <typename Result>
class DecryptCall : public ShortcutCall<DecryptCall<Result>, DecryptRequest, Result> {
public:
    using Base = ShortcutCall<DecryptCall<Result>, DecryptRequest, Result>;
    using Base::Base;

    DecryptCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    DecryptCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    DecryptCall& iv(std::span<const std::uint8_t> bytes) {
        this->request_.iv_counter_nonce = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return *this;
    }

    DecryptCall& authenticated_encryption_additional_data(std::span<const std::uint8_t> aad) {
        this->request_.authenticated_encryption_additional_data =
            std::vector<std::uint8_t>(aad.begin(), aad.end());
        return *this;
    }

    DecryptCall& authenticated_encryption_tag(std::span<const std::uint8_t> tag) {
        this->request_.authenticated_encryption_tag =
            std::vector<std::uint8_t>(tag.begin(), tag.end());
        return *this;
    }

    DecryptCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    DecryptCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    DecryptCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

/// Fluent call for *Sign*.
template <typename Result>
class SignCall : public ShortcutCall<SignCall<Result>, SignRequest, Result> {
public:
    using Base = ShortcutCall<SignCall<Result>, SignRequest, Result>;
    using Base::Base;

    SignCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    SignCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    SignCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    SignCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    SignCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

/// Fluent call for *Signature Verify*.
template <typename Result>
class SignatureVerifyCall
    : public ShortcutCall<SignatureVerifyCall<Result>, SignatureVerifyRequest, Result> {
public:
    using Base = ShortcutCall<SignatureVerifyCall<Result>, SignatureVerifyRequest, Result>;
    using Base::Base;

    SignatureVerifyCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    SignatureVerifyCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    SignatureVerifyCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    SignatureVerifyCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    SignatureVerifyCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

/// Fluent call for *MAC*.
template <typename Result>
class MacCall : public ShortcutCall<MacCall<Result>, MACRequest, Result> {
public:
    using Base = ShortcutCall<MacCall<Result>, MACRequest, Result>;
    using Base::Base;

    MacCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    MacCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    MacCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    MacCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    MacCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

/// Fluent call for *MAC Verify*.
template <typename Result>
class MacVerifyCall : public ShortcutCall<MacVerifyCall<Result>, MACVerifyRequest, Result> {
public:
    using Base = ShortcutCall<MacVerifyCall<Result>, MACVerifyRequest, Result>;
    using Base::Base;

    MacVerifyCall& cryptographic_parameters(Item params) {
        this->request_.cryptographic_parameters = std::move(params);
        return *this;
    }

    MacVerifyCall& cryptographic_parameters(const CryptographicParameters& params) {
        this->request_.cryptographic_parameters = params.to_item();
        return *this;
    }

    MacVerifyCall& correlation_value(std::span<const std::uint8_t> value) {
        this->request_.correlation_value = std::vector<std::uint8_t>(value.begin(), value.end());
        return *this;
    }

    MacVerifyCall& first_part() {
        this->request_.init_indicator = true;
        return *this;
    }

    MacVerifyCall& last_part() {
        this->request_.final_indicator = true;
        return *this;
    }
};

} // namespace kmipkit
