#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include <kmipkit/batch.hpp>
#include <kmipkit/client.hpp>
#include <kmipkit/generated/operations.hpp>
#include <kmipkit/secret.hpp>

#include "detail/call.hpp"
#include "kmipkit/agility/error.hpp"
#include "kmipkit/agility/keys.hpp"

namespace kmipkit::agility::detail {

// Keys by name, rotation, the inventory, the migration and the certificates: the library says each
// request and what the answers mean, and the program's client sends it (decisions 0039, 0040 and
// 0059).

/// Every request the library may ask for.
using AnyRequest = std::variant<
    LocateRequest, GetAttributesRequest, ActivateRequest, ReKeyRequest, ReKeyKeyPairRequest,
    AddAttributeRequest, ModifyAttributeRequest, DeleteAttributeRequest, CreateRequest,
    CreateKeyPairRequest, EncryptRequest, DecryptRequest, SignRequest, SignatureVerifyRequest,
    GetRequest, CertifyRequest, ReCertifyRequest>;

/// How the requests are sent: those of a client of KMIP `version`.
struct Sender {
    Version version{};
    std::function<Item(const AnyRequest&)> send;
    std::function<Batch()> batch;
};

Sender sender_of(Client& client);

/// What a task gave: each field, of the tasks that have it.
struct Done {
    /// The identifier of the key.
    std::string key{};
    /// The rotation, the migration or the inventory; "" for none.
    std::string json{};
    /// The data encrypted again.
    std::optional<Encrypted> encrypted{};
    std::array<KeySignature, 2> signatures{};
    std::array<SignatureCheck, 2> checks{};
};

/// Does `task`. Whatever a request throws is told to the library, which knows whether a new key
/// was made: only then does it not end the task, and otherwise it is thrown as it is.
Done run(const kmip_agility_guard* guard, const Sender& sender, const kmip_agility_task& task);

/// Begins a task for a client of a version.
using Start = std::function<kmip_status(
    std::uint32_t version, kmip_agility_steps** out, kmip_agility_error** error)>;

/// Does the task `start` begins, which needs no guard; `makes` says whether it makes an object
/// that must not be lost.
Done run(const Sender& sender, bool makes, const Start& start);

/// The request of `step`, typed. A field this package does not know is an error: without it the
/// request would ask for something else.
AnyRequest request_of(const kmip_agility_step& step);

/// The *Offset* of a new object, in seconds as an unsigned number.
std::uint32_t c_offset(std::chrono::seconds offset);

/// Bytes for C. Those of no bytes are not null, which is absent.
kmip_bytes c_bytes(std::span<const std::uint8_t> bytes) noexcept;

/// Those of an optional field; absent for none.
kmip_bytes c_bytes(const std::optional<std::vector<std::uint8_t>>& bytes) noexcept;
kmip_bytes c_bytes(const std::optional<Secret>& bytes) noexcept;

/// An item for C, in TTLV; none for none. Wiped: parameters of KMIP 3.0 may have key material.
std::optional<Secret> c_item(const std::optional<Item>& item);

/// What an `Encrypted` is for C; it points to `data`.
struct CEncrypted {
    explicit CEncrypted(const Encrypted& data);
    CEncrypted(const CEncrypted&) = delete;
    CEncrypted& operator=(const CEncrypted&) = delete;

    std::string unique_identifier;
    std::optional<Secret> parameters;
    kmip_agility_encrypted c = KMIP_AGILITY_ENCRYPTED_INIT;
};

} // namespace kmipkit::agility::detail
