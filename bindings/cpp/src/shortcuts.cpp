#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "kmipkit/async_pool.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/parameters.hpp"
#include "kmipkit/structures.hpp"

#include <functional>
#include <type_traits>

namespace kmipkit {

namespace {

CreateRequest start_create(spec::ObjectType object_type) {
    CreateRequest req{};
    req.object_type = object_type;
    return req;
}

/// The lists of attributes that a function of C fills: one, or the three of a pair.
template <std::size_t Count, typename Fill>
std::array<Attributes, Count> filled(Fill fill) {
    std::array<detail::Owned<kmip_attributes, kmip_attributes_free>, Count> lists;
    for (auto& list : lists) {
        list.reset(kmip_attributes_new());
    }
    kmip_error* error = nullptr;
    detail::check(fill(lists, &error), &error);
    std::array<Attributes, Count> made;
    for (std::size_t i = 0; i < Count; ++i) {
        made[i] = detail::get_attributes(lists[i].get());
    }
    return made;
}

template <typename Fill>
CreateRequest start_key(Fill fill) {
    CreateRequest req{};
    req.object_type = spec::ObjectType::SymmetricKey;
    req.attributes = std::move(filled<1>(fill)[0]);
    return req;
}

template <typename Fill>
CreateKeyPairRequest start_pair(Fill fill) {
    auto made = filled<3>(fill);
    CreateKeyPairRequest req{};
    req.common_attributes = std::move(made[0]);
    req.private_key_attributes = std::move(made[1]);
    req.public_key_attributes = std::move(made[2]);
    return req;
}

CreateRequest start_create_aes_key(
    std::int32_t length, KeyPurpose purpose) {
    return start_key([&](auto& lists, kmip_error** error) {
        return kmip_create_request_set_aes_key(
            nullptr, lists[0].get(), length, static_cast<std::uint32_t>(purpose), error);
    });
}

CreateRequest start_create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return start_key([&](auto& lists, kmip_error** error) {
        return kmip_create_request_set_symmetric_key(
            nullptr, lists[0].get(), spec::to_raw(algorithm), length, static_cast<std::uint32_t>(purpose), error);
    });
}

CreateRequest start_create_hmac_key(
    spec::HashingAlgorithm hashing_algorithm, std::int32_t length) {
    return start_key([&](auto& lists, kmip_error** error) {
        return kmip_create_request_set_hmac_key(
            nullptr, lists[0].get(), spec::to_raw(hashing_algorithm), length, error);
    });
}

CreateKeyPairRequest start_create_rsa_key_pair(
    std::int32_t length, KeyPurpose purpose) {
    return start_pair([&](auto& lists, kmip_error** error) {
        return kmip_create_key_pair_request_set_rsa(
            nullptr, lists[0].get(), lists[1].get(), lists[2].get(), length, static_cast<std::uint32_t>(purpose), error);
    });
}

CreateKeyPairRequest start_create_ec_key_pair(
    spec::RecommendedCurve curve, KeyPurpose purpose) {
    return start_pair([&](auto& lists, kmip_error** error) {
        return kmip_create_key_pair_request_set_ec(
            nullptr, lists[0].get(), lists[1].get(), lists[2].get(), spec::to_raw(curve), static_cast<std::uint32_t>(purpose), error);
    });
}

CreateKeyPairRequest start_create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return start_pair([&](auto& lists, kmip_error** error) {
        return kmip_create_key_pair_request_set_algorithm(
            nullptr, lists[0].get(), lists[1].get(), lists[2].get(), spec::to_raw(algorithm), length,
            static_cast<std::uint32_t>(purpose), error);
    });
}

CreateKeyPairRequest start_create_key_pair_of(
    spec::CryptographicAlgorithm algorithm) {
    return start_pair([&](auto& lists, kmip_error** error) {
        return kmip_create_key_pair_request_set_algorithm_of(
            nullptr, lists[0].get(), lists[1].get(), lists[2].get(), spec::to_raw(algorithm), error);
    });
}

RegisterRequest start_register(Item object) {
    RegisterRequest req{};
    req.object_type = detail::type_of(object);
    req.object = std::move(object);
    return req;
}

/// The *Register* of what a file has, which a function of C reads.
template <typename Fill>
RegisterRequest start_file(Fill fill) {
    kmip_item* object = nullptr;
    auto attributes = std::move(filled<1>([&](auto& lists, kmip_error** error) {
        return fill(lists[0].get(), &object, error);
    })[0]);
    RegisterRequest req = start_register(detail::owned_item(object, "the object"));
    req.attributes = std::move(attributes);
    return req;
}

RegisterRequest start_register_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> key,
    spec::CryptographicUsageMask usage) {
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_symmetric_key(
            nullptr, list, object, spec::to_raw(algorithm), detail::address(key), key.size(), spec::to_raw(usage), error);
    });
}

RegisterRequest start_register_private_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage,
    const std::optional<Secret>& passphrase) {
    detail::Arena arena;
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_private_key(
            nullptr, list, object, detail::address(key), key.size(), spec::to_raw(usage), arena.optional_secret_text(passphrase), error);
    });
}

RegisterRequest start_register_public_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage) {
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_public_key(
            nullptr, list, object, detail::address(key), key.size(), spec::to_raw(usage), error);
    });
}

RegisterRequest start_register_certificate(
    std::span<const std::uint8_t> certificate, spec::CryptographicUsageMask usage) {
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_certificate(
            nullptr, list, object, detail::address(certificate), certificate.size(), spec::to_raw(usage), error);
    });
}

// What programs use most: what is sent, and how the answer is read. The rules are of the library,
// for every language.

template <typename Check>
void library_check(Check check) {
    kmip_error* error = nullptr;
    detail::check(check(&error), &error);
}

template <typename T>
const T& or_none(const std::optional<T>& value) {
    static const T none{};
    return value ? *value : none;
}

EncryptRequest start_encrypt(
    const CryptographicParameters& parameters, const Id& key, std::span<const std::uint8_t> data) {
    EncryptRequest req{};
    req.unique_identifier = key;
    req.cryptographic_parameters = parameters.to_item();
    req.data = OperationData::of(data);
    return req;
}

auto encrypted_reader(Id key, std::size_t given) {
    return [key = std::move(key), given](EncryptResponse answer) {
        const auto& iv = or_none(answer.iv_counter_nonce);
        const auto& tag = or_none(answer.authenticated_encryption_tag);
        const std::span<const std::uint8_t> data =
            answer.data ? answer.data->bytes() : std::span<const std::uint8_t>{};
        library_check([&](kmip_error** error) {
            return kmip_encrypted_check(iv.size(), tag.size(), data.size(), given, error);
        });
        return EncryptedData{
            answer.unique_identifier.value_or(key), iv, {data.begin(), data.end()}, tag};
    };
}

DecryptRequest start_decrypt(
    const CryptographicParameters& parameters, const EncryptedData& encrypted) {
    library_check([&](kmip_error** error) {
        return kmip_decrypt_check(encrypted.iv.size(), encrypted.tag.size(), error);
    });
    DecryptRequest req{};
    req.unique_identifier = encrypted.key;
    req.cryptographic_parameters = parameters.to_item();
    req.data = OperationData::of(std::span<const std::uint8_t>(encrypted.data));
    req.iv_counter_nonce = encrypted.iv;
    req.authenticated_encryption_tag = encrypted.tag;
    return req;
}

auto decrypted_reader(std::size_t encrypted) {
    return [encrypted](DecryptResponse answer) {
        Secret data = answer.data ? std::move(*answer.data) : Secret{};
        library_check([&](kmip_error** error) {
            return kmip_decrypted_check(data.size(), encrypted, error);
        });
        return data;
    };
}

/// Whether what is sent is still what the call says: what was said after it is in the request too.
template <typename Req>
std::function<void(const Req&)> looks_at(spec::CryptographicAlgorithm algorithm) {
    return [algorithm](const Req& sent) {
        constexpr bool encrypts = std::is_same_v<Req, EncryptRequest>;
        detail::ItemPtr parameters;
        if (sent.cryptographic_parameters) {
            parameters = detail::to_c_item(*sent.cryptographic_parameters);
        }
        std::size_t tag = 0;
        if constexpr (!encrypts) {
            tag = or_none(sent.authenticated_encryption_tag).size();
        }
        const bool in_parts =
            sent.init_indicator || sent.final_indicator || sent.correlation_value;
        library_check([&](kmip_error** error) {
            return kmip_aead_check(
                spec::to_raw(algorithm), encrypts, parameters.get(), in_parts,
                or_none(sent.iv_counter_nonce).size(), tag, error);
        });
    };
}

LocateRequest start_by_name(std::string_view name) {
    LocateRequest req{};
    req.storage_status_mask =
        spec::StorageStatusMask::OnLineStorage | spec::StorageStatusMask::ArchivalStorage;
    req.attributes.name(std::string(name));
    return req;
}

Found found(LocateResponse answer) {
    bool one = false;
    library_check([&](kmip_error** error) {
        return kmip_located_one(
            answer.unique_identifiers.size(),
            answer.located_items ? &*answer.located_items : nullptr, &one, error);
    });
    Found out{};
    out.all = std::move(answer.unique_identifiers);
    if (one) {
        out.one = out.all.front();
    }
    return out;
}

GetRequest start_wrapped(Id key, const Id& wrapping_key, WrapMode how) {
    detail::Arena arena;
    const kmip_id with = arena.id(wrapping_key);
    kmip_item* specification = nullptr;
    library_check([&](kmip_error** error) {
        return kmip_get_request_set_wrapped(nullptr, &specification, nullptr, &with, static_cast<std::uint32_t>(how), error);
    });
    GetRequest req{};
    req.unique_identifier = std::move(key);
    req.key_wrapping_specification =
        detail::owned_item(specification, "the Key Wrapping Specification");
    return req;
}

auto wrapped_reader(Id wrapping_key, WrapMode how) {
    return [wrapping_key = std::move(wrapping_key), how](const GetResponse& answer) {
        detail::Arena arena;
        const kmip_id with = arena.id(wrapping_key);
        const detail::ItemPtr object = detail::to_c_item(answer.object);
        detail::Buffer buffer;
        library_check([&](kmip_error** error) {
            return kmip_object_wrapped_key(
                object.get(), &with, static_cast<std::uint32_t>(how), &buffer.value, error);
        });
        return std::vector<std::uint8_t>(buffer.value.data, buffer.value.data + buffer.value.len);
    };
}

/// The *Derive Key* that a function of C makes.
template <typename Fill>
DeriveKeyRequest start_derive(Id from, spec::DerivationMethod method, Fill fill) {
    kmip_item* parameters = nullptr;
    auto attributes = std::move(filled<1>([&](auto& lists, kmip_error** error) {
        return fill(lists[0].get(), &parameters, error);
    })[0]);
    DeriveKeyRequest req{};
    req.object_type = spec::ObjectType::SymmetricKey;
    req.unique_identifiers.push_back(std::move(from));
    req.derivation_method = method;
    req.derivation_parameters = detail::owned_item(parameters, "the Derivation Parameters");
    req.attributes = std::move(attributes);
    return req;
}

std::uint32_t raw_hash(std::optional<spec::HashingAlgorithm> hash) {
    return hash ? spec::to_raw(*hash) : 0;
}

DeriveKeyRequest start_hkdf(
    Id key, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info, std::optional<spec::HashingAlgorithm> hash) {
    return start_derive(std::move(key), spec::DerivationMethod::HKDF, [&](auto* list, kmip_item** out, kmip_error** error) {
        return kmip_derive_key_request_set_aes_hkdf(
            nullptr, list, out, nullptr, length, static_cast<std::uint32_t>(purpose), detail::address(salt),
            salt.size(), detail::address(info), info.size(), raw_hash(hash), error);
    });
}

DeriveKeyRequest start_pbkdf2(
    Id password, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::optional<std::int32_t> iterations, std::optional<spec::HashingAlgorithm> hash) {
    // What is not given is 0 in C, and a 0 that is given is too few.
    const std::int32_t rounds = !iterations ? 0 : *iterations == 0 ? -1 : *iterations;
    return start_derive(std::move(password), spec::DerivationMethod::PBKDF2, [&](auto* list, kmip_item** out, kmip_error** error) {
        return kmip_derive_key_request_set_aes_pbkdf2(
            nullptr, list, out, nullptr, length, static_cast<std::uint32_t>(purpose), detail::address(salt),
            salt.size(), rounds, raw_hash(hash), error);
    });
}

RegisterRequest start_register_wrapped(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, std::span<const std::uint8_t> wrapped,
    const Id& wrapping_key, spec::CryptographicUsageMask usage, WrapMode how) {
    detail::Arena arena;
    const kmip_id with = arena.id(wrapping_key);
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_wrapped_key(
            nullptr, list, object, spec::to_raw(algorithm), length, detail::address(wrapped), wrapped.size(), &with,
            spec::to_raw(usage), static_cast<std::uint32_t>(how), error);
    });
}

ImportRequest start_import(Id id, RegisterRequest made) {
    ImportRequest req{};
    req.unique_identifier = std::move(id);
    req.object_type = made.object_type;
    req.attributes = std::move(made.attributes);
    req.object = std::move(made.object);
    return req;
}

ImportRequest start_import_wrapped(
    Id id, spec::CryptographicAlgorithm algorithm, std::int32_t length,
    std::span<const std::uint8_t> wrapped, const Id& wrapping_key,
    spec::CryptographicUsageMask usage, WrapMode how) {
    ImportRequest req = start_import(
        std::move(id), start_register_wrapped(algorithm, length, wrapped, wrapping_key, usage, how));
    // The server unwraps it before it stores it, so that it can be used there.
    req.key_wrap_type = spec::KeyWrapType::NotWrapped;
    return req;
}

RegisterRequest start_register_seed(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> seed,
    spec::CryptographicUsageMask usage) {
    return start_file([&](auto* list, kmip_item** object, kmip_error** error) {
        return kmip_register_request_set_private_key_seed(
            nullptr, list, object, spec::to_raw(algorithm), detail::address(seed), seed.size(),
            spec::to_raw(usage), error);
    });
}

GetRequest start_seed_of(Id key) {
    GetRequest req{};
    req.unique_identifier = std::move(key);
    req.key_format_type = spec::KeyFormatType::SeedPrivateKey;
    return req;
}

std::optional<Secret> seed_of(const GetResponse& answer) {
    const detail::ItemPtr object = detail::to_c_item(answer.object);
    detail::Buffer buffer;
    library_check([&](kmip_error** error) {
        return kmip_object_private_key_seed(object.get(), &buffer.value, error);
    });
    if (buffer.value.data == nullptr) {
        return std::nullopt;
    }
    return Secret(std::vector<std::uint8_t>(buffer.value.data, buffer.value.data + buffer.value.len));
}

constexpr std::array kProtection{
    spec::Tag::ProtectionPeriod, spec::Tag::ProtectionLevel, spec::Tag::QuantumSafe};

GetAttributesRequest start_protection_of(Id id) {
    GetAttributesRequest req{};
    req.unique_identifier = std::move(id);
    for (const auto tag : kProtection) {
        req.attribute_references.push_back(Structures::attribute_reference(tag));
    }
    return req;
}

Protection protection_of(const GetAttributesResponse& answer) {
    Protection kept{};
    if (const Item* period = answer.attributes.get(spec::Tag::ProtectionPeriod)) {
        kept.period = period->as_interval();
    }
    if (const Item* level = answer.attributes.get(spec::Tag::ProtectionLevel)) {
        if (const auto raw = level->as_enumeration()) {
            kept.level = static_cast<spec::ProtectionLevel>(*raw);
        }
    }
    if (const Item* safe = answer.attributes.get(spec::Tag::QuantumSafe)) {
        kept.quantum_safe = safe->as_boolean();
    }
    for (const Item& item : answer.info.unread_attributes) {
        if (std::ranges::find(kProtection, item.tag()) != kProtection.end()) {
            kept.unread.push_back(item.tag());
        }
    }
    return kept;
}

/// `call`, for which an attribute that cannot be read is no error, if it does not say.
CallOptions keeping(CallOptions call) {
    if (!call.unreadable_attributes) {
        call.unreadable_attributes = UnreadableAttributes::Keep;
    }
    return call;
}

CertifyRequest start_csr(std::span<const std::uint8_t> csr) {
    detail::Buffer der;
    library_check([&](kmip_error** error) {
        return kmip_certify_request_set_csr(nullptr, &der.value, detail::address(csr), csr.size(), error);
    });
    CertifyRequest req{};
    req.certificate_request_type = spec::CertificateRequestType::PKCS10;
    req.certificate_request_value.emplace(der.value.data, der.value.data + der.value.len);
    return req;
}

template <typename CallType, typename Req>
CallType make_sync_call(Client& owner, Req req) {
    const detail::Bound<Client> client(owner);
    return CallType(
        std::move(req),
        [client](const Req& r, const CallOptions& c, const std::stop_token& stop) {
            if (stop.stop_requested()) {
                std::rethrow_exception(detail::cancelled_error());
            }
            return client.lock()->send(r, c);
        },
        [client](const Req& r, const CallOptions& c) { client.lock()->validate_request(r, c); },
        [client](const Req& r, const CallOptions& c) {
            return client.lock()->preview_request(r, c);
        });
}

template <typename CallType, typename Req>
CallType make_async_call(AsyncPool& owner, Req req) {
    const detail::Bound<AsyncPool> pool(owner);
    return CallType(
        std::move(req),
        [pool](const Req& r, const CallOptions& c, std::stop_token stop) {
            return pool.lock()->send(r, c, std::move(stop));
        },
        [pool](const Req& r, const CallOptions& c) { pool.lock()->validate_request(r, c); },
        [pool](const Req& r, const CallOptions& c) {
            return pool.lock()->preview_request(r, c);
        });
}

/// `make_sync_call` whose answer is read with `read`.
template <typename CallType, typename T, typename Req, typename Read>
CallType read_sync(
    Client& owner, Req req, Read read, CallOptions (*with)(CallOptions) = nullptr,
    std::function<void(const Req&)> look = [](const Req&) {}) {
    const detail::Bound<Client> client(owner);
    return CallType(
        std::move(req),
        [client, read, with, look](const Req& r, const CallOptions& c, const std::stop_token& stop) -> T {
            look(r);
            if (stop.stop_requested()) {
                std::rethrow_exception(detail::cancelled_error());
            }
            return read(client.lock()->send(r, with ? with(c) : c));
        },
        [client, look](const Req& r, const CallOptions& c) {
            look(r);
            client.lock()->validate_request(r, c);
        },
        [client, look](const Req& r, const CallOptions& c) {
            look(r);
            return client.lock()->preview_request(r, c);
        });
}

/// `make_async_call` whose answer is read with `read`, on the thread of the pool.
template <typename CallType, typename T, typename Req, typename Read>
CallType read_async(
    AsyncPool& owner, Req req, Read read, CallOptions (*with)(CallOptions) = nullptr,
    std::function<void(const Req&)> look = [](const Req&) {}) {
    const detail::Bound<AsyncPool> pool(owner);
    return CallType(
        std::move(req),
        [pool, read, with, look](const Req& r, const CallOptions& c, std::stop_token stop) {
            auto promise = std::make_shared<std::promise<T>>();
            auto future = promise->get_future();
            try {
                look(r);
            } catch (...) {
                promise->set_exception(std::current_exception());
                return future;
            }
            pool.lock()->send_then(
                r, with ? with(c) : c, std::move(stop),
                [promise, read](typename OperationTraits<Req>::response_type answer) {
                    try {
                        promise->set_value(read(std::move(answer)));
                    } catch (...) {
                        promise->set_exception(std::current_exception());
                    }
                },
                [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
            return future;
        },
        [pool, look](const Req& r, const CallOptions& c) {
            look(r);
            pool.lock()->validate_request(r, c);
        },
        [pool, look](const Req& r, const CallOptions& c) {
            look(r);
            return pool.lock()->preview_request(r, c);
        });
}

} // namespace

// ---- Client Fluent shortcuts ----

CreateCall<CreateResponse> Client::create(spec::ObjectType object_type) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create(object_type));
}

CreateCall<CreateResponse> Client::create_aes_key(
    std::int32_t length, KeyPurpose purpose) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create_aes_key(length, purpose));
}

CreateCall<CreateResponse> Client::create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create_symmetric_key(algorithm, length, purpose));
}

CreateCall<CreateResponse> Client::create_hmac_key(
    spec::HashingAlgorithm hashing_algorithm, std::int32_t length) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create_hmac_key(hashing_algorithm, length));
}

CreateKeyPairCall<CreateKeyPairResponse> Client::create_rsa_key_pair(
    std::int32_t length, KeyPurpose purpose) {
    return make_sync_call<CreateKeyPairCall<CreateKeyPairResponse>>(*this, start_create_rsa_key_pair(length, purpose));
}

CreateKeyPairCall<CreateKeyPairResponse> Client::create_ec_key_pair(
    spec::RecommendedCurve curve, KeyPurpose purpose) {
    return make_sync_call<CreateKeyPairCall<CreateKeyPairResponse>>(*this, start_create_ec_key_pair(curve, purpose));
}

CreateKeyPairCall<CreateKeyPairResponse> Client::create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return make_sync_call<CreateKeyPairCall<CreateKeyPairResponse>>(*this, start_create_key_pair(algorithm, length, purpose));
}

CreateKeyPairCall<CreateKeyPairResponse> Client::create_key_pair_of(
    spec::CryptographicAlgorithm algorithm) {
    return make_sync_call<CreateKeyPairCall<CreateKeyPairResponse>>(*this, start_create_key_pair_of(algorithm));
}

RegisterCall<RegisterResponse> Client::register_object(Item object) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register(std::move(object)));
}

RegisterCall<RegisterResponse> Client::register_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> key,
    spec::CryptographicUsageMask usage) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_symmetric_key(algorithm, key, usage));
}

RegisterCall<RegisterResponse> Client::register_private_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage,
    const std::optional<Secret>& passphrase) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_private_key(key, usage, passphrase));
}

RegisterCall<RegisterResponse> Client::register_public_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_public_key(key, usage));
}

RegisterCall<RegisterResponse> Client::register_certificate(
    std::span<const std::uint8_t> certificate, spec::CryptographicUsageMask usage) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_certificate(certificate, usage));
}

EncryptCall<EncryptedData> Client::encrypt_aes_gcm(Id key, std::span<const std::uint8_t> data) {
    return read_sync<EncryptCall<EncryptedData>, EncryptedData>(
        *this, start_encrypt(parameters::aes_gcm(true), key, data), encrypted_reader(key, data.size()), nullptr,
        looks_at<EncryptRequest>(spec::CryptographicAlgorithm::AES));
}

DecryptCall<Secret> Client::decrypt_aes_gcm(const EncryptedData& encrypted) {
    return read_sync<DecryptCall<Secret>, Secret>(
        *this, start_decrypt(parameters::aes_gcm(false), encrypted), decrypted_reader(encrypted.data.size()), nullptr,
        looks_at<DecryptRequest>(spec::CryptographicAlgorithm::AES));
}

EncryptCall<EncryptedData> Client::encrypt_chacha20_poly1305(Id key, std::span<const std::uint8_t> data) {
    return read_sync<EncryptCall<EncryptedData>, EncryptedData>(
        *this, start_encrypt(parameters::chacha20_poly1305(true), key, data), encrypted_reader(key, data.size()), nullptr,
        looks_at<EncryptRequest>(spec::CryptographicAlgorithm::ChaCha20Poly1305));
}

DecryptCall<Secret> Client::decrypt_chacha20_poly1305(const EncryptedData& encrypted) {
    return read_sync<DecryptCall<Secret>, Secret>(
        *this, start_decrypt(parameters::chacha20_poly1305(false), encrypted), decrypted_reader(encrypted.data.size()), nullptr,
        looks_at<DecryptRequest>(spec::CryptographicAlgorithm::ChaCha20Poly1305));
}

LocateCall<Found> Client::find_by_name(std::string_view name) {
    return read_sync<LocateCall<Found>, Found>(*this, start_by_name(name), found);
}

GetCall<std::vector<std::uint8_t>> Client::get_wrapped_key(
    Id key, Id wrapping_key, WrapMode how) {
    GetRequest request = start_wrapped(std::move(key), wrapping_key, how);
    return read_sync<GetCall<std::vector<std::uint8_t>>, std::vector<std::uint8_t>>(
        *this, std::move(request), wrapped_reader(std::move(wrapping_key), how));
}

DeriveKeyCall<DeriveKeyResponse> Client::derive_aes_key_hkdf(
    Id key, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info, std::optional<spec::HashingAlgorithm> hash) {
    return make_sync_call<DeriveKeyCall<DeriveKeyResponse>>(*this, start_hkdf(std::move(key), length, purpose, salt, info, hash));
}

DeriveKeyCall<DeriveKeyResponse> Client::derive_aes_key_pbkdf2(
    Id password, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::optional<std::int32_t> iterations, std::optional<spec::HashingAlgorithm> hash) {
    return make_sync_call<DeriveKeyCall<DeriveKeyResponse>>(*this, start_pbkdf2(std::move(password), length, purpose, salt, iterations, hash));
}

RegisterCall<RegisterResponse> Client::register_wrapped_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, std::span<const std::uint8_t> wrapped,
    Id wrapping_key, spec::CryptographicUsageMask usage, WrapMode how) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_wrapped(algorithm, length, wrapped, wrapping_key, usage, how));
}

ImportCall<ImportResponse> Client::import_wrapped_key(
    Id id, spec::CryptographicAlgorithm algorithm, std::int32_t length, std::span<const std::uint8_t> wrapped,
    Id wrapping_key, spec::CryptographicUsageMask usage, WrapMode how) {
    return make_sync_call<ImportCall<ImportResponse>>(*this, start_import_wrapped(std::move(id), algorithm, length, wrapped, wrapping_key, usage, how));
}

RegisterCall<RegisterResponse> Client::register_private_key_seed(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> seed,
    spec::CryptographicUsageMask usage) {
    return make_sync_call<RegisterCall<RegisterResponse>>(*this, start_register_seed(algorithm, seed, usage));
}

ImportCall<ImportResponse> Client::import_private_key_seed(
    Id id, spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> seed,
    spec::CryptographicUsageMask usage) {
    return make_sync_call<ImportCall<ImportResponse>>(
        *this, start_import(std::move(id), start_register_seed(algorithm, seed, usage)));
}

GetCall<std::optional<Secret>> Client::get_private_key_seed(Id key) {
    return read_sync<GetCall<std::optional<Secret>>, std::optional<Secret>>(*this, start_seed_of(std::move(key)), seed_of);
}

GetAttributesCall<Protection> Client::get_protection(Id id) {
    return read_sync<GetAttributesCall<Protection>, Protection>(
        *this, start_protection_of(std::move(id)), protection_of, keeping);
}

CertifyCall<CertifyResponse> Client::certify_csr(std::span<const std::uint8_t> csr) {
    return make_sync_call<CertifyCall<CertifyResponse>>(*this, start_csr(csr));
}

LocateCall<LocateResponse> Client::locate() {
    return make_sync_call<LocateCall<LocateResponse>>(*this, LocateRequest{});
}

GetCall<GetResponse> Client::get(std::string_view id) {
    return get(Id::of(std::string(id)));
}

GetCall<GetResponse> Client::get(Id id) {
    GetRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<GetCall<GetResponse>>(*this, std::move(req));
}

GetAttributesCall<GetAttributesResponse> Client::get_attributes(std::string_view id) {
    return get_attributes(Id::of(std::string(id)));
}

GetAttributesCall<GetAttributesResponse> Client::get_attributes(Id id) {
    GetAttributesRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<GetAttributesCall<GetAttributesResponse>>(*this, std::move(req));
}

OperationCall<ActivateRequest, ActivateResponse> Client::activate(std::string_view id) {
    return activate(Id::of(std::string(id)));
}

OperationCall<ActivateRequest, ActivateResponse> Client::activate(Id id) {
    ActivateRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<OperationCall<ActivateRequest, ActivateResponse>>(*this, std::move(req));
}

RevokeCall<RevokeResponse> Client::revoke(std::string_view id, Item reason) {
    return revoke(Id::of(std::string(id)), std::move(reason));
}

RevokeCall<RevokeResponse> Client::revoke(Id id, Item reason) {
    RevokeRequest req{};
    req.unique_identifier = std::move(id);
    req.revocation_reason = std::move(reason);
    return make_sync_call<RevokeCall<RevokeResponse>>(*this, std::move(req));
}

OperationCall<DestroyRequest, DestroyResponse> Client::destroy(std::string_view id) {
    return destroy(Id::of(std::string(id)));
}

OperationCall<DestroyRequest, DestroyResponse> Client::destroy(Id id) {
    DestroyRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<OperationCall<DestroyRequest, DestroyResponse>>(*this, std::move(req));
}

OperationCall<AddAttributeRequest, AddAttributeResponse> Client::add_attribute(
    std::string_view id, Item attribute) {
    return add_attribute(Id::of(std::string(id)), std::move(attribute));
}

OperationCall<AddAttributeRequest, AddAttributeResponse> Client::add_attribute(
    Id id, Item attribute) {
    AddAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_sync_call<OperationCall<AddAttributeRequest, AddAttributeResponse>>(
        *this, std::move(req));
}

OperationCall<SetAttributeRequest, SetAttributeResponse> Client::set_attribute(
    std::string_view id, Item attribute) {
    return set_attribute(Id::of(std::string(id)), std::move(attribute));
}

OperationCall<SetAttributeRequest, SetAttributeResponse> Client::set_attribute(
    Id id, Item attribute) {
    SetAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_sync_call<OperationCall<SetAttributeRequest, SetAttributeResponse>>(
        *this, std::move(req));
}

ModifyAttributeCall<ModifyAttributeResponse> Client::modify_attribute(
    std::string_view id, Item attribute) {
    return modify_attribute(Id::of(std::string(id)), std::move(attribute));
}

ModifyAttributeCall<ModifyAttributeResponse> Client::modify_attribute(Id id, Item attribute) {
    ModifyAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_sync_call<ModifyAttributeCall<ModifyAttributeResponse>>(*this, std::move(req));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    std::string_view id, Tag attribute_tag) {
    return delete_attribute(Id::of(std::string(id)), Structures::attribute_reference(attribute_tag));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    Id id, Tag attribute_tag) {
    return delete_attribute(std::move(id), Structures::attribute_reference(attribute_tag));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    std::string_view id, Item attribute_reference) {
    return delete_attribute(Id::of(std::string(id)), std::move(attribute_reference));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    Id id, Item attribute_reference) {
    DeleteAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.attribute_reference = std::move(attribute_reference);
    return make_sync_call<OperationCall<DeleteAttributeRequest, DeleteAttributeResponse>>(
        *this, std::move(req));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    std::string_view id, VendorAttributeName name) {
    return delete_attribute(Id::of(std::string(id)), Structures::attribute_reference(name));
}

OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> Client::delete_attribute(
    Id id, VendorAttributeName name) {
    return delete_attribute(std::move(id), Structures::attribute_reference(name));
}

ReKeyCall<ReKeyResponse> Client::re_key(std::string_view id) {
    return re_key(Id::of(std::string(id)));
}

ReKeyCall<ReKeyResponse> Client::re_key(Id id) {
    ReKeyRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<ReKeyCall<ReKeyResponse>>(*this, std::move(req));
}

OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> Client::re_key_key_pair(
    std::string_view private_key_id) {
    return re_key_key_pair(Id::of(std::string(private_key_id)));
}

OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> Client::re_key_key_pair(
    Id private_key_id) {
    ReKeyKeyPairRequest req{};
    req.private_key_unique_identifier = std::move(private_key_id);
    return make_sync_call<OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse>>(
        *this, std::move(req));
}

CertifyCall<CertifyResponse> Client::certify(std::string_view id) {
    return certify(Id::of(std::string(id)));
}

CertifyCall<CertifyResponse> Client::certify(Id id) {
    CertifyRequest req{};
    req.unique_identifier = std::move(id);
    return make_sync_call<CertifyCall<CertifyResponse>>(*this, std::move(req));
}

EncryptCall<EncryptResponse> Client::encrypt(
    std::string_view id, std::span<const std::uint8_t> data) {
    return encrypt(Id::of(std::string(id)), OperationData::of(data));
}

EncryptCall<EncryptResponse> Client::encrypt(Id id, std::span<const std::uint8_t> data) {
    return encrypt(std::move(id), OperationData::of(data));
}

EncryptCall<EncryptResponse> Client::encrypt(std::string_view id, OperationData data) {
    return encrypt(Id::of(std::string(id)), std::move(data));
}

EncryptCall<EncryptResponse> Client::encrypt(Id id, OperationData data) {
    EncryptRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_sync_call<EncryptCall<EncryptResponse>>(*this, std::move(req));
}

DecryptCall<DecryptResponse> Client::decrypt(
    std::string_view id, std::span<const std::uint8_t> data) {
    return decrypt(Id::of(std::string(id)), OperationData::of(data));
}

DecryptCall<DecryptResponse> Client::decrypt(Id id, std::span<const std::uint8_t> data) {
    return decrypt(std::move(id), OperationData::of(data));
}

DecryptCall<DecryptResponse> Client::decrypt(std::string_view id, OperationData data) {
    return decrypt(Id::of(std::string(id)), std::move(data));
}

DecryptCall<DecryptResponse> Client::decrypt(Id id, OperationData data) {
    DecryptRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_sync_call<DecryptCall<DecryptResponse>>(*this, std::move(req));
}

SignCall<SignResponse> Client::sign(std::string_view id, std::span<const std::uint8_t> data) {
    return sign(Id::of(std::string(id)), data);
}

SignCall<SignResponse> Client::sign(Id id, std::span<const std::uint8_t> data) {
    return sign(std::move(id), OperationData::of(data));
}

SignCall<SignResponse> Client::sign(std::string_view id, detail::GivenData data) {
    return sign(Id::of(std::string(id)), std::move(data));
}

SignCall<SignResponse> Client::sign(Id id, detail::GivenData data) {
    SignRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_sync_call<SignCall<SignResponse>>(*this, std::move(req));
}

SignatureVerifyCall<SignatureVerifyResponse> Client::signature_verify(
    std::string_view id,
    std::span<const std::uint8_t> data,
    std::span<const std::uint8_t> signature) {
    return signature_verify(Id::of(std::string(id)), data, signature);
}

SignatureVerifyCall<SignatureVerifyResponse> Client::signature_verify(
    Id id, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature) {
    return signature_verify(std::move(id), OperationData::of(data), signature);
}

SignatureVerifyCall<SignatureVerifyResponse> Client::signature_verify(
    std::string_view id, detail::GivenData data, std::span<const std::uint8_t> signature) {
    return signature_verify(Id::of(std::string(id)), std::move(data), signature);
}

SignatureVerifyCall<SignatureVerifyResponse> Client::signature_verify(
    Id id, detail::GivenData data, std::span<const std::uint8_t> signature) {
    SignatureVerifyRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    req.signature_data = std::vector<std::uint8_t>(signature.begin(), signature.end());
    return make_sync_call<SignatureVerifyCall<SignatureVerifyResponse>>(*this, std::move(req));
}

MacCall<MACResponse> Client::mac(std::string_view id, std::span<const std::uint8_t> data) {
    return mac(Id::of(std::string(id)), data);
}

MacCall<MACResponse> Client::mac(Id id, std::span<const std::uint8_t> data) {
    return mac(std::move(id), OperationData::of(data));
}

MacCall<MACResponse> Client::mac(std::string_view id, detail::GivenData data) {
    return mac(Id::of(std::string(id)), std::move(data));
}

MacCall<MACResponse> Client::mac(Id id, detail::GivenData data) {
    MACRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_sync_call<MacCall<MACResponse>>(*this, std::move(req));
}

MacVerifyCall<MACVerifyResponse> Client::mac_verify(
    std::string_view id,
    std::span<const std::uint8_t> data,
    std::span<const std::uint8_t> mac_data) {
    return mac_verify(Id::of(std::string(id)), data, mac_data);
}

MacVerifyCall<MACVerifyResponse> Client::mac_verify(
    Id id, std::span<const std::uint8_t> data, std::span<const std::uint8_t> mac_data) {
    return mac_verify(std::move(id), OperationData::of(data), mac_data);
}

MacVerifyCall<MACVerifyResponse> Client::mac_verify(
    std::string_view id, detail::GivenData data, std::span<const std::uint8_t> mac_data) {
    return mac_verify(Id::of(std::string(id)), std::move(data), mac_data);
}

MacVerifyCall<MACVerifyResponse> Client::mac_verify(
    Id id, detail::GivenData data, std::span<const std::uint8_t> mac_data) {
    MACVerifyRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    req.mac_data = std::vector<std::uint8_t>(mac_data.begin(), mac_data.end());
    return make_sync_call<MacVerifyCall<MACVerifyResponse>>(*this, std::move(req));
}

// ---- AsyncPool Fluent shortcuts ----

CreateCall<std::future<CreateResponse>> AsyncPool::create(spec::ObjectType object_type) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(
        *this, start_create(object_type));
}

CreateCall<std::future<CreateResponse>> AsyncPool::create_aes_key(
    std::int32_t length, KeyPurpose purpose) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(*this, start_create_aes_key(length, purpose));
}

CreateCall<std::future<CreateResponse>> AsyncPool::create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(*this, start_create_symmetric_key(algorithm, length, purpose));
}

CreateCall<std::future<CreateResponse>> AsyncPool::create_hmac_key(
    spec::HashingAlgorithm hashing_algorithm, std::int32_t length) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(*this, start_create_hmac_key(hashing_algorithm, length));
}

CreateKeyPairCall<std::future<CreateKeyPairResponse>> AsyncPool::create_rsa_key_pair(
    std::int32_t length, KeyPurpose purpose) {
    return make_async_call<CreateKeyPairCall<std::future<CreateKeyPairResponse>>>(*this, start_create_rsa_key_pair(length, purpose));
}

CreateKeyPairCall<std::future<CreateKeyPairResponse>> AsyncPool::create_ec_key_pair(
    spec::RecommendedCurve curve, KeyPurpose purpose) {
    return make_async_call<CreateKeyPairCall<std::future<CreateKeyPairResponse>>>(*this, start_create_ec_key_pair(curve, purpose));
}

CreateKeyPairCall<std::future<CreateKeyPairResponse>> AsyncPool::create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose) {
    return make_async_call<CreateKeyPairCall<std::future<CreateKeyPairResponse>>>(*this, start_create_key_pair(algorithm, length, purpose));
}

CreateKeyPairCall<std::future<CreateKeyPairResponse>> AsyncPool::create_key_pair_of(
    spec::CryptographicAlgorithm algorithm) {
    return make_async_call<CreateKeyPairCall<std::future<CreateKeyPairResponse>>>(*this, start_create_key_pair_of(algorithm));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_object(Item object) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(
        *this, start_register(std::move(object)));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> key,
    spec::CryptographicUsageMask usage) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_symmetric_key(algorithm, key, usage));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_private_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage,
    const std::optional<Secret>& passphrase) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_private_key(key, usage, passphrase));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_public_key(
    std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_public_key(key, usage));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_certificate(
    std::span<const std::uint8_t> certificate, spec::CryptographicUsageMask usage) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_certificate(certificate, usage));
}

EncryptCall<std::future<EncryptedData>> AsyncPool::encrypt_aes_gcm(Id key, std::span<const std::uint8_t> data) {
    return read_async<EncryptCall<std::future<EncryptedData>>, EncryptedData>(
        *this, start_encrypt(parameters::aes_gcm(true), key, data), encrypted_reader(key, data.size()), nullptr,
        looks_at<EncryptRequest>(spec::CryptographicAlgorithm::AES));
}

DecryptCall<std::future<Secret>> AsyncPool::decrypt_aes_gcm(const EncryptedData& encrypted) {
    return read_async<DecryptCall<std::future<Secret>>, Secret>(
        *this, start_decrypt(parameters::aes_gcm(false), encrypted), decrypted_reader(encrypted.data.size()), nullptr,
        looks_at<DecryptRequest>(spec::CryptographicAlgorithm::AES));
}

EncryptCall<std::future<EncryptedData>> AsyncPool::encrypt_chacha20_poly1305(Id key, std::span<const std::uint8_t> data) {
    return read_async<EncryptCall<std::future<EncryptedData>>, EncryptedData>(
        *this, start_encrypt(parameters::chacha20_poly1305(true), key, data), encrypted_reader(key, data.size()), nullptr,
        looks_at<EncryptRequest>(spec::CryptographicAlgorithm::ChaCha20Poly1305));
}

DecryptCall<std::future<Secret>> AsyncPool::decrypt_chacha20_poly1305(const EncryptedData& encrypted) {
    return read_async<DecryptCall<std::future<Secret>>, Secret>(
        *this, start_decrypt(parameters::chacha20_poly1305(false), encrypted), decrypted_reader(encrypted.data.size()), nullptr,
        looks_at<DecryptRequest>(spec::CryptographicAlgorithm::ChaCha20Poly1305));
}

LocateCall<std::future<Found>> AsyncPool::find_by_name(std::string_view name) {
    return read_async<LocateCall<std::future<Found>>, Found>(*this, start_by_name(name), found);
}

GetCall<std::future<std::vector<std::uint8_t>>> AsyncPool::get_wrapped_key(
    Id key, Id wrapping_key, WrapMode how) {
    GetRequest request = start_wrapped(std::move(key), wrapping_key, how);
    return read_async<GetCall<std::future<std::vector<std::uint8_t>>>, std::vector<std::uint8_t>>(
        *this, std::move(request), wrapped_reader(std::move(wrapping_key), how));
}

DeriveKeyCall<std::future<DeriveKeyResponse>> AsyncPool::derive_aes_key_hkdf(
    Id key, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> info, std::optional<spec::HashingAlgorithm> hash) {
    return make_async_call<DeriveKeyCall<std::future<DeriveKeyResponse>>>(*this, start_hkdf(std::move(key), length, purpose, salt, info, hash));
}

DeriveKeyCall<std::future<DeriveKeyResponse>> AsyncPool::derive_aes_key_pbkdf2(
    Id password, std::int32_t length, KeyPurpose purpose, std::span<const std::uint8_t> salt,
    std::optional<std::int32_t> iterations, std::optional<spec::HashingAlgorithm> hash) {
    return make_async_call<DeriveKeyCall<std::future<DeriveKeyResponse>>>(*this, start_pbkdf2(std::move(password), length, purpose, salt, iterations, hash));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_wrapped_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length, std::span<const std::uint8_t> wrapped,
    Id wrapping_key, spec::CryptographicUsageMask usage, WrapMode how) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_wrapped(algorithm, length, wrapped, wrapping_key, usage, how));
}

ImportCall<std::future<ImportResponse>> AsyncPool::import_wrapped_key(
    Id id, spec::CryptographicAlgorithm algorithm, std::int32_t length, std::span<const std::uint8_t> wrapped,
    Id wrapping_key, spec::CryptographicUsageMask usage, WrapMode how) {
    return make_async_call<ImportCall<std::future<ImportResponse>>>(*this, start_import_wrapped(std::move(id), algorithm, length, wrapped, wrapping_key, usage, how));
}

RegisterCall<std::future<RegisterResponse>> AsyncPool::register_private_key_seed(
    spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> seed,
    spec::CryptographicUsageMask usage) {
    return make_async_call<RegisterCall<std::future<RegisterResponse>>>(*this, start_register_seed(algorithm, seed, usage));
}

ImportCall<std::future<ImportResponse>> AsyncPool::import_private_key_seed(
    Id id, spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> seed,
    spec::CryptographicUsageMask usage) {
    return make_async_call<ImportCall<std::future<ImportResponse>>>(
        *this, start_import(std::move(id), start_register_seed(algorithm, seed, usage)));
}

GetCall<std::future<std::optional<Secret>>> AsyncPool::get_private_key_seed(Id key) {
    return read_async<GetCall<std::future<std::optional<Secret>>>, std::optional<Secret>>(*this, start_seed_of(std::move(key)), seed_of);
}

GetAttributesCall<std::future<Protection>> AsyncPool::get_protection(Id id) {
    return read_async<GetAttributesCall<std::future<Protection>>, Protection>(
        *this, start_protection_of(std::move(id)), protection_of, keeping);
}

CertifyCall<std::future<CertifyResponse>> AsyncPool::certify_csr(std::span<const std::uint8_t> csr) {
    return make_async_call<CertifyCall<std::future<CertifyResponse>>>(*this, start_csr(csr));
}

LocateCall<std::future<LocateResponse>> AsyncPool::locate() {
    return make_async_call<LocateCall<std::future<LocateResponse>>>(*this, LocateRequest{});
}

GetCall<std::future<GetResponse>> AsyncPool::get(std::string_view id) {
    return get(Id::of(std::string(id)));
}

GetCall<std::future<GetResponse>> AsyncPool::get(Id id) {
    GetRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<GetCall<std::future<GetResponse>>>(*this, std::move(req));
}

GetAttributesCall<std::future<GetAttributesResponse>> AsyncPool::get_attributes(
    std::string_view id) {
    return get_attributes(Id::of(std::string(id)));
}

GetAttributesCall<std::future<GetAttributesResponse>> AsyncPool::get_attributes(Id id) {
    GetAttributesRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<GetAttributesCall<std::future<GetAttributesResponse>>>(
        *this, std::move(req));
}

OperationCall<ActivateRequest, std::future<ActivateResponse>> AsyncPool::activate(
    std::string_view id) {
    return activate(Id::of(std::string(id)));
}

OperationCall<ActivateRequest, std::future<ActivateResponse>> AsyncPool::activate(Id id) {
    ActivateRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<OperationCall<ActivateRequest, std::future<ActivateResponse>>>(
        *this, std::move(req));
}

RevokeCall<std::future<RevokeResponse>> AsyncPool::revoke(std::string_view id, Item reason) {
    return revoke(Id::of(std::string(id)), std::move(reason));
}

RevokeCall<std::future<RevokeResponse>> AsyncPool::revoke(Id id, Item reason) {
    RevokeRequest req{};
    req.unique_identifier = std::move(id);
    req.revocation_reason = std::move(reason);
    return make_async_call<RevokeCall<std::future<RevokeResponse>>>(*this, std::move(req));
}

OperationCall<DestroyRequest, std::future<DestroyResponse>> AsyncPool::destroy(
    std::string_view id) {
    return destroy(Id::of(std::string(id)));
}

OperationCall<DestroyRequest, std::future<DestroyResponse>> AsyncPool::destroy(Id id) {
    DestroyRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<OperationCall<DestroyRequest, std::future<DestroyResponse>>>(
        *this, std::move(req));
}

OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>> AsyncPool::add_attribute(
    std::string_view id, Item attribute) {
    return add_attribute(Id::of(std::string(id)), std::move(attribute));
}

OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>> AsyncPool::add_attribute(
    Id id, Item attribute) {
    AddAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_async_call<OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>>>(
        *this, std::move(req));
}

OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>> AsyncPool::set_attribute(
    std::string_view id, Item attribute) {
    return set_attribute(Id::of(std::string(id)), std::move(attribute));
}

OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>> AsyncPool::set_attribute(
    Id id, Item attribute) {
    SetAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_async_call<OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>>>(
        *this, std::move(req));
}

ModifyAttributeCall<std::future<ModifyAttributeResponse>> AsyncPool::modify_attribute(
    std::string_view id, Item attribute) {
    return modify_attribute(Id::of(std::string(id)), std::move(attribute));
}

ModifyAttributeCall<std::future<ModifyAttributeResponse>> AsyncPool::modify_attribute(
    Id id, Item attribute) {
    ModifyAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.new_attribute = std::move(attribute);
    return make_async_call<ModifyAttributeCall<std::future<ModifyAttributeResponse>>>(
        *this, std::move(req));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(std::string_view id, Tag attribute_tag) {
    return delete_attribute(
        Id::of(std::string(id)), Structures::attribute_reference(attribute_tag));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(Id id, Tag attribute_tag) {
    return delete_attribute(std::move(id), Structures::attribute_reference(attribute_tag));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(std::string_view id, VendorAttributeName name) {
    return delete_attribute(Id::of(std::string(id)), Structures::attribute_reference(name));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(Id id, VendorAttributeName name) {
    return delete_attribute(std::move(id), Structures::attribute_reference(name));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(std::string_view id, Item attribute_reference) {
    return delete_attribute(Id::of(std::string(id)), std::move(attribute_reference));
}

OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
AsyncPool::delete_attribute(Id id, Item attribute_reference) {
    DeleteAttributeRequest req{};
    req.unique_identifier = std::move(id);
    req.attribute_reference = std::move(attribute_reference);
    return make_async_call<
        OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>>(
        *this, std::move(req));
}

ReKeyCall<std::future<ReKeyResponse>> AsyncPool::re_key(std::string_view id) {
    return re_key(Id::of(std::string(id)));
}

ReKeyCall<std::future<ReKeyResponse>> AsyncPool::re_key(Id id) {
    ReKeyRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<ReKeyCall<std::future<ReKeyResponse>>>(*this, std::move(req));
}

OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>> AsyncPool::re_key_key_pair(
    std::string_view private_key_id) {
    return re_key_key_pair(Id::of(std::string(private_key_id)));
}

OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>> AsyncPool::re_key_key_pair(
    Id private_key_id) {
    ReKeyKeyPairRequest req{};
    req.private_key_unique_identifier = std::move(private_key_id);
    return make_async_call<
        OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>>>(
        *this, std::move(req));
}

CertifyCall<std::future<CertifyResponse>> AsyncPool::certify(std::string_view id) {
    return certify(Id::of(std::string(id)));
}

CertifyCall<std::future<CertifyResponse>> AsyncPool::certify(Id id) {
    CertifyRequest req{};
    req.unique_identifier = std::move(id);
    return make_async_call<CertifyCall<std::future<CertifyResponse>>>(*this, std::move(req));
}

EncryptCall<std::future<EncryptResponse>> AsyncPool::encrypt(
    std::string_view id, std::span<const std::uint8_t> data) {
    return encrypt(Id::of(std::string(id)), OperationData::of(data));
}

EncryptCall<std::future<EncryptResponse>> AsyncPool::encrypt(
    Id id, std::span<const std::uint8_t> data) {
    return encrypt(std::move(id), OperationData::of(data));
}

EncryptCall<std::future<EncryptResponse>> AsyncPool::encrypt(
    std::string_view id, OperationData data) {
    return encrypt(Id::of(std::string(id)), std::move(data));
}

EncryptCall<std::future<EncryptResponse>> AsyncPool::encrypt(Id id, OperationData data) {
    EncryptRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_async_call<EncryptCall<std::future<EncryptResponse>>>(*this, std::move(req));
}

DecryptCall<std::future<DecryptResponse>> AsyncPool::decrypt(
    std::string_view id, std::span<const std::uint8_t> data) {
    return decrypt(Id::of(std::string(id)), OperationData::of(data));
}

DecryptCall<std::future<DecryptResponse>> AsyncPool::decrypt(
    Id id, std::span<const std::uint8_t> data) {
    return decrypt(std::move(id), OperationData::of(data));
}

DecryptCall<std::future<DecryptResponse>> AsyncPool::decrypt(
    std::string_view id, OperationData data) {
    return decrypt(Id::of(std::string(id)), std::move(data));
}

DecryptCall<std::future<DecryptResponse>> AsyncPool::decrypt(Id id, OperationData data) {
    DecryptRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_async_call<DecryptCall<std::future<DecryptResponse>>>(*this, std::move(req));
}

SignCall<std::future<SignResponse>> AsyncPool::sign(
    std::string_view id, std::span<const std::uint8_t> data) {
    return sign(Id::of(std::string(id)), data);
}

SignCall<std::future<SignResponse>> AsyncPool::sign(Id id, std::span<const std::uint8_t> data) {
    return sign(std::move(id), OperationData::of(data));
}

SignCall<std::future<SignResponse>> AsyncPool::sign(std::string_view id, detail::GivenData data) {
    return sign(Id::of(std::string(id)), std::move(data));
}

SignCall<std::future<SignResponse>> AsyncPool::sign(Id id, detail::GivenData data) {
    SignRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_async_call<SignCall<std::future<SignResponse>>>(*this, std::move(req));
}

SignatureVerifyCall<std::future<SignatureVerifyResponse>> AsyncPool::signature_verify(
    std::string_view id,
    std::span<const std::uint8_t> data,
    std::span<const std::uint8_t> signature) {
    return signature_verify(Id::of(std::string(id)), data, signature);
}

SignatureVerifyCall<std::future<SignatureVerifyResponse>> AsyncPool::signature_verify(
    Id id, std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature) {
    return signature_verify(std::move(id), OperationData::of(data), signature);
}

SignatureVerifyCall<std::future<SignatureVerifyResponse>> AsyncPool::signature_verify(
    std::string_view id, detail::GivenData data, std::span<const std::uint8_t> signature) {
    return signature_verify(Id::of(std::string(id)), std::move(data), signature);
}

SignatureVerifyCall<std::future<SignatureVerifyResponse>> AsyncPool::signature_verify(
    Id id, detail::GivenData data, std::span<const std::uint8_t> signature) {
    SignatureVerifyRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    req.signature_data = std::vector<std::uint8_t>(signature.begin(), signature.end());
    return make_async_call<SignatureVerifyCall<std::future<SignatureVerifyResponse>>>(
        *this, std::move(req));
}

MacCall<std::future<MACResponse>> AsyncPool::mac(
    std::string_view id, std::span<const std::uint8_t> data) {
    return mac(Id::of(std::string(id)), data);
}

MacCall<std::future<MACResponse>> AsyncPool::mac(Id id, std::span<const std::uint8_t> data) {
    return mac(std::move(id), OperationData::of(data));
}

MacCall<std::future<MACResponse>> AsyncPool::mac(std::string_view id, detail::GivenData data) {
    return mac(Id::of(std::string(id)), std::move(data));
}

MacCall<std::future<MACResponse>> AsyncPool::mac(Id id, detail::GivenData data) {
    MACRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    return make_async_call<MacCall<std::future<MACResponse>>>(*this, std::move(req));
}

MacVerifyCall<std::future<MACVerifyResponse>> AsyncPool::mac_verify(
    std::string_view id,
    std::span<const std::uint8_t> data,
    std::span<const std::uint8_t> mac_data) {
    return mac_verify(Id::of(std::string(id)), data, mac_data);
}

MacVerifyCall<std::future<MACVerifyResponse>> AsyncPool::mac_verify(
    Id id, std::span<const std::uint8_t> data, std::span<const std::uint8_t> mac_data) {
    return mac_verify(std::move(id), OperationData::of(data), mac_data);
}

MacVerifyCall<std::future<MACVerifyResponse>> AsyncPool::mac_verify(
    std::string_view id, detail::GivenData data, std::span<const std::uint8_t> mac_data) {
    return mac_verify(Id::of(std::string(id)), std::move(data), mac_data);
}

MacVerifyCall<std::future<MACVerifyResponse>> AsyncPool::mac_verify(
    Id id, detail::GivenData data, std::span<const std::uint8_t> mac_data) {
    MACVerifyRequest req{};
    req.unique_identifier = std::move(id);
    req.data = std::move(data);
    req.mac_data = std::vector<std::uint8_t>(mac_data.begin(), mac_data.end());
    return make_async_call<MacVerifyCall<std::future<MACVerifyResponse>>>(*this, std::move(req));
}

// ---- The generated shortcuts ----

spec::ObjectType detail::type_of(const Item& object) {
    const auto type = Structures::object_type_of(object);
    if (!type) {
        throw InvalidArgumentError(
            "the object is not a managed object (a Symmetric Key, a Certificate...)");
    }
    return *type;
}

template <typename Request>
OperationCall<Request, typename OperationTraits<Request>::response_type> Client::started(
    Request request) {
    return make_sync_call<
        OperationCall<Request, typename OperationTraits<Request>::response_type>>(
        *this, std::move(request));
}

template <typename Request>
OperationCall<Request, std::future<typename OperationTraits<Request>::response_type>>
AsyncPool::started(Request request) {
    return make_async_call<
        OperationCall<Request, std::future<typename OperationTraits<Request>::response_type>>>(
        *this, std::move(request));
}

#define KMIPKIT_CPP_STARTED(Request)                                                             \
    template OperationCall<Request, OperationTraits<Request>::response_type> Client::started(    \
        Request);                                                                                \
    template OperationCall<Request, std::future<OperationTraits<Request>::response_type>>        \
        AsyncPool::started(Request);
#include "generated/started.inc"
#undef KMIPKIT_CPP_STARTED

} // namespace kmipkit
