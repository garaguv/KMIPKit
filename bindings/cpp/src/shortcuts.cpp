#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "kmipkit/async_pool.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/structures.hpp"

namespace kmipkit {

namespace {

CreateRequest start_create(spec::ObjectType object_type) {
    CreateRequest req{};
    req.object_type = object_type;
    return req;
}

CreateRequest start_create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    CreateRequest req{};
    req.object_type = spec::ObjectType::SymmetricKey;
    req.attributes.cryptographic_algorithm(algorithm).cryptographic_length(length_bits);
    return req;
}

CreateKeyPairRequest start_create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    CreateKeyPairRequest req{};
    req.common_attributes = Attributes{}
                                .cryptographic_algorithm(algorithm)
                                .cryptographic_length(length_bits);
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

CreateRequest start_create_aes_key_for(
    std::int32_t length, KeyPurpose purpose) {
    return start_key([&](auto& lists, kmip_error** error) {
        return kmip_create_request_set_aes_key_for(
            nullptr, lists[0].get(), length, static_cast<std::uint32_t>(purpose), error);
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

} // namespace

// ---- Client Fluent shortcuts ----

CreateCall<CreateResponse> Client::create(spec::ObjectType object_type) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create(object_type));
}

CreateCall<CreateResponse> Client::create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    return make_sync_call<CreateCall<CreateResponse>>(
        *this, start_create_symmetric_key(algorithm, length_bits));
}

CreateCall<CreateResponse> Client::create_aes_key(std::int32_t length_bits) {
    return create_symmetric_key(spec::CryptographicAlgorithm::AES, length_bits);
}

CreateKeyPairCall<CreateKeyPairResponse> Client::create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    return make_sync_call<CreateKeyPairCall<CreateKeyPairResponse>>(
        *this, start_create_key_pair(algorithm, length_bits));
}

CreateCall<CreateResponse> Client::create_aes_key_for(
    std::int32_t length, KeyPurpose purpose) {
    return make_sync_call<CreateCall<CreateResponse>>(*this, start_create_aes_key_for(length, purpose));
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

CreateCall<std::future<CreateResponse>> AsyncPool::create_symmetric_key(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(
        *this, start_create_symmetric_key(algorithm, length_bits));
}

CreateCall<std::future<CreateResponse>> AsyncPool::create_aes_key(std::int32_t length_bits) {
    return create_symmetric_key(spec::CryptographicAlgorithm::AES, length_bits);
}

CreateKeyPairCall<std::future<CreateKeyPairResponse>> AsyncPool::create_key_pair(
    spec::CryptographicAlgorithm algorithm, std::int32_t length_bits) {
    return make_async_call<CreateKeyPairCall<std::future<CreateKeyPairResponse>>>(
        *this, start_create_key_pair(algorithm, length_bits));
}

CreateCall<std::future<CreateResponse>> AsyncPool::create_aes_key_for(
    std::int32_t length, KeyPurpose purpose) {
    return make_async_call<CreateCall<std::future<CreateResponse>>>(*this, start_create_aes_key_for(length, purpose));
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
