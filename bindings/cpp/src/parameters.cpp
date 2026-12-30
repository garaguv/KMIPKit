#include "kmipkit/parameters.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit::parameters {

namespace {

/// What a function of C gives, `call(item, error)`, with its fields.
template <typename Call>
CryptographicParameters made(Call call) {
    kmip_item* item = nullptr;
    kmip_error* error = nullptr;
    detail::check(call(&item, &error), &error);
    return CryptographicParameters::from_item(detail::owned_item(item, "the parameters"));
}

template <typename Call>
spec::CryptographicAlgorithm algorithm_of(Call call) {
    std::uint32_t found = 0;
    kmip_error* error = nullptr;
    detail::check(call(&found, &error), &error);
    return static_cast<spec::CryptographicAlgorithm>(found);
}

} // namespace

CryptographicParameters aes_gcm(bool random_iv) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_aes_gcm(random_iv, item, error);
    });
}

CryptographicParameters aes_ccm(
    std::uint64_t data_length,
    std::int32_t iv_length,
    std::int32_t tag_length,
    bool random_iv) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_aes_ccm(data_length, iv_length, tag_length, random_iv, item, error);
    });
}

CryptographicParameters aes_cbc_pkcs5(bool random_iv) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_aes_cbc_pkcs5(random_iv, item, error);
    });
}

CryptographicParameters aes_ctr(
    std::int32_t counter_length,
    std::optional<std::int32_t> initial_counter_value,
    bool random_iv) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_aes_ctr(counter_length, initial_counter_value ? &*initial_counter_value : nullptr, random_iv, item, error);
    });
}

CryptographicParameters aes_key_wrap(bool with_padding) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_aes_key_wrap(with_padding, item, error);
    });
}

CryptographicParameters chacha20_poly1305(bool random_iv) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_chacha20_poly1305(random_iv, item, error);
    });
}

CryptographicParameters rsa_oaep(
    spec::HashingAlgorithm hashing_algorithm,
    spec::HashingAlgorithm mask_hashing_algorithm,
    std::span<const std::uint8_t> p_source) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_rsa_oaep(spec::to_raw(hashing_algorithm), spec::to_raw(mask_hashing_algorithm), kmip_bytes{p_source.data(), p_source.size()}, item, error);
    });
}

CryptographicParameters rsa_pss(
    spec::HashingAlgorithm hashing_algorithm,
    std::int32_t salt_length) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_rsa_pss(spec::to_raw(hashing_algorithm), salt_length, item, error);
    });
}

CryptographicParameters rsa_pkcs1_v15(spec::HashingAlgorithm hashing_algorithm) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_rsa_pkcs1_v15(spec::to_raw(hashing_algorithm), item, error);
    });
}

CryptographicParameters ecdsa(spec::HashingAlgorithm hashing_algorithm) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_ecdsa(spec::to_raw(hashing_algorithm), item, error);
    });
}

CryptographicParameters hmac(spec::HashingAlgorithm hashing_algorithm) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_hmac(spec::to_raw(hashing_algorithm), item, error);
    });
}

CryptographicParameters cmac(spec::CryptographicAlgorithm algorithm) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_cmac(spec::to_raw(algorithm), item, error);
    });
}

CryptographicParameters ml_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context,
    bool deterministic) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_ml_dsa(spec::to_raw(algorithm), kmip_bytes{context.data(), context.size()}, deterministic, item, error);
    });
}

CryptographicParameters hash_ml_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context,
    bool deterministic) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_hash_ml_dsa(spec::to_raw(algorithm), kmip_bytes{context.data(), context.size()}, deterministic, item, error);
    });
}

CryptographicParameters slh_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context,
    bool deterministic) {
    return made([&](kmip_item** item, kmip_error** error) {
        return kmip_parameters_slh_dsa(spec::to_raw(algorithm), kmip_bytes{context.data(), context.size()}, deterministic, item, error);
    });
}

spec::CryptographicAlgorithm ml_kem_algorithm(std::int32_t category) {
    return algorithm_of([&](std::uint32_t* found, kmip_error** error) {
        return kmip_algorithm_ml_kem(category, found, error);
    });
}

spec::CryptographicAlgorithm ml_dsa_algorithm(std::int32_t category, bool pre_hash) {
    return algorithm_of([&](std::uint32_t* found, kmip_error** error) {
        return kmip_algorithm_ml_dsa(category, pre_hash, found, error);
    });
}

spec::CryptographicAlgorithm slh_dsa_algorithm(
    std::int32_t category,
    bool shake,
    bool fast,
    bool pre_hash) {
    return algorithm_of([&](std::uint32_t* found, kmip_error** error) {
        return kmip_algorithm_slh_dsa(category, shake, fast, pre_hash, found, error);
    });
}

} // namespace kmipkit::parameters
