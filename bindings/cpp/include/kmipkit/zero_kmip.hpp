#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "kmipkit.h"
#include "kmipkit/errors.hpp"
#include "kmipkit/generated/constants.hpp"
#include "kmipkit/item.hpp"

namespace kmipkit::zero_kmip {

/// AEAD ciphertext paired with its IV/nonce and authentication tag.
struct AeadCiphertext {
    std::vector<std::uint8_t> ciphertext{};
    std::vector<std::uint8_t> iv{};
    std::vector<std::uint8_t> tag{};
};

/// Result of a get-or-create AES key call.
struct GetOrCreateResult {
    std::string unique_identifier{};
    bool created{false};
};

/// Level-1 PQC selectors backed by the shared Rust protocol contract.
[[nodiscard]] inline spec::CryptographicAlgorithm slh_dsa_algorithm(
    bool shake = false, std::uint32_t category = 3, bool fast = true, bool prehash = false) {
    std::uint32_t out = 0;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_slh_dsa_algorithm(shake, category, fast, prehash, &out, &err);
    if (st != KMIP_STATUS_OK) {
        if (err != nullptr) {
            kmip_error_free(err);
        }
        throw InvalidArgumentError("invalid SLH-DSA selector parameters");
    }
    return static_cast<spec::CryptographicAlgorithm>(out);
}

[[nodiscard]] inline spec::CryptographicAlgorithm ml_kem_for_nist_category(std::uint32_t category) {
    std::uint32_t out = 0;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_ml_kem_for_nist_category(category, &out, &err);
    if (st != KMIP_STATUS_OK) {
        if (err != nullptr) {
            kmip_error_free(err);
        }
        throw InvalidArgumentError("invalid NIST security category for ML-KEM (expected 1, 3, or 5)");
    }
    return static_cast<spec::CryptographicAlgorithm>(out);
}

[[nodiscard]] inline spec::CryptographicAlgorithm ml_dsa_for_nist_category(std::uint32_t category) {
    std::uint32_t out = 0;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_ml_dsa_for_nist_category(category, &out, &err);
    if (st != KMIP_STATUS_OK) {
        if (err != nullptr) {
            kmip_error_free(err);
        }
        throw InvalidArgumentError("invalid NIST security category for ML-DSA (expected 2, 3, or 5)");
    }
    return static_cast<spec::CryptographicAlgorithm>(out);
}

} // namespace kmipkit::zero_kmip
