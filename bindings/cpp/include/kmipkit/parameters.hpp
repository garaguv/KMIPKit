#pragma once

#include <cstdint>
#include <optional>
#include <span>

#include "kmipkit/enums.hpp"
#include "kmipkit/structures.hpp"

/// *Cryptographic Parameters* that are right as they come, and the post-quantum algorithms by
/// their security category.
///
/// Each says every field that KMIP asks of its algorithm, and those whose default in KMIP is not
/// what a program expects (SHA-1 in the mask of OAEP and PSS). Any field can be changed after.
/// They need no client and send nothing.
///
/// ```cpp
/// client.encrypt(id, data).cryptographic_parameters(kmipkit::parameters::aes_gcm(true)).send();
/// ```
///
/// One that fails throws an error of `ErrorKind::InvalidRequest`.
namespace kmipkit::parameters {

/// AES-GCM with an IV of 96 bits and a tag of 16 bytes. `random_iv` asks the server to make the
/// IV, which it returns with the data: true to encrypt, false to decrypt or if the program gives
/// the IV, which must never be the same twice with a key.
[[nodiscard]] CryptographicParameters aes_gcm(bool random_iv);

/// AES-CCM (NIST SP 800-38C) for data of `data_length` bytes, with a nonce of `iv_length` bits
/// (56 to 104, in whole bytes) and a tag of `tag_length` bytes (4 to 16, even). `random_iv` as in
/// `aes_gcm`. Fails if a length is another, or if the data are too long for the nonce: with one
/// of 104 bits CCM takes less than 64 KiB, and with one of 96 bits, less than 16 MiB.
[[nodiscard]] CryptographicParameters aes_ccm(
    std::uint64_t data_length,
    std::int32_t iv_length,
    std::int32_t tag_length,
    bool random_iv);

/// AES-CBC with the padding of PKCS#5. `random_iv` as in `aes_gcm`. CBC does not notice data that
/// somebody changed: for new data, use `aes_gcm`.
[[nodiscard]] CryptographicParameters aes_cbc_pkcs5(bool random_iv);

/// AES-CTR with a counter block of 128 bits (the *IV Length*, which KMIP requires for this mode),
/// whose last `counter_length` bits are the counter. `initial_counter_value` is where it starts,
/// or nothing if the IV says it: 1, with a counter of 32 bits, is RFC 3686. `random_iv` as in
/// `aes_gcm`. CTR does not notice data that somebody changed, and a counter block used twice with
/// a key gives the data away. Fails if the counter is not of 1 to 128 bits, or cannot start
/// there, or if the server is to make the IV and a counter of 128 bits that starts at a given
/// value leaves it nothing to choose.
[[nodiscard]] CryptographicParameters aes_ctr(
    std::int32_t counter_length,
    std::optional<std::int32_t> initial_counter_value,
    bool random_iv);

/// AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with `with_padding` that of RFC 5649
/// (*AESKeyWrapPadding*), which takes a key of any number of bytes. For the *Key Information* of
/// a key that wraps another.
[[nodiscard]] CryptographicParameters aes_key_wrap(bool with_padding);

/// ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16 bytes. `random_iv` asks
/// the server to make the nonce: only of a server that never repeats one, since 96 bits at random
/// are too few for many messages with a key. If that is not known, the program gives one of its
/// own each time, a counter for example.
[[nodiscard]] CryptographicParameters chacha20_poly1305(bool random_iv);

/// RSA-OAEP with the hash `hashing_algorithm`, and `mask_hashing_algorithm` in its mask (MGF1).
/// Both are said, since other programs do not agree on the second: KMIP takes SHA-1 if it is left
/// out. `p_source` is the label, empty in almost every program, and then left out. Fails if a
/// hash is not SHA-1 or one of SHA-2 and SHA-3.
[[nodiscard]] CryptographicParameters rsa_oaep(
    spec::HashingAlgorithm hashing_algorithm,
    spec::HashingAlgorithm mask_hashing_algorithm,
    std::span<const std::uint8_t> p_source = {});

/// RSA-PSS with the hash `hashing_algorithm`, the same in its mask (MGF1), and a salt of
/// `salt_length` bytes: the size of the hash (32 for SHA-256) is what most programs use. Fails if
/// it is negative, or if the hash is not SHA-1 or one of SHA-2 and SHA-3.
[[nodiscard]] CryptographicParameters rsa_pss(
    spec::HashingAlgorithm hashing_algorithm,
    std::int32_t salt_length);

/// RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to encrypt. Fails if the
/// hash is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 or SHA3-512.
[[nodiscard]] CryptographicParameters rsa_pkcs1_v15(spec::HashingAlgorithm hashing_algorithm);

/// ECDSA with the hash `hashing_algorithm`. Fails if it is not SHA-224, SHA-256, SHA-384 or
/// SHA-512, the ones this takes.
[[nodiscard]] CryptographicParameters ecdsa(spec::HashingAlgorithm hashing_algorithm);

/// HMAC with the hash `hashing_algorithm`, for *MAC* and *MAC Verify*. Fails if it is not SHA-1
/// or one of SHA-2 and SHA-3 that KMIP has an HMAC for (224, 256, 384 and 512 bits).
[[nodiscard]] CryptographicParameters hmac(spec::HashingAlgorithm hashing_algorithm);

/// CMAC (NIST SP 800-38B) with the block cipher `algorithm`, AES or Triple DES, for *MAC* and
/// *MAC Verify*. Fails if it is another.
[[nodiscard]] CryptographicParameters cmac(spec::CryptographicAlgorithm algorithm);

/// ML-DSA (FIPS 204) of the whole message, with `algorithm` ML-DSA-44, ML-DSA-65 or ML-DSA-87
/// (`ml_dsa_algorithm` gives it by its category). `context` is a text of the program that whoever
/// verifies has to give too, of 255 bytes at most; empty is none. `deterministic` makes the same
/// signature each time for the same message; false is what FIPS 204 prefers. Fails if the
/// algorithm is another, or the context is longer. KMIP 3.0.
[[nodiscard]] CryptographicParameters ml_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context = {},
    bool deterministic = false);

/// HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message: `algorithm` is
/// Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in `ml_dsa`. A signature of the
/// one is not valid for the other. KMIP 3.0.
[[nodiscard]] CryptographicParameters hash_ml_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context = {},
    bool deterministic = false);

/// SLH-DSA (FIPS 205), of the message or of its hash as `algorithm` says, one of the 24 of KMIP
/// (`slh_dsa_algorithm` gives it by its category). The rest is as in `ml_dsa`. KMIP 3.0.
[[nodiscard]] CryptographicParameters slh_dsa(
    spec::CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> context = {},
    bool deterministic = false);

/// The ML-KEM (FIPS 203) of a security category of NIST: 1 is ML-KEM-512, 3 ML-KEM-768 and 5
/// ML-KEM-1024. It has no other: they fail. KMIP 3.0.
[[nodiscard]] spec::CryptographicAlgorithm ml_kem_algorithm(std::int32_t category);

/// The ML-DSA (FIPS 204) of a security category: 2 is ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87. It
/// has no other: they fail. With `pre_hash`, the one that signs the hash of the message
/// (Hash-ML-DSA-65-with-SHA512). KMIP 3.0.
[[nodiscard]] spec::CryptographicAlgorithm ml_dsa_algorithm(std::int32_t category, bool pre_hash);

/// The SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other fails), made of SHA-2 or,
/// with `shake`, of SHAKE. With `fast` it signs sooner and its signatures are longer
/// (SLH-DSA-SHA2-128f, and not -128s). With `pre_hash`, the one that signs the hash of the
/// message. KMIP 3.0.
[[nodiscard]] spec::CryptographicAlgorithm slh_dsa_algorithm(
    std::int32_t category,
    bool shake,
    bool fast,
    bool pre_hash);

} // namespace kmipkit::parameters
