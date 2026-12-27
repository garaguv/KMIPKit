#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/client.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {
struct KmipKeyState;
} // namespace detail

/// A private key that stays in the KMS, for the libraries that sign with a callback of the program
/// (`kmip_signing_key` in C): the signature as they want it. An RSA key also decrypts.
///
/// OpenSSL takes no callback: docs/cpp/platform-keys.md says what to use with it. A key does not
/// change, its copies are the same key, and it is used by many threads at once, each with a client
/// of its own (a `Pool` gives them). From 1.3.0 on (of the library too); with an older one, making
/// one throws.
class KmipKey {
public:
    /// The pair of `private_key` and `public_key` (their *Unique Identifiers*). The public key is
    /// read with one *Get* of `client`; nothing is asked of the private one.
    ///
    /// Throws an error of `ErrorKind::Configuration` if it is not a public key, or is not RSA of
    /// 2048 bits or more, P-256, P-384, P-521 or Ed25519.
    KmipKey(Client& client, const Id& private_key, const Id& public_key);
    KmipKey(Client& client, std::string_view private_key, std::string_view public_key)
        : KmipKey(client, Id::of(std::string(private_key)), Id::of(std::string(public_key))) {}
    // No move: a key that was moved from would be none.
    KmipKey(const KmipKey&) = default;
    KmipKey& operator=(const KmipKey&) = default;
    ~KmipKey() = default;

    /// The *Unique Identifier* of the private key, as the constructor was given it.
    [[nodiscard]] const Id& private_key() const noexcept;

    /// The public key as a DER SubjectPublicKeyInfo.
    [[nodiscard]] const std::vector<std::uint8_t>& public_key() const noexcept;

    /// The signature of `message`, with one *Sign*: of RSA, as RFC 8017 says; of ECDSA, in DER,
    /// whatever the server answers with; of Ed25519, its 64 bytes.
    ///
    /// `hash` is SHA-256, SHA-384 or SHA-512, and none for Ed25519. `padding` is `PKCS1V1_5` or `PSS`
    /// for RSA, and none for the others. The mask of PSS uses the same hash, and its salt is as long
    /// as it. Anything else throws an error of `ErrorKind::Configuration`, and nothing is sent.
    ///
    /// The server hashes the message; one of more than 1 MiB is hashed here. The signature is
    /// checked here with the public key before it is given: one that is not right throws an error of
    /// `ErrorKind::InvalidResponse` (the private key is of another pair, or the server signs in
    /// another way).
    [[nodiscard]] std::vector<std::uint8_t> sign(Client& client,
        std::optional<spec::HashingAlgorithm> hash, std::optional<spec::PaddingMethod> padding,
        std::span<const std::uint8_t> message) const;

    /// The signature of a message whose digest with `hash` is `digest`, sent as *Digested Data*: for
    /// a library that hashes by itself. `sign` is better when the message is at hand: some servers
    /// hash the digest again, and that throws here.
    [[nodiscard]] std::vector<std::uint8_t> sign_digest(Client& client, spec::HashingAlgorithm hash,
        std::optional<spec::PaddingMethod> padding, std::span<const std::uint8_t> digest) const;

    /// What `ciphertext` has, with one *Decrypt*: RSA-OAEP, for whoever encrypted with the public
    /// key. The private key must have *Decrypt* in its *Cryptographic Usage Mask*. From 1.4.0 on.
    ///
    /// `hash` is SHA-1, SHA-256, SHA-384 or SHA-512; `mask` is that of MGF1, one of the same, and
    /// none for the same as `hash`. Another, and a key that is not RSA, throw an error of
    /// `ErrorKind::Configuration`, and nothing is sent. There is no PKCS#1 v1.5, nor a label.
    [[nodiscard]] Secret decrypt(Client& client, spec::HashingAlgorithm hash,
        std::span<const std::uint8_t> ciphertext,
        std::optional<spec::HashingAlgorithm> mask = std::nullopt) const;

private:
    [[nodiscard]] std::vector<std::uint8_t> signature(Client& client,
        std::optional<spec::HashingAlgorithm> hash, std::optional<spec::PaddingMethod> padding,
        bool digested, std::span<const std::uint8_t> data) const;

    std::shared_ptr<const detail::KmipKeyState> state_;
};

} // namespace kmipkit
