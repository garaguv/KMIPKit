#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/client.hpp"

namespace kmipkit {

namespace detail {
struct JwsKeyState;
} // namespace detail

/// The public key of a pair of the KMS that signs JSON Web Tokens (`kmip_jws_key` in C): it says
/// the algorithm, asks the KMS for the signature as JWS writes it, and is what the program
/// publishes in its JWK Set.
///
/// It is not a JWT library: the header, the claims and base64url are of the program, or of the
/// library it uses (docs/cpp/jwt.md). docs/jwt.md has the change of a key, how long a JWKS may be
/// cached and what each token costs. A key does not change, its copies are the same key, and it is
/// used by many threads at once. From 1.3.0 on (of the library too); with an older one, making one
/// throws.
class JwsKey {
public:
    /// Reads the public key `public_key` (its *Unique Identifier*) with one *Get* of `client`.
    ///
    /// `algorithm` is empty, or the one wanted of the keys that have several: of RSA, `RS256` (what
    /// empty is), `RS384`, `RS512`, `PS256`, `PS384` or `PS512`; of Ed25519 and Ed448, `EdDSA` (what
    /// empty is) or the name of the key. It is a setting of the program, never what a token says.
    ///
    /// Throws an error of `ErrorKind::Configuration` if it is not a public key, JOSE has no
    /// algorithm for it, it is not of `algorithm`, or it is an RSA key of less than 2048 bits.
    JwsKey(Client& client, const Id& public_key, std::string_view algorithm = {});
    JwsKey(Client& client, std::string_view public_key, std::string_view algorithm = {})
        : JwsKey(client, Id::of(std::string(public_key)), algorithm) {}
    // No move: a key that was moved from would be none.
    JwsKey(const JwsKey&) = default;
    JwsKey& operator=(const JwsKey&) = default;
    ~JwsKey() = default;

    /// The `alg` of the header of its tokens: `ES256`.
    [[nodiscard]] const std::string& algorithm() const noexcept;
    /// The `kid` of the header of its tokens and of its JWK: the thumbprint of the public key (RFC
    /// 7638, SHA-256), which does not say how the KMS names it.
    [[nodiscard]] const std::string& kid() const noexcept;
    /// The public key as a JSON Web Key, with `kid`, `alg` and `"use":"sig"`.
    [[nodiscard]] const std::string& jwk() const noexcept;

    /// The signature of a token, with one *Sign* of the private key `private_key` (its *Unique
    /// Identifier*), as JWS writes it before base64url: of ECDSA, R and S, each of the size of the
    /// curve. `signing_input` is the header and the claims, each in base64url, with a `.` between
    /// them. The signature is checked here with the public key before it is given: one that is not
    /// right throws an error of `ErrorKind::InvalidResponse` (the private key is of another pair, or
    /// the server signs in another way).
    [[nodiscard]] std::vector<std::uint8_t> sign(
        Client& client, const Id& private_key, std::string_view signing_input) const;
    [[nodiscard]] std::vector<std::uint8_t> sign(
        Client& client, std::string_view private_key, std::string_view signing_input) const {
        return sign(client, Id::of(std::string(private_key)), signing_input);
    }

    /// The JWK Set (RFC 7517), `{"keys":[...]}`, a program answers with at the address its verifiers
    /// read: the key that signs, the one that will and those whose tokens have not expired. The
    /// same one twice is there once. It has public keys only.
    [[nodiscard]] static std::string jwk_set(const std::vector<JwsKey>& keys);

private:
    std::shared_ptr<const detail::JwsKeyState> state_;
};

} // namespace kmipkit
