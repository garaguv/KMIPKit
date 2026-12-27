// JSON Web Tokens signed with a private key that never leaves the KMS, and the JWK Set with which
// others verify them, through the change of the key.
//
// The library gives the signature and the public key; the token is written here. docs/jwt.md says
// how long to wait at each step of the change. From 1.3.0 on.
//
// It prints the sets and the tokens: any JOSE library verifies them.
#include "common.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// Base64url without padding (RFC 7515, appendix C).
template <typename Bytes>
std::string base64url(const Bytes& bytes) {
    static constexpr std::string_view kDigits =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    std::uint32_t held = 0;
    unsigned bits = 0;
    for (const auto byte : bytes) {
        held = (held << 8 | static_cast<std::uint8_t>(byte)) & 0xFFFF;
        for (bits += 8; bits >= 6; bits -= 6) {
            out += kDigits[held >> (bits - 6) & 63];
        }
    }
    if (bits > 0) {
        out += kDigits[held << (6 - bits) & 63];
    }
    return out;
}

/// What signs the tokens of this program: a private key of the KMS, and its public key, read once.
struct Signer {
    std::string private_key;
    JwsKey key;

    /// The token of `claims`, a JSON object: one Sign of the KMS.
    std::string token(Client& client, std::string_view claims) const {
        const std::string header =
            R"({"alg":")" + key.algorithm() + R"(","typ":"JWT","kid":")" + key.kid() + R"("})";
        const std::string input = base64url(header) + "." + base64url(claims);
        return input + "." + base64url(key.sign(client, private_key, input));
    }
};

/// What was made, to remove it at the end whatever happens.
struct Made {
    Client& client;
    std::vector<std::string> ids{};

    explicit Made(Client& owner) : client(owner) {}
    Made(const Made&) = delete;
    Made& operator=(const Made&) = delete;
    ~Made() {
        for (const auto& id : ids) {
            try {
                client.retire(id, examples::revocation_reason());
            } catch (const std::exception& error) {
                std::cerr << "could not destroy " << examples::escaped(id) << ": "
                          << examples::escaped(error.what()) << '\n';
            }
        }
    }
};

/// A new P-256 pair. A real program has the identifiers of its keys in its settings.
Signer new_signer(Client& client, Made& made) {
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256)
                          .curve(spec::RecommendedCurve::P256)
                          .usage(Mask::Sign, Mask::Verify)
                          .send();
    const std::string private_key = pair.private_key_unique_identifier.text;
    const std::string public_key = pair.public_key_unique_identifier.text;
    made.ids.insert(made.ids.end(), {private_key, public_key});
    client.activate(private_key).send();
    return {private_key, JwsKey(client, public_key)};
}

void example(Client& client) {
    Made made(client);
    const Signer current = new_signer(client, made);
    std::cout << "signs with " << current.key.algorithm() << '\n';
    // What the program answers at /.well-known/jwks.json.
    std::cout << "jwks: " << JwsKey::jwk_set({current.key}) << '\n';
    std::cout << "token: " << current.token(client, R"({"sub":"ana"})") << '\n';

    // Another key: first it is published, and it does not sign until every receiver has read the
    // set again.
    const Signer next = new_signer(client, made);
    std::cout << "jwks: " << JwsKey::jwk_set({current.key, next.key}) << '\n';
    // Then it signs, and the old key stays there until its last token expires.
    std::cout << "token: " << next.token(client, R"({"sub":"luis"})") << '\n';
    std::cout << "jwks: " << JwsKey::jwk_set({next.key}) << '\n';
}

} // namespace

int main() {
    try {
        auto client = Client::connect(examples::options_from_env());
        example(client);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
