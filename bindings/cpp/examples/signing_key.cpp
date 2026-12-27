// A private key that never leaves the KMS, for a library that signs with a callback of the program:
// KmsKey::sign is that callback.
//
// GnuTLS (gnutls_privkey_import_ext4), Mbed TLS, BoringSSL and AWS-LC (SSL_PRIVATE_KEY_METHOD), s2n
// and Botan (a class of its own) take one. OpenSSL takes none: docs/cpp/platform-keys.md says what to
// use with it. From 1.3.0 on.
//
// It prints the public key in PEM and the signature of "hello" in base64: any tool verifies them.
#include "common.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// What the callback is given back by the library: the key, and connections for the threads that sign
/// at once.
struct KmsKey {
    Pool& pool;
    KmipKey key;

    /// The signature of `message` with ECDSA and SHA-256, in DER. Any thread calls it. A library that
    /// gives the digest and not the message needs `sign_digest`.
    std::vector<std::uint8_t> sign(std::span<const std::uint8_t> message) const {
        auto client = pool.get(); // it goes back to the pool at the end
        return key.sign(client, spec::HashingAlgorithm::SHA256, std::nullopt, message);
    }
};

/// In lines of 64 characters, as PEM.
std::string base64(std::span<const std::uint8_t> bytes) {
    static constexpr std::string_view kDigits =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t at = 0; at < bytes.size(); at += 3) {
        const std::size_t left = bytes.size() - at;
        const std::uint32_t group = static_cast<std::uint32_t>(bytes[at]) << 16 |
                                    (left > 1 ? static_cast<std::uint32_t>(bytes[at + 1]) << 8 : 0u) |
                                    (left > 2 ? static_cast<std::uint32_t>(bytes[at + 2]) : 0u);
        out += kDigits[group >> 18];
        out += kDigits[group >> 12 & 63];
        out += left > 1 ? kDigits[group >> 6 & 63] : '=';
        out += left > 2 ? kDigits[group & 63] : '=';
        if (at % 48 == 45 || left <= 3) {
            out += '\n';
        }
    }
    return out;
}

void example(Client& client, Pool& pool) {
    // A real program has the identifiers of its key in its settings.
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256)
                          .curve(spec::RecommendedCurve::P256)
                          .usage(Mask::Sign, Mask::Verify)
                          .send();
    const std::string private_key = pair.private_key_unique_identifier.text;
    const std::string public_key = pair.public_key_unique_identifier.text;
    try {
        client.activate(private_key).send();
        const KmsKey kms{pool, KmipKey(client, private_key, public_key)};
        const std::string_view message = "hello";
        const auto signature =
            kms.sign({reinterpret_cast<const std::uint8_t*>(message.data()), message.size()});
        std::cout << "-----BEGIN PUBLIC KEY-----\n"
                  << base64(kms.key.public_key()) << "-----END PUBLIC KEY-----\n"
                  << base64(signature);
    } catch (...) {
        client.retire(private_key, examples::revocation_reason());
        client.retire(public_key, examples::revocation_reason());
        throw;
    }
    client.retire(private_key, examples::revocation_reason());
    client.retire(public_key, examples::revocation_reason());
}

} // namespace

int main() {
    try {
        const auto options = examples::options_from_env();
        auto client = Client::connect(options);
        auto pool = Pool::open(options, 4);
        example(client, pool);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
