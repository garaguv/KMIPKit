// A key of the KMS that signs for other libraries (docs/platform-keys.md), against the server of the
// tests whose signatures are real, which has OpenSSL verify them. The program of the example is the
// argument.
#include "test_harness.hpp"

#include <algorithm>
#include <optional>
#include <string_view>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

using Hash = spec::HashingAlgorithm;
using Padding = spec::PaddingMethod;

template <typename Bytes>
std::string hex(const Bytes& bytes) {
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const auto byte : bytes) {
        out += kDigits[static_cast<std::uint8_t>(byte) >> 4];
        out += kDigits[static_cast<std::uint8_t>(byte) & 15];
    }
    return out;
}

std::vector<std::uint8_t> base64(std::string_view text) {
    static constexpr std::string_view kDigits =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::vector<std::uint8_t> out;
    std::uint32_t held = 0;
    unsigned bits = 0;
    for (const char digit : text) {
        const auto value = kDigits.find(digit);
        if (value == std::string_view::npos) {
            continue;
        }
        held = (held << 6 | static_cast<std::uint32_t>(value)) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>(held >> bits & 0xFF));
        }
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <the program of the example>\n";
        return 2;
    }
    auto server = TestServer::start();
    const std::string program = argv[1];
    const std::string signing = server.ask_server("signing");
    const std::string port = signing.substr(8, signing.find(' ', 8) - 8);
    const auto connected = [&] {
        return Client::connect(server.tls_options(static_cast<std::uint16_t>(std::stoi(port))));
    };
    const auto verified = [&](const std::string& hash, bool pss, const auto& public_key,
                              std::string_view message, const auto& signature) {
        return server.ask_server("verify " + hash + (pss ? " pss " : " other ") + hex(public_key) + " " +
                                 hex(message) + " " + hex(signature)) == "verify yes";
    };
    using Algorithm = spec::CryptographicAlgorithm;
    const std::string text = "message";
    const std::vector<std::uint8_t> message(text.begin(), text.end());
    // SHA-256 of "message".
    const std::vector<std::uint8_t> digest{0xab, 0x53, 0x0a, 0x13, 0xe4, 0x59, 0x14, 0x98, 0x2b, 0x79,
        0xf9, 0xb7, 0xe3, 0xfb, 0xa9, 0x94, 0xcf, 0xd1, 0xf3, 0xfb, 0x22, 0xf7, 0x1c, 0xea, 0x1a, 0xfb,
        0xf0, 0x2b, 0x46, 0x0c, 0x6d, 0x1d};

    return run_suite("kmip_key", {
        {"openssl_verifies_every_scheme", [&] {
            auto client = connected();
            const std::vector<std::tuple<Algorithm, std::int32_t, std::optional<Padding>>> cases{
                {Algorithm::EC, 256, std::nullopt},
                {Algorithm::EC, 384, std::nullopt},
                {Algorithm::EC, 521, std::nullopt},
                {Algorithm::RSA, 2048, Padding::PKCS1V1_5},
                {Algorithm::RSA, 2048, Padding::PSS},
            };
            for (const auto& [algorithm, length, padding] : cases) {
                const auto [private_key, public_key] = pair_of(client, algorithm, length);
                const KmipKey key(client, private_key, public_key);
                const bool pss = padding == Padding::PSS;
                for (const auto& [hash, name] : {std::pair{Hash::SHA256, "SHA-256"},
                         std::pair{Hash::SHA384, "SHA-384"}, std::pair{Hash::SHA512, "SHA-512"}}) {
                    const auto signature = key.sign(client, hash, padding, message);
                    KMIP_CHECK(verified(name, pss, key.public_key(), text, signature));
                    KMIP_CHECK(!verified(name, pss, key.public_key(), "another", signature));
                }
                const auto signature = key.sign_digest(client, Hash::SHA256, padding, digest);
                KMIP_CHECK(verified("SHA-256", pss, key.public_key(), text, signature));
            }
            KMIP_CHECK_EQ(server.ask_server("digests"), std::string("digests 5"));
            const auto [private_key, public_key] = pair_of(client, Algorithm::Ed25519, 0);
            const KmipKey key(client, private_key, public_key);
            KMIP_CHECK_EQ(key.private_key().text, private_key);
            const auto signature = key.sign(client, std::nullopt, std::nullopt, message);
            KMIP_CHECK(verified("none", false, key.public_key(), text, signature));
        }},
        {"an_rsa_key_decrypts_with_oaep", [&] {
            auto client = connected();
            const auto rsa = pair_of(client, Algorithm::RSA, 2048);
            const KmipKey key(client, rsa.first, rsa.second);
            for (const auto& mask : {std::optional<Hash>{}, std::optional{Hash::SHA1}}) {
                CryptographicParameters oaep;
                oaep.padding_method = Padding::OAEP;
                oaep.hashing_algorithm = Hash::SHA256;
                oaep.mask_generator_hashing_algorithm = mask.value_or(Hash::SHA256);
                EncryptRequest request;
                request.unique_identifier = Id::of(rsa.second);
                request.cryptographic_parameters = oaep.to_item();
                request.data = OperationData::of(std::span<const std::uint8_t>(message));
                const auto sealed = client.encrypt(request).data.value();
                KMIP_CHECK_EQ(hex(key.decrypt(client, Hash::SHA256, sealed.span(), mask).span()), hex(message));
                (void)error_of<Error>([&] { (void)key.decrypt(client, Hash::SHA384, sealed.span(), mask); },
                    ErrorKind::Server);
            }
            (void)error_of<Error>([&] { (void)key.decrypt(client, Hash::MD5, message); },
                ErrorKind::Configuration);
            const auto curve = pair_of(client, Algorithm::EC, 256);
            const KmipKey other(client, curve.first, curve.second);
            (void)error_of<Error>([&] { (void)other.decrypt(client, Hash::SHA256, message); },
                ErrorKind::Configuration);
        }},
        {"what_would_not_verify_is_refused", [&] {
            auto client = connected();
            const auto pair = pair_of(client, Algorithm::EC, 256);
            const auto other = pair_of(client, Algorithm::EC, 256);
            (void)error_of<Error>([&] { KmipKey(client, pair.first, pair.first); }, ErrorKind::Configuration);
            const KmipKey mixed(client, other.first, pair.second);
            (void)error_of<Error>([&] { (void)mixed.sign(client, Hash::SHA256, std::nullopt, message); },
                ErrorKind::InvalidResponse);
            const KmipKey key(client, pair.first, pair.second);
            (void)error_of<Error>([&] { (void)key.sign(client, Hash::SHA256, Padding::PSS, message); },
                ErrorKind::Configuration);
            (void)error_of<Error>([&] { (void)key.sign_digest(client, Hash::SHA384, std::nullopt, digest); },
                ErrorKind::Configuration);
        }},
        {"the_example_signs", [&] {
            const std::string before = server.ask_server("signing");
            name_server(server, port);
            const std::string printed = output_of(program);
            const std::string_view begin = "-----BEGIN PUBLIC KEY-----", end = "-----END PUBLIC KEY-----";
            const auto from = printed.find(begin) + begin.size(), to = printed.find(end);
            KMIP_CHECK(to != std::string::npos);
            const std::string_view shown = printed;
            KMIP_CHECK(verified("SHA-256", false, base64(shown.substr(from, to - from)), "hello",
                base64(shown.substr(to + end.size()))));
            KMIP_CHECK_EQ(server.ask_server("signing"), before);
        }},
    });
}
