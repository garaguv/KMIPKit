// Signing tokens (docs/jwt.md), against the server of the tests whose signatures are real. There is
// no JOSE library here: the test server verifies each token with josekit, from the JWK Set alone.
// The program of the example is the argument.
#include "cases.hpp"
#include "test_harness.hpp"

#include <fstream>
#include <sstream>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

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
    const auto receive = [&](const std::string& jwks, const std::string& token) {
        return server.ask_server("receive " + jwks + " " + token);
    };
    using Algorithm = spec::CryptographicAlgorithm;

    return run_suite("jws", {
        // A server of KMIP 3.0 that names its objects by references, and takes nothing else back.
        {"a_reference_the_server_gave_is_taken_back", [&] {
            const std::string answer = server.ask_server("references");
            auto options = server.tls_options(static_cast<std::uint16_t>(std::stoi(answer.substr(11))));
            options.versions = {Version::V3_0};
            auto client = Client::connect(options);
            const auto pair = client.create_key_pair(Algorithm::EC, 256)
                .usage(spec::CryptographicUsageMask::Sign, spec::CryptographicUsageMask::Verify).send();
            const Id& secret = pair.private_key_unique_identifier;
            const Id& shared = pair.public_key_unique_identifier;
            KMIP_CHECK(secret.kind == IdKind::Reference);
            client.activate(secret).send();
            const Id key = client.create_aes_key(256)
                .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                .send().unique_identifier;
            client.activate(key).send();

            (void)JwsKey(client, shared).sign(client, secret, std::string("a.b"));
            KMIP_CHECK(KmipKey(client, secret, shared).private_key() == secret);
            Envelope envelope(key);
            KMIP_CHECK(envelope.key() == key);
            const std::vector<std::uint8_t> data{1, 2};
            const auto sealed = envelope.seal(client, data, "context");
            KMIP_CHECK(envelope.accept(key).open(client, sealed, "context").size() == data.size());

            const Item reason = Structures::revocation_reason(
                spec::RevocationReasonCode::CessationOfOperation);
            refused(ErrorKind::InvalidRequest, [&] { client.retire(Id::placeholder(), reason); });
            KMIP_CHECK(client.retire(key, reason).unique_identifier == key);
            auto pool = AsyncPool::open(options, 1);
            KMIP_CHECK(pool.retire(secret, reason).get().unique_identifier == secret);
        }},
        {"another_library_verifies_every_algorithm", [&] {
            auto client = connected();
            const std::vector<std::tuple<Algorithm, std::int32_t, std::vector<std::string>>> cases{
                {Algorithm::EC, 256, {"ES256"}},
                {Algorithm::EC, 384, {"ES384"}},
                {Algorithm::EC, 521, {"ES512"}},
                {Algorithm::Ed25519, 0, {"EdDSA"}},
                {Algorithm::Ed448, 0, {"EdDSA"}},
                {Algorithm::RSA, 2048, {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}},
            };
            for (const auto& [algorithm, length, names] : cases) {
                const auto [private_key, public_key] = pair_of(client, algorithm, length);
                KMIP_CHECK_EQ(JwsKey(client, public_key).algorithm(), names[0]);
                for (const auto& name : names) {
                    const JwsKey key(client, public_key, name);
                    KMIP_CHECK_EQ(key.algorithm(), name);
                    const std::string jwks = JwsKey::jwk_set({key, key});
                    KMIP_CHECK_EQ(jwks, "{\"keys\":[" + key.jwk() + "]}");
                    const std::string header = base64url(
                        R"({"alg":")" + key.algorithm() + R"(","kid":")" + key.kid() + R"("})");
                    const std::string input = header + "." + base64url(std::string(R"({"sub":"ana"})"));
                    const std::string signature = "." + base64url(key.sign(client, private_key, input));
                    KMIP_CHECK_EQ(receive(jwks, input + signature), std::string("receive ana"));
                    const std::string forged =
                        header + "." + base64url(std::string(R"({"sub":"eva"})")) + signature;
                    KMIP_CHECK_EQ(receive(jwks, forged), std::string("receive refused"));
                }
            }
        }},
        {"common_key_error_after_the_server_was_asked", [&] {
            auto client = connected();
            const Id key = client.create_aes_key(256)
                               .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                               .send()
                               .unique_identifier;
            (void)client.activate(key).send();
            const Id too_long(std::string(1025, 'a'));
            const std::vector<std::uint8_t> data{'d', 'a', 't', 'a'};
            Envelope envelope(key);
            Envelope other(too_long);
            const auto sealed = envelope.seal(client, data, {});
            const auto rewrapped = error_of<ConfigurationError>(
                [&] { (void)envelope.rewrap(client, sealed, too_long); }, ErrorKind::Configuration);
            KMIP_CHECK(!rewrapped.nothing_was_sent());
            const auto unsealed = error_of<ConfigurationError>(
                [&] { (void)other.seal(client, data, {}); }, ErrorKind::Configuration);
            KMIP_CHECK(!unsealed.nothing_was_sent());
            const auto read = error_of<ConfigurationError>(
                [&] { (void)JwsKey(client, key); }, ErrorKind::Configuration);
            KMIP_CHECK(!read.nothing_was_sent());
            const std::vector<std::uint8_t> none{'n', 'o', 'n', 'e'};
            const auto wrapped = error_of<ConfigurationError>(
                [&] { (void)Byok::wrap(client, key, Cloud::Aws, none); }, ErrorKind::Configuration);
            KMIP_CHECK(!wrapped.nothing_was_sent());
        }},
        {"common_later_request_refused", [&] {
            auto client = connected();
            const Id key = client.create_aes_key(256)
                               .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                               .send()
                               .unique_identifier;
            (void)client.activate(key).send();
            const std::vector<std::uint8_t> data{'d', 'a', 't', 'a'};
            Envelope envelope(key);
            const auto sealed = envelope.seal(client, data, {});
            client.set_request_hook([](const Item& message) {
                const auto asked = static_cast<spec::Operation>(
                    message.find(Tag::Operation)->as_enumeration().value());
                return asked == spec::Operation::Destroy || asked == spec::Operation::Encrypt
                    ? Verdict::refuse("not now") : Verdict::send();
            });
            const auto refused_now = [](bool nothing_was_sent, const auto& call) {
                const auto why = error_of<RefusedError>(call, ErrorKind::Refused);
                KMIP_CHECK(why.message().find("not now") != std::string::npos);
                KMIP_CHECK(why.nothing_was_sent() == nothing_was_sent);
            };
            const Item reason = Structures::revocation_reason(spec::RevocationReasonCode::Superseded);
            refused_now(false, [&] { (void)envelope.rewrap(client, sealed, key); });
            refused_now(false, [&] { (void)client.retire(key, reason); });
            refused_now(true, [&] { (void)client.destroy(key).send(); });
        }},
        {"common_jwt_vectors", [&] {
            auto client = connected();
            const auto registered = [&](Item object, spec::CryptographicUsageMask use) {
                const Id id = client.register_object(std::move(object)).usage(use).send().unique_identifier;
                client.activate(id).send();
                return id.text;
            };
            std::ifstream list("docs/jwt/vectors.txt");
            int checked = 0;
            for (std::string line; std::getline(list, line);) {
                std::istringstream words(line);
                std::string name, algorithm, kid, private_key, public_key, input, signature;
                words >> name >> algorithm >> kid >> private_key >> public_key >> input >> signature;
                if (name.empty() || name[0] == '#' || private_key == "-") {
                    continue;
                }
                const bool ecdsa = algorithm.starts_with("ES");
                const Algorithm kind = ecdsa ? Algorithm::ECDSA
                    : algorithm.starts_with("RS") ? Algorithm::RSA : Algorithm::Ed25519;
                const JwsKey key(client, registered(
                    Structures::public_key(Structures::key_block(
                        spec::KeyFormatType::X509, unhex_bytes(public_key), kind, 256)),
                    spec::CryptographicUsageMask::Verify));
                KMIP_CHECK_EQ(key.algorithm(), algorithm);
                KMIP_CHECK_EQ(key.kid(), kid);
                const std::string own = registered(
                    Structures::private_key(Structures::key_block(
                        spec::KeyFormatType::PKCS8, unhex_bytes(private_key), kind, 256)),
                    spec::CryptographicUsageMask::Sign);
                // ECDSA signs with a random number.
                KMIP_CHECK_EQ(base64url(key.sign(client, own, input)) == signature, !ecdsa);
                ++checked;
            }
            KMIP_CHECK_EQ(checked, 4);
        }},
        {"what_would_not_verify_is_refused", [&] {
            auto client = connected();
            const auto [private_key, public_key] = pair_of(client, Algorithm::EC, 256);
            const auto other = pair_of(client, Algorithm::EC, 256);
            const auto weak = pair_of(client, Algorithm::RSA, 1024);
            refused(ErrorKind::Configuration, [&, &id = private_key] { JwsKey(client, id); });
            refused(ErrorKind::Configuration, [&] { JwsKey(client, weak.second); });
            refused(ErrorKind::Configuration, [&, &id = public_key] { JwsKey(client, id, "HS256"); });
            const JwsKey key(client, public_key);
            refused(ErrorKind::InvalidResponse, [&] { (void)key.sign(client, other.first, "a.b"); });
            KMIP_CHECK_EQ(JwsKey::jwk_set({}), std::string(R"({"keys":[]})"));
        }},
        {"the_example_changes_the_key", [&] {
            const std::string before = server.ask_server("signing");
            name_server(server, port);
            std::istringstream printed(output_of(program));
            std::vector<std::string> lines;
            for (std::string line; std::getline(printed, line);) {
                lines.push_back(line.substr(line.find(": ") + 2));
            }
            KMIP_CHECK_EQ(lines.size(), std::size_t{6});
            const auto &first = lines[1], &ana = lines[2], &both = lines[3], &luis = lines[4], &last = lines[5];
            KMIP_CHECK_EQ(receive(first, ana), std::string("receive ana"));
            KMIP_CHECK_EQ(receive(first, luis), std::string("receive refused"));
            KMIP_CHECK_EQ(receive(both, ana), std::string("receive ana"));
            KMIP_CHECK_EQ(receive(both, luis), std::string("receive luis"));
            KMIP_CHECK_EQ(receive(last, luis), std::string("receive luis"));
            KMIP_CHECK_EQ(receive(last, ana), std::string("receive refused"));
            KMIP_CHECK_EQ(server.ask_server("signing"), before);
        }},
    });
}
