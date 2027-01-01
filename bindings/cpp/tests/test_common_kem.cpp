// The common tests (test_common_cases.cpp) of an AES key that two sides have from a KEM.
#include "cases.hpp"
#include "test_harness.hpp"

#include <string>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

using Bytes = std::vector<std::uint8_t>;

TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

ClientOptions to(const std::string& script) {
    const std::string line = server().ask_server("script " + script);
    ClientOptions options =
        server().tls_options(static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1))));
    options.version = script.starts_with("KEM") ? Version::V3_0 : Version::V2_1;
    return options;
}

std::string sent(const ClientOptions& options, const std::string& operation) {
    const std::string line =
        server().ask_server("sent " + std::to_string(options.port.value()) + " " + operation);
    return line.substr(line.find(' ') + 1);
}

/// An ML-KEM pair, active: the public key and the private one.
std::pair<Id, Id> pair_of(Client& client) {
    CreateKeyPairRequest request{};
    request.common_attributes = Attributes{}.cryptographic_algorithm(spec::CryptographicAlgorithm::MLKEM768);
    request.private_key_attributes = Attributes{}.usage(spec::CryptographicUsageMask::KeyAgreement);
    request.public_key_attributes = Attributes{}.usage(spec::CryptographicUsageMask::KeyAgreement);
    const auto made = client.create_key_pair(request);
    client.activate(made.public_key_unique_identifier).send();
    client.activate(made.private_key_unique_identifier).send();
    return {made.public_key_unique_identifier, made.private_key_unique_identifier};
}

EncryptRequest encrypting(const Id& key, const Bytes& data) {
    CryptographicParameters gcm;
    gcm.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.tag_length = 16;
    EncryptRequest encrypt{};
    encrypt.unique_identifier = key;
    encrypt.cryptographic_parameters = gcm.to_item();
    encrypt.iv_counter_nonce = Bytes(12, 7);
    encrypt.data = OperationData::of(data);
    return encrypt;
}

void talk(Client& client, const SharedKey& from, const SharedKey& at) {
    KMIP_CHECK(from.left.empty() && at.left.empty() && at.encapsulated.empty());
    KMIP_CHECK(!(from.key == at.key));
    const Bytes order = {1, 2, 3};
    const auto said = client.encrypt(encrypting(from.key, order));
    DecryptRequest decrypt{};
    decrypt.unique_identifier = at.key;
    decrypt.cryptographic_parameters = encrypting(at.key, order).cryptographic_parameters;
    decrypt.iv_counter_nonce = Bytes(12, 7);
    decrypt.data = OperationData::of(said.data.value().bytes());
    decrypt.authenticated_encryption_tag = said.authenticated_encryption_tag;
    KMIP_CHECK(client.decrypt(decrypt).data.value().bytes() == order);
}

template <typename Body>
bool nothing_sent(const Body& body) {
    try {
        body();
    } catch (const Error& refused) {
        return refused.nothing_was_sent();
    }
    return false;
}

} // namespace

int main() {
    return run_suite("common_kem", {
        {"common_kem_key_the_same_on_both_sides", [] {
            for (const auto& row : rows("kem_key_the_same_on_both_sides")) {
                const ClientOptions options = to(row[0]);
                const int bits = std::stoi(row[1]);
                const Bytes information = unhex_bytes(row[2]);
                auto client = Client::connect(options);
                const auto pool = AsyncPool::open(options, 1);
                const auto [open, secret] = pair_of(client);
                const SharedKey from = client.encapsulate_aes_key(open, bits, information);
                KMIP_CHECK(from.kem_key == open);
                talk(client, from, client.decapsulate_aes_key(secret, from.encapsulated, bits, information));
                KMIP_CHECK_EQ(sent(options, "Destroy"), "2");
                const SharedKey later = pool.encapsulate_aes_key(open, bits, information).get();
                talk(client, later,
                    pool.decapsulate_aes_key(secret, later.encapsulated, bits, information).get());
                KMIP_CHECK_EQ(sent(options, "Destroy"), "4");
            }
        }},
        {"common_kem_key_of_fixed_bytes", [] {
            for (const auto& row : rows("kem_key_of_fixed_bytes")) {
                auto client = Client::connect(to(row[0]));
                const Id secret = pair_of(client).second;
                const SharedKey got =
                    client.decapsulate_aes_key(secret, Bytes(1088, 7), std::stoi(row[1]), unhex_bytes(row[2]));
                const std::string order = "an order";
                const auto said = client.encrypt(encrypting(got.key, Bytes(order.begin(), order.end())));
                Bytes all = said.data.value().bytes();
                const Bytes tag = said.authenticated_encryption_tag.value();
                all.insert(all.end(), tag.begin(), tag.end());
                KMIP_CHECK(all == unhex_bytes(row[3]));
            }
        }},
        {"common_kem_key_says_what_is_left", [] {
            for (const auto& row : rows("kem_key_says_what_is_left")) {
                auto client = Client::connect(to(row[0]));
                const Id open = pair_of(client).first;
                std::vector<Left> left;
                try {
                    left = client.encapsulate_aes_key(open, 256, {1}).left;
                    KMIP_CHECK_EQ(row[1], "key");
                } catch (const Error& failed) {
                    KMIP_CHECK_EQ(row[1], "error");
                    KMIP_CHECK(failed.values() && failed.values()->interrupted);
                    left = failed.values()->left;
                    KMIP_CHECK(failed.values()->may_repeat == left.empty());
                }
                for (const Left& each : left) {
                    KMIP_CHECK(each.object && each.sure && !each.why.empty());
                    KMIP_CHECK(each.name && each.name->starts_with("kmipkit-kem-"));
                    KMIP_CHECK(each.object_type == spec::ObjectType::SecretData);
                }
                KMIP_CHECK(left.size() == (row[2] == "-" ? 0u : 1u));
            }
        }},
        {"common_kem_key_refused_before_sending", [] {
            for (const auto& row : rows("kem_key_refused_before_sending")) {
                const ClientOptions options = to(row[0]);
                const int bits = std::stoi(row[1]);
                const Bytes information = unhex_bytes(row[2]);
                auto client = Client::connect(options);
                const Bytes given(static_cast<std::size_t>(std::stoi(row[3])));
                KMIP_CHECK(nothing_sent(
                    [&] { (void)client.decapsulate_aes_key(Id::of("key"), given, bits, information); }));
                if (row[4] == "both") {
                    KMIP_CHECK(nothing_sent(
                        [&] { (void)client.encapsulate_aes_key(Id::of("key"), bits, information); }));
                }
                const SharedKeyOptions for_nothing{.usage = spec::CryptographicUsageMask{}};
                KMIP_CHECK(nothing_sent([&] {
                    (void)client.encapsulate_aes_key(
                        Id::of("key"), 256, unhex_bytes("6f7264657273"), for_nothing);
                }));
                KMIP_CHECK_EQ(sent(options, "Encapsulate"), "0");
                KMIP_CHECK_EQ(sent(options, "Decapsulate"), "0");
            }
        }},
    });
}
