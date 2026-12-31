// The common tests (test_common_cases.cpp) of data in parts.
#include "cases.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <sstream>
#include <stop_token>
#include <string>
#include <thread>
#include <type_traits>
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

/// The options for a new server that does as `script` says.
ClientOptions to(const std::string& script) {
    const std::string line = server().ask_server("script " + script);
    ClientOptions options =
        server().tls_options(static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1))));
    options.version = Version::V2_1;
    return options;
}

std::string hashes(const ClientOptions& options) {
    const std::string line = server().ask_server("sent " + std::to_string(options.port.value()) + " Hash");
    return line.substr(line.find(' ') + 1);
}

Item gcm() {
    CryptographicParameters parameters;
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.tag_length = 16;
    return parameters.to_item();
}

Item sha256() {
    CryptographicParameters parameters;
    parameters.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    return parameters.to_item();
}

Item rsa() {
    CryptographicParameters parameters;
    parameters.padding_method = spec::PaddingMethod::PKCS1V1_5;
    parameters.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    parameters.digital_signature_algorithm =
        spec::DigitalSignatureAlgorithm::SHA256WithRSAEncryption;
    return parameters.to_item();
}

/// The error of `body`, of any kind.
template <typename Body>
Error failure(Body&& body) {
    try {
        body();
    } catch (const Error& error) {
        return error;
    }
    throw AssertionFailed("no error was thrown");
}

std::vector<Bytes> cut(const Bytes& data, std::size_t pieces) {
    const std::size_t size = (data.size() + pieces - 1) / pieces;
    std::vector<Bytes> all;
    for (std::size_t at = 0; at < data.size(); at += size) {
        const auto begins = data.begin() + static_cast<std::ptrdiff_t>(at);
        const auto length = static_cast<std::ptrdiff_t>((std::min)(size, data.size() - at)); // In parentheses: windows.h has a macro min.
        all.emplace_back(begins, begins + length);
    }
    return all;
}

// What is given at once, and what is given later.
template <typename T>
T now(T given) {
    return given;
}
template <typename T>
T now(std::future<T> given) {
    return given.get();
}

template <typename P>
auto all(P parts, const std::vector<Bytes>& pieces) {
    for (const Bytes& piece : pieces) {
        if constexpr (std::is_void_v<decltype(parts.add(piece))>) {
            parts.add(piece);
        } else {
            parts.add(piece).get();
        }
    }
    return now(parts.finish());
}

EncryptRequest encrypting(const Id& key) {
    EncryptRequest request;
    request.unique_identifier = key;
    request.cryptographic_parameters = gcm();
    request.iv_counter_nonce = Bytes(12, 7);
    return request;
}

DecryptRequest decrypting(const Id& key, const Bytes& tag) {
    DecryptRequest request;
    request.unique_identifier = key;
    request.cryptographic_parameters = gcm();
    request.iv_counter_nonce = Bytes(12, 7);
    request.authenticated_encryption_tag = tag;
    return request;
}

HashRequest hashing() {
    HashRequest request;
    request.cryptographic_parameters = sha256();
    return request;
}

Id active(Client& client, const std::optional<Id>& id) {
    (void)client.activate(id.value()).send();
    return id.value();
}

/// They are closed: nothing is sent.
template <typename P>
void are_closed(P parts) {
    KMIP_CHECK(failure([&] {
        if constexpr (std::is_void_v<decltype(parts.add(Bytes{9}))>) {
            parts.add(Bytes{9});
        } else {
            parts.add(Bytes{9}).get();
        }
    }).nothing_was_sent());
    KMIP_CHECK(failure([&] { (void)now(parts.finish()); }).nothing_was_sent());
}

template <typename On>
void gives_what_one_request_gives(On& on, Client& client, const Bytes& data, std::size_t count) {
    const auto pieces = cut(data, count);
    const Id key = active(client, client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier);
    const Id mac_key = active(
        client, client.create_hmac_key(spec::HashingAlgorithm::SHA256, 256).send().unique_identifier);
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048, KeyPurpose::Sign).send();
    const Id secret = active(client, pair.private_key_unique_identifier);
    const Id shared = active(client, pair.public_key_unique_identifier);

    EncryptRequest whole = encrypting(key);
    whole.data = OperationData::of(data);
    const auto once = client.encrypt(whole);
    const Bytes ciphertext = once.data.value().bytes();
    const Bytes tag = once.authenticated_encryption_tag.value();
    const auto append = [](Bytes& to, const Bytes& more) { to.insert(to.end(), more.begin(), more.end()); };

    Bytes out;
    auto sealing = on.encrypt_parts(encrypting(key));
    for (const Bytes& piece : pieces) {
        append(out, now(sealing.add(piece)));
    }
    const auto end = now(sealing.finish());
    sealing.close();
    append(out, end.data ? end.data->bytes() : Bytes{});
    KMIP_CHECK(out == ciphertext && end.authenticated_encryption_tag == tag);

    Bytes plain;
    auto opening = on.decrypt_parts(decrypting(key, tag));
    for (const Bytes& piece : cut(ciphertext, count)) {
        append(plain, now(opening.add(piece)).unverified_bytes());
    }
    const auto opened = now(opening.finish());
    opening.close();
    append(plain, opened.data ? opened.data->bytes() : Bytes{});
    KMIP_CHECK(plain == data);

    HashRequest hash = hashing();
    hash.data = OperationData::of(data);
    KMIP_CHECK(all(on.hash_parts(hashing()), pieces).data == client.hash(hash).data);
    MACRequest mac;
    mac.unique_identifier = mac_key;
    const auto parted = all(on.mac_parts(mac), pieces);
    mac.data = OperationData::of(data);
    KMIP_CHECK(parted.mac_data == client.mac(mac).mac_data);
    MACVerifyRequest maced;
    maced.unique_identifier = mac_key;
    maced.mac_data = parted.mac_data;
    KMIP_CHECK(all(on.mac_verify_parts(maced), pieces).validity_indicator == spec::ValidityIndicator::Valid);
    SignRequest sign;
    sign.unique_identifier = secret;
    sign.cryptographic_parameters = rsa();
    SignatureVerifyRequest verify;
    verify.unique_identifier = shared;
    verify.cryptographic_parameters = rsa();
    verify.signature_data = all(on.sign_parts(sign), pieces).signature_data;
    KMIP_CHECK(
        all(on.signature_verify_parts(verify), pieces).validity_indicator == spec::ValidityIndicator::Valid);
}

} // namespace

int main() {
    return run_suite("common_parts", {
        {"common_parts_give_what_one_request_gives", [] {
            for (const auto& row : rows("parts_give_what_one_request_gives")) {
                const ClientOptions options = to(row[0]);
                auto client = Client::connect(options);
                const auto pool = AsyncPool::open(options, 1);
                auto later = pool.acquire().get();
                const auto count = static_cast<std::size_t>(std::stoi(row[1]));
                gives_what_one_request_gives(client, client, unhex_bytes(row[2]), count);
                gives_what_one_request_gives(later, client, unhex_bytes(row[2]), count);
            }
        }},
        {"common_parts_of_nothing", [] {
            for (const auto& row : rows("parts_of_nothing")) {
                for (const auto& pieces : {std::vector<Bytes>{}, std::vector<Bytes>{Bytes{}}}) {
                    const ClientOptions options = to(row[0]);
                    auto client = Client::connect(options);
                    const auto digest = all(client.hash_parts(hashing()), pieces).data;
                    KMIP_CHECK(digest.value().bytes() == unhex_bytes(row[1]));
                    KMIP_CHECK_EQ(hashes(options), std::string("1"));
                }
            }
        }},
        {"common_parts_closed_by_an_error", [] {
            for (const auto& row : rows("parts_closed_by_an_error")) {
                ClientOptions options = to(row[0]);
                options.retry = RetryPolicy{.attempts = 2, .delay = std::chrono::milliseconds(0)};
                options.retry->also = {spec::Operation::Hash};
                auto client = Client::connect(options);
                auto parts = client.hash_parts(hashing());
                parts.add(Bytes{1});
                const auto failed = failure([&] { parts.add(Bytes{2}); });
                const ErrorValues& of = failed.values().value();
                KMIP_CHECK(of.interrupted && of.during == spec::Operation::Hash);
                KMIP_CHECK(of.left.empty() && of.may_repeat);
                KMIP_CHECK(failure([&] { parts.add(Bytes{3}); }).nothing_was_sent());
                KMIP_CHECK(failure([&] { (void)parts.finish(); }).nothing_was_sent());
                KMIP_CHECK_EQ(hashes(options), row[1]);
            }
        }},
        {"common_parts_decrypted_are_unverified", [] {
            for (const auto& row : rows("parts_decrypted_are_unverified")) {
                auto client = Client::connect(to(row[0]));
                const Id key = active(client, client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier);
                EncryptRequest whole = encrypting(key);
                whole.data = OperationData::of(unhex_bytes(row[1]));
                const Bytes ciphertext = client.encrypt(whole).data.value().bytes();
                auto parts = client.decrypt_parts(decrypting(key, Bytes(16, 0)));
                for (const Bytes& piece : cut(ciphertext, 2)) {
                    const Unverified given = parts.add(piece);
                    std::ostringstream said;
                    said << given;
                    KMIP_CHECK_EQ(said.str(), std::string("<unverified>"));
                }
                (void)failure([&] { (void)parts.finish(); });
            }
        }},
        {"common_parts_say_a_missing_result", [] {
            for (const auto& row : rows("parts_say_a_missing_result")) {
                auto client = Client::connect(to(row[0]));
                MACRequest mac;
                mac.unique_identifier = active(
                    client, client.create_hmac_key(spec::HashingAlgorithm::SHA256, 256).send().unique_identifier);
                auto parts = client.mac_parts(mac);
                parts.add(Bytes{1});
                const auto missing = failure([&] { (void)parts.finish(); });
                const Bytes says = unhex_bytes(row[1]);
                KMIP_CHECK(missing.values().value().interrupted);
                KMIP_CHECK(std::string(missing.what()).find(std::string(says.begin(), says.end())) !=
                           std::string::npos);
            }
        }},
        {"common_parts_refuse_the_client_meanwhile", [] {
            for (const auto& row : rows("parts_refuse_the_client_meanwhile")) {
                auto client = Client::connect(to(row[0]));
                auto parts = client.hash_parts(hashing());
                parts.add(Bytes{1});
                const auto refused =
                    error_of<InvalidArgumentError>([&] { (void)client.query(QueryRequest{}); });
                KMIP_CHECK(refused.nothing_was_sent());
                parts.close();
                (void)client.query(QueryRequest{});
                auto others = client.hash_parts(hashing());
                client.close();
                (void)failure([&] { others.add(Bytes{1}); });
                others.close();
                others.close();
            }
        }},
        {"common_parts_closed_by_a_cancellation", [] {
            for (const auto& row : rows("parts_closed_by_a_cancellation")) {
                const ClientOptions options = to(row[0]);
                const auto pool = AsyncPool::open(options, 1);
                auto client = pool.acquire().get();
                auto parts = client.hash_parts(hashing());
                parts.add(Bytes{1}).get();
                parts.add(Bytes{2}).get();
                auto asked = client.query(QueryRequest{});
                std::stop_source stop;
                auto lost = parts.add(Bytes{3}, stop.get_token());
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                stop.request_stop();
                const Error error = failure([&] { lost.get(); });
                KMIP_CHECK(error.kind() == ErrorKind::Cancelled);
                KMIP_CHECK(error.values() && error.values()->interrupted);
                (void)asked.get();
                are_closed(std::move(parts));
                // One that is stopped before it begins.
                auto others = client.hash_parts(hashing());
                (void)failure([&] { others.add(Bytes{1}, stop.get_token()).get(); });
                are_closed(std::move(others));
                KMIP_CHECK_EQ(hashes(options), row[1]);
            }
        }},
        {"common_async_pool_closed_with_parts_kept", [] {
            for (const auto& row : rows("async_pool_closed_with_parts_kept")) {
                auto pool = AsyncPool::open(to(row[0]), 1);
                auto client = pool.acquire().get();
                auto parts = client.hash_parts(hashing());
                parts.add(Bytes{1}).get();
                auto waiting = pool.query(QueryRequest{});
                pool.close();
                KMIP_CHECK(failure([&] { (void)waiting.get(); }).nothing_was_sent());
                parts.close();
            }
        }},
        {"common_parts_closed_by_what_was_not_added", [] {
            for (const auto& row : rows("parts_closed_by_what_was_not_added")) {
                const ClientOptions options = to(row[0]);
                auto client = Client::connect(options);
                const auto pool = AsyncPool::open(options, 1);
                auto later = pool.acquire().get();
                for (const std::size_t size : {std::size_t{0}, std::size_t{1}}) {
                    auto parts = client.hash_parts(hashing());
                    parts.add(Bytes{1});
                    (void)failure([&] { (void)parts.file("there-is-none", size); });
                    are_closed(std::move(parts));
                    auto others = later.hash_parts(hashing());
                    others.add(Bytes{1}).get();
                    (void)failure([&] { others.add_file("there-is-none", size).get(); });
                    are_closed(std::move(others));
                }
                KMIP_CHECK_EQ(hashes(options), row[1]);
            }
        }},
    });
}
