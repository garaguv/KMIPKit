// The common tests (test_common_cases.cpp) of the calls that programs use most: those of the cases
// `shortcut_...`.
#include "cases.hpp"
#include "shortcuts_server.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <kmipkit/parameters.hpp>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

spec::CryptographicAlgorithm algorithm(const std::string& name) {
    return name == "AES" ? spec::CryptographicAlgorithm::AES
                         : spec::CryptographicAlgorithm::ChaCha20Poly1305;
}

/// ChaCha20-Poly1305 is not of FIPS.
bool not_here(const std::string& name) { return name != "AES" && fips_state().in_use; }

const auto kUses = spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt;

EncryptedData encrypt(On& on, bool later, const std::string& name, const Id& key, const Bytes& data) {
    const Bytes with = text("for 42");
    const bool aes = name == "AES";
    if (later) {
        auto call = aes ? on.pool.encrypt_aes_gcm(key, data) : on.pool.encrypt_chacha20_poly1305(key, data);
        return call.authenticated_encryption_additional_data(with).send().get();
    }
    auto call = aes ? on.client.encrypt_aes_gcm(key, data) : on.client.encrypt_chacha20_poly1305(key, data);
    return call.authenticated_encryption_additional_data(with).send();
}

Bytes decrypt(
    On& on, bool later, const std::string& name, const EncryptedData& made,
    const std::optional<Bytes>& with) {
    const bool aes = name == "AES";
    if (later) {
        auto call = aes ? on.pool.decrypt_aes_gcm(made) : on.pool.decrypt_chacha20_poly1305(made);
        return call.authenticated_encryption_additional_data(with.value()).send().get().bytes();
    }
    auto call = aes ? on.client.decrypt_aes_gcm(made) : on.client.decrypt_chacha20_poly1305(made);
    if (with) {
        call.authenticated_encryption_additional_data(*with);
    }
    return call.send().bytes();
}

/// What a line says after the call.
template <typename Call>
void something_else(Call& call, const std::string& what) {
    if (what == "nonce") {
        call.iv(Bytes(requires { call.authenticated_encryption_tag(Bytes(1)); } ? 11 : 12));
    } else if (what == "parameters") {
        call.cryptographic_parameters(kmipkit::parameters::aes_cbc_pkcs5(false));
    } else if (what == "parts") {
        call.first_part();
    } else if constexpr (requires { call.authenticated_encryption_tag(Bytes(1)); }) {
        call.authenticated_encryption_tag(Bytes(1));
    }
}

std::optional<spec::HashingAlgorithm> hash_of(const std::string& name) {
    if (name == "-") {
        return std::nullopt;
    }
    return name == "SHA_1" ? spec::HashingAlgorithm::SHA1 : spec::HashingAlgorithm::SHA512;
}

/// The bytes in the server, to derive from.
Id secret(Client& client, spec::SecretDataType type, const Bytes& data) {
    auto call = client.register_object(
        Structures::secret_data(type, Structures::key_block(spec::KeyFormatType::Opaque, data)));
    return call.usage(spec::CryptographicUsageMask::DeriveKey).active().send().unique_identifier;
}

Bytes sixteen() {
    Bytes bytes(16);
    for (std::size_t at = 0; at < bytes.size(); ++at) {
        bytes[at] = static_cast<std::uint8_t>(at);
    }
    return bytes;
}

/// A key to wrap, without padding too if it is said, and one of the bytes 0 to 15 to encrypt and
/// decrypt.
std::pair<Id, Id> two_keys(Client& client, WrapMode how = WrapMode::Padded) {
    auto wrapping = client.create_aes_key(256, KeyPurpose::Wrap);
    if (how == WrapMode::Unpadded) {
        wrapping.attribute(parameters::aes_key_wrap(false).to_item());
    }
    auto key = client.register_symmetric_key(spec::CryptographicAlgorithm::AES, sixteen(), kUses);
    return {wrapping.active().send().unique_identifier, key.active().send().unique_identifier};
}

std::string known(const std::optional<bool>& said) { return !said ? "-" : *said ? "yes" : "no"; }

} // namespace

int main() {
    return run_suite("common_shortcuts", {
        {"common_shortcut_data_in_one_call", [] {
            for (const auto& row : rows("shortcut_data_in_one_call")) {
                if (not_here(row[0])) {
                    continue;
                }
                On on("plain");
                const auto make = [&] {
                    auto call = on.client.create_symmetric_key(algorithm(row[0]), 256, kmipkit::KeyPurpose::Encrypt);
                    return call.usage(kUses).active().send().unique_identifier;
                };
                const Id key = make();
                const Id other = make();
                const Bytes with = text("for 42");
                for (const Bytes& data : {text("a text"), Bytes{}}) {
                    for (const bool later : {false, true}) {
                        const EncryptedData made = encrypt(on, later, row[0], key, data);
                        KMIP_CHECK(made.key == key);
                        KMIP_CHECK_EQ(made.iv.size(), std::size_t{12});
                        KMIP_CHECK_EQ(made.data.size(), data.size());
                        KMIP_CHECK_EQ(made.tag.size(), std::size_t{16});
                        const EncryptedData kept{made.key, made.iv, made.data, made.tag};
                        KMIP_CHECK(decrypt(on, later, row[0], kept, with) == data);
                    }
                }
                const EncryptedData made = encrypt(on, false, row[0], key, text("a text"));
                std::vector<std::pair<EncryptedData, std::optional<Bytes>>> wrong{
                    {made, std::nullopt}, {made, text("for 43")}, {made, with}, {made, with},
                    {made, with}, {made, with}};
                wrong[2].first.data[0] ^= 1;
                wrong[3].first.iv[0] ^= 1;
                wrong[4].first.tag[0] ^= 1;
                wrong[5].first.key = other;
                for (const auto& [each, more] : wrong) {
                    const Error error = refused(
                        ErrorKind::Server, "", [&] { (void)decrypt(on, false, row[0], each, more); });
                    KMIP_CHECK(error.result_reason() == spec::ResultReason::CryptographicFailure);
                    KMIP_CHECK(error.hint().find("have to be the same") != std::string::npos);
                }
            }
        }},
        {"common_shortcut_data_of_a_vector", [] {
            for (const auto& row : rows("shortcut_data_of_a_vector")) {
                if (not_here(row[0])) {
                    continue;
                }
                On on("plain");
                auto key = on.client.register_symmetric_key(
                    algorithm(row[0]), unhex_bytes(row[1]), spec::CryptographicUsageMask::Decrypt);
                const EncryptedData given{
                    key.active().send().unique_identifier, unhex_bytes(row[2]), unhex_bytes(row[4]), unhex_bytes(row[5])};
                KMIP_CHECK(decrypt(on, false, row[0], given, unhex_bytes(row[3])) == unhex_bytes(row[6]));
            }
        }},
        {"common_shortcut_data_that_is_not_whole", [] {
            for (const auto& row : rows("shortcut_data_that_is_not_whole")) {
                if (row[0] == "before") {
                    On on("plain");
                    const EncryptedData given{
                        Id::of("a-key"), Bytes(std::stoul(row[1])), text("abc"), Bytes(std::stoul(row[2]))};
                    refused(ErrorKind::InvalidRequest, row[3], [&] { (void)on.client.decrypt_aes_gcm(given); });
                    continue;
                }
                On on(row[1]);
                const Id key = on.client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).usage(kUses).active().send().unique_identifier;
                auto call = on.client.encrypt_aes_gcm(key, text("a text"));
                if (row[0] == "encrypt") {
                    refused(ErrorKind::InvalidResponse, row[2], [&] { (void)call.send(); });
                } else {
                    const EncryptedData made = call.send();
                    refused(ErrorKind::InvalidResponse, row[2], [&] {
                        (void)on.client.decrypt_aes_gcm(made).send();
                    });
                }
            }
        }},
        {"common_shortcut_data_with_something_else_said", [] {
            On on("plain");
            const Id key = Id::of("a-key");
            const EncryptedData given{key, Bytes(12), text("abc"), Bytes(16)};
            for (const auto& row : rows("shortcut_data_with_something_else_said")) {
                const auto each = [&](auto call, auto& after) {
                    something_else(call, row[1]);
                    refused(ErrorKind::InvalidRequest, row[2], [&] { call.validate(); });
                    refused(ErrorKind::InvalidRequest, row[2], [&] { (void)call.send(); });
                    something_else(after, row[1]);
                    refused(ErrorKind::InvalidRequest, row[2], [&] { (void)after.send().get(); });
                };
                if (row[0] == "decrypt") {
                    auto after = on.pool.decrypt_aes_gcm(given);
                    each(on.client.decrypt_aes_gcm(given), after);
                } else {
                    auto after = on.pool.encrypt_aes_gcm(key, text("a text"));
                    each(on.client.encrypt_aes_gcm(key, text("a text")), after);
                }
            }
        }},
        {"common_shortcut_object_by_its_name", [] {
            for (const auto& row : rows("shortcut_object_by_its_name")) {
                On on(row[0]);
                std::vector<Id> made;
                for (int n = 0; n < std::stoi(row[1]); ++n) {
                    made.push_back(on.client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name("the name").send().unique_identifier);
                }
                const std::vector<std::function<Found()>> ways{
                    [&] { return on.client.find_by_name("the name").send(); },
                    [&] { return on.pool.find_by_name("the name").send().get(); }};
                for (const auto& way : ways) {
                    if (row[2] == "refused") {
                        refused(ErrorKind::InvalidResponse, "", [&] { (void)way(); });
                        continue;
                    }
                    const Found found = way();
                    KMIP_CHECK(found.one == (row[2] == "yes" ? std::optional<Id>(made[0]) : std::nullopt));
                    KMIP_CHECK_EQ(found.all.size(), static_cast<std::size_t>(std::stoul(row[3])));
                }
            }
        }},
        {"common_shortcut_key_derived", [] {
            for (const auto& row : rows("shortcut_key_derived")) {
                On on("plain");
                const Bytes salt = unhex_bytes(row[2]);
                const auto derived = [&] {
                    if (row[0] == "hkdf") {
                        const Id key = secret(on.client, spec::SecretDataType::Seed, unhex_bytes(row[1]));
                        return on.client.derive_aes_key_hkdf(
                            key, std::stoi(row[4]), KeyPurpose::Encrypt, salt, unhex_bytes(row[3]), hash_of(row[5]));
                    }
                    const Id key = secret(on.client, spec::SecretDataType::Password, unhex_bytes(row[1]));
                    const auto rounds =
                        row[3] == "-" ? std::nullopt : std::optional<std::int32_t>(std::stoi(row[3]));
                    return on.client.derive_aes_key_pbkdf2(
                        key, std::stoi(row[4]), KeyPurpose::Encrypt, salt, rounds, hash_of(row[5]));
                };
                const Id made = derived().active().send().unique_identifier;
                const Item object = on.client.get(made).send().object;
                KMIP_CHECK(Structures::key_bytes(object, Version::V2_1).bytes() == unhex_bytes(row[6]));
                const EncryptedData encrypted = on.client.encrypt_aes_gcm(made, text("a text")).send();
                KMIP_CHECK(on.client.decrypt_aes_gcm(encrypted).send().bytes() == text("a text"));
            }
        }},
        {"common_shortcut_attributes_said_twice", [] {
            On on("plain");
            const auto [wrapping, key] = two_keys(on.client);
            const Bytes wrapped = on.client.get_wrapped_key(key, wrapping).send();
            const auto decrypt = spec::CryptographicUsageMask::Decrypt;
            const Item mask = Item::mask(spec::Tag::CryptographicUsageMask, spec::to_raw(decrypt));
            const Id from = on.client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                                .usage(spec::CryptographicUsageMask::DeriveKey).active().send().unique_identifier;
            const Id derived = on.client.derive_aes_key_hkdf(from, 256, kmipkit::KeyPurpose::Encrypt, {}, text("a"))
                                   .attribute(mask).active().send().unique_identifier;
            const Id imported = on.client.import_wrapped_key(
                Id("an"), spec::CryptographicAlgorithm::AES, 128, wrapped, wrapping, kUses)
                                    .attribute(mask).active().send().unique_identifier;
            const auto pair = on.client.create_ec_key_pair(spec::RecommendedCurve::P256, kmipkit::KeyPurpose::Sign)
                                  .attribute(Item::date_time(spec::Tag::ActivationDate, 1)).active().send();
            int at = 0;
            for (const Id& id : {derived, imported, pair.private_key_unique_identifier, pair.public_key_unique_identifier}) {
                const auto says = on.client.get_attributes(id).attribute(spec::Tag::CryptographicUsageMask)
                                      .attribute(spec::Tag::ActivationDate).send();
                int masks = 0, dates = 0;
                for (std::size_t n = 0; n < says.attributes.size(); ++n) {
                    masks += says.attributes.at(n).tag() == spec::Tag::CryptographicUsageMask ? 1 : 0;
                    dates += says.attributes.at(n).tag() == spec::Tag::ActivationDate ? 1 : 0;
                }
                KMIP_CHECK_EQ(masks, 1);
                KMIP_CHECK_EQ(dates, 1);
                KMIP_CHECK(at++ > 1 || *says.attributes.get(spec::Tag::CryptographicUsageMask) == mask);
            }
        }},
        {"common_shortcut_key_derived_refused", [] {
            On on("plain");
            for (const auto& row : rows("shortcut_key_derived_refused")) {
                const Bytes salt(std::stoul(row[1]));
                const KeyPurpose purpose = row[4] == "encrypt" ? KeyPurpose::Encrypt
                                           : row[4] == "wrap"  ? KeyPurpose::Wrap
                                                               : KeyPurpose::Sign;
                refused(ErrorKind::InvalidRequest, row[6], [&] {
                    const Id key = Id::of("a");
                    const std::int32_t length = std::stoi(row[3]);
                    if (row[0] == "hkdf") {
                        (void)on.client.derive_aes_key_hkdf(key, length, purpose, salt, {}, hash_of(row[5]));
                        return;
                    }
                    const auto rounds =
                        row[2] == "-" ? std::nullopt : std::optional<std::int32_t>(std::stoi(row[2]));
                    (void)on.client.derive_aes_key_pbkdf2(
                        key, length, purpose, salt, rounds, hash_of(row[5]));
                });
            }
        }},
        {"common_shortcut_key_wrapped_with_another", [] {
            for (const auto& row : rows("shortcut_key_wrapped_with_another")) {
            On on("plain");
            const auto how = static_cast<WrapMode>(std::stoul(row[0]));
            const bool said = how != WrapMode::Padded;
            const auto [wrapping, key] = two_keys(on.client, how);
            const Bytes wrapped = (said ? on.client.get_wrapped_key(key, wrapping, how)
                                        : on.client.get_wrapped_key(key, wrapping)).send();
            KMIP_CHECK(on.pool.get_wrapped_key(key, wrapping, how).send().get() == wrapped);
            KMIP_CHECK_EQ(wrapped.size(), std::size_t{24});
            KMIP_CHECK(Bytes(wrapped.begin(), wrapped.begin() + 16) != sixteen());
            const auto aes = spec::CryptographicAlgorithm::AES;
            const Id registered = on.client.register_wrapped_key(aes, 128, wrapped, wrapping, kUses, how)
                                      .active().send().unique_identifier;
            const Id imported =
                on.client.import_wrapped_key(Id::of("imported"), aes, 128, wrapped, wrapping, kUses, how)
                    .active().send().unique_identifier;
            KMIP_CHECK_EQ(imported.text, "imported");
            for (const Id& id : {registered, imported}) {
                const Item object = on.client.get(id).send().object;
                KMIP_CHECK(Structures::key_bytes(object, Version::V2_1).bytes() == sixteen());
                const Item* block = object.child(Tag::KeyBlock);
                KMIP_CHECK(block != nullptr);
                KMIP_CHECK(
                    *block->child(Tag::CryptographicAlgorithm) ==
                    Item::enumeration(Tag::CryptographicAlgorithm, spec::to_raw(aes)));
                KMIP_CHECK(
                    *block->child(Tag::CryptographicLength) == Item::integer(Tag::CryptographicLength, 128));
            }
            EncryptedData made = on.client.encrypt_aes_gcm(registered, text("a text")).send();
            made.key = key;
            KMIP_CHECK(on.client.decrypt_aes_gcm(made).send().bytes() == text("a text"));
            }
        }},
        {"common_shortcut_key_that_is_not_wrapped", [] {
            const std::vector<std::pair<std::string, std::string>> servers{
                {"in-clear", "without wrapping it"}, {"another-key", "and not with"},
                  {"another-way", "and not with AESKeyWrapPadding"},
                  {"another-algorithm", "and not with AES"}};
            for (const auto& [words, why] : servers) {
                On on(words);
                const auto keys = two_keys(on.client);
                refused(ErrorKind::InvalidResponse, why, [&] {
                    (void)on.client.get_wrapped_key(keys.second, keys.first).send();
                });
                refused(ErrorKind::InvalidResponse, why, [&] {
                    (void)on.pool.get_wrapped_key(keys.second, keys.first).send().get();
                });
            }
            On on("plain");
            for (const auto& row : rows("shortcut_key_that_is_not_wrapped")) {
                const Bytes wrapped(std::stoul(row[1]));
                const auto usage = static_cast<spec::CryptographicUsageMask>(std::stoul(row[2]));
                const auto kind =
                    row[4] == "Configuration" ? ErrorKind::Configuration : ErrorKind::InvalidRequest;
                const auto aes = spec::CryptographicAlgorithm::AES;
                refused(kind, row[5], [&] {
                    (void)on.client.register_wrapped_key(aes, std::stoi(row[3]), wrapped, Id::of("a"), usage);
                });
                refused(kind, row[5], [&] {
                    (void)on.client.import_wrapped_key(
                        Id::of("an"), aes, std::stoi(row[3]), wrapped, Id::of("a"), usage);
                });
            }
        }},
        {"common_shortcut_certificate_of_a_request", [] {
            std::string body;
            std::vector<Bytes> good;
            std::vector<Bytes> bad;
            for (const auto& row : rows("shortcut_certificate_of_a_request")) {
                if (row[0] == "csr") {
                    for (std::size_t at = 0; at < row[1].size(); at += 64) {
                        body += row[1].substr(at, 64) + "\n";
                    }
                } else if (row[0] == "label") {
                    const std::string label = spaced(row[1]);
                    good.push_back(text(
                        "-----BEGIN " + label + "-----\n" + body + "-----END " + label + "-----\n"));
                } else {
                    bad.push_back(unhex_bytes(row[1]));
                }
            }
            On on("plain");
            // What it sends is the DER.
            const Bytes der =
                on.client.certify_csr(good[0]).request().certificate_request_value.value();
            good.push_back(der);
            Bytes twice = good[0];
            twice.insert(twice.end(), good[0].begin(), good[0].end());
            bad.push_back(twice);
            bad.push_back(der);
            bad.back().push_back(0);
            for (const Bytes& csr : good) {
                const Id made = on.client.certify_csr(csr).send().unique_identifier;
                const GetResponse got = on.client.get(made).send();
                KMIP_CHECK(got.object_type == spec::ObjectType::Certificate);
                KMIP_CHECK_EQ(Structures::to_der(got.object).bytes()[0], 0x30);
            }
            for (const Bytes& csr : bad) {
                refused(ErrorKind::Configuration, "", [&] { (void)on.client.certify_csr(csr); });
            }
        }},
        {"common_shortcut_ready_for_post_quantum", [] {
            for (const auto& row : rows("shortcut_ready_for_post_quantum")) {
                On on(row[0], "secp256r1");
                for (const PostQuantumReadiness& ready :
                     {on.client.post_quantum_readiness(), on.pool.post_quantum_readiness().get()}) {
                    KMIP_CHECK_EQ(known(ready.ready) + known(ready.connection), "nono");
                    KMIP_CHECK_EQ(known(ready.server), row[1]);
                    KMIP_CHECK_EQ(known(ready.encapsulation), row[2]);
                    KMIP_CHECK(ready.explanation.rfind("Not ready for post-quantum", 0) == 0);
                    KMIP_CHECK(ready.explanation.find(spaced(row[3])) != std::string::npos);
                }
            }
        }},
    });
}
