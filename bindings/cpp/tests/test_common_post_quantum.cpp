// The common tests (test_common_cases.cpp) of post-quantum keys: those of the cases `post_quantum_...`
// and `protected_...`. Without an OpenSSL that has these keys, those of a server that makes them check
// nothing.
#include "cases.hpp"
#include "shortcuts_server.hpp"
#include "test_harness.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include <kmipkit/parameters.hpp>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

std::unique_ptr<On> post_quantum() {
    if (server().ask_server("shortcuts post-quantum") == "shortcuts 0") {
        return nullptr;
    }
    return std::make_unique<On>("post-quantum");
}

spec::CryptographicAlgorithm algorithm(const std::string& number) {
    return static_cast<spec::CryptographicAlgorithm>(std::stoul(number));
}

spec::CryptographicUsageMask usage(const std::string& number) {
    return static_cast<spec::CryptographicUsageMask>(std::stoul(number));
}

CryptographicParameters to_sign(spec::CryptographicAlgorithm algorithm, const Bytes& context) {
    const auto number = spec::to_raw(algorithm);
    if (number == 88) {
        return parameters::hash_ml_dsa(algorithm, context);
    }
    return number < 63 ? parameters::ml_dsa(algorithm, context) : parameters::slh_dsa(algorithm, context);
}

Attributes to_derive() {
    Attributes attributes;
    attributes.usage(spec::CryptographicUsageMask::DeriveKey).active();
    return attributes;
}

Bytes key_in(On& on, const Id& id, std::optional<spec::KeyFormatType> format = std::nullopt) {
    auto call = on.client.get(id);
    if (format) {
        call.key_format_type(*format);
    }
    return Structures::key_bytes(call.send().object, on.options.version.value()).bytes();
}

Bytes derived(On& on, const Id& secret) {
    auto call = on.client.derive_aes_key_hkdf(secret, 256, KeyPurpose::Encrypt, {}, text("for two"));
    return key_in(on, call.active().send().unique_identifier);
}

Id opened(On& on, const Id& key, const Bytes& data) {
    DecapsulateRequest request{};
    request.unique_identifier = key;
    request.data = Secret(data);
    request.attributes = to_derive();
    return on.client.decapsulate(request).unique_identifier;
}

/// What is refused before it is sent, without the seed in what it says.
template <typename Call>
void said(const std::string& words, Call call) {
    const std::string what = refused(ErrorKind::InvalidRequest, words, call).what();
    KMIP_CHECK(what.find("abab") == std::string::npos && what.find("171, 171") == std::string::npos);
}

void signatures() {
    for (const auto& row : rows("post_quantum_signatures")) {
        const auto on = post_quantum();
        if (!on) {
            return;
        }
        auto make = on->client.create_key_pair_of(algorithm(row[0]));
        const auto pair = make.active().send();
        const auto own = algorithm(row[1]);
        const Bytes with = unhex_bytes(row[2]);
        auto sign = on->client.sign(pair.private_key_unique_identifier, text("a text"));
        const Bytes signature = sign.cryptographic_parameters(to_sign(own, with)).send().signature_data.value();
        const std::vector<std::tuple<std::string, Bytes, Bytes, spec::ValidityIndicator>> checks{
            {"a text", signature, with, spec::ValidityIndicator::Valid},
            {"a test", signature, with, spec::ValidityIndicator::Invalid},
            {"a text", changed(signature), with, spec::ValidityIndicator::Invalid},
            {"a text", signature, text("other"), spec::ValidityIndicator::Invalid},
        };
        for (const auto& [message, signed_, context, says] : checks) {
            auto verify = on->client.signature_verify(pair.public_key_unique_identifier, text(message), signed_);
            KMIP_CHECK(verify.cryptographic_parameters(to_sign(own, context)).send().validity_indicator == says);
        }
    }
}

void secret_for_two() {
    for (const auto& row : rows("post_quantum_secret_for_two")) {
        const auto on = post_quantum();
        if (!on) {
            return;
        }
        auto make = on->client.create_key_pair_of(algorithm(row[0]));
        const auto pair = make.active().send();
        EncapsulateRequest request{};
        request.unique_identifier = pair.public_key_unique_identifier;
        request.attributes = to_derive();
        const auto made = on->client.encapsulate(request);
        KMIP_CHECK_EQ(std::to_string(made.data.size()), row[1]);
        const Bytes ours = derived(*on, made.unique_identifier);
        const Id key = pair.private_key_unique_identifier;
        KMIP_CHECK(derived(*on, opened(*on, key, made.data.bytes())) == ours);
        try {
            KMIP_CHECK(derived(*on, opened(*on, key, changed(made.data.bytes()))) != ours);
        } catch (const Error& error) {
            KMIP_CHECK(error.kind() == ErrorKind::Server);
        }
    }
}

void key_by_its_seed() {
    for (const auto& row : rows("post_quantum_key_by_its_seed")) {
        const auto on = post_quantum();
        if (!on) {
            return;
        }
        const auto of = algorithm(row[0]);
        const Bytes seed = unhex_bytes(row[1]);
        auto make = on->client.create_key_pair_of(of);
        const auto pair = make.seed(seed).active().send();
        const Bytes file = key_in(*on, pair.public_key_unique_identifier, spec::KeyFormatType::X509);
        KMIP_CHECK(Bytes(file.end() - 64, file.end()) == unhex_bytes(row[3]));
        auto registering = on->client.register_private_key_seed(of, seed, usage(row[2]));
        auto importing = on->client.import_private_key_seed(Id("seeded"), of, seed, usage(row[2]));
        for (const Id& key : {pair.private_key_unique_identifier, registering.active().send().unique_identifier,
                              importing.active().send().unique_identifier}) {
            KMIP_CHECK(on->client.get_private_key_seed(key).send().value().bytes() == seed);
            KMIP_CHECK(on->pool.get_private_key_seed(key).send().get().value().bytes() == seed);
        }
    }
    const auto on = post_quantum();
    if (!on) {
        return;
    }
    Bytes seed(48);
    for (std::size_t at = 0; at < seed.size(); ++at) {
        seed[at] = static_cast<std::uint8_t>(at);
    }
    const auto make = [&] {
        auto call = on->client.create_key_pair_of(algorithm("64"));
        return call.seed(seed).send();
    };
    const auto one = make(), other = make();
    KMIP_CHECK(
        key_in(*on, one.public_key_unique_identifier) == key_in(*on, other.public_key_unique_identifier));
    KMIP_CHECK(!on->client.get_private_key_seed(one.private_key_unique_identifier).send());
}

void seed_refused() {
    On on("3.0"), before("plain");
    for (const auto& row : rows("post_quantum_seed_refused")) {
        const auto of = algorithm(row[1]);
        const Bytes seed(std::stoul(row[2]), 171);
        if (row[0] != "key") {
            said(row[4], [&] { (void)on.client.create_key_pair_of(of).seed(seed).send(); });
        }
        if (row[0] != "pair") {
            said(row[4], [&] { (void)on.client.register_private_key_seed(of, seed, usage(row[3])); });
            said(row[4], [&] { (void)on.client.import_private_key_seed(Id("a"), of, seed, usage(row[3])); });
        }
    }
    said("KMIP 2.1", [&] {
        (void)before.client.create_key_pair_of(algorithm("61")).seed(Bytes(32, 171)).send();
    });
    const Bytes right(32, 171);
    const auto sign = spec::CryptographicUsageMask::Sign;
    said("KMIP 2.1", [&] {
        (void)before.client.register_private_key_seed(algorithm("61"), right, sign).send();
    });
    said("KMIP 2.1", [&] {
        (void)before.client.import_private_key_seed(Id("a"), algorithm("61"), right, sign).send();
    });
    said("KMIP 2.1", [&] { (void)before.client.get_private_key_seed(Id("a")).send(); });
    On brief("3.0,short-seed");
    const Id key = brief.client.register_private_key_seed(algorithm("61"), right, sign).send().unique_identifier;
    refused(ErrorKind::InvalidResponse, "has 32 bytes", [&] {
        (void)brief.client.get_private_key_seed(key).send();
    });
}

void key_in_a_file() {
    for (const auto& row : rows("post_quantum_key_in_a_file")) {
        const auto on = post_quantum();
        if (!on) {
            return;
        }
        const auto of = algorithm(row[0]);
        const auto pair = on->client.create_key_pair_of(of).send();
        const Id named = pair.public_key_unique_identifier;
        const Bytes whole = key_in(*on, named, spec::KeyFormatType::X509);
        const auto raw = on->client.get(named).key_format_type(spec::KeyFormatType::Raw).send();
        const Bytes file = Structures::to_pem(raw.object).bytes();
        KMIP_CHECK(std::string(file.begin(), file.end()).rfind("-----BEGIN PUBLIC KEY-----\n", 0) == 0);
        const Bytes secret = key_in(*on, pair.private_key_unique_identifier, spec::KeyFormatType::PKCS8);
        const Id key = on->client.register_public_key(file, usage(row[1])).send().unique_identifier;
        const Id other = on->client.register_private_key(secret, usage(row[2])).send().unique_identifier;
        for (const Id& each : {key, other}) {
            const auto says =
                on->client.get_attributes(each).attribute(spec::Tag::CryptographicAlgorithm).send();
            const Item* own = says.attributes.get(spec::Tag::CryptographicAlgorithm);
            KMIP_CHECK(own != nullptr && own->as_enumeration() == spec::to_raw(of));
        }
        KMIP_CHECK(key_in(*on, key, spec::KeyFormatType::X509) == whole);
    }
}

void protected_for_years() {
    On on("plain"), drops("drops-protection"), refuses("refuses-protection");
    const auto high = spec::ProtectionLevel::High;
    const auto make = [](On& where) { return where.client.create_aes_key(256, KeyPurpose::Encrypt); };
    for (const auto& row : rows("protected_for_years")) {
        auto call = make(on);
        const int years = std::stoi(row[1]);
        if (row[0] == "not") {
            said("1 to 136 years, and not for " + row[1], [&] { call.protected_for(years, high); });
            continue;
        }
        const auto level = static_cast<spec::ProtectionLevel>(std::stoul(row[2]));
        const Id key = call.active().protected_for(years, level).send().unique_identifier;
        for (const Protection& kept :
             {on.client.get_protection(key).send(), on.pool.get_protection(key).send().get()}) {
            KMIP_CHECK_EQ(std::to_string(kept.period.value()), row[3]);
            KMIP_CHECK(kept.level == level && kept.quantum_safe == true);
        }
    }
    const Id key = make(drops).protected_for(13, high).send().unique_identifier;
    const Protection kept = drops.client.get_protection(key).send();
    KMIP_CHECK(!kept.period && !kept.level && !kept.quantum_safe && kept.unread.empty());
    On other("another-type");
    const Id told = make(other).protected_for(13, high).send().unique_identifier;
    for (const Protection& says : {other.client.get_protection(told).call({}).send(),
                                   other.pool.get_protection(told).send().get()}) {
        KMIP_CHECK(!says.period && says.level == high && says.quantum_safe == true);
        KMIP_CHECK(says.unread == std::vector<Tag>{spec::Tag::ProtectionPeriod});
    }
    refused(ErrorKind::Server, "not so safe", [&] { (void)make(refuses).protected_for(13, high).send(); });
    said("KMIP 2.1", [&] {
        (void)make(on).attribute(Item::integer(spec::Tag::NISTSecurityCategory, 5)).send();
    });
}

} // namespace

int main() {
    return run_suite("common_post_quantum", {
        {"common_post_quantum_signatures", signatures},
        {"common_post_quantum_secret_for_two", secret_for_two},
        {"common_post_quantum_key_by_its_seed", key_by_its_seed},
        {"common_post_quantum_seed_refused", seed_refused},
        {"common_post_quantum_key_in_a_file", key_in_a_file},
        {"common_protected_for_years", protected_for_years},
    });
}
