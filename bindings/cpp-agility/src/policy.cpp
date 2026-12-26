#include "kmipkit/agility/policy.hpp"

#include <cstdint>
#include <future>
#include <memory>
#include <string>
#include <utility>

#include "detail/call.hpp"
#include "detail/read.hpp"
#include "detail/steps.hpp"

namespace kmipkit::agility {

using detail::c_text;
using detail::call_c;

namespace {

const std::uint8_t* bytes(std::string_view text) noexcept {
    return reinterpret_cast<const std::uint8_t*>(text.data());
}

} // namespace

TrustedKey TrustedKey::from_pem(std::string_view pem) {
    kmip_agility_trusted_key* key = nullptr;
    call_c([&](auto error) {
        return kmip_agility_trusted_key_from_pem(bytes(pem), pem.size(), &key, error);
    });
    TrustedKey made;
    made.key_.reset(key, kmip_agility_trusted_key_free);
    return made;
}

SigningKey SigningKey::from_pem(std::string_view pem) {
    kmip_agility_signing_key* key = nullptr;
    call_c([&](auto error) {
        return kmip_agility_signing_key_from_pem(bytes(pem), pem.size(), &key, error);
    });
    SigningKey made;
    made.key_.reset(key, kmip_agility_signing_key_free);
    return made;
}

std::string SigningKey::sign(std::string_view text) const {
    const std::string policy = c_text(text);
    char* written = nullptr;
    call_c([&](auto error) {
        return kmip_agility_signing_key_sign(key_.get(), policy.c_str(), &written, error);
    });
    return detail::owned_text(written);
}

Policy::Policy(kmip_agility_policy* policy)
    : policy_(policy, kmip_agility_policy_free),
      name_(detail::text(kmip_agility_policy_name(policy))),
      version_(detail::text(kmip_agility_policy_version(policy))),
      serial_(kmip_agility_policy_serial(policy)),
      deprecated_(kmip_agility_policy_deprecated(policy)) {
    const std::size_t count = kmip_agility_policy_recipe_count(policy);
    for (std::size_t index = 0; index < count; ++index) {
        recipes_.push_back(detail::text(kmip_agility_policy_recipe_name(policy, index)));
    }
}

Policy Policy::from_yaml(std::string_view text) {
    const std::string yaml = c_text(text);
    kmip_agility_policy* policy = nullptr;
    call_c([&](auto error) { return kmip_agility_policy_from_yaml(yaml.c_str(), &policy, error); });
    return Policy(policy);
}

Policy Policy::from_file(std::string_view path) {
    const std::string file = c_text(path);
    kmip_agility_policy* policy = nullptr;
    call_c([&](auto error) { return kmip_agility_policy_from_file(file.c_str(), &policy, error); });
    return Policy(policy);
}

Policy Policy::from_signed_yaml(std::string_view text, const std::vector<TrustedKey>& keys) {
    const std::string yaml = c_text(text);
    const auto trusted = detail::c_keys(keys);
    kmip_agility_policy* policy = nullptr;
    call_c([&](auto error) {
        return kmip_agility_policy_from_signed_yaml(
            yaml.c_str(), trusted.data(), trusted.size(), &policy, error);
    });
    return Policy(policy);
}

KmsReport Policy::check(Client& client) const {
    // Before the request: nothing is sent for it.
    if (policy_ == nullptr) {
        detail::fail(Status::InvalidArgument, "the policy was moved from");
    }
    // Taken before the request, whose trace may destroy or close either.
    const Policy policy = *this;
    const Version version = client.version();
    QueryRequest query{};
    query.query_functions.assign(kCheckAsks.begin(), kCheckAsks.end());
    return policy.check_answer(client.send_raw(query), version);
}

std::future<KmsReport> Policy::check_async(AsyncPool& pool, std::stop_token stop) const {
    return detail::later([&] {
        if (policy_ == nullptr) {
            detail::fail(Status::InvalidArgument, "the policy was moved from");
        }
        QueryRequest query{};
        query.query_functions.assign(kCheckAsks.begin(), kCheckAsks.end());
        auto promise = std::make_shared<std::promise<KmsReport>>();
        auto future = promise->get_future();
        pool.send_raw_then(
            query, {}, stop, // it names no new key, and is not waited for
            [promise, policy = *this, version = pool.version()](Item answer) {
                try {
                    promise->set_value(policy.check_answer(answer, version));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            },
            [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
        return future;
    });
}

KmsReport Policy::check_answer(const Item& answer, Version version) const {
    const auto payload = answer.encode(Encoding::Ttlv);
    char* json = nullptr;
    call_c([&](auto error) {
        return kmip_agility_policy_report(
            policy_.get(), static_cast<std::uint32_t>(version), payload.data(), payload.size(),
            &json, error);
    });
    return detail::report_of(detail::Json::read(detail::owned_text(json)));
}

} // namespace kmipkit::agility
