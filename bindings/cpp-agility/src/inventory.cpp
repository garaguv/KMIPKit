// What came with kmipkit_agility_c 1.3.0, apart from the rest: a program that does not use it links
// with a C library without it.

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "detail/call.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"
#include "detail/steps.hpp"
#include "kmipkit/agility/central.hpp"
#include "kmipkit/agility/certificates.hpp"

namespace kmipkit::agility {

namespace {

template <typename By>
auto inventory_by(const By& by, std::uint32_t page_size) {
    return by(
        false,
        [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_inventory_start(page_size, version, out, error);
        },
        detail::inventory_in);
}

} // namespace

Inventory inventory(Client& client, std::uint32_t page_size) {
    return inventory_by(detail::Now{client}, page_size);
}

std::future<Inventory> inventory_async(
    AsyncPool& pool, std::uint32_t page_size, std::stop_token stop) {
    return detail::later([&] {
        return inventory_by(detail::Later{pool, std::move(stop)}, page_size);
    });
}

std::string Inventory::cbom(const CertificateInventory& certificates) const {
    const std::string its_keys = detail::c_text(detail::json_of(*this));
    const std::string its_certificates = detail::c_text(detail::json_of(certificates));
    char* written = nullptr;
    detail::call_c([&](auto error) {
        return kmip_agility_inventory_cbom(
            its_keys.c_str(), its_certificates.c_str(), &written, error);
    });
    return detail::owned_text(written);
}

std::string SigningKey::sign_with(
    std::string_view text, std::optional<std::string_view> digest) const {
    const std::string policy = detail::c_text(text);
    const auto named = detail::c_text(digest);
    char* written = nullptr;
    detail::call_c([&](auto error) {
        return kmip_agility_signing_key_sign_with(
            key_.get(), policy.c_str(), detail::c_str(named), &written, error);
    });
    return detail::owned_text(written);
}

std::optional<Recipe> Policy::recipe(std::string_view name) const {
    // Before the answer that needs no policy: a moved one has no recipes.
    if (policy_ == nullptr) {
        detail::fail(Status::InvalidArgument, "the policy was moved from");
    }
    if (std::find(recipes_.begin(), recipes_.end(), name) == recipes_.end()) {
        return std::nullopt;
    }
    Recipe recipe;
    recipe.name = name;
    std::uint64_t seconds = 0;
    detail::Filled<kmip_agility_key_request, kmip_agility_key_request_free> made(
        KMIP_AGILITY_KEY_REQUEST_INIT);
    detail::call_c([&](auto error) {
        return kmip_agility_policy_recipe(
            policy_.get(), recipe.name.c_str(), &made.value, &seconds, error);
    });
    recipe.makes = detail::request_of(made.value);
    if (seconds != 0) {
        recipe.rotate_every = std::chrono::seconds(seconds);
    }
    return recipe;
}

std::vector<PublishedPolicy> CentralServer::policies() const {
    const auto central = detail::central_pointer(state_);
    kmip_agility_strings* named = nullptr;
    kmip_agility_strings* versions = nullptr;
    detail::call_c([&](auto error) {
        return kmip_agility_central_policies(central.get(), &named, &versions, error);
    });
    // Both taken before either can throw.
    const std::unique_ptr<kmip_agility_strings, decltype(&kmip_agility_strings_free)> kept(
        versions, &kmip_agility_strings_free);
    std::vector<std::string> names = detail::owned_texts(named);
    std::vector<PublishedPolicy> policies;
    policies.reserve(names.size());
    for (std::size_t index = 0; index < names.size(); ++index) {
        policies.push_back(PublishedPolicy{
            std::move(names[index]), detail::text(kmip_agility_strings_at(kept.get(), index))});
    }
    return policies;
}

CentralStatus CentralStatus::of(std::string_view json) {
    const std::string text = detail::c_text(json);
    bool trouble = false;
    detail::call_c([&](auto error) {
        return kmip_agility_status_has_trouble(text.c_str(), &trouble, error);
    });
    CentralStatus status = detail::status_of(detail::Json::read(text));
    status.has_trouble = trouble;
    return status;
}

std::vector<ClientReport> CentralServer::clients() const {
    const auto central = detail::central_pointer(state_);
    char* json = nullptr;
    detail::call_c(
        [&](auto error) { return kmip_agility_central_clients(central.get(), &json, error); });
    return detail::clients_of(detail::Json::read(detail::owned_text(json)));
}

Policy Policy::under(const Policy& floor) const {
    kmip_agility_policy* policy = nullptr;
    detail::call_c([&](auto error) {
        return kmip_agility_policy_under(policy_.get(), floor.policy_.get(), &policy, error);
    });
    return Policy(policy);
}

} // namespace kmipkit::agility
