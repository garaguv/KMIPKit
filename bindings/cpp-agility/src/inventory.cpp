// What came with kmipkit_agility_c 1.3.0, apart from the rest: a program that does not use it links
// with a C library without it.

#include <utility>

#include "detail/call.hpp"
#include "detail/read.hpp"
#include "detail/steps.hpp"
#include "kmipkit/agility/certificates.hpp"

namespace kmipkit::agility {

Inventory inventory(Client& client, std::uint32_t page_size) {
    auto done = detail::run(
        detail::sender_of(client), false, [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_inventory_start(page_size, version, out, error);
        });
    Inventory found = detail::inventory_of(detail::Json::read(done.json));
    found.json = std::move(done.json);
    return found;
}

std::string Inventory::cbom(const CertificateInventory& certificates) const {
    const std::string keys = detail::c_text(json);
    const std::string others = detail::c_text(certificates.json);
    char* written = nullptr;
    detail::call_c([&](auto error) {
        return kmip_agility_inventory_cbom(keys.c_str(), others.c_str(), &written, error);
    });
    return detail::owned_text(written);
}

} // namespace kmipkit::agility
