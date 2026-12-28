// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same
// name in every language (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.
#include "agility_harness.hpp"

#include <algorithm>
#include <chrono>
#include <string>

#include <cases.hpp>

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using kmipkit::test::rows;
using kmipkit::test::unhex;

namespace {

Policy orders(const std::string& days) {
    return Policy::from_yaml(
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    rotate_every: " + days + " days\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n");
}

} // namespace

int main() {
    return kmipkit::test::run_suite("common_cases", {
        {"common_agility_inventory_as_it_is_now", [] {
            Connected on(server().port, orders("90"));
            (void)on.make("dek", "cpp-common-inventory");
            Inventory inventory = on.guard.inventory(on.client);
            inventory.keys.resize(1);
            for (const auto& row : rows("agility_inventory_as_it_is_now")) {
                inventory.keys[0].names = {unhex(row[0])};
                const std::string csv = inventory.csv();
                KMIP_CHECK_EQ(std::count(csv.begin(), csv.end(), '\n'), 2);
                KMIP_CHECK(csv.find(unhex(row[1])) > csv.find('\n'));
                KMIP_CHECK(contains(csv, unhex(row[1])));
            }
        }},
        {"common_agility_status_that_needs_a_person", [] {
            for (const auto& row : rows("agility_status_that_needs_a_person")) {
                const std::string status = unhex(row[1]);
                if (row[0] == "refused") {
                    fails(Status::InvalidArgument, [&] { (void)CentralStatus::of(status); });
                } else {
                    KMIP_CHECK_EQ(CentralStatus::of(status).has_trouble, row[0] == "true");
                }
            }
        }},
        {"common_agility_interval_of_a_recipe", [] {
            for (const auto& row : rows("agility_interval_of_a_recipe")) {
                const auto recipe = orders(row[0]).recipe("dek");
                KMIP_CHECK(recipe.value().rotate_every == std::chrono::seconds(std::stoll(row[1])));
            }
        }},
        {"common_agility_page_of_size_zero", [] {
            Connected on(server().port, orders("90"));
            const Id made = on.make("dek", "cpp-common-page");
            const Inventory inventory = on.guard.inventory(on.client, 0);
            KMIP_CHECK(std::any_of(inventory.keys.begin(), inventory.keys.end(),
                [&](const auto& key) { return key.unique_identifier == made; }));
        }},
        {"common_agility_inventory_ends_in_time", [] {
            const auto limit = std::chrono::milliseconds(100);
            Connected endless(another_port("endless"), orders("90"));
            const auto over = [](const auto& read) {
                try {
                    (void)read();
                    KMIP_CHECK(false);
                } catch (const AgilityError& error) {
                    KMIP_CHECK_EQ(
                        static_cast<std::uint32_t>(error.status()),
                        static_cast<std::uint32_t>(ErrorKind::InvalidResponse));
                    KMIP_CHECK(std::string(error.what()).find("the time limit of 100ms") != std::string::npos);
                }
            };
            over([&] { return inventory(endless.client, 0, limit); });
            over([&] { return endless.guard.inventory(endless.client, 0, limit); });
            over([&] { return certificates(endless.client, std::chrono::seconds(0), 0, limit); });
            Connected on(server().port, orders("90"));
            for (const auto each : {std::chrono::milliseconds(0), std::chrono::milliseconds(-1)}) {
                KMIP_CHECK(inventory(on.client, 0, each).complete);
                KMIP_CHECK(on.guard.inventory(on.client, 0, each).complete);
            }
        }},
        {"common_agility_listener_that_throws", [] {
            Guard guard(
                Policy::from_yaml("format: 1\nname: orders\nrules:\n"
                                  "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n"),
                Mode::Warn);
            int told = 0;
            guard.on_finding([&](const Finding&) {
                ++told;
                throw std::runtime_error("the listener fails");
            });
            auto client = Client::connect(options(server().port, guard.hook()));
            KMIP_CHECK(!client.create_aes_key(128).send().unique_identifier.text.empty());
            KMIP_CHECK_EQ(told, 1);
        }},
    });
}
