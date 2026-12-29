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

/// Whether a new store that trusts `both` keys, or `two`, takes the policy that `signer` signed.
bool taken(
    const Folder& folder, const std::string& trusted, const std::string& signer,
    const std::string& serial) {
    const auto signing = SigningKey::from_pem(signer == "one" ? kPrivate : kOtherPrivate);
    write(folder.in("orders.yaml"),
          signing.sign("format: 1\nname: orders\nserial: " + serial + "\n"));
    std::vector<TrustedKey> signed_by{TrustedKey::from_pem(kOtherPublic)};
    if (trusted == "both") {
        signed_by.push_back(TrustedKey::from_pem(kPublic));
    }
    Store store(
        Source::folder(folder.string()),
        {.signed_by = signed_by, .remember_serials = folder.in("serials.json")});
    try {
        (void)store.guard(Mode::Enforce);
        return true;
    } catch (const AgilityError& refused) {
        KMIP_CHECK(contains(refused.what(), "older than the version"));
        return false;
    }
}

Item parameters(spec::BlockCipherMode mode) {
    CryptographicParameters made{};
    made.block_cipher_mode = mode;
    if (mode == spec::BlockCipherMode::GCM) {
        made.tag_length = 16;
    }
    made.random_iv = true;
    return made.to_item();
}

void common_agility_old_keys_of_a_reencryption() {
    const std::string name = "cpp-common-old-keys";
    Connected on(pairs(), orders("90"));
    const Item gcm = parameters(spec::BlockCipherMode::GCM);
    EncryptRequest encrypt{};
    encrypt.unique_identifier = on.make("dek", name);
    encrypt.cryptographic_parameters = gcm;
    encrypt.data = OperationData::of("a text");
    const Encrypted kept = Encrypted::of(on.client.send(encrypt), std::nullopt, gcm);
    const std::string other = on.make("dek", "cpp-common-another").text;
    on.guard.set_policy(Policy::from_yaml(
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 192}\n"));
    KMIP_CHECK(on.guard.migrate(on.client, "dek", name).has_value());
    for (const auto& row : rows("agility_old_keys_of_a_reencryption")) {
        Encrypted data = kept;
        if (row[0] == "other") {
            data.unique_identifier = other;
        }
        if (row[1] == "ctr") {
            data.cryptographic_parameters = parameters(spec::BlockCipherMode::CTR);
            data.authenticated_encryption_tag.reset();
        } else if (row[1] == "cut") {
            data.authenticated_encryption_tag.value().resize(12);
        }
        ReencryptOptions again{.cryptographic_parameters = gcm};
        if (row[2] != "none") {
            const std::string key = row[2] == "its" ? kept.unique_identifier : other;
            again.old_keys = {{.unique_identifier = key, .cryptographic_parameters = gcm}};
        }
        if (row[3] == "done") {
            KMIP_CHECK(on.guard.reencrypt(on.client, "dek", name, data, again).has_value());
        } else {
            fails(Status::Refused,
                  [&] { (void)on.guard.reencrypt(on.client, "dek", name, data, again); });
        }
    }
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
        {"common_agility_values_of_a_rule", [] {
            for (const auto& row : rows("agility_values_of_a_rule")) {
                const std::string yaml = unhex(row[1]);
                if (row[0] == "taken") {
                    (void)Policy::from_yaml(yaml);
                } else {
                    fails(Status::InvalidPolicy, [&] { (void)Policy::from_yaml(yaml); });
                }
            }
        }},
        {"common_agility_interval_of_a_recipe", [] {
            for (const auto& row : rows("agility_interval_of_a_recipe")) {
                const auto recipe = orders(row[0]).recipe("dek");
                KMIP_CHECK(recipe.value().rotate_every == std::chrono::seconds(std::stoll(row[1])));
            }
        }},
        {"common_agility_serials_of_each_key", [] {
            const Folder folder;
            KMIP_CHECK(taken(folder, "both", "two", "2") && taken(folder, "both", "one", "9"));
            for (const auto& row : rows("agility_serials_of_each_key")) {
                KMIP_CHECK_EQ(taken(folder, row[0], row[1], row[2]), row[3] == "taken");
            }
        }},
        {"common_agility_old_keys_of_a_reencryption", common_agility_old_keys_of_a_reencryption},
        {"common_agility_page_of_size_zero", [] {
            Connected on(server().port, orders("90"));
            const Id made = on.make("dek", "cpp-common-page");
            const Inventory inventory = on.guard.inventory(on.client, 0);
            KMIP_CHECK(std::any_of(inventory.keys.begin(), inventory.keys.end(),
                [&](const auto& key) { return key.unique_identifier == made; }));
        }},
        {"common_agility_later_request_refused", [] {
            Connected on(server().port, orders("90"));
            const Id made = on.make("dek", "cpp-common-refused");
            for (const bool every : {false, true}) {
                on.before = [every](const Item& message) -> std::optional<Verdict> {
                    if (every || operation_of(message) == spec::Operation::ReKey) {
                        return Verdict::refuse("not now");
                    }
                    return std::nullopt;
                };
                try {
                    (void)on.guard.rotate(on.client, "dek", "cpp-common-refused");
                    KMIP_CHECK(false);
                } catch (const RefusedError& why) {
                    KMIP_CHECK(why.message().find("not now") != std::string::npos);
                    KMIP_CHECK(why.nothing_was_sent() == every);
                }
            }
            on.before = nullptr;
            KMIP_CHECK(on.guard.key(on.client, "cpp-common-refused") == made);
        }},
        {"common_agility_listener_with_times_of_zero", [] {
            const Folder folder;
            put(folder.string(), version(1, "DES"));
            write(std::filesystem::path(folder.string()) / "clients.yaml",
                "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
            CentralOptions options{};
            options.folder = folder.string();
            options.certificate_file = file("server.pem");
            options.key_file = file("server.key");
            options.ca_file = file("ca.pem");
            options.address = "127.0.0.1:0";
            options.timeout = options.message_timeout = options.accept_timeout = std::chrono::milliseconds(0);
            const auto central = CentralServer::start(options);
            Store store(Source::central(connection(central.port())));
            KMIP_CHECK_EQ(store.guard(Mode::Enforce).policies().at(0).serial(), 1u);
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
