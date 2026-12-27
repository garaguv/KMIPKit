// A key asked for by its name, rotated, and the inventory: the program keeps the identifier of the
// key with what it encrypts, so what was encrypted before the rotation is still read. It destroys
// at the end only the two keys it made. The server is named as for every example (common.hpp).

#include <algorithm>
#include <vector>

#include "common.hpp"

using namespace kmipkit;

static constexpr const char* kOrders = R"(format: 1
name: orders
recipes:
  orders-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: aes-only
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Algorithm
    allow: AES
)";

static std::string shown(std::optional<spec::State> state) {
    if (!state) {
        return "not known";
    }
    switch (*state) {
    case spec::State::Active: return "Active";
    case spec::State::Deactivated: return "Deactivated";
    default: return "in the state " + std::to_string(spec::to_raw(*state));
    }
}

static const char* shown(std::optional<bool> answer) {
    return !answer ? "not known" : *answer ? "true" : "false";
}

/// `mine` receives each key made, for `main` to destroy.
static void example(
    Client& client, const agility::Guard& guard, const std::string& name,
    std::vector<Id>& mine) {
    std::cout << std::boolalpha;
    // [rotate]
    // A key is made Pre-Active: the program activates it, once.
    mine.push_back(guard.create_key(client, "orders-dek", name).unique_identifier);
    client.activate(mine.front()).send();

    // The key in use, by its name. What is kept is the identifier of the key with the data, not
    // the name: the name will lead to another key.
    const Id key = guard.key(client, name);
    const Secret order("order 1: 3 pens");
    CryptographicParameters gcm{};
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.iv_length = 96; // in bits
    gcm.tag_length = 16; // in bytes: GCM needs both
    gcm.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    // To encrypt, the server makes the IV, and returns it.
    auto gcm_random_iv = gcm;
    gcm_random_iv.random_iv = true;
    const auto encrypted =
        client.encrypt(key, order.span()).cryptographic_parameters(gcm_random_iv).send();

    // Just made, it is not due: nothing happens.
    const auto due = guard.rotate_if_due(client, "orders-dek", name);
    std::cout << "rotated because it was due: " << due.has_value() << '\n';
    if (due) {
        mine.push_back(due->created.unique_identifier);
    }

    // New material now, whatever its age.
    const auto rotated = guard.rotate(client, "orders-dek", name);
    const Id& made = rotated.created.unique_identifier;
    mine.push_back(made);
    std::cout << "rotated: the new key is " << shown(rotated.state) << ", the old one "
              << shown(rotated.replaced_state) << '\n';
    // The new key was made all the same: whether the program can go on with it depends on the kind
    // of each problem.
    for (const auto& problem : rotated.problems) {
        std::cout << "problem: " << to_string(problem.kind) << ": "
                  << examples::escaped(problem.message) << '\n';
    }
    std::cout << "the name leads to the new key: " << (guard.key(client, name) == made) << '\n';

    // With the identifier kept, what the old key encrypted is still read.
    auto decrypt = client.decrypt(key, encrypted.data.value().span());
    decrypt.cryptographic_parameters(gcm);
    if (encrypted.iv_counter_nonce) {
        decrypt.iv(*encrypted.iv_counter_nonce);
    }
    if (encrypted.authenticated_encryption_tag) {
        decrypt.authenticated_encryption_tag(*encrypted.authenticated_encryption_tag);
    }
    std::cout << "the old order is read: " << (decrypt.send().data == order) << '\n';
    // [/rotate]

    // [inventory]
    // Every key this client can see; shown, only those of this example.
    const auto inventory = guard.inventory(client);
    std::cout << "every page was read: " << inventory.complete << '\n';
    for (const auto& found : inventory.keys) {
        if (std::find(mine.begin(), mine.end(), found.unique_identifier) == mine.end()) {
            continue;
        }
        const auto& today = found.today;
        const std::string rules = today.answer == agility::RulesToday::Answer::Allowed
            ? "allowed today"
            : today.rule.value_or("") + ": " + examples::escaped(today.why.value_or(""));
        std::cout << (found.names.empty() ? "the old key, " : "the new key, ")
                  << shown(found.state) << ": made under " << to_string(found.made_under) << ", "
                  << rules << ", due: " << shown(found.due) << '\n';
    }
    // The same inventory as a CycloneDX CBOM, for tools that read one.
    const std::string cbom = inventory.cbom();
    std::cout << "the CBOM is CycloneDX 1.6: "
              << (cbom.find("\"specVersion\": \"1.6\"") != std::string::npos) << '\n';
    // [/inventory]
}

int main() {
    return examples::run([] {
        const auto policy = agility::Policy::from_yaml(kOrders);
        const agility::Guard guard(policy, agility::Mode::Enforce);
        auto options = examples::options();
        options.request_hook = guard.hook();
        auto client = Client::connect(options);
        std::vector<Id> mine;
        const int outcome = examples::run([&] {
            example(client, guard, examples::unique_name("orders"), mine);
            return 0;
        });
        for (const auto& key : mine) {
            examples::retire(client, key);
        }
        return outcome;
    });
}
