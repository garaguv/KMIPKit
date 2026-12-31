// A rule for the keys the program asks the server to create, in one place: a function that sees
// each request before it leaves (`ClientOptions::request_hook`). This one refuses a Create of any
// algorithm but AES, or of none, and every Create Key Pair, and puts the key of a Create in a group
// when the program did not name one. Register, Import, Derive Key, Re-key, Re-key Key Pair, Create
// Split Key and Join Split Key also make keys, and it lets them through: a rule that has to be
// complete looks at them too.

#include "common.hpp"

#include <iostream>

namespace {

using namespace kmipkit;

/// The group the rule puts new keys in.
constexpr const char* kGroup = "kmipkit-example-by-policy";

/// Puts the group in every Attributes inside `item` that has none.
void with_group(Item& item) {
    if (item.type() != ItemType::Structure) {
        return;
    }
    for (Item& child : item.children()) {
        with_group(child);
    }
    if (item.tag() == Tag::Attributes && item.child(Tag::ObjectGroup) == nullptr) {
        item.add(Item::text(Tag::ObjectGroup, kGroup));
    }
}

/// The rule: given every request message (without the credentials of its header), it says to send
/// it as it is (`Verdict::send`), to refuse it (`Verdict::refuse`) or to send it with fields added
/// (`Verdict::fill`). A batch is one message: every request in it is looked at. The message is
/// the hook's own: what it changes counts only if it is given back in `fill`.
Verdict policy(Item message) {
    for (Item& item : message.children()) {
        const Item* operation = item.child(Tag::Operation);
        const auto asked = operation != nullptr ? operation->as_enumeration() : std::nullopt;
        if (asked == spec::to_raw(spec::Operation::CreateKeyPair)) {
            return Verdict::refuse("key pairs are not allowed, only AES keys");
        }
        if (asked != spec::to_raw(spec::Operation::Create)) {
            continue;
        }
        const Item* algorithm = item.find(Tag::CryptographicAlgorithm);
        if (algorithm == nullptr) {
            return Verdict::refuse("the request does not say the algorithm: only AES is allowed");
        }
        if (algorithm->as_enumeration() != spec::to_raw(spec::CryptographicAlgorithm::AES)) {
            // Refused, not changed: the program asked for this algorithm.
            const auto named = value_name(algorithm->tag(), algorithm->as_enumeration().value());
            return Verdict::refuse(named + " keys are not allowed, only AES");
        }
        with_group(item);
    }
    return Verdict::fill(std::move(message));
}

} // namespace

int main() {
    // Given where the client is made: every request of this client, and of every client of a pool
    // made with these options, passes through it.
    auto options = examples::options_from_env();
    options.request_hook = policy;
    auto client = Client::connect(options);

    // 1. A key the rule lets through, filled with the group. What would be sent shows it, without
    //    sending anything.
    auto create = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt);
    if (create.preview().find(kGroup) != std::string::npos) {
        std::cout << "the request carries the group " << kGroup
                  << ", which the program did not write\n";
    }
    const Id key = create.send().unique_identifier;
    std::cout << "created " << key.text << '\n';

    // 2. A key the rule refuses: nothing reaches the server.
    try {
        CreateRequest other{};
        other.object_type = spec::ObjectType::SymmetricKey;
        other.attributes = Attributes{}
            .cryptographic_algorithm(spec::CryptographicAlgorithm::TripleDES)
            .cryptographic_length(192)
            .usage(spec::CryptographicUsageMask::Encrypt);
        client.retire(client.create(other).unique_identifier.text, examples::revocation_reason());
        std::cerr << "the rule let a Triple DES key through\n";
    } catch (const RefusedError& error) {
        std::cout << "refused: " << error.message() << '\n';
    }

    // 3. Without the rule, requests go as the program wrote them.
    client.set_request_hook({});
    client.retire(key, examples::revocation_reason());
    std::cout << "destroyed " << key.text << '\n';
    return 0;
}
