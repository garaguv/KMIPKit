// Which policies each key was made under: the guard writes them in the key (Application Specific
// Information, namespace kmipkit-agility), the program reads them back, and a Locate by the same
// text finds every key made under the same versions. The policy is
// docs/agility/samples/payments.yaml.

#include <algorithm>

#include "common.hpp"

using namespace kmipkit;

// [read]
/// The mark of a key, as the server keeps it; none if it has none. A key may have several
/// Application Specific Information, each of a namespace: the guard's is one.
static std::optional<std::string> mark(Client& client, const Id& key) {
    const auto answer =
        client.get_attributes(key).attribute(Tag::ApplicationSpecificInformation).send();
    for (const Item* information : answer.attributes.all(Tag::ApplicationSpecificInformation)) {
        const Item* const space = information->child(Tag::ApplicationNamespace);
        const Item* const data = information->child(Tag::ApplicationData);
        if (space != nullptr && data != nullptr && data->as_text() &&
            space->as_text() == agility::Guard::kTagNamespace) {
            return std::string(*data->as_text());
        }
    }
    return std::nullopt;
}
// [/read]

static int example(Client& client, const Id& key) {
    const auto found_mark = mark(client, key);
    if (!found_mark) {
        std::cerr << "the key has no mark\n";
        return 1;
    }
    std::cout << examples::escaped(key.text) << " was made under " << examples::escaped(*found_mark)
              << '\n';
    // [locate]
    // Every key made under the same versions, by recipe.
    const auto found =
        client.locate()
            .attribute(Item::structure(
                Tag::ApplicationSpecificInformation,
                {Item::text(Tag::ApplicationNamespace, std::string(agility::Guard::kTagNamespace)),
                 Item::text(Tag::ApplicationData, *found_mark)}))
            .send()
            .unique_identifiers;
    const bool among =
        std::find(found.begin(), found.end(), key) != found.end();
    std::cout << "a Locate by it finds " << found.size() << " key(s), " << examples::escaped(key.text)
              << " among them: " << (among ? "true" : "false") << '\n';
    // [/locate]
    return 0;
}

int main() {
    return examples::run([] {
        const auto policy = agility::Policy::from_yaml(examples::sample());
        std::cout << "policy \"" << policy.name() << "\", version " << policy.version()
                  << ", serial " << policy.serial() << '\n';
        const agility::Guard guard(policy, agility::Mode::Enforce);
        auto options = examples::options();
        options.request_hook = guard.hook();
        // An attribute the library cannot read, which a server may send with the one asked for, is
        // kept apart: it does not hide the mark.
        options.unreadable_attributes = UnreadableAttributes::Keep;
        auto client = Client::connect(options);
        const Id key =
            guard.create_key(client, "payments-dek", examples::unique_name("dek")).unique_identifier;
        const int outcome = examples::run([&] { return example(client, key); });
        examples::retire(client, key);
        return outcome;
    });
}
