// Deprecating a policy, and restoring it: whoever administers the central server writes a new
// version that says `deprecated: true` (agility::deprecate, or `kmipkit-agility-server
// deprecate`); the program stops applying it, its recipes are gone, and the server's status says
// where the program stands. Nothing is deleted: agility::restore brings it back as it was.
//
// The variables are those of central.cpp; the folder of the server is one of the example's own.

#include "common.hpp"

using namespace kmipkit;

/// A key as the recipe says, removed at once.
static std::string make(Client& client, const agility::Guard& guard) {
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    examples::retire(client, key.unique_identifier);
    return examples::escaped(key.unique_identifier.text);
}

static void told(const agility::Change& change) {
    std::cout << "the store: " << examples::escaped(change.policy) << ' '
              << examples::change_name(change.kind) << '\n';
}

static int example(const std::string& folder) {
    using Kind = agility::Change::Kind;
    examples::write_policy(folder, examples::sample());
    examples::write_policy(
        folder, "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n", "clients.yaml");
    examples::Changes changes;
    const auto central = examples::central(folder);
    agility::Store store(examples::source(central));
    const auto guard = store.guard(agility::Mode::Enforce);
    auto options = examples::options();
    options.request_hook = guard.hook();
    auto client = Client::connect(options);
    store.on_change([&changes](const agility::Change& change) { changes.add(change); });
    examples::wait_listening(central);
    std::cout << "made " << make(client, guard) << " as the recipe payments-dek says\n";

    // [deprecate]
    // Deprecated: a new version of the file, serial raised, with deprecated: true; its rules and
    // recipes stay in it.
    std::cout << agility::deprecate(folder, "payments") << ": deprecated\n";
    told(changes.expect(Kind::Deprecated));
    try {
        make(client, guard);
        std::cerr << "a recipe of a deprecated policy was used\n";
        return 1;
    } catch (const agility::AgilityError& refused) {
        if (refused.status() != agility::Status::Refused) {
            throw;
        }
        std::cout << "refused: " << examples::escaped(refused.what()) << '\n';
    }
    // Where the program stands, once its answer is there.
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    std::cout << "what the server knows:\n" << central.status();

    // Restored: the next version, as it was.
    agility::restore(folder, "payments");
    told(changes.expect(Kind::Applied));
    std::cout << "made " << make(client, guard) << " again\n";
    // [/deprecate]
    return 0;
}

int main() {
    return examples::run([] { return examples::in_folder("deprecate", example); });
}
