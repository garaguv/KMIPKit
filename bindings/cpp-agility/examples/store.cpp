// Policies kept in a folder, changed while the program runs: a store reads them and puts each new
// version in force in its guard. A stricter version refuses ChaCha20 from then on; a version with
// a mistake is reported, and the previous one stays. The policy is
// docs/agility/samples/payments.yaml (or the file given as the first argument), copied to a folder
// of the example's own.

#include "common.hpp"

using namespace kmipkit;

// [told]
/// What the store tells: on the thread that read the policy.
static void told(const agility::Change& change) {
    if (change.kind == agility::Change::Kind::Applied) {
        std::cout << "the store put a new version of " << examples::escaped(change.policy)
                  << " in force\n";
    } else {
        std::cout << "the store says of " << examples::escaped(change.policy) << ": "
                  << examples::escaped(change.message) << '\n';
    }
}
// [/told]

static void make(Client& client, const agility::Guard& guard) {
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text)
              << " as the recipe payments-dek says\n";
    examples::retire(client, key.unique_identifier);
}

static int example(const std::string& folder, const std::string& first) {
    // [store]
    // 1. A store of the folder, and a guard that applies every policy in it. Without `every`, no
    //    thread of its own: the program calls refresh. The first guard reads every policy, and
    //    fails if one is invalid.
    agility::Store store(agility::Source::folder(folder));
    store.on_change(told);
    const auto guard = store.guard(agility::Mode::Enforce);
    auto options = examples::options();
    options.request_hook = guard.hook();
    auto client = Client::connect(options);
    // [/store]
    make(client, guard);

    // 2. A new version, which also refuses ChaCha20: in force at the next refresh, and the program
    //    has not changed.
    examples::write_policy(
        folder, examples::replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]"));
    store.refresh();
    try {
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::ChaCha20, 256));
        std::cerr << "the new version did not refuse ChaCha20\n";
        examples::retire(client, made.unique_identifier);
        return 1;
    } catch (const RefusedError& refused) {
        std::cout << "refused, as the new version says: " << examples::escaped(refused.what()) << '\n';
    }

    // 3. A version with a mistake: reported, and the previous one stays.
    examples::write_policy(
        folder, examples::replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, Rc4]"));
    store.refresh();
    make(client, guard);
    return 0;
}

int main(int argc, char** argv) {
    return examples::run([&] {
        const std::string first =
            examples::read_file(argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml");
        // The folder the policies are kept in; a real program is given one.
        const auto folder =
            std::filesystem::temp_directory_path() / examples::unique_name("policies");
        if (!std::filesystem::create_directory(folder)) {
            // It is removed at the end: not one that was there.
            throw std::runtime_error(folder.string() + " exists already");
        }
        const int outcome = examples::run([&] {
            examples::write_policy(folder, first);
            return example(folder.string(), first);
        });
        std::filesystem::remove_all(folder);
        return outcome;
    });
}
