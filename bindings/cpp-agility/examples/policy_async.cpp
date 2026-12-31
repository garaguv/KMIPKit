// One guard for an asynchronous pool: the hook is in the options of the pool, so every request
// goes through the same policy on whatever connection it leaves, and a key is made by recipe
// without blocking the thread that asks. The policy is docs/agility/samples/payments.yaml.

#include <future>
#include <variant>

#include "common.hpp"

using namespace kmipkit;

// [create]
/// Asks the pool for the key the recipe says, which the guard writes: the request create_key sends
/// on a client, here without blocking.
static std::future<CreateResponse> create_key_async(
    AsyncPool& pool, const agility::Guard& guard, const std::string& recipe,
    const std::string& name) {
    const auto request = guard.key_request(recipe, name, pool.version());
    const auto* const key = std::get_if<CreateRequest>(&request);
    if (key == nullptr) {
        throw std::invalid_argument(recipe + " is the recipe of a pair");
    }
    return pool.send(*key);
}
// [/create]

static int example(AsyncPool& pool, const agility::Guard& guard) {
    // [async]
    auto creating = create_key_async(pool, guard, "payments-dek", examples::unique_name("async-dek"));
    // The thread is free until the answer is asked for.
    const Id key = creating.get().unique_identifier;
    std::cout << "made " << examples::escaped(key.text) << " as the recipe payments-dek says\n";
    int outcome = 1;
    try {
        // Another request, on any connection of the pool: the same policy refuses a DES key, and
        // nothing is sent.
        const auto made =
            pool.create_symmetric_key(spec::CryptographicAlgorithm::DES, 64, KeyPurpose::Encrypt).send().get();
        std::cerr << "the policy did not refuse " << examples::escaped(made.unique_identifier.text)
                  << '\n';
    } catch (const RefusedError& refused) {
        std::cout << "refused: " << examples::escaped(refused.what()) << '\n';
        outcome = 0;
    }
    pool.retire(key, Structures::revocation_reason(
                         spec::RevocationReasonCode::CessationOfOperation)).get();
    return outcome;
    // [/async]
}

int main() {
    return examples::run([] {
        // [pool]
        // Every connection the pool opens asks this guard.
        const auto policy = agility::Policy::from_file("docs/agility/samples/payments.yaml");
        const agility::Guard guard(policy, agility::Mode::Enforce);
        auto options = examples::options();
        options.request_hook = guard.hook();
        auto pool = AsyncPool::open(options, 2);
        // [/pool]
        return example(pool, guard);
    });
}
