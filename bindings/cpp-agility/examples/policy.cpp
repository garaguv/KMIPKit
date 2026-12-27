// Make keys as a policy kept outside the program says, and see the policy refuse what it forbids.
// The policy is docs/agility/samples/payments.yaml (or the file given as the first argument): the
// program asks for a "payments-dek" and names no algorithm; a DES key is refused before the
// request leaves. The server is named as for every example (common.hpp).

#include "common.hpp"

using namespace kmipkit;

// [example]
static int example(Client& client, const agility::Guard& guard) {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to encrypt and decrypt. The
    //    program names no algorithm.
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text)
              << " as the recipe payments-dek says\n";
    int outcome = 1;
    try {
        // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::DES, 64));
        std::cerr << "the policy did not refuse a DES key\n";
        examples::retire(client, made.unique_identifier);
    } catch (const RefusedError& refused) {
        std::cout << "refused, as the policy says: " << refused.what() << '\n';
        outcome = 0;
    }
    examples::retire(client, key.unique_identifier);
    return outcome;
}
// [/example]

int main(int argc, char** argv) {
    return examples::run([&] {
        // [guard]
        const std::string path = argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml";
        const auto policy = agility::Policy::from_file(path);
        const agility::Guard guard(policy, agility::Mode::Enforce);
        // The guard is the hook of the client: every request goes through it.
        auto options = examples::options();
        options.request_hook = guard.hook();
        auto client = Client::connect(options);
        return example(client, guard);
        // [/guard]
    });
}
