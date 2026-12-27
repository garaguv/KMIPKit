// What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys and its certificates on
// standard output, and on standard error the keys that could not be read. It changes nothing.
//
// The server is named as for every example (common.hpp).

#include <chrono>
#include <iostream>
#include <string>

#include <kmipkit/agility/agility.hpp>

#include "common.hpp"

namespace agility = kmipkit::agility;
using kmipkit::Client;

namespace {

// [cbom]
std::string cbom(Client& client) {
    const auto keys = agility::inventory(client);
    for (const auto& key : keys.keys) {
        if (key.error) {
            std::cerr << "not read: " << examples::escaped(key.unique_identifier.text) << ": "
                      << examples::escaped(*key.error) << '\n';
        }
    }
    // The time is for `expiring`, which a CBOM does not say.
    return keys.cbom(agility::certificates(client, std::chrono::seconds(0)));
}
// [/cbom]

} // namespace

int main() {
    return examples::run([] {
        auto client = Client::connect(examples::options());
        std::cout << cbom(client) << '\n';
        return 0;
    });
}
