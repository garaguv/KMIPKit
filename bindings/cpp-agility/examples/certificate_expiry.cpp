// The certificates of the server that end within 30 days and, if one is named, its renewal for the
// same key pair. Without an argument it changes nothing. No policy is needed.
//
// The server is named as for every example (common.hpp).

#include <chrono>
#include <iostream>
#include <string>

#include <kmipkit/agility/agility.hpp>

#include "common.hpp"

namespace agility = kmipkit::agility;
using kmipkit::Client;
using kmipkit::Id;

namespace {

/// A date as `2027-01-31`.
std::string day(std::chrono::sys_seconds date) {
    const std::chrono::year_month_day ymd(std::chrono::floor<std::chrono::days>(date));
    const auto two = [](unsigned number) {
        return (number < 10 ? "-0" : "-") + std::to_string(number);
    };
    return std::to_string(static_cast<int>(ymd.year())) +
        two(static_cast<unsigned>(ymd.month())) + two(static_cast<unsigned>(ymd.day()));
}

// [expiring]
void expiring(Client& client) {
    const auto found = agility::certificates(client, std::chrono::days(30));
    if (!found.complete) {
        std::cout << "the server did not give every certificate it says it has\n";
    }
    for (const auto& one : found.certificates) {
        const std::string id = examples::escaped(one.unique_identifier.text);
        if (!one.expiring) {
            // Not a no: somebody has to look at it.
            std::cout << "not known: " << id << ": " << examples::escaped(one.error.value_or(""))
                      << '\n';
        } else if (*one.expiring) {
            std::cout << "expires: " << id << ", " << examples::escaped(one.subject.value_or(""))
                      << ", at " << day(one.not_after.value()) << '\n';
        }
    }
}
// [/expiring]

// [renew]
void renew(Client& client, const Id& id) {
    // Of a new key: the `public_key` or the `certificate_request` of its options.
    const auto renewed = agility::renew_certificate(client, id);
    std::cout << "renewed: " << examples::escaped(renewed.created.unique_identifier.text)
              << " replaces " << examples::escaped(id.text) << '\n';
    for (const auto& problem : renewed.problems) {
        std::cout << "look at it before you install it: " << to_string(problem.kind) << ": "
                  << examples::escaped(problem.message) << '\n';
    }
    // The old one is still in the server, and Active: revoke it once the new
    // one is installed everywhere.
}
// [/renew]

} // namespace

int main(int argc, char** argv) {
    return examples::run([&] {
        auto client = Client::connect(examples::options());
        if (argc > 1) {
            renew(client, Id::of(argv[1]));
        } else {
            expiring(client);
        }
        return 0;
    });
}
