// Move a key of one KMIP server to another, wrapped on the way: first a rehearsal, which writes
// nothing, and then the transfer, with its report and the table of old and new identifiers. From
// 1.3.0 on.
//
// The source is the server of every example. KMIP_TARGET_HOST, KMIP_TARGET_PORT, KMIP_TARGET_CA,
// KMIP_TARGET_CERT and KMIP_TARGET_KEY name the target; what is not set is as in the source.
// KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are the same AES key, by its identifier in each
// server: docs/transfer.md says how to put it in both.
#include "common.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

ClientOptions target_options() {
    ClientOptions options = examples::options_from_env();
    options.host = examples::env_or("KMIP_TARGET_HOST", options.host.c_str());
    if (const auto port = examples::env_or("KMIP_TARGET_PORT"); !port.empty()) {
        options.port = static_cast<std::uint16_t>(std::stoul(port));
    }
    if (const auto ca = examples::env_or("KMIP_TARGET_CA"); !ca.empty()) {
        options.ca_file = ca;
    }
    if (const auto certificate = examples::env_or("KMIP_TARGET_CERT"); !certificate.empty()) {
        options.certificate_file = certificate;
        options.key_file = examples::env_or("KMIP_TARGET_KEY");
    }
    return options;
}

void retire(Client& client, const Id& id) {
    try {
        client.retire(id, examples::revocation_reason());
    } catch (const std::exception& error) {
        std::cerr << "could not destroy " << examples::escaped(id.text) << ": "
                  << examples::escaped(error.what()) << '\n';
    }
}

/// Yours stays: with it, a transfer that was stopped goes on.
struct Journal {
    std::string path;
    ~Journal() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
};

void example(Client& source, Client& target, const Id& key) {
    // Yours: a name that you choose, in a place that stays.
    const auto now = std::chrono::system_clock::now().time_since_epoch().count();
    const Journal journal{"kmipkit-example-" + std::to_string(now) + ".journal"};
    TransferOptions options;
    options.wrapping_key_in_source = examples::env_or("KMIP_WRAPPING_KEY");
    options.wrapping_key_in_target = examples::env_or("KMIP_TARGET_WRAPPING_KEY");
    options.only = {key.text}; // Or `everything = true`: all the client can see.

    options.dry_run = true;
    std::cout << Transfer::run(source, target, "old-kms", journal.path, options).text << '\n';

    options.dry_run = false;
    const auto report = Transfer::run(source, target, "old-kms", journal.path, options);
    // report.json has all of it, for a program.
    std::cout << report.text << '\n' << report.csv;

    for (const auto& object : report.objects) {
        // Only what this run made: with no way, it was there already.
        if (object.way && !object.target_id.empty()) {
            retire(target, Id::of(object.target_id));
        }
    }
}

} // namespace

int main() {
    if (examples::env_or("KMIP_WRAPPING_KEY").empty() || examples::env_or("KMIP_TARGET_WRAPPING_KEY").empty()) {
        std::cerr << "KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have\n";
        return 1;
    }
    try {
        auto source = Client::connect(examples::options_from_env());
        auto target = Client::connect(target_options());
        // A key to move; yours are there already.
        const Id key =
            source.create_aes_key(256).usage(Mask::Encrypt | Mask::Decrypt).send().unique_identifier;
        try {
            example(source, target, key);
        } catch (...) {
            retire(source, key);
            throw;
        }
        retire(source, key);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
