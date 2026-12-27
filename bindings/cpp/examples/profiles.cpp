// Talk to two servers that need different things, with the same code.
//
// Each server gets its own `ClientOptions`; one of them a server profile, the settings the library
// keeps for a product at a version (masks written as numbers, enumeration values in hexadecimal...
// for Cosmian KMS 5.30.0). The code that uses them never asks which server it talks to. One request
// then says something of its own, before what its connection says. Each server is also asked which
// product it is, and which profile there is for it: only a suggestion, which the program prints.
//
//     KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0"
//         example_profiles
//
// The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one that follows KMIP. The
// second is on the same host, at KMIP_PROFILE_PORT (the same port if not set; with
// KMIP_PROFILE_HTTPS set, in HTTPS and JSON), with the profile KMIP_PROFILE names: the product and
// its version (Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load first
// (docs/profiles/format.md), which KMIP_PROFILE can then name.
#include "common.hpp"

#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace kmipkit;
using examples::env_or;
using Mask = spec::CryptographicUsageMask;

/// Each server, by what the program calls it, with its options.
std::vector<std::pair<std::string, ClientOptions>> servers() {
    // A profile the library does not have, from a file: loaded first, so that KMIP_PROFILE can name
    // it.
    if (const auto file = env_or("KMIP_PROFILE_FILE"); !file.empty()) {
        Profile::load(file);
    }
    // KMIP_PROFILE is the second server's here: the first has none.
    auto standard = examples::options_from_env();
    standard.profile_product.reset();
    standard.profile_version.reset();
    // A profile the library does not have, or a version it was not prepared for, is an error here,
    // before anything is sent: its message names the versions the library knows.
    const Profile found = examples::profile(env_or("KMIP_PROFILE", "Cosmian KMS 5.30.0"));
    auto profiled = standard;
    profiled.with_profile(found);
    profiled.port = examples::port(standard.port.value_or(5696), "KMIP_PROFILE_PORT");
    if (!env_or("KMIP_PROFILE_HTTPS").empty()) {
        profiled.https = true;
        profiled.encoding = Encoding::Json;
    }
    return {
        {"the standard", standard},
        {found.product() + ' ' + found.version(), profiled},
    };
}

/// The same work, whatever the server: create a key, read it back, destroy it.
void use(Client& client) {
    const examples::Made key(
        client,
        examples::create_aes_key(
            client, examples::unique_name("profiles"), Mask::Encrypt | Mask::Decrypt));
    // One request may say more than its connection: this one keeps apart the attributes of the answer
    // it cannot read, instead of failing (UnreadableAttributes::Keep), whatever the server's profile
    // says.
    const auto got = client.get(key.id())
                         .key_format_type(spec::KeyFormatType::Raw)
                         .unreadable_attributes(UnreadableAttributes::Keep)
                         .send();
    std::cout << "  created a key of " << 8 * client.key_bytes(got.object).size()
              << " bits and read it back\n";
}

void example() {
    for (const auto& [called, options] : servers()) {
        std::cout << called << ":\n";
        auto client = Client::connect(options);
        // What the server says it is, and its profile: the program decides whether to use it.
        std::cout << "  " << client.detect_profile().text << '\n';
        use(client);
    }
}

} // namespace

int main() { return examples::guarded(example); }
