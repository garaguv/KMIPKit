// Connect to a KMIP server with mutual TLS and ask it what it can do.
//
// This is the first thing to run against a new server: if it works, the certificates are right, and
// it prints which KMIP versions and operations the server offers.
//
//     KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
//         example_connect
#include "common.hpp"

#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace kmipkit;
using examples::env_or;

/// Writes the names of the values of a list, separated by commas.
template <typename Value>
void print_values(std::string_view what, const std::vector<Value>& values) {
    std::cout << what << ": ";
    std::string_view between;
    for (const Value value : values) {
        std::cout << between << spec::to_string(value);
        between = ", ";
    }
    std::cout << '\n';
}

void example() {
    // What is not set is the default of the library.
    ClientOptions options{};
    options.host = env_or("KMIP_HOST", "localhost");

    // Mutual TLS: the client checks the server's certificate against an authority, and proves who it
    // is with a certificate of its own. Most KMIP servers identify the user by that certificate.
    if (const auto ca = env_or("KMIP_CA"); !ca.empty()) {
        options.ca_file = ca; // if none, the authorities of the system
    }
    const auto certificate = env_or("KMIP_CERT");
    const auto key = env_or("KMIP_KEY");
    if (!certificate.empty() && !key.empty()) {
        options.certificate_file = certificate;
        options.key_file = key;
    }

    // TTLV over TLS on port 5696 is what every KMIP server offers. Others:
    //   options.port = 9998; options.https = true;   messages in HTTPS requests
    //   options.encoding = Encoding::Json;           JSON instead of TTLV
    //   options.versions = {Version::V2_1};          do not ask, speak this version
    //   options.username, options.password           a user name and password too
    //   options.groups = "X25519MLKEM768:x25519";    a post-quantum key exchange first
    options.port = examples::port(5696);
    // What the server needs beyond KMIP, and every message as text.
    if (const auto named = env_or("KMIP_PROFILE"); !named.empty()) {
        options.with_profile(examples::profile(named));
    }
    if (!env_or("KMIP_TRACE").empty()) {
        options.trace = [](const TraceEvent& event) { std::cerr << event.text << '\n'; };
    }

    // Connecting agrees on the newest KMIP version both ends speak. The connection is closed when
    // `client` goes.
    auto client = Client::connect(options);
    std::cout << "connected to " << options.host << ", speaking KMIP " << to_string(client.version())
              << '\n';
    // What TLS agreed on: the group is a post-quantum one (X25519MLKEM768) when both ends have
    // OpenSSL 3.5 or something like it.
    if (const auto tls = client.tls_details()) {
        std::cout << "TLS: " << tls->version << ", " << tls->cipher_suite.value_or("none")
                  << ", group " << tls->group.value_or("none") << '\n';
    }

    std::cout << "the server speaks KMIP ";
    std::string_view between;
    // One the library does not speak, 1.4, is in the list too.
    const auto versions = client.discover_versions({});
    for (const Item& each : versions.protocol_versions) {
        if (const auto spoken = each.as_protocol_version()) {
            std::cout << between << spoken->major << '.' << spoken->minor;
            between = ", ";
        }
    }
    std::cout << '\n';

    const auto answer = client.query({.query_functions = {
        spec::QueryFunction::QueryServerInformation,
        spec::QueryFunction::QueryOperations,
        spec::QueryFunction::QueryObjects,
    }});
    if (answer.vendor_identification) {
        std::cout << "vendor: " << examples::escaped(*answer.vendor_identification) << '\n';
    }
    print_values("operations", answer.operations);
    print_values("object types", answer.object_types);
}

} // namespace

int main() { return examples::guarded(example); }
