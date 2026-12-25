// The first request: connect, have the server make a key, read it back and destroy it.
//
// This file is a whole program and uses nothing of the other examples, so that it can be copied as
// the first file of a new project.
//
//     KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key
//         example_quickstart
//
// With a server the library has a profile for, say which it is, its product and version:
// KMIP_PROFILE="Cosmian KMS 5.30.0".
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>

#include <kmipkit/kmipkit.hpp>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// A variable of the environment, or `otherwise` if it is not set.
std::string variable(const char* name, const char* otherwise = "") {
    const char* value = std::getenv(name);
    return value != nullptr ? value : otherwise;
}

void run() {
    // Where the server is, from the environment.
    ClientOptions options{};
    options.host = variable("KMIP_HOST", "localhost");
    options.port = static_cast<std::uint16_t>(std::stoul(variable("KMIP_PORT", "5696")));

    // Whom to trust (the authority that signed the server's certificate) and who we are (a client
    // certificate and its private key).
    if (const auto ca = variable("KMIP_CA"); !ca.empty()) {
        options.ca_file = ca;
    }
    const auto certificate = variable("KMIP_CERT");
    const auto key_file = variable("KMIP_KEY");
    if (!certificate.empty() && !key_file.empty()) {
        options.certificate_file = certificate;
        options.key_file = key_file;
    }

    // Which server it is, if it is a product the library has a profile for ("Cosmian KMS 5.30.0"):
    // the profile sets what that server needs where it reads only some of the forms KMIP allows. A
    // server that follows KMIP needs none.
    if (const auto named = variable("KMIP_PROFILE"); !named.empty()) {
        const auto space = named.rfind(' ');
        options.with_profile(
            space == std::string::npos
                ? Profile::find(named, "")
                : Profile::find(named.substr(0, space), named.substr(space + 1)));
    }

    // Connecting agrees on the KMIP version the server prefers of those both ends speak. The
    // connection is closed when `client` goes.
    auto client = Client::connect(options);
    std::cout << "connected, speaking KMIP " << to_string(client.version()) << '\n';

    // The server makes a 256-bit AES key that may encrypt and decrypt, and answers with its
    // identifier.
    const auto created = client.create_aes_key(256).usage(Mask::Encrypt | Mask::Decrypt).send();
    const std::string& key = created.unique_identifier.text;
    std::cout << "created " << key << '\n';

    try {
        // Get returns the object. The bytes of the key are a Secret, which erases itself.
        const auto got = client.get(key).send();
        const Secret material = client.key_bytes(got.object);
        std::cout << "read it back: " << material.size() << " bytes of key\n";
    } catch (...) {
        (void)client.destroy(key).send(); // also if the Get failed
        throw;
    }
    (void)client.destroy(key).send();
    std::cout << "destroyed " << key << '\n';
}

} // namespace

int main() {
    try {
        run();
    } catch (const Error& error) {
        // An error says what happened; its hint, what may fix it.
        std::cerr << "error: " << error.message() << '\n';
        if (!error.hint().empty()) {
            std::cerr << "hint: " << error.hint() << '\n';
        }
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n'; // KMIP_PORT is not a number
        return 1;
    }
    return 0;
}
