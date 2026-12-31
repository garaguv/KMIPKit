// What every example shares: where the server is, and what to do when a call fails. Not an example
// itself.
//
// The server is named with environment variables, so that the examples run against any KMIP server
// without editing them:
//
//     KMIP_HOST              Host name of the server.            localhost
//     KMIP_PORT              Port.                               5696
//     KMIP_CA                PEM file with the authority that    the system's
//                            signed the server's certificate.
//     KMIP_CERT, KMIP_KEY    PEM files with the client           none
//                            certificate and its key.
//     KMIP_PROFILE           The product and version of the      none
//                            server, if the library has a
//                            profile for it: "Cosmian KMS
//                            5.30.0".
//     KMIP_CONNECTION        "per-request" opens a connection    one that
//                            for each request, for a server      stays open
//                            that closes it after each answer.
//     KMIP_TRACE             Set to anything to print every      off
//                            message exchanged.
//
// And, for a server that is reached another way: KMIP_SERVER_NAME, the name its certificate has;
// KMIP_HTTPS=1, KMIP over HTTPS; KMIP_ENCODING, "json" or "xml" instead of TTLV; KMIP_INSECURE=1,
// which does not check the certificate of the server: for a test only.
#pragma once

#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <functional>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <kmipkit/kmipkit.hpp>

namespace examples {

/// A variable of the environment, or `fallback` if it is not set or is empty.
inline std::string env_or(const char* name, const char* fallback = "") {
    if (const char* v = std::getenv(name); v != nullptr && *v != '\0') {
        return std::string(v);
    }
    return std::string(fallback);
}

/// The port in the variable `name`, whole and in range.
inline std::uint16_t port(std::uint16_t otherwise, const char* name = "KMIP_PORT") {
    const std::string text = env_or(name);
    if (text.empty()) {
        return otherwise;
    }
    std::uint16_t number = 0;
    const char* end = text.data() + text.size();
    if (const auto read = std::from_chars(text.data(), end, number);
        read.ec != std::errc{} || read.ptr != end || number == 0) {
        throw std::runtime_error(std::string(name) + " is not a port");
    }
    return number;
}

/// `text` with all but printable ASCII escaped: text of a server may hold anything, and it goes to a
/// terminal.
inline std::string escaped(std::string_view text) {
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const char found : text) {
        const auto byte = static_cast<unsigned char>(found);
        if (byte < 0x20 || byte > 0x7e) {
            out += "\\x";
            out += kDigits[byte >> 4];
            out += kDigits[byte & 0xf];
        } else {
            out += found;
        }
    }
    return out;
}

/// The bytes of a text, for the calls that take bytes. The text must outlive them.
inline std::span<const std::uint8_t> bytes(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

/// The profile of a server, from its product and version in one text ("Cosmian KMS 5.30.0"). One the
/// library does not have is an error that names those it knows.
inline kmipkit::Profile profile(const std::string& named) {
    const auto space = named.rfind(' ');
    return space == std::string::npos
               ? kmipkit::Profile::find(named, "")
               : kmipkit::Profile::find(named.substr(0, space), named.substr(space + 1));
}

/// How to connect to the server the environment names. connect.cpp does the same step by step.
inline kmipkit::ClientOptions options_from_env() {
    kmipkit::ClientOptions opts{};
    opts.host = env_or("KMIP_HOST", "localhost");
    opts.port = port(5696);
    if (auto ca = env_or("KMIP_CA"); !ca.empty()) opts.ca_file = ca;
    if (auto cert = env_or("KMIP_CERT"); !cert.empty()) opts.certificate_file = cert;
    if (auto key = env_or("KMIP_KEY"); !key.empty()) opts.key_file = key;
    if (auto sni = env_or("KMIP_SERVER_NAME"); !sni.empty()) opts.server_name = sni;
    if (env_or("KMIP_HTTPS") == "1") opts.https = true;
    if (env_or("KMIP_INSECURE") == "1") opts.insecure_skip_verification = true;
    if (const auto connection = env_or("KMIP_CONNECTION", "persistent"); connection == "per-request") {
        opts.connection = kmipkit::ConnectionMode::PerRequest;
    } else if (connection != "persistent") {
        throw std::runtime_error("KMIP_CONNECTION is persistent or per-request");
    }
    const std::string enc = env_or("KMIP_ENCODING", "ttlv");
    if (enc == "json") {
        opts.encoding = kmipkit::Encoding::Json;
    } else if (enc == "xml") {
        opts.encoding = kmipkit::Encoding::Xml;
    }
    // A server that reads only some of the forms KMIP allows gets them from its profile.
    if (const auto named = env_or("KMIP_PROFILE"); !named.empty()) opts.with_profile(profile(named));
    if (!env_or("KMIP_TRACE").empty()) {
        opts.trace = [](const kmipkit::TraceEvent& event) { std::cerr << event.text << '\n'; };
    }
    return opts;
}

/// Says why a call failed: the kind of error, what happened, what the server gave as its reason if
/// it was the server that refused, and, when the library knows, what may fix it. `error.what()` says
/// all of it in one go; here it is spelled out. Gives the exit code.
inline int report(const kmipkit::Error& error) {
    std::cerr << "error (" << kmipkit::to_string(error.kind()) << "): " << error.message() << '\n';
    if (const auto reason = error.result_reason()) {
        std::cerr << "result reason: " << kmipkit::spec::to_string(*reason) << '\n';
    }
    if (!error.hint().empty()) {
        std::cerr << "hint: " << error.hint() << '\n';
    }
    return 1;
}

/// Runs `example`, reporting its error if it fails. Gives the exit code.
inline int guarded(const std::function<void()>& example) {
    try {
        example();
        return 0;
    } catch (const kmipkit::Error& error) {
        return report(error);
    } catch (const std::exception& error) {
        // The example's own: the server did not do what it was asked.
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}

/// Connects and runs an example.
inline int run(const std::function<void(kmipkit::Client&)>& example) {
    return guarded([&example] {
        auto client = kmipkit::Client::connect(options_from_env());
        example(client);
    });
}

/// A name no other run of the examples uses.
inline std::string unique_name(std::string_view what) {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return "kmipkit-example-" + std::string(what) + '-' +
           std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

/// Why an object is revoked: the *Revocation Reason* structure, as the item Revoke takes. The
/// examples always give the same code.
inline kmipkit::Item revocation_reason(std::optional<std::string_view> message = std::nullopt) {
    return kmipkit::Structures::revocation_reason(
        kmipkit::spec::RevocationReasonCode::CessationOfOperation, message);
}

/// Creates an AES key of 256 bits called `name` that may do what `usage` says, and gives its
/// identifier: the shortcut `client.create_aes_key`, as key_lifecycle.cpp explains.
inline kmipkit::Id create_aes_key(
    kmipkit::Client& client, std::string_view name, kmipkit::spec::CryptographicUsageMask usage) {
    return client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name(name).usage(usage).send().unique_identifier;
}

/// An object of the server that an example made. It is removed when this goes, whatever happened and
/// whatever state it is in, so that an example leaves nothing behind: `client.retire` revokes it if
/// it is Active, then destroys it. key_lifecycle.cpp shows it too.
class Made {
public:
    Made(kmipkit::Client& client, kmipkit::Id identifier)
        : client_(client), identifier_(std::move(identifier)) {}
    Made(const Made&) = delete;
    Made& operator=(const Made&) = delete;
    ~Made() {
        if (identifier_.empty()) {
            return;
        }
        try {
            client_.retire(identifier_, revocation_reason());
        } catch (const std::exception& error) {
            std::cerr << "could not destroy " << escaped(identifier_.text) << ": " << error.what() << '\n';
        }
    }

    [[nodiscard]] const kmipkit::Id& id() const noexcept { return identifier_; }
    /// The example has removed it itself.
    void gone() noexcept { identifier_ = {}; }

private:
    kmipkit::Client& client_;
    kmipkit::Id identifier_;
};

} // namespace examples
