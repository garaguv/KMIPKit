#pragma once

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#include <kmipkit/kmipkit.hpp>

namespace examples {

inline std::string env_or(const char* name, const char* fallback = "") {
    if (const char* v = std::getenv(name); v != nullptr && *v != '\0') {
        return std::string(v);
    }
    return std::string(fallback);
}

/// The port in KMIP_PORT, whole and in range.
inline std::uint16_t port(std::uint16_t otherwise) {
    const std::string text = env_or("KMIP_PORT");
    if (text.empty()) {
        return otherwise;
    }
    std::uint16_t number = 0;
    const char* end = text.data() + text.size();
    if (const auto read = std::from_chars(text.data(), end, number);
        read.ec != std::errc{} || read.ptr != end || number == 0) {
        throw std::runtime_error("KMIP_PORT is not a port");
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

inline kmipkit::ClientOptions options_from_env() {
    kmipkit::ClientOptions opts{};
    opts.host = env_or("KMIP_HOST", "127.0.0.1");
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
    return opts;
}

} // namespace examples
