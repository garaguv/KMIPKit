#pragma once

// What the examples share: how to connect to the server the environment names, as the examples of
// the core do (KMIP_HOST, KMIP_PORT, KMIP_CA, KMIP_CERT, KMIP_KEY), a unique name, how to leave
// nothing behind, and the central server of the examples that have one.

#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#include <kmipkit/agility/agility.hpp>
#include <kmipkit/kmipkit.hpp>

namespace examples {

/// A variable of the environment; none if it is not set or is empty.
inline std::optional<std::string> variable(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr && *value != '\0' ? std::optional<std::string>(value) : std::nullopt;
}

/// A variable that must be set.
inline std::string required(const char* name) {
    const auto value = variable(name);
    if (!value) {
        throw std::runtime_error(std::string(name) + " is not set");
    }
    return *value;
}

inline std::uint16_t port(std::uint16_t otherwise) {
    const auto value = variable("KMIP_PORT");
    if (!value) {
        return otherwise;
    }
    std::uint16_t number = 0;
    const char* end = value->data() + value->size();
    if (const auto read = std::from_chars(value->data(), end, number);
        read.ec != std::errc{} || read.ptr != end || number == 0) {
        throw std::runtime_error("KMIP_PORT is not a port");
    }
    return number;
}

/// How to connect to the server the environment names.
inline kmipkit::ClientOptions options() {
    kmipkit::ClientOptions options{};
    options.host = variable("KMIP_HOST").value_or("localhost");
    options.port = port(5696);
    options.ca_file = variable("KMIP_CA");
    options.certificate_file = variable("KMIP_CERT");
    options.key_file = variable("KMIP_KEY");
    return options;
}

/// `text` with all but printable ASCII escaped: text of another program or of a KMS may hold
/// anything, and it goes to a terminal.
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

/// A name no other run of the example has.
inline std::string unique_name(std::string_view what) {
#ifdef _WIN32
    const int process = _getpid();
#else
    const int process = getpid();
#endif
    return "kmipkit-example-" + std::string(what) + "-" + std::to_string(process);
}

/// A symmetric key of `algorithm`, written by the program, not by a recipe.
inline kmipkit::CreateRequest symmetric_key(
    kmipkit::spec::CryptographicAlgorithm algorithm, std::int32_t length) {
    kmipkit::CreateRequest create{};
    create.object_type = kmipkit::spec::ObjectType::SymmetricKey;
    create.attributes.cryptographic_algorithm(algorithm).cryptographic_length(length);
    return create;
}

/// Removes an object from the server whatever state it is in.
inline void retire(kmipkit::Client& client, const kmipkit::Id& identifier) {
    try {
        client.retire(
            identifier.text,
            kmipkit::Structures::revocation_reason(
                kmipkit::spec::RevocationReasonCode::CessationOfOperation));
    } catch (const kmipkit::Error& error) {
        std::cerr << "could not destroy " << escaped(identifier.text) << ": "
                  << escaped(error.what()) << '\n';
    }
}

inline std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot read " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

/// The sample policy: the examples run from the root of the repository.
inline std::string sample() { return read_file("docs/agility/samples/payments.yaml"); }

/// Puts `text` in `folder` as `name`, as a whole: written apart, then renamed over the old one.
/// Windows does not replace a file while somebody reads it: it is tried for a second.
inline void write_policy(
    const std::filesystem::path& folder, std::string_view text,
    const std::string& name = "payments.yaml") {
    const auto temporary = folder / ("." + name + ".new");
    std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
    file << text;
    file.close();
    if (!file) {
        throw std::runtime_error("cannot write " + temporary.string());
    }
    std::error_code failed;
    std::filesystem::rename(temporary, folder / name, failed);
    for (int tries = 1; failed && tries < 100; ++tries) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        std::filesystem::rename(temporary, folder / name, failed);
    }
    if (failed) {
        throw std::filesystem::filesystem_error("cannot replace " + name, failed);
    }
}

/// `text` with the first `from` changed to `to`.
inline std::string replaced(std::string text, std::string_view from, std::string_view to) {
    const std::size_t at = text.find(from);
    if (at == std::string::npos) {
        throw std::runtime_error("the policy does not have \"" + std::string(from) + "\"");
    }
    return text.replace(at, from.size(), to);
}

/// Runs an example: what it throws is told, and is a failure.
template <typename Example>
int run(Example&& example) {
    try {
        return example();
    } catch (const std::exception& error) {
        std::cerr << "error: " << escaped(error.what()) << '\n';
        return 1;
    }
}

/// Runs `example` with a new folder, removed at the end; a real central server is given one.
template <typename Example>
int in_folder(std::string_view name, Example&& example) {
    const auto folder = std::filesystem::temp_directory_path() / unique_name(name);
    if (!std::filesystem::create_directory(folder)) {
        // It is removed at the end: not one that was there.
        throw std::runtime_error(folder.string() + " exists already");
    }
    const int outcome = run([&] { return example(folder.string()); });
    std::filesystem::remove_all(folder);
    return outcome;
}

/// A central server of `folder` on a free port, which reads it five times a second. Its
/// certificate, for localhost, is that of CENTRAL_CERT and CENTRAL_KEY; it asks the programs for
/// one signed by the authority of KMIP_CA.
inline kmipkit::agility::CentralServer central(const std::string& folder) {
    return kmipkit::agility::CentralServer::start({
        .folder = folder,
        .certificate_file = required("CENTRAL_CERT"),
        .key_file = required("CENTRAL_KEY"),
        .ca_file = required("KMIP_CA"),
        .address = "127.0.0.1:0",
        .every = std::chrono::milliseconds(200),
    });
}

/// What the program reads its policies from: `central`, with the certificate of KMIP_CERT.
inline kmipkit::agility::Source source(const kmipkit::agility::CentralServer& central) {
    return kmipkit::agility::Source::central({
        .host = "localhost",
        .port = central.port(),
        .ca_file = required("KMIP_CA"),
        .certificate_file = required("KMIP_CERT"),
        .key_file = required("KMIP_KEY"),
    });
}

/// Waits until the program listens to the server.
inline void wait_listening(const kmipkit::agility::CentralServer& central) {
    for (int tries = 0; tries < 100; ++tries) {
        if (central.status().find("\"connected\": true") != std::string::npos) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    throw std::runtime_error("the program does not listen");
}

/// What happened to a policy, in a word.
inline std::string change_name(kmipkit::agility::Change::Kind kind) {
    using Kind = kmipkit::agility::Change::Kind;
    switch (kind) {
    case Kind::Applied: return "Applied";
    case Kind::Invalid: return "Invalid";
    case Kind::Unavailable: return "Unavailable";
    case Kind::Available: return "Available";
    case Kind::Deprecated: return "Deprecated";
    case Kind::Withdrawn: return "Withdrawn";
    case Kind::Kept: return "Kept";
    }
    return "change " + std::to_string(static_cast<std::uint32_t>(kind));
}

/// The changes a store tells, which come on a thread of its own, for the program to wait for.
class Changes {
public:
    void add(const kmipkit::agility::Change& change) {
        {
            const std::lock_guard lock(mutex_);
            told_.push_back(change);
        }
        arrived_.notify_one();
    }

    /// Waits for the next change, which must be of `kind`.
    kmipkit::agility::Change expect(kmipkit::agility::Change::Kind kind) {
        std::unique_lock lock(mutex_);
        if (!arrived_.wait_for(lock, std::chrono::seconds(10), [&] { return !told_.empty(); })) {
            throw std::runtime_error("expected " + change_name(kind) + ", and the store told nothing");
        }
        auto change = std::move(told_.front());
        told_.pop_front();
        if (change.kind != kind) {
            throw std::runtime_error(
                "expected " + change_name(kind) + ", and the store told " +
                change_name(change.kind) + ": " + change.message);
        }
        return change;
    }

private:
    std::mutex mutex_;
    std::condition_variable arrived_;
    std::deque<kmipkit::agility::Change> told_;
};

} // namespace examples
