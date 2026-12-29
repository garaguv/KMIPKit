#pragma once

// What the tests of the package share, on top of the harness of the core's tests.

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <test_harness.hpp>

#include <kmipkit/agility/agility.hpp>

namespace kmipkit::agility::test {

using kmipkit::test::TestServer;

/// The fake server, one for each program of tests. The server `identity_ports[2]`, which says it
/// is a KMS no profile is of, makes key pairs, signs, and authenticates what it encrypts;
/// `forgets_output_port` is the same, but does not keep the output of one request for another of
/// its message, as Cosmian KMS.
inline TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

inline std::uint16_t pairs() { return server().identity_ports.at(2); }

/// The port of a server of `kind`, a new one each time.
inline std::uint16_t another_port(const std::string& kind) {
    const std::string line = server().ask_server(kind);
    return static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1)));
}

/// Of one that is an authority: two certificates it signed, the first of which ends in 10 days, and
/// one that cannot be read.
inline std::uint16_t certificates_port() { return another_port("certificates"); }

inline std::string file(const char* name) { return (server().dir / name).string(); }

/// Options for the server at `port` (0: the first), with `hook`.
inline ClientOptions options(std::uint16_t port, RequestHook hook) {
    ClientOptions options = server().tls_options(port);
    options.timeout = std::chrono::seconds(10);
    options.request_hook = std::move(hook);
    return options;
}

/// A connection of a store to `port`, as the program "client".
inline Connection connection(std::uint16_t port) {
    return {
        .host = "localhost",
        .port = port,
        .ca_file = file("ca.pem"),
        .certificate_file = file("client.pem"),
        .key_file = file("client.key"),
    };
}

// Two pairs made for these tests alone: they protect nothing.
inline constexpr const char* kPrivate = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZdpW6PLwffPgfoiR
2PanIMI5HApDHxFr1+5extNNizChRANCAASCzq3guG4pimhDyayvb7ExV/zdW2qr
zKiYIx8RyBo3ED7TrBg7HhK0HUgRMxvX4pbPgh+zm+Q3ziOnoM9tK/uU
-----END PRIVATE KEY-----
)";
inline constexpr const char* kPublic = R"(-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgs6t4LhuKYpoQ8msr2+xMVf83Vtq
q8yomCMfEcgaNxA+06wYOx4StB1IETMb1+KWz4Ifs5vkN84jp6DPbSv7lA==
-----END PUBLIC KEY-----
)";

inline constexpr const char* kOtherPrivate = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwBR46G0ssy/2TdO7
ElzWGZQW1vFqICNMfHO2pnxaCMShRANCAARFlBKVj3u2oBjCRLRy1UvlirUEhnqv
aBqov1Ztb8BTeM+tRJj5XGvfkX8zJYxNqxvOhQtVkOtwqGMLOgXUdNdg
-----END PRIVATE KEY-----
)";
inline constexpr const char* kOtherPublic = R"(-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERZQSlY97tqAYwkS0ctVL5Yq1BIZ6
r2gaqL9WbW/AU3jPrUSY+Vxr35F/MyWMTasbzoULVZDrcKhjCzoF1HTXYA==
-----END PUBLIC KEY-----
)";

/// A new folder, removed at the end.
class Folder {
public:
    Folder() {
        static int count = 0;
        path_ = server().dir / ("folder-" + std::to_string(++count));
        std::filesystem::create_directories(path_);
    }
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    ~Folder() noexcept {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] std::string string() const { return path_.string(); }
    [[nodiscard]] std::string in(std::string_view name) const { return (path_ / name).string(); }

private:
    std::filesystem::path path_;
};

inline std::string read(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + path.string());
    }
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

inline void write(const std::filesystem::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    if (!out) {
        throw std::runtime_error("cannot write " + path.string());
    }
}

/// Puts the policy `text` in `folder`, as a whole.
inline void put(const std::filesystem::path& folder, std::string_view text) {
    write(folder / ".payments.yaml.new", text);
    // Windows refuses to replace a file while the store reads it.
    std::error_code failed;
    for (int tries = 0; tries < 100; ++tries) {
        std::filesystem::rename(folder / ".payments.yaml.new", folder / "payments.yaml", failed);
        if (!failed) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::filesystem::filesystem_error("cannot replace the policy", failed);
}

/// A version of the policy payments that denies `denied`.
inline std::string version(int serial, std::string_view denied) {
    return "format: 1\nname: payments\nserial: " + std::to_string(serial) +
        "\nrules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [" +
        std::string(denied) + "]\n";
}

/// A central server of `folder`, with the policy payments given to the program "client".
inline CentralServer central(const std::string& folder) {
    put(folder, version(1, "DES"));
    write(std::filesystem::path(folder) / "clients.yaml",
          "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    // What changes is seen by refresh(), and not before.
    return CentralServer::start({
        .folder = folder,
        .certificate_file = file("server.pem"),
        .key_file = file("server.key"),
        .ca_file = file("ca.pem"),
        .address = "127.0.0.1:0",
        .every = std::chrono::hours(1),
    });
}

/// The error of `status` that `body` throws.
template <typename Body>
AgilityError fails(Status status, Body&& body) {
    try {
        body();
    } catch (const AgilityError& error) {
        if (error.status() != status) {
            throw kmipkit::test::AssertionFailed(
                std::string("another error: ") +
                std::to_string(static_cast<std::uint32_t>(error.status())) + ", " + error.what());
        }
        return error;
    }
    throw kmipkit::test::AssertionFailed("no error was thrown");
}

inline bool contains(std::string_view text, std::string_view part) {
    return text.find(part) != std::string_view::npos;
}

inline std::string replaced(std::string text, std::string_view from, std::string_view to) {
    for (std::size_t at = text.find(from); at != std::string::npos;
         at = text.find(from, at + to.size())) {
        text.replace(at, from.size(), to);
    }
    return text;
}

inline spec::Operation operation_of(const Item& message) {
    return static_cast<spec::Operation>(*message.find(Tag::Operation)->as_enumeration());
}

/// A guard and a client of it, whose hook keeps the operation of each message, and asks `before`
/// first if there is one.
struct Connected {
    Connected(std::uint16_t port, const Policy& policy)
        : guard(policy, Mode::Enforce),
          client(Client::connect(options(port, [this, hook = guard.hook()](Item message) {
              if (before) {
                  if (auto verdict = before(message)) {
                      return std::move(*verdict);
                  }
              }
              sent.push_back(operation_of(message));
              items.push_back(message.children_with(Tag::BatchItem).size());
              return hook(std::move(message));
          }))) {}

    /// An Active key, or pair, of `recipe`: its identifier.
    Id make(std::string_view recipe, std::string_view name) {
        const Created made = guard.create_key(client, recipe, name);
        client.activate(made.unique_identifier).send();
        if (made.public_key) {
            client.activate(*made.public_key).send();
        }
        sent.clear();
        return made.unique_identifier;
    }

    [[nodiscard]] std::ptrdiff_t count(spec::Operation operation) const {
        return std::count(sent.begin(), sent.end(), operation);
    }

    std::vector<spec::Operation> sent{};
    std::vector<std::size_t> items{};
    std::function<std::optional<Verdict>(const Item&)> before{};
    Guard guard;
    Client client;
};

/// An asynchronous pool to `port` whose hook runs `during`, if any, and then asks `guard`.
inline AsyncPool pool_of(
    const Guard& guard, std::uint16_t port, std::function<void(spec::Operation)> during = {}) {
    return AsyncPool::open(
        options(port, [during = std::move(during), hook = guard.hook()](Item message) {
            if (during) {
                during(operation_of(message));
            }
            return hook(std::move(message));
        }),
        2);
}

/// Does the task to its end with `client`.
template <typename T>
T by_hand(Steps<T> steps, Client& client) {
    for (std::vector<Step> asked = steps.next(); !asked.empty(); asked = steps.next()) {
        if (asked.size() == 1) {
            try {
                steps.answer(std::visit(
                    [&](const auto& request) { return client.send_raw(request); },
                    asked.front().request));
            } catch (const Error&) {
                steps.fail(); // The server may have to refuse it.
            }
            continue;
        }
        Batch batch = client.batch();
        std::vector<std::function<void(const BatchResults&)>> answers;
        const auto add = [&](const auto& request, bool ephemeral) {
            const auto receipt = batch.add(request);
            if (ephemeral) {
                batch.ephemeral(receipt);
            }
            answers.emplace_back(
                [&steps, receipt](const BatchResults& results) { steps.answer(results.get(receipt)); });
        };
        for (const Step& step : asked) {
            if (const auto* decrypt = std::get_if<DecryptRequest>(&step.request)) {
                add(*decrypt, step.ephemeral);
            } else {
                add(std::get<EncryptRequest>(step.request), step.ephemeral);
            }
        }
        const BatchResults results = batch.send();
        for (const auto& answer : answers) {
            answer(results);
        }
    }
    return steps.result();
}

} // namespace kmipkit::agility::test
