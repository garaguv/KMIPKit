#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <kmipkit/client.hpp>
#include <kmipkit/enums.hpp>
#include <kmipkit/options.hpp>

namespace kmipkit::agility {

/// How a store connects to a KMIP server or a central server: a connection of the store's own,
/// apart from the program's clients. Either `options`, or the fields before it, which are those of
/// TTLV over mutual TLS: `certificate_file` and `key_file` are then required.
struct Connection {
    /// The server's host name.
    std::string host{};
    /// The port; 0 for 5696.
    std::uint16_t port{0};
    /// The authority that signed the server's certificate, a PEM file; none for the system's.
    std::optional<std::string> ca_file{};
    /// The client's certificate, a PEM file.
    std::string certificate_file{};
    /// Its key, a PEM file.
    std::string key_file{};
    /// The KMIP version; none for the library's default.
    std::optional<Version> version{};
    /// A server profile (docs/profiles.md): the product (`"Cosmian KMS"`); none for standard
    /// KMIP. The library has its own profiles: see `load_profile`.
    std::optional<std::string> profile_product{};
    /// The version of the product (`"5.30.0"`).
    std::optional<std::string> profile_version{};
    /// How long a request may take; zero for 30 seconds.
    std::chrono::milliseconds timeout{0};
    /// The whole options of a client of the core, in place of every other field: HTTPS, JSON, XML,
    /// a certificate from memory or in PKCS #12, a user name and a password, and the rest. They
    /// may have a trace and a request hook, from 1.6.0 on: a client is made of them for each
    /// connection. Their profile and their vendors are those built in, or loaded with `load_profile`
    /// and `LoadedVendors`.
    std::optional<ClientOptions> options{};
    /// A client of the core, connected already, in place of every other field, for a
    /// `ConnectionFunction`: any, also one over a transport of the program (`Client::over`), with its
    /// trace, its request hook and its credentials. The client is the store's, which closes it: it
    /// has to be a new one each time, and to the program it is closed from then on. For a central
    /// server it is one that `Client::serve` would take: not over HTTPS, nor with a connection for
    /// each request. From 1.6.0 on.
    std::shared_ptr<Client> client{};
};

/// Gives the connection of the moment: a store calls it for each connection it opens, so a
/// password, a certificate in memory or a host can change while the store lives.
///
/// It is called on the thread that opens the connection: the program's (`Store::refresh`, the first
/// `Store::guard`) or one of the library's, maybe two at once. If it throws, the store does not
/// connect, and says why with the text of the exception, also in the logs: it must have no password.
/// The store waits for it, also to be closed: give a limit to what it waits for. Inside it,
/// `refresh`, `guard` and `check_with` of its store throw `Status::InvalidArgument`. It is destroyed
/// once the store is freed. From 1.5.0 on.
using ConnectionFunction = std::function<Connection()>;

/// Loads the server profile in the file `path` (docs/profiles/format.md) into the agility
/// library, for `Connection::profile_product`. Each library has its own: a profile loaded with
/// the core's `Profile::load` is not seen here, so a program that needs one in both loads it in
/// both. Throws `Status::InvalidArgument`, and why, if it cannot be read or is refused.
void load_profile(std::string_view path);

/// Loads a server profile from its text, as `load_profile` does from a file.
void load_profile_text(std::string_view text);

/// What the products of vendors add to KMIP (vendors/README.md) loaded into the agility library, for
/// the vendors of `Connection::options`. Each library has its own: one loaded with the core's
/// `kmipkit::load_vendor` is not seen here, so a program that needs one in both loads it in both.
/// From 1.6.0 on.
struct LoadedVendors {
    /// Loads the product in the file `path`, a `vendor.yaml`. Throws `Status::InvalidArgument`, and
    /// all that is wrong, if it cannot be read or is refused.
    static void load(std::string_view path);

    /// Loads it from the text of a `vendor.yaml`, as `load` does from a file.
    static void load_text(std::string_view text);
};

} // namespace kmipkit::agility
