#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/agility/check.hpp"
#include "kmipkit/agility/policy.hpp"
#include "kmipkit/secret.hpp"

namespace kmipkit::agility {

namespace detail {
struct CentralState;
} // namespace detail

/// How a central server starts. Required: the folder; a certificate, in one of three ways
/// (`certificate_file` with `key_file`, `certificate_pem` with `key_pem`, or `pkcs12`); and the
/// authorities of the clients (`ca_file`, `ca_pem` or both). Every other setting has a default,
/// which zero, or none, is.
struct CentralOptions {
    /// The folder of the policies.
    std::string folder{};
    /// The server's certificate, a PEM file.
    std::string certificate_file{};
    /// Its key, a PEM file. If it is encrypted, `key_passphrase` is its passphrase.
    std::string key_file{};
    /// The authorities of the clients' certificates, a PEM file: every client shows a certificate.
    std::string ca_file{};
    /// Where it listens; `0.0.0.0:5696` by default. Port 0 is any free port.
    std::optional<std::string> address{};
    /// How often it reads the folder; every second by default.
    std::chrono::milliseconds every{0};
    /// How often it asks each client something; every 10 seconds by default.
    std::chrono::milliseconds ping_every{0};
    /// Publish only policies signed by one of these; empty: no signature is asked for.
    std::vector<TrustedKey> signed_by{};
    /// The assignments; `clients.yaml` in the folder by default.
    std::optional<std::string> clients_file{};
    /// The state folder; `.state` in the folder by default.
    std::optional<std::string> state_folder{};
    /// TLS handshakes at once; 64 by default.
    std::size_t handshakes{0};
    /// Those from one address; 8 by default.
    std::size_t handshakes_per_address{0};
    /// How long a handshake may take; 5 seconds by default.
    std::chrono::milliseconds handshake_timeout{0};
    /// Connections open at once; 2048 by default.
    std::size_t max_connections{0};
    /// The oldest TLS accepted from whoever connects: one that offers only older versions fails
    /// the handshake. None: TLS 1.2. From 1.2.0 on, as `message_timeout`.
    std::optional<TlsVersion> minimum_tls_version{};
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax
    /// (`"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"`). Whoever connects and shares none fails the
    /// handshake; with a list OpenSSL does not accept, `CentralServer::start` throws
    /// `Status::Configuration`. None: those of Mozilla's "intermediate" configuration for servers
    /// (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are another
    /// setting, `cipher_suites`. From 1.2.0 on, as `message_timeout`.
    std::optional<std::string> cipher_list{};
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax (`"TLS_AES_256_GCM_SHA384"`). None:
    /// `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`. From 1.2.0
    /// on, as `message_timeout`.
    std::optional<std::string> cipher_suites{};
    /// How long a whole message may take on a connection, from its first byte to its last,
    /// however its bytes are spread; 120 seconds by default. Past it the connection is closed, so
    /// that whoever sends a byte now and then cannot hold it. From 1.2.0 on: with a
    /// kmipkit_agility_c older than 1.1.0, which would ignore it, `CentralServer::start` throws
    /// `Status::Configuration`.
    std::chrono::milliseconds message_timeout{0};
    /// The certificate, and the chain after it, in memory (PEM), with `key_pem`. From 1.4.0 on,
    /// with kmipkit_agility_c 1.3.0 or later, as every field after it.
    std::vector<std::uint8_t> certificate_pem{};
    /// Its key, in memory (PEM).
    Secret key_pem{};
    /// The certificate, its chain and its key as a PKCS#12 archive.
    Secret pkcs12{};
    /// The password of the archive; none is an empty one.
    std::optional<Secret> pkcs12_password{};
    /// The passphrase of the key, if it is encrypted. An encrypted key without it is an error of
    /// `CentralServer::start`: nothing asks for it on the terminal.
    std::optional<Secret> key_passphrase{};
    /// The authorities of the clients' certificates, in memory (PEM).
    std::vector<std::uint8_t> ca_pem{};
};

/// A central server of policies (docs/agility/central-server.md): it serves the policies of its
/// folder to the programs `clients.yaml` names, by the Common Name of their certificates, and
/// pushes each new version. It serves on threads of its own until it is closed or destroyed.
/// Move-only.
class CentralServer {
public:
    /// Starts it: it reads the folder and `clients.yaml`, and fails if they cannot be published,
    /// or if it cannot listen.
    [[nodiscard]] static CentralServer start(const CentralOptions& options);

    CentralServer(const CentralServer&) = delete;
    CentralServer& operator=(const CentralServer&) = delete;
    CentralServer(CentralServer&&) noexcept = default;
    CentralServer& operator=(CentralServer&&) noexcept = default;
    ~CentralServer() noexcept = default;

    /// Stops it: the port is released, the connections that listen are closed. Closing twice does
    /// nothing.
    void close() noexcept;

    /// Where it listens (`127.0.0.1:5696`): with port 0 asked for, the port given.
    [[nodiscard]] std::string address() const;
    [[nodiscard]] std::uint16_t port() const;

    /// Reads the folder now, as it does every so often, and pushes what changed: the names of the
    /// policies with a new version.
    std::vector<std::string> refresh() const;

    /// What it knows now, in the JSON of its `status.json`: the policies and their state, each
    /// program and the state of each of its policies there.
    [[nodiscard]] std::string status() const;

    /// Asks the programs that listen, and whose Common Name matches `cn` (`*` stands for any
    /// text), whether the KMSs they registered (`Store::check_with`) can make the keys of
    /// `policy`, the text of a policy that need not be published nor signed. No program applies
    /// it. The answers are waited for `wait`, an hour at most; zero does not wait. One answer for
    /// each program, in the order of the names. Throws `Status::InvalidPolicy`.
    [[nodiscard]] std::vector<CheckAnswer> check(
        std::string_view policy, std::string_view cn, std::chrono::milliseconds wait) const;

private:
    explicit CentralServer(std::shared_ptr<detail::CentralState> state) noexcept
        : state_(std::move(state)) {}

    std::shared_ptr<detail::CentralState> state_;
};

// The commands of whoever administers a central server's folder. A policy is never deleted:
// deprecated, it is no longer applied.

/// Checks `folder` as a central server would publish it, without starting anything: each file,
/// that no two say the same name, the assignments (`clients_file`; `clients.yaml` in the folder by
/// default), that one of `signed_by` signed each if there are any, and with the server's state
/// folder, that no serial goes down. One line per mistake, as a compiler writes them; none if it
/// can be published.
[[nodiscard]] std::vector<std::string> validate(
    std::string_view folder,
    std::optional<std::string_view> clients_file = std::nullopt,
    const std::vector<TrustedKey>& signed_by = {},
    std::optional<std::string_view> state_folder = std::nullopt);

/// Deprecates the policy `name` of `folder`: a new version of its file, with `deprecated: true`
/// and its serial raised by one. A signed file is signed again with `signing`. The file written.
/// Throws `Status::Failed` if it cannot be written.
std::string deprecate(
    std::string_view folder,
    std::string_view name,
    const std::optional<SigningKey>& signing = std::nullopt);

/// Restores the deprecated policy `name` of `folder`, as `deprecate` deprecates it.
std::string restore(
    std::string_view folder,
    std::string_view name,
    const std::optional<SigningKey>& signing = std::nullopt);

/// Has the central server that runs with the state folder `state_folder`, in this process or
/// another, do what `CentralServer::check` does, as the command `kmipkit-agility-server check`:
/// the question is left in that folder, where the caller must be able to write. Throws
/// `Status::Failed` if the policy is not valid or no server answers.
[[nodiscard]] std::vector<CheckAnswer> check_with_server(
    std::string_view state_folder,
    std::string_view policy,
    std::string_view cn,
    std::chrono::milliseconds wait);

} // namespace kmipkit::agility
