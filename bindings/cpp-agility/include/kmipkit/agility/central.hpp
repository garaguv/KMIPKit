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

/// What a central server does unless told otherwise: how often it reads its folder
/// (`CentralOptions::every`).
inline constexpr std::chrono::milliseconds kDefaultEvery{1000};
/// How often it asks each client whether it is there.
inline constexpr std::chrono::milliseconds kDefaultPing{10'000};
/// Its TLS handshakes at once.
inline constexpr std::size_t kDefaultHandshakes = 64;
/// Those from one address.
inline constexpr std::size_t kDefaultHandshakesPerAddress = 8;
/// How long a handshake may take.
inline constexpr std::chrono::milliseconds kDefaultHandshakeTimeout{5000};
/// Its connections open at once.
inline constexpr std::size_t kDefaultMaxConnections = 2048;
/// Those with one Common Name.
inline constexpr std::size_t kDefaultMaxConnectionsPerClient = 256;
/// The largest answer to a check it reads, in bytes.
inline constexpr std::size_t kDefaultMaxMessageSize = 2 * 1024 * 1024;
/// The file of the assignments, in the folder of the policies.
inline constexpr std::string_view kClientsFile = "clients.yaml";
/// The state folder, in the folder of the policies.
inline constexpr std::string_view kStateFolder = ".state";
/// The file of the status, in the state folder.
inline constexpr std::string_view kStatusFile = "status.json";

/// How a central server starts. Required: the folder; a certificate, in one of three ways
/// (`certificate_file` with `key_file`, `certificate_pem` with `key_pem`, or `pkcs12`); and the
/// authorities of the clients (`ca_file`, `ca_files`, `ca_pem` or several). Every other setting has a default,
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
    /// Publish only policies signed by one of these; empty: no signature is asked for. A program
    /// that reads its keys from somewhere has to look at whether it has any.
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
    /// that whoever sends a byte now and then cannot hold it. From 1.2.0 on. Negative: no bound
    /// beyond `timeout` (from 1.4.0 on).
    std::chrono::milliseconds message_timeout{0};
    /// The certificate, and the chain after it, in memory (PEM), with `key_pem`. From 1.4.0 on,
    /// as every field after it.
    std::optional<std::vector<std::uint8_t>> certificate_pem{};
    /// Its key, in memory (PEM).
    std::optional<Secret> key_pem{};
    /// The certificate, its chain and its key as a PKCS#12 archive.
    std::optional<Secret> pkcs12{};
    /// The password of the archive; none is an empty one.
    std::optional<Secret> pkcs12_password{};
    /// The passphrase of the key, if it is encrypted. An encrypted key without it is an error of
    /// `CentralServer::start`: nothing asks for it on the terminal.
    std::optional<Secret> key_passphrase{};
    /// The authorities of the clients' certificates, in memory (PEM).
    std::optional<std::vector<std::uint8_t>> ca_pem{};
    /// How long to wait for each read and write on a connection, and so for the next request of a
    /// program; 30 seconds by default. Negative: for ever.
    std::chrono::milliseconds timeout{0};
    /// How long each wait for a connection lasts before the server waits again; 5 minutes by
    /// default. Negative: for as long as it takes.
    std::chrono::milliseconds accept_timeout{0};
    /// The largest answer of a program to a check that is read, in bytes; 2 MiB by default.
    /// Anything else that a program sends has 64 KiB at most (from 1.6.0 on).
    std::size_t max_message_size{0};
    /// The deepest nesting accepted, at most 128; 64 by default.
    std::size_t max_depth{0};
    /// Connections open at once with one Common Name; 256 by default. Past it, a new one is
    /// closed. The copies of a program that share a certificate are one client. From 1.6.0 on.
    std::size_t max_connections_per_client{0};
    /// The certificate revocation lists (CRL), a PEM file, in which the certificate of each client,
    /// and those of its chain, are looked for: a revoked one is not let in. The file is read again
    /// for each connection, and while it cannot be used, or its *Next Update* has passed, nobody is
    /// let in. None: nothing is looked for. From 1.6.0 on, as every field after it.
    std::optional<std::string> crl_file{};
    /// The lists in memory (PEM), those of the server while it runs; with `crl_file`, all count.
    std::optional<std::vector<std::uint8_t>> crl_pem{};
    /// Lets in only the clients whose certificate is for one of these names, a host name or an IP
    /// address. Empty: any that the authorities signed.
    std::vector<std::string> server_names{};
    /// Looks for the `server_names` in the *Common Name* too, of a certificate that has no host name in
    /// its *Subject Alternative Name*. False: it does not count. From 2.0.0 on.
    bool allow_common_name{false};
    /// The most items of a message of a client, counting each structure and each field; 16,384 by
    /// default.
    std::size_t max_message_items{0};
    /// More files like `ca_file`: the authorities of all of them count.
    std::vector<std::string> ca_files{};
    /// More files like `crl_file`, each read again as it is: the lists of all of them count.
    std::vector<std::string> crl_files{};
};

/// The last version of a policy that a central server sent to a program, and its answer.
struct Delivery {
    /// What a program answered when it was sent a version of a policy.
    enum class Answer {
        /// It is in force there.
        Applied,
        /// It refused it: invalid, not signed, older than the version in force, or below its floor.
        Refused,
        /// It could not be sent, or the answer read: the connection ended.
        Failed,
        /// The policy is no longer given to it, and it keeps it: signatures, or another policy
        /// needs it.
        Kept,
        /// An answer of a newer library that this package does not know.
        Other,
    };

    /// The name of the policy.
    std::string policy{};
    /// The *Unique Identifier* of the version sent, the `version` of that policy in
    /// `CentralServer::status`.
    std::string object{};
    Answer answer{Answer::Other};
    /// Why; none if it is `Answer::Applied`. The program may have written it: escape its control
    /// characters before a terminal or a log sees it.
    std::optional<std::string> why{};

    bool operator==(const Delivery&) const = default;
};

/// A policy that a central server gives (`CentralServer::policies`). From 1.4.0 on.
struct PublishedPolicy {
    std::string name{};
    /// Of the version it gives: the `object` of a `Delivery`.
    std::string unique_identifier{};
};

/// What a central server knows of a connection (`CentralServer::clients`).
struct ClientReport {
    /// Its number, from 1, in the order they were accepted.
    std::uint64_t number{0};
    /// The subject of the client's certificate (`CN=payments, O=Example`).
    std::string identity{};
    /// From where it connected, host and port; none if it is not known.
    std::optional<std::string> address{};
    /// Whether the connection is open.
    bool connected{false};
    /// Whether new versions are pushed on it.
    bool listening{false};
    /// The policies `clients.yaml` gives it; none if no line matches it: it is refused.
    std::optional<std::vector<std::string>> policies{};
    /// The last version of each policy sent, and the answer.
    std::vector<Delivery> deliveries{};
    /// The library's JSON of it, as it was read: the document that every language gives (from 1.6.0
    /// on). It is not compared.
    std::string json{};

    bool operator==(const ClientReport& other) const {
        return number == other.number &&
            identity == other.identity &&
            address == other.address &&
            connected == other.connected &&
            listening == other.listening &&
            policies == other.policies &&
            deliveries == other.deliveries;
    }
};

/// A policy that a central server publishes (`CentralStatus`).
struct PolicyStatus {
    std::string name{};
    /// The *Unique Identifier* of the version published.
    std::string version{};
    std::uint64_t serial{0};
    /// Whether that version says `deprecated: true`.
    bool deprecated{false};
    /// When it was published.
    std::chrono::sys_seconds since{};

    bool operator==(const PolicyStatus&) const = default;
};

/// Where a program stands with a policy (`ClientStatus`).
struct PolicyStanding {
    enum class State {
        /// The version published is in force there.
        Applied,
        /// The version published says `deprecated: true`, and the policy is no longer applied there.
        Deprecated,
        /// It refused the version published.
        Refused,
        /// It is no longer given it, and keeps it: signatures, or another policy needs it.
        Kept,
        /// It has not answered for the version published yet.
        Pending,
        /// A state of a newer library that this package does not know.
        Other,
    };

    /// The name of the policy.
    std::string policy{};
    State state{State::Other};
    /// Why, if it is `State::Refused` or `State::Kept`. The program may have written it: escape its
    /// control characters before a terminal or a log sees it.
    std::optional<std::string> why{};

    bool operator==(const PolicyStanding&) const = default;
};

/// Its name: `"APPLIED"`.
[[nodiscard]] std::string_view to_string(PolicyStanding::State state) noexcept;

/// A program, as one of its connections shows it (`CentralStatus`).
struct ClientStatus {
    /// The number of the connection.
    std::uint64_t number{0};
    /// The subject of its certificate.
    std::string identity{};
    /// The Common Name of its certificate.
    std::optional<std::string> cn{};
    /// The line of `clients.yaml` that decides for it, from 1; none if no line matches: it is
    /// refused.
    std::optional<std::uint64_t> line{};
    /// Whether the connection is open.
    bool connected{false};
    /// Since when it is connected or, once it ended, since when it is gone.
    std::chrono::sys_seconds since{};
    /// Each policy it is given, or keeps, and where it stands.
    std::vector<PolicyStanding> policies{};

    bool operator==(const ClientStatus&) const = default;
};

/// What a central server knows, read from the JSON of `CentralServer::status` or of its
/// `status.json`. From 1.4.0 on.
struct CentralStatus {
    /// Each policy published, by name.
    std::vector<PolicyStatus> policies{};
    /// Each program that listens or listened, and each refused.
    std::vector<ClientStatus> clients{};
    /// What is wrong now: files left out, assignments not put in force.
    std::vector<std::string> problems{};
    /// Whether something needs a person, as the library says it: a problem, a program that no line
    /// of `clients.yaml` names, a policy that a program refused, or a status written over 60
    /// seconds ago (from 1.6.0 on).
    bool has_trouble{false};
    /// When it was written: the server writes its file every 10 seconds. None in the file of a
    /// server older than 1.6.0.
    std::optional<std::chrono::sys_seconds> written{};

    /// The status that `json` says. Throws `Status::InvalidArgument` if it is not one.
    [[nodiscard]] static CentralStatus of(std::string_view json);

    bool operator==(const CentralStatus&) const = default;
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

    /// Where it listens (`127.0.0.1:5696`): with port 0 asked for, the port given. A closed one
    /// still says it, and its port (from 1.4.0 on).
    [[nodiscard]] std::string address() const;
    [[nodiscard]] std::uint16_t port() const;

    /// Reads the folder now, as it does every so often, and pushes what changed: the names of the
    /// policies with a new version.
    std::vector<std::string> refresh() const;

    /// The policies it gives, by name, the deprecated ones too. From 1.4.0 on.
    [[nodiscard]] std::vector<PublishedPolicy> policies() const;

    /// What it knows now, in the JSON of its `status.json`: the policies and their state, each
    /// program and the state of each of its policies there. The `identity` and the `why` of a
    /// program are text that it chose: escape them before a terminal or a log sees them.
    [[nodiscard]] std::string status() const;

    /// What it knows of each connection, those open and the last 256 that ended, in the order they
    /// were accepted: from where each program connects, whether it listens, and the version of
    /// each policy it was sent. From 1.4.0 on.
    [[nodiscard]] std::vector<ClientReport> clients() const;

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
