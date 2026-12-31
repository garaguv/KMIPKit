#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/request_hook.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

struct kmip_options;

namespace kmipkit {

/// Configuration for opening a `Client`, `Pool`, or `AsyncPool`.
///
/// Supports both C++20 designated initializers and fluent builder methods.
struct ClientOptions {
    std::string host{};
    /// None: 5696. Zero is refused.
    std::optional<std::uint16_t> port{};

    std::optional<std::string> ca_file{};
    /// More files like `ca_file`: those of all of them are trusted. From 1.5.0 on.
    std::vector<std::string> ca_files{};
    std::optional<std::vector<std::uint8_t>> ca_pem{};
    std::optional<std::string> certificate_file{};
    std::optional<std::string> key_file{};
    std::optional<std::vector<std::uint8_t>> certificate_pem{};
    std::optional<Secret> key_pem{};
    std::optional<Secret> key_passphrase{};
    std::optional<Secret> pkcs12{};
    std::optional<Secret> pkcs12_password{};

    std::optional<std::string> server_name{};
    bool insecure_skip_verification{false};
    /// Take by its *Common Name* a certificate that has no host name in its *Subject Alternative
    /// Name*, for a server with an old one. False: the name of the server is looked for only in the
    /// second, as RFC 9525 says, and such a certificate is a `TlsError` that says so. From 2.0.0 on.
    bool allow_common_name{false};
    std::optional<std::string> cipher_list{};
    std::optional<std::string> cipher_suites{};
    /// The key exchange groups to offer, in order of preference, in OpenSSL's syntax:
    /// `"X25519MLKEM768:x25519"`. None: OpenSSL's list. A hybrid post-quantum group needs
    /// OpenSSL 3.5 or later; one this OpenSSL does not have is a `ConfigurationError` when
    /// connecting. `Client::tls_details` says which one TLS agreed on.
    std::optional<std::string> groups{};
    /// The signature algorithms of the TLS handshake, in order of preference, by the names OpenSSL
    /// gives them: `"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"`. They are those the server may
    /// sign with, and those this client signs with if it has a certificate; TLS announces them for
    /// the signatures of the certificates too. None: OpenSSL's list. `mldsa87` and its like need
    /// OpenSSL 3.5 or later; a name this OpenSSL does not have is a `ConfigurationError` when
    /// connecting, which says which. From 1.5.0 on.
    std::optional<std::string> signature_algorithms{};
    /// A PEM file with the certificate revocation lists (CRL) that say whether the server's
    /// certificate, or one of its chain, was revoked: one of each authority of the chain, the
    /// root's included, one after another. None: nothing is checked. With a file, a certificate that
    /// was revoked does not connect, and neither does one whose authority has no list in it, or one out
    /// of date or signed by somebody else. The file is read again for each connection that is
    /// opened; the library never downloads a list. With `insecure_skip_verification` nothing is
    /// checked. From 1.5.0 on.
    std::optional<std::string> crl_file{};
    /// The same as `crl_file`, in memory: one list or several, one after another. With both, the
    /// lists of both count. An empty one is refused, not taken for none. They are those of the client,
    /// or of the pool, for as long as it lives: with new ones the program makes another. From 1.5.0
    /// on.
    std::optional<std::vector<std::uint8_t>> crl_pem{};
    std::optional<TlsVersion> minimum_tls_version{};
    std::optional<TlsVersion> maximum_tls_version{};

    bool https{false};
    /// The path of the HTTPS requests: it turns `https` on by itself. None: `/kmip`.
    std::optional<std::string> https_path{};
    Encoding encoding{Encoding::Ttlv};
    /// The versions of KMIP to agree on with the server, which is asked which of them it has, also
    /// if there is one. Empty: every one of the library. `version` asks nothing.
    std::vector<Version> versions{};
    /// The version of KMIP to speak, without asking the server whether it has it: one that does
    /// not refuses the first request. `versions` does nothing then. None: one is agreed on. From
    /// 1.5.0 on.
    std::optional<Version> version{};

    std::optional<std::chrono::milliseconds> timeout{};
    std::optional<std::chrono::milliseconds> connect_timeout{};
    std::optional<std::chrono::milliseconds> exchange_timeout{};
    /// How long `Pool::acquire` waits for a connection. None: until 30 seconds pass without any coming
    /// back; negative: for as long as it takes; zero does not wait.
    std::optional<std::chrono::milliseconds> pool_wait{};
    std::size_t max_message_size{0};
    std::size_t max_depth{0};
    /// The most items a message may have, counting each structure and each field. 0: the default,
    /// 262,144, or one for each 64 bytes of `max_message_size` if that is more. From 1.6.0 on.
    std::size_t max_message_items{0};

    std::optional<std::string> username{};
    std::optional<Secret> password{};
    /// More credentials sent with every request, of any type (device, attestation, one-time password,
    /// ticket...): *Credential* structures, sent after that of `username`. Every connection made with
    /// these options sends them: those of a pool, synchronous or asynchronous, and those opened again.
    std::vector<Item> credentials{};

    std::vector<Vendor> vendors{};
    std::optional<ConnectionMode> connection{};
    std::optional<RetryPolicy> retry{};
    std::optional<RetryPolicy> connect_retry{};
    /// Fields of the header of every request, such as the *Maximum Response Size*, but of those
    /// that agree on the version. A call or a batch may say others. From 1.4.0 on.
    std::optional<HeaderFields> header_fields{};
    TraceCallback trace{};
    /// Asked about every request message before it leaves: to send it, refuse it (the call throws
    /// `RefusedError` and nothing is sent) or send it with fields added. Every client of a pool
    /// asks it. Empty: nothing is asked.
    RequestHook request_hook{};

    std::optional<std::string> profile_product{};
    std::optional<std::string> profile_version{};

    std::optional<TagNames> tag_names{};
    std::optional<EnumerationNames> enumeration_names{};
    std::optional<MaskNames> mask_names{};
    std::optional<ExtensionNames> extension_names{};
    std::optional<JsonNumbers> json_numbers{};
    std::optional<JsonDateTimes> json_date_times{};
    std::optional<StructureTypes> structure_types{};
    std::optional<XmlNamespace> xml_namespace{};
    std::optional<TextReading> text_reading{};
    std::optional<UnreadableAttributes> unreadable_attributes{};
    std::optional<Negotiation> negotiation{};
    std::optional<std::int64_t> keep_unread_answer{};
    std::optional<IdentifierCheck> identifier_check{};

    /// Make a whole TLS handshake for every connection. false: the connections of a client, or of a
    /// pool, after the first offer the server a TLS session of the ones before, for five minutes at
    /// most, and the handshake is shorter. A session is only for the same server and these same
    /// options, and with a revocation list none is offered. From 1.6.0 on.
    bool disable_tls_session_reuse{false};

    /// More files like `crl_file`, each read again as it is: the lists of all of them count. From
    /// 1.6.0 on.
    std::vector<std::string> crl_files{};

    /// Checks the settings of TLS without connecting: it reads the files and gives everything to
    /// OpenSSL, as `Client::connect` would, and keeps nothing. Nothing is sent and no name is looked
    /// up: the host is not needed. Throws `ConfigurationError` if one cannot be used, and
    /// `ErrorValues::setting` of its `values()` says which. Whether the server accepts them only
    /// connecting says. A private key that OpenSSL reads from a device, with a provider of its own, is asked
    /// for: its module is loaded, and may log in. From 1.5.0 on.
    void check_tls() const;

    /// Applies a `Profile` (product and optional version) to these options.
    ClientOptions& with_profile(const Profile& p) {
        profile_product = p.product();
        if (!p.version().empty()) {
            profile_version = p.version();
        }
        return *this;
    }

    /// Applies a `Settings` bundle to these options (set fields override existing ones).
    ClientOptions& with_settings(const Settings& s) noexcept {
        if (s.tag_names) tag_names = s.tag_names;
        if (s.enumeration_names) enumeration_names = s.enumeration_names;
        if (s.mask_names) mask_names = s.mask_names;
        if (s.extension_names) extension_names = s.extension_names;
        if (s.json_numbers) json_numbers = s.json_numbers;
        if (s.json_date_times) json_date_times = s.json_date_times;
        if (s.structure_types) structure_types = s.structure_types;
        if (s.xml_namespace) xml_namespace = s.xml_namespace;
        if (s.text_reading) text_reading = s.text_reading;
        if (s.unreadable_attributes) unreadable_attributes = s.unreadable_attributes;
        if (s.keep_unread_answer) keep_unread_answer = s.keep_unread_answer;
        if (s.identifier_check) identifier_check = s.identifier_check;
        return *this;
    }

    /// Overwrites secrets (private key PEM, passphrases, PKCS#12, passwords) with zeros.
    void wipe() noexcept {
        if (key_pem) key_pem->wipe();
        if (key_passphrase) key_passphrase->wipe();
        if (pkcs12) pkcs12->wipe();
        if (pkcs12_password) pkcs12_password->wipe();
        if (password) password->wipe();
        for (Item& credential : credentials) credential.wipe();
    }
};

/// Configuration for binding a server-request `Listener`.
struct ListenerOptions {
    /// Where to listen: `"0.0.0.0:5696"`. Required. With port 0 the system chooses one, which
    /// `Listener::port` says.
    std::string address{};
    std::optional<std::string> certificate_file{};
    std::optional<std::string> key_file{};
    std::optional<std::vector<std::uint8_t>> certificate_pem{};
    std::optional<Secret> key_pem{};
    std::optional<Secret> key_passphrase{};
    std::optional<Secret> pkcs12{};
    std::optional<Secret> pkcs12_password{};
    /// A PEM file with the authorities whose servers are accepted. EVERY certificate of theirs is,
    /// also the one of another client of the KMS, unless `server_names` says which. A revocation
    /// list in it is refused: it goes in `crl_file`.
    std::optional<std::string> ca_file{};
    /// More files like `ca_file`: those of all of them are accepted. From 1.5.0 on.
    std::vector<std::string> ca_files{};
    /// With no file of authorities either, the listener does not start.
    std::optional<std::vector<std::uint8_t>> ca_pem{};
    bool insecure_accept_anyone{false};
    /// Whether a listener with these options asks whoever connects for a certificate that its
    /// authorities sign: true unless `insecure_accept_anyone` is set. From 1.4.0 on.
    [[nodiscard]] bool verifies_clients() const noexcept { return !insecure_accept_anyone; }
    Encoding encoding{Encoding::Ttlv};
    bool https{false};
    /// The path of the HTTPS requests: it turns `https` on by itself. None: `/kmip`.
    std::optional<std::string> https_path{};
    /// How long to wait for a server to speak. None: 30 seconds; negative: for ever. Its TLS
    /// handshake has another limit, `handshake_timeout`.
    std::optional<std::chrono::milliseconds> timeout{};
    /// How long `Listener::accept` waits for a server to connect. None: 5 minutes; zero: it does
    /// not wait, and takes one that has already connected; negative: for ever.
    std::optional<std::chrono::milliseconds> accept_timeout{};
    /// How long the whole TLS handshake with a server that connected may take, however its reads
    /// and writes are spread: past it, the handshake fails and the connection is closed. None:
    /// `timeout`, and 30 seconds at most; negative: no bound beyond `timeout` for each read and
    /// write, and then `Listener::accept` makes one handshake after another: a server that says
    /// nothing holds the rest.
    std::optional<std::chrono::milliseconds> handshake_timeout{};
    std::size_t max_message_size{0};
    std::size_t max_depth{0};
    std::optional<Naming> naming{};
    /// How long a whole message may take on a connection, from its first byte to its last,
    /// however its bytes are spread: what is received, and the answer sent. Past it,
    /// `Connection::serve` throws a `TimeoutError` and the connection is closed. The wait for the
    /// next message is not in it: that is `timeout`. None: 120 seconds, or `timeout` if that is
    /// longer or for ever; negative: no bound beyond `timeout` for each read and
    /// write. From 1.2.0 on.
    std::optional<std::chrono::milliseconds> message_timeout{};
    /// The oldest TLS accepted from whoever connects: one that offers only older versions fails
    /// the handshake. None: TLS 1.2. From 1.2.0 on, as `message_timeout`.
    std::optional<TlsVersion> minimum_tls_version{};
    /// The TLS 1.2 ciphers accepted, in OpenSSL's syntax
    /// (`"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"`). Whoever connects and shares none fails the
    /// handshake; a list OpenSSL does not accept is a `ConfigurationError` of `Listener::bind`.
    /// None: those of Mozilla's "intermediate" configuration for servers (ECDHE and DHE with
    /// AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are another setting, `cipher_suites`.
    /// From 1.2.0 on, as `message_timeout`.
    std::optional<std::string> cipher_list{};
    /// The TLS 1.3 cipher suites accepted, in OpenSSL's syntax (`"TLS_AES_256_GCM_SHA384"`). None:
    /// `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`. From 1.2.0
    /// on, as `message_timeout`.
    std::optional<std::string> cipher_suites{};
    /// Whether the program is told of a request over HTTPS whose JSON or XML cannot be read.
    /// False: it is not, and whoever sent it is answered `400 Bad Request`. True:
    /// `Connection::receive` throws an `InvalidResponseError`, as it does without HTTPS, and the
    /// connection goes on: the program answers with `Connection::reply`, which writes in the
    /// encoding of the request (`Connection::encoding`), and receives again. From 1.5.0 on.
    bool hand_over_unreadable{false};
    /// The names of the servers accepted, host names or IP addresses: only one whose certificate
    /// is for any of them is, as a client looks for the name of its server (in the *Subject
    /// Alternative Name*, unless `allow_common_name` says otherwise). The
    /// rest fail the handshake, although an authority of these options signed their certificate.
    /// None: every certificate of those authorities is accepted, which is enough only if they sign
    /// nothing but the certificates of the servers. From 1.6.0 on.
    std::vector<std::string> server_names{};
    /// Look for the `server_names` in the *Common Name* too, of a certificate that has no host name
    /// in its *Subject Alternative Name*, as `ClientOptions::allow_common_name`. From 2.0.0 on.
    bool allow_common_name{false};
    /// A PEM file with the certificate revocation lists (CRL) that the certificate of whoever
    /// connects, and every one of its chain, is looked for in, as `ClientOptions::crl_file` says for
    /// a client. It is read again for each connection, and the authorities with it. WHILE IT CANNOT
    /// BE USED, OR ITS *Next Update* HAS PASSED, NOBODY IS ACCEPTED: each handshake fails, and says
    /// why. None: nothing is checked. From 1.6.0 on.
    std::optional<std::string> crl_file{};
    /// The same lists as those of `crl_file`, in memory: they are those of the listener while it
    /// lives. With both, every list counts. From 1.6.0 on.
    std::optional<std::vector<std::uint8_t>> crl_pem{};
    /// How many servers may be between connecting and the end of their TLS handshake at once:
    /// those of `Listener::accept`, and each `Incoming` until its handshake ends or it is closed.
    /// Who connects past it is closed at once. 0: 64; `SIZE_MAX`: no limit. From 1.6.0 on.
    std::size_t max_handshakes{0};
    /// How many of them may come from one address, or from one network of 64 bits of IPv6. Behind
    /// a balancer or a NAT every server may come from the same: raise it there. 0: 16; `SIZE_MAX`:
    /// no limit. From 1.6.0 on.
    std::size_t max_handshakes_per_address{0};
    /// The most items a request may have, counting each structure and each field. 0: the default,
    /// 262,144, or one for each 64 bytes of `max_message_size` if that is more. From 1.6.0 on.
    std::size_t max_message_items{0};
    /// More files like `crl_file`, each read again as it is: the lists of all of them count. From
    /// 1.6.0 on.
    std::vector<std::string> crl_files{};

    void wipe() noexcept {
        if (key_pem) key_pem->wipe();
        if (key_passphrase) key_passphrase->wipe();
        if (pkcs12) pkcs12->wipe();
        if (pkcs12_password) pkcs12_password->wipe();
    }
};

namespace detail {
/// Calls `use` with the `kmip_options` of `options`, which live until it returns: another library of
/// KMIPKit (`kmipkit::agility`) makes its own connection of them. Not for programs. Throws
/// `ErrorKind::InvalidArgument` if they have a trace or a request hook, which are of a client.
void with_c_options(
    const ClientOptions& options, const std::function<void(const kmip_options*)>& use);
} // namespace detail

} // namespace kmipkit
