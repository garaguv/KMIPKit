#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

#include "kmipkit/batch.hpp"
#include "kmipkit/daily.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/options.hpp"
#include "kmipkit/kem.hpp"
#include "kmipkit/parts.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/shortcuts.hpp"
#include "kmipkit/transport.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {
class Arena;
} // namespace detail

class AsyncClient;

/// Asynchronous KMIP connection pool backed by `kmip_async_pool`.
///
/// Operations return `std::future<Response>` and accept an optional `std::stop_token`
/// that cancels the request, whose future then throws `CancelledError`. One that waits for a
/// connection is not sent (`nothing_was_sent`); one already sent is abandoned: its connection is
/// closed, and the server may have done it. `acquire` takes one of its connections for several
/// requests.
class AsyncPool {
public:
    AsyncPool(const AsyncPool&) = delete;
    AsyncPool& operator=(const AsyncPool&) = delete;
    AsyncPool(AsyncPool&& other) noexcept;
    AsyncPool& operator=(AsyncPool&& other) noexcept;
    ~AsyncPool() noexcept;

    /// Opens an asynchronous pool of up to `size` connections using `options`.
    /// It waits for the first of them, to agree on the version of KMIP. When `stop` is told to stop
    /// the opening ends with a `CancelledError`, from 1.6.0 on.
    [[nodiscard]] static AsyncPool open(
        const ClientOptions& options, std::size_t size, std::stop_token stop = {});

    /// `open` without holding this thread: it is opened on one of its own, and `stop` ends that.
    /// The future does not wait when it is destroyed. From 1.6.0 on.
    [[nodiscard]] static std::future<AsyncPool> open_async(
        ClientOptions options, std::size_t size, std::stop_token stop = {});

    /// Makes a pool of one connection over a transport of the program. It asks the other end which
    /// version of KMIP to speak and waits for the answer, which must not need this thread, or
    /// speaks `version` without asking.
    [[nodiscard]] static AsyncPool over(
        std::unique_ptr<AsyncTransport> transport,
        std::optional<Version> version = std::nullopt);

    /// Closes the clients taken from the pool (`acquire`), waits until every request given has been
    /// answered, then closes the connections and
    /// stops the library's thread. A request sent meanwhile fails. Closing twice does
    /// nothing; the second waits for the first. Throws `LibraryError` if called from a
    /// function that an asynchronous pool calls, this or another (its trace, its request hook,
    /// its transport), or from a logger, where it could wait for itself. `close_now` does not wait.
    void close();

    /// `close` without waiting, from anywhere; and neither does the destructor after it. The requests
    /// under way end as they would, and what the pool has is freed then, on a thread of its own;
    /// those that wait for a connection fail with a `ConfigurationError`, and are not sent; those
    /// made from now on, with a `ClosedError`. A `close` after it waits. From 1.6.0 on.
    void close_now();

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] Version version() const;
    /// What TLS agreed on for the pool's connections: that of the one used last, known from the
    /// moment the pool is opened. None when the transport is not TLS. From 1.4.0 on.
    [[nodiscard]] std::optional<TlsDetails> tls_details() const;
    /// The most connections it may have, also once it is closed. The counts after it are 0 then.
    [[nodiscard]] std::size_t size() const noexcept;
    /// How many connections nobody is using. One that was closed, after a failure, a cancelled
    /// request or each request, counts too: its next request opens it again.
    [[nodiscard]] std::size_t idle() const noexcept;
    /// Number of connections lent to requests running now. From 1.2.0 on.
    [[nodiscard]] std::size_t in_use() const noexcept;
    [[nodiscard]] std::size_t in_flight() const noexcept;

    // ---- What can be changed while the pool is used ----
    //
    // From any thread, a trace or a request hook of the pool included. These send nothing and do
    // not wait: a change holds for the requests that take a connection after it, and one already
    // on a connection keeps what it had.

    /// Sends a KMIP credential item with every request from now on.
    void add_credential(const Item& credential);

    /// Stops sending a credential; returns whether it was being sent.
    bool remove_credential(const Item& credential);

    /// Tells the pool one more product the server is.
    void add_vendor(const Vendor& vendor);

    /// Changes the server-compatibility settings that `s` says; the others stay as they were.
    void set_settings(const Settings& s);

    /// The server-compatibility settings of the pool as they are now.
    [[nodiscard]] Settings settings() const;

    /// Sets another trace, or none (`{}`). The requests sent before may still call the old one,
    /// which is let go once they are answered.
    void set_trace(TraceCallback callback);

    /// Sets another function asked about every request before it leaves (`RequestHook`), or none
    /// (`{}`). No request is sent unjudged because of the change: each is judged by the one its
    /// connection had, and the old one is let go once the requests sent before are answered.
    void set_request_hook(RequestHook hook);

    /// Queries the server asynchronously and identifies its compatibility profile.
    [[nodiscard]] std::future<DetectedProfile> detect_profile(std::stop_token stop = {}) const;

    /// Whether the server is ready for post-quantum cryptography, as
    /// `Client::post_quantum_readiness`, for the connection of the pool that is used. From 2.0.0 on.
    [[nodiscard]] std::future<PostQuantumReadiness> post_quantum_readiness(
        std::stop_token stop = {}) const;

    /// Retires an object asynchronously (revokes if active, then destroys). The
    /// `revocation_reason` is one of `Structures::revocation_reason`.
    /// The `Id` is any, as in `Client::retire`.
    [[nodiscard]] std::future<DestroyResponse> retire(
        const Id& unique_identifier,
        const Item& revocation_reason,
        std::optional<spec::State> known_state = std::nullopt,
        std::stop_token stop = {}) const;
    [[nodiscard]] std::future<DestroyResponse> retire(
        std::string_view unique_identifier,
        const Item& revocation_reason,
        std::optional<spec::State> known_state = std::nullopt,
        std::stop_token stop = {}) const {
        return retire(Id::of(std::string(unique_identifier)), revocation_reason, known_state, std::move(stop));
    }

    /// `Client::plan_purge` through a connection of the pool: it changes nothing. From 2.0.0 on.
    [[nodiscard]] std::future<PurgePlan> plan_purge(
        const Id& unique_identifier,
        const std::optional<Item>& revocation_reason = std::nullopt,
        const CallOptions& call = {},
        std::stop_token stop = {}) const;
    [[nodiscard]] std::future<PurgePlan> plan_purge(
        std::string_view unique_identifier,
        const std::optional<Item>& revocation_reason = std::nullopt,
        const CallOptions& call = {},
        std::stop_token stop = {}) const {
        return plan_purge(Id::of(std::string(unique_identifier)), revocation_reason, call, std::move(stop));
    }

    /// `Client::purge` through a connection of the pool: destroys the object of `plan` and has the
    /// server erase all trace of it, **for ever**. Read there what it cannot guarantee. With `stop` no
    /// other step is sent, and the error has what was done in `ErrorValues::done`. From 2.0.0 on.
    [[nodiscard]] std::future<Purged> purge(
        const PurgePlan& plan, const CallOptions& call = {}, std::stop_token stop = {}) const;

    /// `Client::rotate_key` through a connection of the pool. With `stop` no other request is sent, and
    /// if the *Re-key* had been sent the error has `ErrorValues::interrupted`, and its text says how to
    /// know whether there is a new key. From 2.0.0 on.
    [[nodiscard]] std::future<RotatedKey> rotate_key(
        const Id& key, const CallOptions& call = {}, std::stop_token stop = {}) const;
    [[nodiscard]] std::future<RotatedKey> rotate_key(
        std::string_view key, const CallOptions& call = {}, std::stop_token stop = {}) const {
        return rotate_key(Id::of(std::string(key)), call, std::move(stop));
    }

    /// `Client::encapsulate_aes_key` over one connection of the pool. If `stop` cancels it half way,
    /// what it had made stays in the server: its names begin with `kmipkit-kem-`. From 2.0.0 on.
    [[nodiscard]] std::future<SharedKey> encapsulate_aes_key(const Id& public_key,
        std::int32_t bits,
        const std::vector<std::uint8_t>& information,
        const SharedKeyOptions& how = {},
        std::stop_token stop = {}) const;
    /// `Client::decapsulate_aes_key` over one connection of the pool, as `encapsulate_aes_key`. From
    /// 2.0.0 on.
    [[nodiscard]] std::future<SharedKey> decapsulate_aes_key(const Id& private_key,
        const std::vector<std::uint8_t>& encapsulated,
        std::int32_t bits,
        const std::vector<std::uint8_t>& information,
        const SharedKeyOptions& how = {},
        std::stop_token stop = {}) const;

    /// `Client::wait_for` without blocking: each *Poll* takes a connection of the pool, and gives it
    /// back before the pause. `stop` cancels it, a *Poll* under way too. From 2.0.0 on.
    [[nodiscard]] std::future<PollResponse> wait_for(
        const std::vector<std::uint8_t>& value,
        std::optional<std::chrono::milliseconds> up_to,
        const WaitOptions& how = {},
        std::stop_token stop = {}) const;

    /// Starts a new `Batch` to be sent asynchronously through this pool (`batch.send_async()`).
    [[nodiscard]] Batch batch() const;

    // ---- Generic operation entry points ----

    template <typename Request>
    [[nodiscard]] std::future<typename OperationTraits<Request>::response_type> send(
        const Request& request,
        const CallOptions& call = {},
        std::stop_token stop = {});

    template <typename Request>
    [[nodiscard]] std::future<Item> send_raw(
        const Request& request,
        const CallOptions& call = {},
        std::stop_token stop = {});

    /// `send` for a program that waits for no future, as `send_raw_then`. From 1.4.0 on.
    template <typename Request>
    void send_then(
        const Request& request,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(typename OperationTraits<Request>::response_type)> on_ok,
        std::function<void(std::exception_ptr)> on_err);

    /// `send_raw` for a program that waits for no future: the payload is given to `on_ok`, or what
    /// was wrong to `on_err`. One of them is called, once: on the library's thread, or on this one
    /// before it returns if the request was not sent. What one of them throws on the library's
    /// thread is logged and goes no further; an empty one is `ErrorKind::InvalidArgument`. From
    /// 1.4.0 on.
    template <typename Request>
    void send_raw_then(
        const Request& request,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(Item)> on_ok,
        std::function<void(std::exception_ptr)> on_err);

    /// `Client::send_operation` without waiting: asks for an operation by its number, with a
    /// payload the program writes, and gives the payload of the response as the server sent it.
    /// From 1.4.0 on; the number of an operation of KMIP, from 1.5.0 on.
    [[nodiscard]] std::future<Item> send_operation(
        std::uint32_t operation,
        const std::vector<Item>& payload,
        const CallOptions& call = {},
        std::stop_token stop = {}) const;

    /// `send_operation` for a program that waits for no future, as `send_raw_then`. From 1.4.0 on.
    void send_operation_then(
        std::uint32_t operation,
        const std::vector<Item>& payload,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(Item)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    /// `Client::exchange` without waiting: sends a message the program encoded itself, in TTLV, as
    /// it is, and gives the answer as it is. **The credentials of the pool are not added.** From
    /// 1.5.0 on.
    [[nodiscard]] std::future<Secret> exchange(
        std::span<const std::uint8_t> message,
        const CallOptions& call = {},
        std::stop_token stop = {}) const;

    /// `exchange` for a program that waits for no future, as `send_raw_then`. From 1.5.0 on.
    void exchange_then(
        std::span<const std::uint8_t> message,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(Secret)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    /// Takes a connection of the pool for several requests that go over the same one, such as
    /// those of a session the server ties to its connection. If all are in use it waits for one,
    /// as long as `ClientOptions::pool_wait` says. The client goes back when it is closed or
    /// destroyed, one whose future nobody waits for included. `stop` ends the waiting; if the
    /// client was on its way already, the future has it. From an `AsyncClient` itself it is an
    /// `ErrorKind::InvalidArgument`. From 1.5.0 on.
    [[nodiscard]] std::future<AsyncClient> acquire(std::stop_token stop = {}) const;

    /// `acquire` for a program that waits for no future, as `send_raw_then`. From 1.5.0 on.
    void acquire_then(
        std::stop_token stop,
        std::function<void(AsyncClient)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    template <typename Request>
    void validate_request(const Request& request, const CallOptions& call = {}) const;

    template <typename Request>
    [[nodiscard]] std::string preview_request(
        const Request& request, const CallOptions& call = {}) const;

    // ---- Generated typed async operation methods (all 66 KMIP operations) ----

#include "kmipkit/generated/async_pool_ops.inc"

    // ---- Generated shortcuts of the operations that the fluent ones below leave out ----

#include "kmipkit/generated/async_pool_starts.inc"

    // ---- Fluent async shortcuts ----

    [[nodiscard]] CreateCall<std::future<CreateResponse>> create(spec::ObjectType object_type);
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and
    /// decrypt, or to wrap and unwrap other keys. Another purpose or length is refused.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateCall<std::future<CreateResponse>> create_aes_key(
        std::int32_t length, KeyPurpose purpose);
    /// A key of any symmetric algorithm, to encrypt or to wrap, for what has no function of its own,
    /// as Camellia. The server says whether there is one.
    [[nodiscard]] CreateCall<std::future<CreateResponse>> create_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose);
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash.
    /// Another length, or a hash that KMIP has no HMAC for, is refused.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateCall<std::future<CreateResponse>> create_hmac_key(
        spec::HashingAlgorithm hashing_algorithm, std::int32_t length);
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part
    /// of the purpose: to sign, to encrypt or to wrap. Another purpose or length is refused.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<std::future<CreateKeyPairResponse>> create_rsa_key_pair(
        std::int32_t length, KeyPurpose purpose);
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a
    /// secret. Another purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with
    /// the curve.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<std::future<CreateKeyPairResponse>> create_ec_key_pair(
        spec::RecommendedCurve curve, KeyPurpose purpose);
    /// A pair of any algorithm, each of whose keys can only do its part of the purpose, for what has
    /// no function of its own, as DSA. The server says whether there is one.
    [[nodiscard]] CreateKeyPairCall<std::future<CreateKeyPairResponse>> create_key_pair(
        spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose);
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign;
    /// X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any
    /// other is refused.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<std::future<CreateKeyPairResponse>> create_key_pair_of(
        spec::CryptographicAlgorithm algorithm);
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_object(Item object);
    /// A *Register* of a symmetric key from its bytes, which are its length. An algorithm that is
    /// not AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or an HMAC, or that has
    /// no key of that length, is a `ConfigurationError`.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> key,
        spec::CryptographicUsageMask usage);
    /// A *Register* of a private key as a file has it, in PEM or DER. One that is encrypted without
    /// its passphrase is a `ConfigurationError`: nobody is asked for it.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_private_key(
        std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage,
        const std::optional<Secret>& passphrase = std::nullopt);
    /// A *Register* of a public key as a file has it, in PEM or DER.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_public_key(
        std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage);
    /// A *Register* of an X.509 certificate as a file has it, in PEM or DER, whose key is for
    /// `usage`, with the attributes that KMIP requires of one. Of a chain, each on its own.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_certificate(
        std::span<const std::uint8_t> certificate, spec::CryptographicUsageMask usage);
    /// Encrypts data with an AES key of the server, with AES-GCM. The server makes the nonce, and
    /// the answer has all that `decrypt_aes_gcm` needs.
    /// `.authenticated_encryption_additional_data(..)` gives data that goes with it without being
    /// encrypted, such as the number of the customer it is of: it is not kept in the answer, and is
    /// given again to decrypt.
    ///
    /// The data goes to the server, so it is of what fits in a message; and a key is for less than
    /// 2^32 of them (NIST SP 800-38D). For more, for files and for what another program opens, use
    /// `Envelope`. An answer without the nonce or the tag is an `InvalidResponseError`: the data
    /// could not be decrypted. From 2.0.0 on.
    [[nodiscard]] EncryptCall<std::future<EncryptedData>> encrypt_aes_gcm(
        Id key, std::span<const std::uint8_t> data);
    /// Decrypts what `encrypt_aes_gcm` gave. If the key, the data, its nonce, its tag or the
    /// additional data are not the same, the server refuses, and nothing is given. A nonce that is
    /// not of 12 bytes, or a tag that is not of 16, is an `InvalidRequestError`, and nothing is
    /// sent. From 2.0.0 on.
    [[nodiscard]] DecryptCall<std::future<Secret>> decrypt_aes_gcm(const EncryptedData& encrypted);
    /// `encrypt_aes_gcm` with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32 messages too.
    /// From 2.0.0 on.
    [[nodiscard]] EncryptCall<std::future<EncryptedData>> encrypt_chacha20_poly1305(
        Id key, std::span<const std::uint8_t> data);
    /// Decrypts what `encrypt_chacha20_poly1305` gave, as `decrypt_aes_gcm` does. From 2.0.0 on.
    [[nodiscard]] DecryptCall<std::future<Secret>> decrypt_chacha20_poly1305(
        const EncryptedData& encrypted);
    /// Finds the object with a name: none, one or several, told apart. It looks at every type of
    /// object, on-line and archived: a certificate or a key of a pair may have the same name as a
    /// key. From 2.0.0 on.
    [[nodiscard]] LocateCall<std::future<Found>> find_by_name(std::string_view name);
    /// Reads a key wrapped with another of the server: its bytes, wrapped alone. If the server gives
    /// the key in clear, or wrapped with another, it is an `InvalidResponseError`, and the key is not
    /// given, nor if it was wrapped another way. With padding, if `how` is not said, is what a key made
    /// with `create_aes_key(256, KeyPurpose::Wrap)` has; a server refuses a way that the wrapping
    /// key does not say in its *Cryptographic Parameters*. From 2.0.0 on.
    [[nodiscard]] GetCall<std::future<std::vector<std::uint8_t>>> get_wrapped_key(
        Id key, Id wrapping_key, WrapMode how = WrapMode::Padded);
    /// An AES key of 128, 192 or 256 bits derived with HKDF (RFC 5869) from another key or secret of
    /// the server, which has to be for *Derive Key*. `salt` and `info` may be empty; `info` says what
    /// this key is for, so that another gives another key: `purpose` is not part
    /// of what is derived. The hash is SHA-256 if it is not said.
    /// The key does nothing until it is activated: `.active()` does it in this request.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    /// From 2.0.0 on.
    [[nodiscard]] DeriveKeyCall<std::future<DeriveKeyResponse>> derive_aes_key_hkdf(
        Id key,
        std::int32_t length,
        KeyPurpose purpose,
        std::span<const std::uint8_t> salt = {},
        std::span<const std::uint8_t> info = {},
        std::optional<spec::HashingAlgorithm> hash = std::nullopt);
    /// An AES key derived with PBKDF2 (RFC 8018) from a password that the server has as a *Secret
    /// Data* for *Derive Key*: KMIP takes an object, and not the text. `salt` is of 16 bytes or more,
    /// at random, and is kept to derive the same key again. It is of 600,000 iterations and with
    /// SHA-256 if they are not said.
    ///
    /// @warning With fewer iterations a password is guessed sooner: say another number only for a key
    /// that was derived with it. Less than 1,000 are refused.
    ///
    /// The key does nothing until it is activated: `.active()` does it in this request.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    /// From 2.0.0 on.
    [[nodiscard]] DeriveKeyCall<std::future<DeriveKeyResponse>> derive_aes_key_pbkdf2(
        Id password,
        std::int32_t length,
        KeyPurpose purpose,
        std::span<const std::uint8_t> salt,
        std::optional<std::int32_t> iterations = std::nullopt,
        std::optional<spec::HashingAlgorithm> hash = std::nullopt);
    /// A *Register* of a symmetric key that came wrapped, alone, with another of the server: what
    /// `get_wrapped_key` gives, or another program. With padding, if `how` it was
    /// wrapped is not said. Bytes that are not longer than the key, which may be in clear,
    /// are a `ConfigurationError`.
    /// The key does nothing until it is activated: `.active()` does it in this request.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    /// From 2.0.0 on.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_wrapped_key(
        spec::CryptographicAlgorithm algorithm,
        std::int32_t length,
        std::span<const std::uint8_t> wrapped,
        Id wrapping_key,
        spec::CryptographicUsageMask usage,
        WrapMode how = WrapMode::Padded);
    /// An *Import* of the key of `register_wrapped_key`, with the identifier that it has to have. The
    /// server unwraps it before it stores it.
    /// The key does nothing until it is activated: `.active()` does it in this request.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    /// From 2.0.0 on.
    [[nodiscard]] ImportCall<std::future<ImportResponse>> import_wrapped_key(
        Id id,
        spec::CryptographicAlgorithm algorithm,
        std::int32_t length,
        std::span<const std::uint8_t> wrapped,
        Id wrapping_key,
        spec::CryptographicUsageMask usage,
        WrapMode how = WrapMode::Padded);
    /// A *Register* of a private key of ML-DSA or ML-KEM by its seed, of 32 bytes for ML-DSA and of 64
    /// for ML-KEM, *d* and then *z*. One of another size, or of another algorithm, is an
    /// `InvalidRequestError`. KMIP 3.0.
    ///
    /// Warning: the seed is the private key.
    ///
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    /// From 2.0.0 on.
    [[nodiscard]] RegisterCall<std::future<RegisterResponse>> register_private_key_seed(
        spec::CryptographicAlgorithm algorithm,
        std::span<const std::uint8_t> seed,
        spec::CryptographicUsageMask usage);
    /// An *Import* of the key of `register_private_key_seed`, with the identifier that it has to have.
    /// More servers take the *Register*. From 2.0.0 on.
    [[nodiscard]] ImportCall<std::future<ImportResponse>> import_private_key_seed(
        Id id,
        spec::CryptographicAlgorithm algorithm,
        std::span<const std::uint8_t> seed,
        spec::CryptographicUsageMask usage);
    /// Takes the seed of a private key of ML-DSA or ML-KEM out of the server. `std::nullopt` is that the
    /// server gave the key without it. KMIP 3.0.
    ///
    /// Warning: the seed is the private key: once it is out, the server protects it no more. `Secret`
    /// erases it. From 2.0.0 on.
    [[nodiscard]] GetCall<std::future<std::optional<Secret>>> get_private_key_seed(Id key);
    /// What the server keeps of `protected_for`, which may be nothing: a server may make the key and
    /// drop what it was told. From 2.0.0 on.
    [[nodiscard]] GetAttributesCall<std::future<Protection>> get_protection(Id id);
    /// A *Certify* of a certificate request (CSR) that a file has in PEM or DER. Bytes that are not
    /// one are a `ConfigurationError`. The answer has the identifier of the certificate, which `get`
    /// gives and `Structures::to_pem` writes. From 2.0.0 on.
    [[nodiscard]] CertifyCall<std::future<CertifyResponse>> certify_csr(std::span<const std::uint8_t> csr);
    [[nodiscard]] LocateCall<std::future<LocateResponse>> locate();
    [[nodiscard]] GetCall<std::future<GetResponse>> get(std::string_view id);
    [[nodiscard]] GetCall<std::future<GetResponse>> get(Id id);
    [[nodiscard]] GetAttributesCall<std::future<GetAttributesResponse>> get_attributes(
        std::string_view id);
    [[nodiscard]] GetAttributesCall<std::future<GetAttributesResponse>> get_attributes(Id id);
    [[nodiscard]] OperationCall<ActivateRequest, std::future<ActivateResponse>> activate(
        std::string_view id);
    [[nodiscard]] OperationCall<ActivateRequest, std::future<ActivateResponse>> activate(Id id);
    [[nodiscard]] RevokeCall<std::future<RevokeResponse>> revoke(std::string_view id, Item reason);
    [[nodiscard]] RevokeCall<std::future<RevokeResponse>> revoke(Id id, Item reason);
    [[nodiscard]] OperationCall<DestroyRequest, std::future<DestroyResponse>> destroy(
        std::string_view id);
    [[nodiscard]] OperationCall<DestroyRequest, std::future<DestroyResponse>> destroy(Id id);
    [[nodiscard]] OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>>
    add_attribute(std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<AddAttributeRequest, std::future<AddAttributeResponse>>
    add_attribute(Id id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>>
    set_attribute(std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, std::future<SetAttributeResponse>>
    set_attribute(Id id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<std::future<ModifyAttributeResponse>> modify_attribute(
        std::string_view id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<std::future<ModifyAttributeResponse>> modify_attribute(
        Id id, Item attribute);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(std::string_view id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(Id id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(std::string_view id, Item attribute_reference);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(Id id, Item attribute_reference);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(std::string_view id, VendorAttributeName name);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, std::future<DeleteAttributeResponse>>
    delete_attribute(Id id, VendorAttributeName name);
    [[nodiscard]] ReKeyCall<std::future<ReKeyResponse>> re_key(std::string_view id);
    [[nodiscard]] ReKeyCall<std::future<ReKeyResponse>> re_key(Id id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>>
    re_key_key_pair(std::string_view private_key_id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, std::future<ReKeyKeyPairResponse>>
    re_key_key_pair(Id private_key_id);
    [[nodiscard]] CertifyCall<std::future<CertifyResponse>> certify(std::string_view id);
    [[nodiscard]] CertifyCall<std::future<CertifyResponse>> certify(Id id);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(
        std::string_view id, OperationData data);
    [[nodiscard]] EncryptCall<std::future<EncryptResponse>> encrypt(Id id, OperationData data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(
        std::string_view id, OperationData data);
    [[nodiscard]] DecryptCall<std::future<DecryptResponse>> decrypt(Id id, OperationData data);
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(
        Id id, std::span<const std::uint8_t> data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(
        std::string_view id, detail::GivenData data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignCall<std::future<SignResponse>> sign(Id id, detail::GivenData data);
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        std::string_view id, detail::GivenData data, std::span<const std::uint8_t> signature);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignatureVerifyCall<std::future<SignatureVerifyResponse>> signature_verify(
        Id id, detail::GivenData data, std::span<const std::uint8_t> signature);
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(Id id, std::span<const std::uint8_t> data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(
        std::string_view id, detail::GivenData data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacCall<std::future<MACResponse>> mac(Id id, detail::GivenData data);
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        std::string_view id, detail::GivenData data, std::span<const std::uint8_t> mac_data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacVerifyCall<std::future<MACVerifyResponse>> mac_verify(
        Id id, detail::GivenData data, std::span<const std::uint8_t> mac_data);

private:
    friend class Batch;
    friend class AsyncClient;
    friend class detail::Bound<AsyncPool>;

    /// The call of a generated shortcut.
    template <typename Request>
    OperationCall<Request, std::future<typename OperationTraits<Request>::response_type>> started(
        Request request);

    explicit AsyncPool(std::shared_ptr<detail::AsyncPoolState> state) noexcept;

    /// The payload of a request for C, in an arena. It is made once the request is to be sent, so
    /// that what is wrong in it is in the future, as any other failure.
    using ToC = std::function<const void*(detail::Arena&)>;

    void submit_c(
        std::uint32_t op,
        const ToC& request,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(const void* raw_response)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    template <typename Response, typename Parser>
    std::future<Response> send_c(
        std::uint32_t op,
        const ToC& request,
        const CallOptions& call,
        std::stop_token stop,
        Parser parser) const {
        auto promise = std::make_shared<std::promise<Response>>();
        auto future = promise->get_future();
        submit_c(
            op,
            request,
            call,
            std::move(stop),
            [promise, parser = std::move(parser)](const void* raw) {
                try {
                    promise->set_value(parser(raw));
                } catch (...) {
                    promise->set_exception(std::current_exception());
                }
            },
            [promise](std::exception_ptr ex) { promise->set_exception(std::move(ex)); });
        return future;
    }

    std::future<Item> send_raw_c(
        std::uint32_t op,
        const ToC& request,
        const CallOptions& call,
        std::stop_token stop) const;

    void send_raw_then_c(
        std::uint32_t op,
        const ToC& request,
        const CallOptions& call,
        std::stop_token stop,
        std::function<void(Item)> on_ok,
        std::function<void(std::exception_ptr)> on_err) const;

    void validate_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;
    std::string preview_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call) const;

    std::shared_ptr<detail::AsyncPoolState> state_;
};

/// One connection of an `AsyncPool`, kept for several requests (`kmip_async_client`): what
/// `AsyncPool::acquire` gives. It has every function of the pool, and is used as a pool of one
/// connection, until it is closed or destroyed. From 1.5.0 on.
///
/// Its requests go one after the other, however many are sent at once. What is changed on it (a
/// credential, the settings, the trace, the request hook) is its own and ends when it goes back. If
/// its connection is lost, or a request of it is cancelled half way, the next one opens another:
/// what the server kept of the first, such as a session, is gone. `in_flight` counts the requests
/// of the whole pool. `close` does not wait, and may be called from any function the library calls
/// but the request hook its own `validate_request` or `preview_request` asks and the transport its
/// `tls_details` asks: the requests in flight end first. Closing the pool closes it.
class AsyncClient : public AsyncPool {
public:
    // ---- Data in parts ----
    //
    // For what is not whole in memory: the data of the request, if it has any, is the first part, and
    // nothing is sent yet. Throws if the data cannot go in parts. From 2.0.0 on.

    /// *Encrypt* of data that is given in parts. The parameters have to say the *Block Cipher Mode*, and
    /// the *Tag Length* of GCM; and the request the IV, unless they ask for a random one.
    [[nodiscard]] AsyncEncryptParts encrypt_parts(
        const EncryptRequest& request, const CallOptions& call = {}) const;
    /// *Decrypt* of data that is given in parts. Nothing says that the plaintext is right until
    /// `finish`: see `Unverified`.
    [[nodiscard]] AsyncDecryptParts decrypt_parts(
        const DecryptRequest& request, const CallOptions& call = {}) const;
    /// *Sign* of data that is given in parts.
    [[nodiscard]] AsyncParts<SignResponse> sign_parts(
        const SignRequest& request, const CallOptions& call = {}) const;
    /// *Signature Verify* of data that is given in parts.
    [[nodiscard]] AsyncParts<SignatureVerifyResponse> signature_verify_parts(
        const SignatureVerifyRequest& request, const CallOptions& call = {}) const;
    /// *MAC* of data that is given in parts.
    [[nodiscard]] AsyncParts<MACResponse> mac_parts(
        const MACRequest& request, const CallOptions& call = {}) const;
    /// *MAC Verify* of data that is given in parts.
    [[nodiscard]] AsyncParts<MACVerifyResponse> mac_verify_parts(
        const MACVerifyRequest& request, const CallOptions& call = {}) const;
    /// *Hash* of data that is given in parts.
    [[nodiscard]] AsyncParts<HashResponse> hash_parts(
        const HashRequest& request, const CallOptions& call = {}) const;

private:
    friend class AsyncPool;

    explicit AsyncClient(std::shared_ptr<detail::AsyncPoolState> state) noexcept;
};

} // namespace kmipkit
