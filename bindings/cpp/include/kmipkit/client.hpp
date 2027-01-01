#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "kmipkit/batch.hpp"
#include "kmipkit/daily.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/options.hpp"
#include "kmipkit/kem.hpp"
#include "kmipkit/parts.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/purge.hpp"
#include "kmipkit/rotate.hpp"
#include "kmipkit/server_requests.hpp"
#include "kmipkit/shortcuts.hpp"
#include "kmipkit/transport.hpp"
#include "kmipkit/types.hpp"

struct kmip_relay;

namespace kmipkit {

class Client;

namespace detail {
struct ClientState;

/// Gives `client` to another library of KMIPKit (`kmipkit::agility`), which closes it: `take` is given
/// its `kmip_relay`. Not for programs. Throws if it is closed, or in a call on this thread.
void relay(Client client, const std::function<void(const kmip_relay*)>& take);
} // namespace detail

/// Synchronous KMIP client connected to a KMIP 2.0, 2.1, or 3.0 server.
///
/// Move-only RAII wrapper around `kmip_client`. Calls on a single `Client` are
/// serialized with an internal mutex so concurrent calls from multiple threads
/// cannot corrupt native state; use `Pool` or `AsyncPool` for parallel throughput.
///
/// A function the library calls during a call of a client (its trace, its request hook, its
/// transport, the handler it serves with) cannot use or close that client: it gets a `LibraryError`.
class Client {
public:
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;
    Client(Client&& other) noexcept;
    Client& operator=(Client&& other) noexcept;
    ~Client() noexcept;

    /// Connects to a KMIP server using `options`.
    [[nodiscard]] static Client connect(const ClientOptions& options);

    /// Opens a client over a user-supplied `CustomTransport`. It asks the server which version of
    /// KMIP to speak, or speaks `version` without asking.
    [[nodiscard]] static Client over(
        std::unique_ptr<CustomTransport> transport,
        std::optional<Version> version = std::nullopt);

    /// Closes the connection, or gives it back to its pool, once the call another thread is
    /// making with it ends. Closing twice does nothing. Throws `LibraryError` if this thread
    /// is in a call of this client.
    void close();

    /// Returns true if the client still holds an open native handle.
    [[nodiscard]] bool is_open() const noexcept;

    /// Negotiated KMIP protocol version of this connection, also after it is closed.
    [[nodiscard]] Version version() const;

    /// The key or secret inside an object this client got (`Structures::key_bytes`).
    [[nodiscard]] Secret key_bytes(const Item& object) const;

    /// The identifier of an object inside a structure built by hand, in the type the version of
    /// this client gives it (`Structures::unique_identifier`).
    [[nodiscard]] Item unique_identifier(Tag tag, std::string_view text) const;

    /// Current effective server-compatibility settings of this connection.
    [[nodiscard]] Settings settings() const;

    /// Updates server-compatibility settings on this live connection.
    void set_settings(const Settings& s);

    /// Installs or clears the trace callback for this connection.
    void set_trace(TraceCallback callback);

    /// Sets the function asked about every request message from now on
    /// (`ClientOptions::request_hook`); an empty one stops asking, and every request is sent as
    /// the program wrote it. A client lent by a `Pool` gets the pool's back when it is closed.
    void set_request_hook(RequestHook hook);

    /// What TLS agreed on for the connection this client has open; over HTTPS, for the last one
    /// opened; with a connection for each request, for the last one closed after its request.
    /// None when no connection is open (after a failure, until the next request opens
    /// another) or its transport is not TLS.
    [[nodiscard]] std::optional<TlsDetails> tls_details() const;

    /// Adds a KMIP credential item to be sent on subsequent requests: one the program gets once
    /// connected, such as the ticket of a *Login*. One it has from the start goes in
    /// `ClientOptions::credentials`.
    void add_credential(const Item& credential);

    /// Removes a previously added credential item; returns true if it was present.
    bool remove_credential(const Item& credential);

    /// Registers a vendor extension table on this connection.
    void add_vendor(const Vendor& vendor);

    /// Queries the server and identifies the matching compatibility profile.
    [[nodiscard]] DetectedProfile detect_profile();

    /// Whether the server is ready for post-quantum cryptography: what it says in *Query*, and what
    /// TLS agreed on for this connection. What the server does not say is not known, and the answer
    /// says so. A refusal of *Query* is its error. From 2.0.0 on.
    [[nodiscard]] PostQuantumReadiness post_quantum_readiness();

    /// Starts a new `Batch` bound to this client.
    [[nodiscard]] Batch batch();

    /// Exchanges the roles with the server (it sends *Set Endpoint Role* itself) and answers the
    /// server's requests on this connection.
    ServeEnd serve(const Handler& handler);

    /// Retires an object (revokes if active, then destroys) in one helper call. The
    /// `revocation_reason` is one of `Structures::revocation_reason`.
    /// The `Id` is any: in KMIP 3.0, also a *Reference* or a *Name*. A place in a batch (`Id::placeholder`,
    /// `Id::at_index`) names nothing here: it fails with `ErrorKind::InvalidRequest`.
    DestroyResponse retire(
        const Id& unique_identifier,
        const Item& revocation_reason,
        std::optional<spec::State> known_state = std::nullopt);
    DestroyResponse retire(
        std::string_view unique_identifier,
        const Item& revocation_reason,
        std::optional<spec::State> known_state = std::nullopt) {
        return retire(Id::of(std::string(unique_identifier)), revocation_reason, known_state);
    }

    /// Says what `purge` would do to the object, and changes nothing: it reads who the server is, what
    /// it does and what the object is.
    ///
    ///     const auto plan = client.plan_purge(key);
    ///     std::cout << plan << std::endl;
    ///     if (yes) {
    ///         const auto purged = client.purge(plan);
    ///     }
    ///
    /// The steps depend on the *State*: *Deactivate* if it is *Active*, or *Revoke* if
    /// `revocation_reason` is a compromise; *Destroy*, unless it is destroyed already; and
    /// *Obliterate*. The reason is sent only with the first. `call` is what each request is sent with:
    /// settings, a time limit and fields of the header.
    ///
    /// KMIP 3.0 only: before it there is no *Obliterate*, and it is `ErrorKind::InvalidRequest` with
    /// nothing sent; so is a server that does not list one of the steps in its *Query*. A type, a state,
    /// a date or a name that the server does not say, or that cannot be read, is
    /// `ErrorKind::InvalidResponse`. From 2.0.0 on.
    [[nodiscard]] PurgePlan plan_purge(
        const Id& unique_identifier,
        const std::optional<Item>& revocation_reason = std::nullopt,
        const CallOptions& call = {});
    [[nodiscard]] PurgePlan plan_purge(
        std::string_view unique_identifier,
        const std::optional<Item>& revocation_reason = std::nullopt,
        const CallOptions& call = {}) {
        return plan_purge(Id::of(std::string(unique_identifier)), revocation_reason, call);
    }

    /// Destroys the object of `plan` and has the server erase all trace of it, **for ever**: the steps
    /// of the plan, all of them and no other.
    ///
    /// Before the first it reads again who the server is and what the object is. If anything is not as
    /// in the plan (another server or version, another state, a name that it did not have, no such
    /// object), it is `ErrorKind::PlanChanged`, and nothing was touched. Every step is sent once. If one
    /// is refused or has no answer no other is sent, and the error has `ErrorValues::interrupted`, with
    /// what was done and whether it is sure in `done`. After either, make another plan.
    ///
    /// **KMIP has no request that compares and destroys.** Between the last reading and *Destroy* there
    /// is a moment in which another program can begin to use the object, or give it a name, and it is
    /// destroyed all the same; or put another in its place with the same identifier, and then that one
    /// is. While a purge runs, nobody else should change the object.
    ///
    /// **What only the object opens is lost**: data, and every key that was wrapped with it, which KMIP
    /// does not list. The audit log and the backups of the server stay, and so do the links of other objects to it, the
    /// keys derived from it and the copies given out or wrapped. From 2.0.0 on.
    Purged purge(const PurgePlan& plan, const CallOptions& call = {});

    /// Replaces a key with a new one of the same kind, which takes its name: a symmetric key with
    /// *Re-key*, and a pair, by its private key, with *Re-key Key Pair*.
    ///
    /// ```cpp
    /// const auto rotated = client.rotate_key(kmipkit::Id::by_name("payments"));
    /// for (const auto& problem : rotated.problems) std::cerr << problem.message << '\n';
    /// ```
    ///
    /// `key` is an identifier, or an `Id::by_name`: then the library looks for the one *Active* key
    /// with that name, in every version of KMIP, and it is an error if there is none or more than one.
    /// `call` is what each request is sent with: settings, a time limit and fields of the header.
    ///
    /// Before anything changes it reads the key. It is `ErrorKind::Refused`, and nothing was done, if
    /// it is not *Active*; if it was replaced already, and then the error says by which key; if it is
    /// neither a symmetric key nor the private key of a pair; or if the new key could not protect
    /// data, since *Re-key* gives it the *Protect Stop Date* and the *Deactivation Date* of the old
    /// one. What the server does not say and has to be known is `ErrorKind::InvalidResponse`.
    ///
    /// **Once the new key is made it does not fail**: what goes wrong then is in
    /// `RotatedKey::problems`. Look at them: with `KeyProblemKind::NameNotMoved`, say, the new key is
    /// not the one that the name leads to. The new key is activated if the server did not, but not if
    /// its algorithm, its length or its usage are others.
    ///
    /// **The old key stays** as the server leaves it, neither revoked nor destroyed: what was
    /// encrypted with it needs it. Keep with the data the identifier of the key that encrypted it,
    /// which *Encrypt* answers with: the name leads to another key now.
    ///
    /// The *Re-key* is sent once, on the connection on which the key was read. If it has no clear
    /// answer, the error has `ErrorValues::interrupted`, and its text says how to know whether there
    /// is a new key. Rotate a key from one place: two programs that do it at once may replace it
    /// twice. This looks at no policy. From 2.0.0 on.
    [[nodiscard]] RotatedKey rotate_key(const Id& key, const CallOptions& call = {});
    [[nodiscard]] RotatedKey rotate_key(std::string_view key, const CallOptions& call = {}) {
        return rotate_key(Id::of(std::string(key)), call);
    }

    /// Makes a secret for the holder of the private key of `public_key`, an ML-KEM key of the server,
    /// and derives from it an AES key of `bits` (128, 192 or 256) that stays in the server. The other
    /// side makes the same key from `encapsulated` with `decapsulate_aes_key` and the same
    /// `information`: bytes that say what the key is for, not empty, and no secret. KMIP 3.0. A
    /// convenience of this library over *Encapsulate* and *Derive Key* with HKDF, not an operation of
    /// KMIP.
    ///
    /// **Nothing says who the other side is.** Anyone with the public key can do this, and bytes that
    /// were changed on the way give another key and no error (FIPS 203): it is seen when the first
    /// message does not open. The pair needs the usage *Key Agreement*. **It was only tried on test
    /// servers.**
    ///
    /// The secret and the key are made *Sensitive* and not *Extractable*, and if the server does not
    /// say so of either it is an error, and both are destroyed. The secret is destroyed at the end. A
    /// failure after the first request has `interrupted` in `Error::values`, and in `left` what could
    /// not be destroyed. If the key is good and the secret could not be destroyed, it is no error: it
    /// is in the `left` of the `SharedKey`. Rust: `client.encapsulate_aes_key(id, bits, information)`.
    /// From 2.0.0 on.
    SharedKey encapsulate_aes_key(const Id& public_key,
        std::int32_t bits,
        const std::vector<std::uint8_t>& information,
        const SharedKeyOptions& how = {});
    /// Makes, with an ML-KEM private key of the server, the AES key of who sent `encapsulated`:
    /// `encapsulate_aes_key` says how, with *Decapsulate*. `bits` and `information` have to be the
    /// same. Rust: `client.decapsulate_aes_key(id, encapsulated, bits, information)`. From 2.0.0 on.
    SharedKey decapsulate_aes_key(const Id& private_key,
        const std::vector<std::uint8_t>& encapsulated,
        std::int32_t bits,
        const std::vector<std::uint8_t>& information,
        const SharedKeyOptions& how = {});

    /// Waits for the answer of a request that the server performs asynchronously: `value` is the
    /// `Error::correlation_value` of a `PendingError`. It sends *Poll* until the server has the
    /// answer: a convenience of this library, not an operation of KMIP. `up_to` is how long all of it
    /// may take (opening a connection, each *Poll* and the pauses): zero is one *Poll*,
    /// `std::nullopt` no limit, and a negative a time that has ended: `ErrorKind::Pending`, and
    /// nothing is sent.
    ///
    /// Every error has the value, to wait again with. `ErrorKind::Pending`: the time ended, and the
    /// server had not done it. `ErrorKind::Cancelled`: `stop` said so; a *Poll* under way ends by its
    /// own limit. Any other has `ErrorValues::interrupted`: if `done` has a *Poll*, the answer may
    /// have been lost with it. A *Poll* is never sent again by `RetryPolicy`. From 2.0.0 on.
    [[nodiscard]] PollResponse wait_for(
        const std::vector<std::uint8_t>& value,
        std::optional<std::chrono::milliseconds> up_to,
        const WaitOptions& how = {},
        std::stop_token stop = {});

    // ---- Data in parts ----
    //
    // For what is not whole in memory: the data of the request, if it has any, is the first part, and
    // nothing is sent yet. Throws if the data cannot go in parts. From 2.0.0 on.

    /// *Encrypt* of data that is given in parts. The parameters have to say the *Block Cipher Mode*, and
    /// the *Tag Length* of GCM; and the request the IV, unless they ask for a random one.
    [[nodiscard]] EncryptParts encrypt_parts(
        const EncryptRequest& request, const CallOptions& call = {});
    /// *Decrypt* of data that is given in parts. Nothing says that the plaintext is right until
    /// `finish`: see `Unverified`.
    [[nodiscard]] DecryptParts decrypt_parts(
        const DecryptRequest& request, const CallOptions& call = {});
    /// *Sign* of data that is given in parts.
    [[nodiscard]] Parts<SignResponse> sign_parts(
        const SignRequest& request, const CallOptions& call = {});
    /// *Signature Verify* of data that is given in parts.
    [[nodiscard]] Parts<SignatureVerifyResponse> signature_verify_parts(
        const SignatureVerifyRequest& request, const CallOptions& call = {});
    /// *MAC* of data that is given in parts.
    [[nodiscard]] Parts<MACResponse> mac_parts(
        const MACRequest& request, const CallOptions& call = {});
    /// *MAC Verify* of data that is given in parts.
    [[nodiscard]] Parts<MACVerifyResponse> mac_verify_parts(
        const MACVerifyRequest& request, const CallOptions& call = {});
    /// *Hash* of data that is given in parts.
    [[nodiscard]] Parts<HashResponse> hash_parts(
        const HashRequest& request, const CallOptions& call = {});

    // ---- Generic operation entry points ----

    template <typename Request>
    [[nodiscard]] typename OperationTraits<Request>::response_type send(
        const Request& request, const CallOptions& call = {});

    template <typename Request>
    [[nodiscard]] Item send_raw(const Request& request, const CallOptions& call = {});

    /// Asks for an operation by its number, with a payload the program writes itself: `operation`
    /// is one of a vendor, 0x80000000 to 0x8FFFFFFF, which KMIP does not define, or, from 1.5.0 on,
    /// one of KMIP (`spec::to_raw(spec::Operation::Get)`), for a field that its own request does not
    /// have; `payload` has the fields of its *Request Payload*, in order. Returns the payload of
    /// the response as the server sent it, a *Response Payload* item.
    ///
    /// It is a call as any other: the version, the credentials and the header of the connection,
    /// with what `call` says, its errors, its trace. The fields are sent as given: the library
    /// checks none of them. An operation of KMIP is sent again (`ClientOptions::retry`), and its
    /// answer compared with the object it named (`IdentifierCheck`), as its own request is. The
    /// library cannot know what one of a vendor does, so that is only sent again if nothing of it
    /// had been sent. A number of neither, or an operation the version of the connection does not
    /// have, is an `ErrorKind::InvalidRequest`, and nothing is sent. From 1.4.0 on.
    [[nodiscard]] Item send_operation(
        std::uint32_t operation, const std::vector<Item>& payload, const CallOptions& call = {});

    /// Sends a whole request message that the program encoded itself, in TTLV, through the
    /// connection of the client, and gives the answer in TTLV, whatever it says: to send again a
    /// message that was kept, or to see what a server does with one that is not valid. From 1.5.0
    /// on.
    ///
    /// **The credentials of the client are not added**, nor anything of its header: the message is
    /// sent as it is, and the library does not check it. A refusal of the server is an answer as
    /// any other. A connection in JSON or XML translates both. The limits of time and size of the
    /// connection hold, a lost one is opened again, and the trace is told. The message is never sent
    /// again once it may have reached the server. The request hook is shown it, and lets it go or
    /// refuses it: with one that would add fields it is not sent (`ErrorKind::Refused`). Of `call`,
    /// only the time limit and the settings of JSON and XML are for it: anything else is an
    /// `ErrorKind::InvalidRequest`, and nothing is sent.
    [[nodiscard]] Secret exchange(
        std::span<const std::uint8_t> message, const CallOptions& call = {});

    template <typename Request>
    void validate_request(const Request& request, const CallOptions& call = {});

    template <typename Request>
    [[nodiscard]] std::string preview_request(
        const Request& request, const CallOptions& call = {});

    // ---- Generated typed operation methods (all 66 KMIP operations) ----

#include "kmipkit/generated/client_ops.inc"

    // ---- Generated shortcuts of the operations that the fluent ones below leave out ----

#include "kmipkit/generated/client_starts.inc"

    // ---- Fluent shortcuts (parity with Rust/Java/Python/Go) ----

    [[nodiscard]] CreateCall<CreateResponse> create(spec::ObjectType object_type);
    /// An AES key of 128, 192 or 256 bits that can only do what the purpose needs: to encrypt and
    /// decrypt, or to wrap and unwrap other keys. Another purpose or length is refused.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateCall<CreateResponse> create_aes_key(
        std::int32_t length, KeyPurpose purpose);
    /// A key of any symmetric algorithm, to encrypt or to wrap, for what has no function of its own,
    /// as Camellia. The server says whether there is one.
    [[nodiscard]] CreateCall<CreateResponse> create_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose);
    /// A key of 112 bits or more, in whole bytes, to make and verify HMAC codes with a hash.
    /// Another length, or a hash that KMIP has no HMAC for, is refused.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateCall<CreateResponse> create_hmac_key(
        spec::HashingAlgorithm hashing_algorithm, std::int32_t length);
    /// An RSA pair of 2048 to 16384 bits, in whole bytes, each of whose keys can only do its part
    /// of the purpose: to sign, to encrypt or to wrap. Another purpose or length is refused.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<CreateKeyPairResponse> create_rsa_key_pair(
        std::int32_t length, KeyPurpose purpose);
    /// A pair of an elliptic curve of 224 bits or more, with its length, to sign or to agree on a
    /// secret. Another purpose, or a curve whose name does not say its length, is refused.
    /// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256 bits, with
    /// the curve.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<CreateKeyPairResponse> create_ec_key_pair(
        spec::RecommendedCurve curve, KeyPurpose purpose);
    /// A pair of any algorithm, each of whose keys can only do its part of the purpose, for what has
    /// no function of its own, as DSA. The server says whether there is one.
    [[nodiscard]] CreateKeyPairCall<CreateKeyPairResponse> create_key_pair(
        spec::CryptographicAlgorithm algorithm, std::int32_t length, KeyPurpose purpose);
    /// A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign;
    /// X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one. Any
    /// other is refused.
    /// The server decides whether the private key may be taken out of it:
    /// `.private_key_attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] CreateKeyPairCall<CreateKeyPairResponse> create_key_pair_of(
        spec::CryptographicAlgorithm algorithm);
    [[nodiscard]] RegisterCall<RegisterResponse> register_object(Item object);
    /// A *Register* of a symmetric key from its bytes, which are its length. An algorithm that is
    /// not AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or an HMAC, or that has
    /// no key of that length, is a `ConfigurationError`.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] RegisterCall<RegisterResponse> register_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::span<const std::uint8_t> key,
        spec::CryptographicUsageMask usage);
    /// A *Register* of a private key as a file has it, in PEM or DER. One that is encrypted without
    /// its passphrase is a `ConfigurationError`: nobody is asked for it.
    /// The server decides whether the key may be taken out of it:
    /// `.attribute(Item::boolean(Tag::Sensitive, true))` lets it out only wrapped, and
    /// `Item::boolean(Tag::Extractable, false)` never.
    [[nodiscard]] RegisterCall<RegisterResponse> register_private_key(
        std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage,
        const std::optional<Secret>& passphrase = std::nullopt);
    /// A *Register* of a public key as a file has it, in PEM or DER.
    [[nodiscard]] RegisterCall<RegisterResponse> register_public_key(
        std::span<const std::uint8_t> key, spec::CryptographicUsageMask usage);
    /// A *Register* of an X.509 certificate as a file has it, in PEM or DER, whose key is for
    /// `usage`, with the attributes that KMIP requires of one. Of a chain, each on its own.
    [[nodiscard]] RegisterCall<RegisterResponse> register_certificate(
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
    [[nodiscard]] EncryptCall<EncryptedData> encrypt_aes_gcm(
        Id key, std::span<const std::uint8_t> data);
    /// Decrypts what `encrypt_aes_gcm` gave. If the key, the data, its nonce, its tag or the
    /// additional data are not the same, the server refuses, and nothing is given. A nonce that is
    /// not of 12 bytes, or a tag that is not of 16, is an `InvalidRequestError`, and nothing is
    /// sent. From 2.0.0 on.
    [[nodiscard]] DecryptCall<Secret> decrypt_aes_gcm(const EncryptedData& encrypted);
    /// `encrypt_aes_gcm` with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32 messages too.
    /// From 2.0.0 on.
    [[nodiscard]] EncryptCall<EncryptedData> encrypt_chacha20_poly1305(
        Id key, std::span<const std::uint8_t> data);
    /// Decrypts what `encrypt_chacha20_poly1305` gave, as `decrypt_aes_gcm` does. From 2.0.0 on.
    [[nodiscard]] DecryptCall<Secret> decrypt_chacha20_poly1305(
        const EncryptedData& encrypted);
    /// Finds the object with a name: none, one or several, told apart. It looks at every type of
    /// object, on-line and archived: a certificate or a key of a pair may have the same name as a
    /// key. From 2.0.0 on.
    [[nodiscard]] LocateCall<Found> find_by_name(std::string_view name);
    /// Reads a key wrapped with another of the server: its bytes, wrapped alone. If the server gives
    /// the key in clear, or wrapped with another, it is an `InvalidResponseError`, and the key is not
    /// given, nor if it was wrapped another way. With padding, if `how` is not said, is what a key made
    /// with `create_aes_key(256, KeyPurpose::Wrap)` has; a server refuses a way that the wrapping
    /// key does not say in its *Cryptographic Parameters*. From 2.0.0 on.
    [[nodiscard]] GetCall<std::vector<std::uint8_t>> get_wrapped_key(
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
    [[nodiscard]] DeriveKeyCall<DeriveKeyResponse> derive_aes_key_hkdf(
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
    [[nodiscard]] DeriveKeyCall<DeriveKeyResponse> derive_aes_key_pbkdf2(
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
    [[nodiscard]] RegisterCall<RegisterResponse> register_wrapped_key(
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
    [[nodiscard]] ImportCall<ImportResponse> import_wrapped_key(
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
    [[nodiscard]] RegisterCall<RegisterResponse> register_private_key_seed(
        spec::CryptographicAlgorithm algorithm,
        std::span<const std::uint8_t> seed,
        spec::CryptographicUsageMask usage);
    /// An *Import* of the key of `register_private_key_seed`, with the identifier that it has to have.
    /// More servers take the *Register*. From 2.0.0 on.
    [[nodiscard]] ImportCall<ImportResponse> import_private_key_seed(
        Id id,
        spec::CryptographicAlgorithm algorithm,
        std::span<const std::uint8_t> seed,
        spec::CryptographicUsageMask usage);
    /// Takes the seed of a private key of ML-DSA or ML-KEM out of the server. `std::nullopt` is that the
    /// server gave the key without it. KMIP 3.0.
    ///
    /// Warning: the seed is the private key: once it is out, the server protects it no more. `Secret`
    /// erases it. From 2.0.0 on.
    [[nodiscard]] GetCall<std::optional<Secret>> get_private_key_seed(Id key);
    /// What the server keeps of `protected_for`, which may be nothing: a server may make the key and
    /// drop what it was told. From 2.0.0 on.
    [[nodiscard]] GetAttributesCall<Protection> get_protection(Id id);
    /// A *Certify* of a certificate request (CSR) that a file has in PEM or DER. Bytes that are not
    /// one are a `ConfigurationError`. The answer has the identifier of the certificate, which `get`
    /// gives and `Structures::to_pem` writes. From 2.0.0 on.
    [[nodiscard]] CertifyCall<CertifyResponse> certify_csr(std::span<const std::uint8_t> csr);
    [[nodiscard]] LocateCall<LocateResponse> locate();
    [[nodiscard]] GetCall<GetResponse> get(std::string_view id);
    [[nodiscard]] GetCall<GetResponse> get(Id id);
    [[nodiscard]] GetAttributesCall<GetAttributesResponse> get_attributes(std::string_view id);
    [[nodiscard]] GetAttributesCall<GetAttributesResponse> get_attributes(Id id);
    [[nodiscard]] OperationCall<ActivateRequest, ActivateResponse> activate(std::string_view id);
    [[nodiscard]] OperationCall<ActivateRequest, ActivateResponse> activate(Id id);
    [[nodiscard]] RevokeCall<RevokeResponse> revoke(std::string_view id, Item reason);
    [[nodiscard]] RevokeCall<RevokeResponse> revoke(Id id, Item reason);
    [[nodiscard]] OperationCall<DestroyRequest, DestroyResponse> destroy(std::string_view id);
    [[nodiscard]] OperationCall<DestroyRequest, DestroyResponse> destroy(Id id);
    [[nodiscard]] OperationCall<AddAttributeRequest, AddAttributeResponse> add_attribute(
        std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<AddAttributeRequest, AddAttributeResponse> add_attribute(
        Id id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, SetAttributeResponse> set_attribute(
        std::string_view id, Item attribute);
    [[nodiscard]] OperationCall<SetAttributeRequest, SetAttributeResponse> set_attribute(
        Id id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<ModifyAttributeResponse> modify_attribute(
        std::string_view id, Item attribute);
    [[nodiscard]] ModifyAttributeCall<ModifyAttributeResponse> modify_attribute(
        Id id, Item attribute);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        std::string_view id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        Id id, Tag attribute_tag);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        std::string_view id, Item attribute_reference);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        Id id, Item attribute_reference);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        std::string_view id, VendorAttributeName name);
    [[nodiscard]] OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> delete_attribute(
        Id id, VendorAttributeName name);
    [[nodiscard]] ReKeyCall<ReKeyResponse> re_key(std::string_view id);
    [[nodiscard]] ReKeyCall<ReKeyResponse> re_key(Id id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> re_key_key_pair(
        std::string_view private_key_id);
    [[nodiscard]] OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> re_key_key_pair(
        Id private_key_id);
    [[nodiscard]] CertifyCall<CertifyResponse> certify(std::string_view id);
    [[nodiscard]] CertifyCall<CertifyResponse> certify(Id id);
    [[nodiscard]] EncryptCall<EncryptResponse> encrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<EncryptResponse> encrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] EncryptCall<EncryptResponse> encrypt(std::string_view id, OperationData data);
    [[nodiscard]] EncryptCall<EncryptResponse> encrypt(Id id, OperationData data);
    [[nodiscard]] DecryptCall<DecryptResponse> decrypt(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<DecryptResponse> decrypt(
        Id id, std::span<const std::uint8_t> data);
    [[nodiscard]] DecryptCall<DecryptResponse> decrypt(std::string_view id, OperationData data);
    [[nodiscard]] DecryptCall<DecryptResponse> decrypt(Id id, OperationData data);
    [[nodiscard]] SignCall<SignResponse> sign(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] SignCall<SignResponse> sign(Id id, std::span<const std::uint8_t> data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignCall<SignResponse> sign(
        std::string_view id, detail::GivenData data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignCall<SignResponse> sign(Id id, detail::GivenData data);
    [[nodiscard]] SignatureVerifyCall<SignatureVerifyResponse> signature_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    [[nodiscard]] SignatureVerifyCall<SignatureVerifyResponse> signature_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> signature);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignatureVerifyCall<SignatureVerifyResponse> signature_verify(
        std::string_view id, detail::GivenData data, std::span<const std::uint8_t> signature);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] SignatureVerifyCall<SignatureVerifyResponse> signature_verify(
        Id id, detail::GivenData data, std::span<const std::uint8_t> signature);
    [[nodiscard]] MacCall<MACResponse> mac(
        std::string_view id, std::span<const std::uint8_t> data);
    [[nodiscard]] MacCall<MACResponse> mac(Id id, std::span<const std::uint8_t> data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacCall<MACResponse> mac(
        std::string_view id, detail::GivenData data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacCall<MACResponse> mac(Id id, detail::GivenData data);
    [[nodiscard]] MacVerifyCall<MACVerifyResponse> mac_verify(
        std::string_view id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);
    [[nodiscard]] MacVerifyCall<MACVerifyResponse> mac_verify(
        Id id,
        std::span<const std::uint8_t> data,
        std::span<const std::uint8_t> mac_data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacVerifyCall<MACVerifyResponse> mac_verify(
        std::string_view id, detail::GivenData data, std::span<const std::uint8_t> mac_data);
    /// Of the data an earlier request of a batch gave (`OperationData::output_of`). From 1.3.0 on.
    [[nodiscard]] MacVerifyCall<MACVerifyResponse> mac_verify(
        Id id, detail::GivenData data, std::span<const std::uint8_t> mac_data);

private:
    friend class Pool;
    friend void detail::relay(Client client, const std::function<void(const kmip_relay*)>& take);
    friend class Envelope;
    friend class BlindIndex;
    friend class Byok;
    friend class JwsKey;
    friend class KmipKey;
    friend class Transfer;
    friend class detail::Bound<Client>;

    /// The call of a generated shortcut.
    template <typename Request>
    OperationCall<Request, typename OperationTraits<Request>::response_type> started(
        Request request);

    explicit Client(std::shared_ptr<detail::ClientState> state) noexcept;

    void send_c(
        std::uint32_t op, const void* c_request, void* c_response, const CallOptions& call);
    Item send_raw_c(std::uint32_t op, const void* c_request, const CallOptions& call);
    void validate_request_c(std::uint32_t op, const void* c_request, const CallOptions& call);
    std::string preview_request_c(
        std::uint32_t op, const void* c_request, const CallOptions& call);

    std::shared_ptr<detail::ClientState> state_;
};

} // namespace kmipkit
