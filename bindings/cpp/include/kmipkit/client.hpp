#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "kmipkit/batch.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/item.hpp"
#include "kmipkit/logs.hpp"
#include "kmipkit/options.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/server_requests.hpp"
#include "kmipkit/shortcuts.hpp"
#include "kmipkit/transport.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

namespace detail {
struct ClientState;
} // namespace detail

/// What TLS agreed on for a connection (`Client::tls_details`, `AsyncPool::tls_details`): a program checks with it that a
/// server accepted what was asked of it, such as a post-quantum group (`ClientOptions::groups`).
struct TlsDetails {
    /// The version, as OpenSSL names it: `"TLSv1.3"`, `"TLSv1.2"`.
    std::string version{};
    /// The cipher suite, by its OpenSSL name (`"TLS_AES_256_GCM_SHA384"`).
    std::optional<std::string> cipher_suite{};
    /// The key exchange group, by its name in the IANA registry of TLS Supported Groups
    /// (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`), the name `ClientOptions::groups` takes;
    /// a group without a name there is its number (`"0x11ee"`). None when the key exchange used
    /// no group (TLS 1.2 with RSA key transport or finite-field Diffie-Hellman).
    std::optional<std::string> group{};
};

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

    /// Opens a client speaking `version` over a user-supplied `CustomTransport`; with
    /// `std::nullopt` it asks the server which.
    [[nodiscard]] static Client over(
        std::unique_ptr<CustomTransport> transport,
        std::optional<Version> version = Version::V2_1);

    /// Closes the connection, or gives it back to its pool, once the call another thread is
    /// making with it ends. Closing twice does nothing. Throws `LibraryError` if this thread
    /// is in a call of this client.
    void close();

    /// Returns true if the client still holds an open native handle.
    [[nodiscard]] bool is_open() const noexcept;

    /// Negotiated KMIP protocol version of this connection.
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

    /// Sets how unreadable attributes are handled on this connection.
    void set_unreadable_attributes(UnreadableAttributes mode);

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

    /// Starts a new `Batch` bound to this client.
    [[nodiscard]] Batch batch();

    /// Exchanges the roles with the server (it sends *Set Endpoint Role* itself) and answers the
    /// server's requests on this connection.
    ServeEnd serve(const Handler& handler);

    /// Retires an object (revokes if active, then destroys) in one helper call.
    DestroyResponse retire(
        std::string_view unique_identifier,
        std::optional<Item> revocation_reason = std::nullopt,
        std::optional<spec::State> known_state = std::nullopt);

    // ---- Generic operation entry points ----

    template <typename Request>
    [[nodiscard]] typename OperationTraits<Request>::response_type send(
        const Request& request, const CallOptions& call = {});

    template <typename Request>
    [[nodiscard]] Item send_raw(const Request& request, const CallOptions& call = {});

    /// Asks for an operation of a vendor, one KMIP does not define: `operation` is its number,
    /// 0x80000000 to 0x8FFFFFFF, and `payload` the fields of its *Request Payload*, in order.
    /// Returns the payload of the response as the server sent it, a *Response Payload* item.
    ///
    /// It is a call as any other: the version, the credentials and the header of the connection,
    /// with what `call` says, its errors, its trace. The library cannot know what the operation
    /// does, so the request is only sent again (`ClientOptions::retry`) if nothing of it had been
    /// sent. An operation of KMIP is not asked for here but with its own request or `send_raw`:
    /// another number is an `ErrorKind::InvalidRequest`, and nothing is sent. From 1.4.0 on.
    [[nodiscard]] Item send_operation(
        std::uint32_t operation, const std::vector<Item>& payload, const CallOptions& call = {});

    template <typename Request>
    void validate_request(const Request& request, const CallOptions& call = {});

    template <typename Request>
    [[nodiscard]] std::string preview_request(
        const Request& request, const CallOptions& call = {});

    // ---- Generated typed operation methods (all 66 KMIP operations) ----

#include "kmipkit/generated/client_ops.inc"

    // ---- 24 fluent shortcuts (parity with Rust/Java/Python/Go) ----

    [[nodiscard]] CreateCall<CreateResponse> create(spec::ObjectType object_type);
    [[nodiscard]] CreateCall<CreateResponse> create_symmetric_key(
        spec::CryptographicAlgorithm algorithm, std::int32_t length_bits);
    [[nodiscard]] CreateCall<CreateResponse> create_aes_key(std::int32_t length_bits);
    [[nodiscard]] CreateKeyPairCall<CreateKeyPairResponse> create_key_pair(
        spec::CryptographicAlgorithm algorithm, std::int32_t length_bits);
    [[nodiscard]] RegisterCall<RegisterResponse> register_object(Item object);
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
    friend class Envelope;
    friend class BlindIndex;
    friend class Byok;
    friend class JwsKey;
    friend class KmipKey;
    friend class Transfer;
    friend class detail::Bound<Client>;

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
