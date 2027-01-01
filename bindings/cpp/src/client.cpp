#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/purge.hpp"
#include "detail/rotate.hpp"
#include "detail/kem.hpp"
#include "detail/state.hpp"
#include "detail/waiting.hpp"

#include <array>
#include <cstring>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
DestroyResponse from_c(const kmip_destroy_response& c);
} // namespace detail

namespace {

// `user` of each is the `ClientState`, whose handle the library frees before its transport goes.

extern "C" void transport_exchange_trampoline(
    void* user, const std::uint8_t* data, std::size_t len, kmip_reply* reply) {
    const auto* client = static_cast<detail::ClientState*>(user);
    try {
        auto response = client->transport->exchange(std::span<const std::uint8_t>(data, len));
        kmip_reply_set(reply, detail::address(response), response.size());
        secure_erase(response);
    } catch (const std::exception& ex) {
        if (const char* why = detail::not_sent(ex)) {
            kmip_reply_fail_unsent(reply, why);
        } else {
            kmip_reply_fail_with(
                reply, static_cast<kmip_status>(detail::kind_of(ex)), ex.what());
        }
    } catch (...) {
        kmip_reply_fail(reply, "custom transport threw an unknown exception");
    }
}

extern "C" void transport_tls_trampoline(void* user, kmip_tls_details* details) {
    detail::say_tls(*static_cast<detail::ClientState*>(user)->transport, details);
}

extern "C" bool transport_limit_trampoline(void* user, std::int64_t timeout_ms) {
    try {
        return static_cast<detail::ClientState*>(user)->transport->limit_next_exchange(
            std::chrono::milliseconds(timeout_ms));
    } catch (...) {
        return false;
    }
}

extern "C" void transport_receive_trampoline(void* user, kmip_reply* reply) {
    try {
        auto request = static_cast<detail::ClientState*>(user)->responder->receive();
        if (request) {
            kmip_reply_set(reply, detail::address(*request), request->size());
            secure_erase(*request);
        }
    } catch (const std::exception& ex) {
        kmip_reply_fail(reply, ex.what());
    } catch (...) {
        kmip_reply_fail(reply, "the responder threw an unknown exception");
    }
}

extern "C" void transport_reply_trampoline(
    void* user, const std::uint8_t* data, std::size_t len, kmip_reply* failure) {
    try {
        static_cast<detail::ClientState*>(user)->responder->reply(
            std::span<const std::uint8_t>(data, len));
    } catch (const std::exception& ex) {
        kmip_reply_fail(failure, ex.what());
    } catch (...) {
        kmip_reply_fail(failure, "the responder threw an unknown exception");
    }
}

extern "C" void transport_close_trampoline(void* user) {
    static_cast<detail::ClientState*>(user)->transport->close();
}

} // namespace

void detail::close_client(const std::shared_ptr<ClientState>& state) {
    if (!state) {
        return;
    }
    const Use client(state);
    kmip_client_free(client->handle.exchange(nullptr));
    client->trace = nullptr;
    client->hook = nullptr;
    client->transport.reset();
    client->pool.reset();
}

Client::Client(std::shared_ptr<detail::ClientState> state) noexcept : state_(std::move(state)) {}

Client::Client(Client&& other) noexcept = default;

Client& Client::operator=(Client&& other) noexcept {
    Client taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

Client::~Client() noexcept {
    try {
        close();
    } catch (...) {
        // Destroyed by a function its own call runs: that call frees it when it ends.
    }
}

namespace {

/// The library that a client was given to is done with it.
extern "C" void relay_close_trampoline(void* user) {
    // It frees the client, and then what its trace, its hook and its transport are.
    delete static_cast<std::shared_ptr<detail::ClientState>*>(user);
}

} // namespace

void detail::relay(Client client, const std::function<void(const kmip_relay*)>& take) {
    auto kept = std::make_unique<std::shared_ptr<ClientState>>();
    kmip_relay given = KMIP_RELAY_INIT;
    {
        const Use<ClientState> use(client.state_);
        if (use->handle == nullptr) {
            throw_closed(ClientState::kName);
        }
        kmip_error* error = nullptr;
        const kmip_status status = kmip_client_relay(use->handle, &given, &error);
        if (status != KMIP_STATUS_OK) {
            throw_error(status, error);
        }
    }
    *kept = std::move(client.state_);
    given.close = &relay_close_trampoline;
    given.close_user = kept.release();
    take(&given);
}

void Client::close() {
    detail::close_client(state_);
}

bool Client::is_open() const noexcept {
    return state_ && state_->handle != nullptr;
}

Client Client::connect(const ClientOptions& options) {
    check_abi();
    auto state = std::make_shared<detail::ClientState>();
    state->trace = options.trace;
    state->hook = options.request_hook;
    detail::Arena arena;
    kmip_options c_opts = arena.build_options(options, state->trace, state->hook);
    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_connect(&c_opts, &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    state->version = kmip_client_version(client);
    state->handle = client;
    return Client(std::move(state));
}

Client Client::over(std::unique_ptr<CustomTransport> transport, std::optional<Version> version) {
    check_abi();
    if (!transport) {
        throw InvalidArgumentError("CustomTransport must not be null");
    }
    auto state = std::make_shared<detail::ClientState>();
    state->transport = std::move(transport);

    kmip_transport c_transport = {};
    c_transport.size = sizeof(c_transport);
    c_transport.user = state.get();
    c_transport.exchange = &transport_exchange_trampoline;
    c_transport.close = &transport_close_trampoline;
    detail::say_carried(c_transport, *state->transport);
    c_transport.tls_details = &transport_tls_trampoline;
    c_transport.limit_next_exchange = &transport_limit_trampoline;
    state->responder = state->transport->responder();
    if (state->responder != nullptr) {
        c_transport.receive = &transport_receive_trampoline;
        c_transport.reply = &transport_reply_trampoline;
        c_transport.max_message_size = state->responder->max_message_size();
        c_transport.max_depth = state->responder->max_depth();
        c_transport.max_message_items = state->responder->max_message_items();
    }

    kmip_client* client = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_over(
        &c_transport, version ? static_cast<std::uint32_t>(*version) : 0u, &client, &err);
    if (st != KMIP_STATUS_OK) {
        if (client != nullptr) {
            kmip_client_free(client);
        }
        detail::throw_error(st, err);
    }
    state->version = kmip_client_version(client);
    state->handle = client;
    return Client(std::move(state));
}

Version Client::version() const {
    if (!state_) {
        detail::throw_closed("Client");
    }
    return static_cast<Version>(state_->version);
}

Secret Client::key_bytes(const Item& object) const {
    return Structures::key_bytes(object, version());
}

Item Client::unique_identifier(Tag tag, std::string_view text) const {
    detail::Arena arena;
    return detail::owned_item(
        kmip_item_unique_identifier(
            spec::to_raw(tag), arena.c_str(text), static_cast<std::uint32_t>(version())),
        "the identifier");
}

Settings Client::settings() const {
    const detail::Use use(state_);
    auto* c = use.handle();
    kmip_settings cs = {};
    cs.size = sizeof(cs);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_settings(c, &cs, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_settings(cs);
}

void Client::set_settings(const Settings& s) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_settings(c, arena.settings(s), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_trace(TraceCallback callback) {
    const detail::Use use(state_);
    auto* c = use.handle();
    use->trace = std::move(callback);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_trace(
        c, use->trace ? &detail::kmipkit_cpp_trace : nullptr, &use->trace, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Client::set_request_hook(RequestHook hook) {
    const detail::Use use(state_);
    auto* c = use.handle();
    use->hook = std::move(hook);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_set_request_hook(
        c, use->hook ? &detail::kmipkit_cpp_request_hook : nullptr, &use->hook, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::optional<TlsDetails> Client::tls_details() const {
    const detail::Use use(state_);
    auto* c = use.handle();
    std::array<char*, 3> texts{};
    (void)kmip_client_copy_tls_details(c, &texts[0], &texts[1], &texts[2]);
    return detail::tls_details(texts);
}

void Client::add_credential(const Item& credential) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_add_credential(c, arena.item(credential), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

bool Client::remove_credential(const Item& credential) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    bool removed = false;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_client_remove_credential(c, arena.item(credential), &removed, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return removed;
}

void Client::add_vendor(const Vendor& vendor) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_vendor cv = {};
    arena.fill_vendor(cv, vendor);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_add_vendor(c, &cv, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

DetectedProfile Client::detect_profile() {
    const detail::Use use(state_);
    auto* c = use.handle();
    kmip_detected* detected = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_detect(c, &detected, &err);
    const detail::Owned<kmip_detected, kmip_detected_free> owned(detected);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::detected_from_c(detected);
}

PostQuantumReadiness Client::post_quantum_readiness() {
    const detail::Use use(state_);
    kmip_readiness* readiness = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_post_quantum_readiness(use.handle(), &readiness, &err);
    const detail::Owned<kmip_readiness, kmip_readiness_free> owned(readiness);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::readiness_from_c(readiness);
}

Batch Client::batch() {
    const auto state = state_;
    const detail::Use use(state);
    auto* c = use.handle();
    kmip_batch* b = kmip_batch_new(c);
    if (b == nullptr) {
        throw LibraryError(ErrorKind::Internal, "failed to create Batch");
    }
    return Batch(b, state, nullptr);
}

DestroyResponse Client::retire(
    const Id& unique_identifier,
    const Item& revocation_reason,
    std::optional<spec::State> known_state) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_destroy_response c_res = {};
    c_res.size = sizeof(c_res);
    detail::ResponseGuard guard(&c_res);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_retire(
        c,
        arena.id_pointer(unique_identifier),
        arena.item(revocation_reason),
        known_state ? spec::to_raw(*known_state) : 0u,
        &c_res,
        &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::from_c(c_res);
}

PurgePlan Client::plan_purge(
    const Id& unique_identifier, const std::optional<Item>& revocation_reason, const CallOptions& call) {
    const detail::Use use(state_);
    detail::Arena arena;
    kmip_purge_plan plan = {};
    plan.size = sizeof(plan);
    detail::ResponseGuard guard(&plan);
    kmip_error* err = nullptr;
    detail::check(kmip_plan_purge(use.handle(), arena.id_pointer(unique_identifier),
                      arena.optional_item(revocation_reason), arena.call_options(call), &plan, &err),
        &err);
    return detail::Purging::plan(plan);
}

Purged Client::purge(const PurgePlan& plan, const CallOptions& call) {
    const detail::Use use(state_);
    detail::Arena arena;
    const kmip_purge_plan told = detail::Purging::write(plan);
    kmip_purged purged = {};
    purged.size = sizeof(purged);
    detail::ResponseGuard guard(&purged);
    kmip_error* err = nullptr;
    detail::check(kmip_purge(use.handle(), &told, arena.call_options(call), &purged, &err), &err);
    return detail::Purging::purged(purged);
}

RotatedKey Client::rotate_key(const Id& key, const CallOptions& call) {
    const detail::Use use(state_);
    detail::Arena arena;
    kmip_rotated_key rotated = {};
    rotated.size = sizeof(rotated);
    detail::ResponseGuard guard(&rotated);
    kmip_error* err = nullptr;
    detail::check(
        kmip_rotate_key(use.handle(), arena.id_pointer(key), arena.call_options(call), &rotated, &err), &err);
    return detail::get_rotated(rotated);
}

SharedKey Client::encapsulate_aes_key(const Id& public_key,
    std::int32_t bits,
    const std::vector<std::uint8_t>& information,
    const SharedKeyOptions& how) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    const kmip_bytes info = arena.bytes(information);
    kmip_shared_key shared = KMIP_SHARED_KEY_INIT;
    detail::ResponseGuard guard(&shared);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_encapsulate_aes_key(c, arena.id_pointer(public_key), bits, info.data,
        info.len, detail::usage_of(how), arena.call_options(how.call), &shared, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_shared(shared);
}

SharedKey Client::decapsulate_aes_key(const Id& private_key,
    const std::vector<std::uint8_t>& encapsulated,
    std::int32_t bits,
    const std::vector<std::uint8_t>& information,
    const SharedKeyOptions& how) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    const kmip_bytes sent = arena.bytes(encapsulated);
    const kmip_bytes info = arena.bytes(information);
    kmip_shared_key shared = KMIP_SHARED_KEY_INIT;
    detail::ResponseGuard guard(&shared);
    kmip_error* err = nullptr;
    const kmip_status st = kmip_decapsulate_aes_key(c, arena.id_pointer(private_key), sent.data, sent.len, bits, info.data,
        info.len, detail::usage_of(how), arena.call_options(how.call), &shared, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_shared(shared);
}

PollResponse Client::wait_for(const std::vector<std::uint8_t>& value,
    std::optional<std::chrono::milliseconds> up_to,
    const WaitOptions& how,
    std::stop_token stop) {
    const detail::Use use(state_);
    auto* c = use.handle();
    return detail::blocking_wait(value, up_to, how, [&] { return stop.stop_requested(); },
        [&](kmip_bytes given, const kmip_wait* wait, const kmip_call* call, kmip_poll_response* polled,
            kmip_error** err) { return kmip_wait_for(c, given.data, given.len, wait, call, polled, err); });
}

void Client::send_c(
    std::uint32_t op, const void* c_request, void* c_response, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_send_with(c, op, c_request, arena.call_options(call), c_response, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

Item Client::send_raw_c(std::uint32_t op, const void* c_request, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_item* raw_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_send_raw(c, op, c_request, arena.call_options(call), &raw_item, &err);
    const detail::ItemPtr owned(raw_item);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_item(raw_item);
}

Item Client::send_operation(
    std::uint32_t operation, const std::vector<Item>& payload, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_item* raw_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_send_operation(
        c, operation, arena.vendor_payload(payload), arena.call_options(call), &raw_item, &err);
    const detail::ItemPtr owned(raw_item);
    detail::check(st, &err);
    return detail::get_item(raw_item);
}

Secret Client::exchange(std::span<const std::uint8_t> message, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_exchange(
        c, detail::address(message), message.size(), arena.call_options(call), &answer, &err);
    detail::check(st, &err);
    const std::unique_ptr<kmip_buffer, decltype(&kmip_buffer_free)> owned(
        &answer, &kmip_buffer_free);
    return detail::get_secret(kmip_bytes{answer.data, answer.len});
}

void Client::validate_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_request_validate(c, op, c_request, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

std::string Client::preview_request_c(
    std::uint32_t op, const void* c_request, const CallOptions& call) {
    const detail::Use use(state_);
    auto* c = use.handle();
    detail::Arena arena;
    char* text = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_request_preview(c, op, c_request, arena.call_options(call), &text, &err);
    const detail::Owned<char, kmip_string_free> owned(text);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::get_text(text);
}

} // namespace kmipkit
