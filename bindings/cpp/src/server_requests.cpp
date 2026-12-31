#include "kmipkit/server_requests.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <exception>
#include <memory>
#include <optional>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace detail {
// Generated in src/generated/operations.cpp:
PutRequest from_c(const kmip_put_request& c);
NotifyRequest from_c(const kmip_notify_request& c);
QueryRequest from_c(const kmip_query_request& c);
QueryResponse from_c(const kmip_query_response& c);
DiscoverVersionsRequest from_c(const kmip_discover_versions_request& c);
DiscoverVersionsResponse from_c(const kmip_discover_versions_response& c);
SetEndpointRoleRequest from_c(const kmip_set_endpoint_role_request& c);
SetEndpointRoleResponse from_c(const kmip_set_endpoint_role_response& c);
} // namespace detail

namespace {

struct HandlerContext {
    // A copy: a function may change the handler, and with it what is running.
    Handler handler;
    // What the last on_query answered, which the library reads after the function returns.
    std::optional<detail::Arena> answered;
};

constexpr const char* kNotAnException = "not a std::exception";

/// The server learns that a function of the handler failed; only the logs of this side, why.
std::uint32_t failed(kmip_refusal* refusal, const char* what) noexcept {
    detail::log_failure("a handler failed; the request is refused", what);
    kmip_refusal_set_message(refusal, "the client failed to handle the request");
    return spec::to_raw(spec::ResultReason::GeneralFailure);
}

/// Runs a function of the handler: 0, or the reason it refuses the request with.
template <typename Body>
std::uint32_t answer(kmip_refusal* refusal, const Body& body) noexcept {
    try {
        body();
        return 0u;
    } catch (const Refusal& refused) {
        try {
            if (!refused.refusal_message().empty()) {
                detail::Arena arena;
                kmip_refusal_set_message(refusal, arena.c_str(refused.refusal_message()));
            }
        } catch (...) {
            // The refusal goes without its message.
        }
        const std::uint32_t reason = spec::to_raw(refused.reason());
        // 0 is no reason, which for the library is no refusal.
        return reason != 0 ? reason : spec::to_raw(spec::ResultReason::GeneralFailure);
    } catch (const std::exception& failure) {
        return failed(refusal, failure.what());
    } catch (...) {
        return failed(refusal, kNotAnException);
    }
}

extern "C" std::uint32_t on_put_trampoline(
    void* user, const kmip_put_request* req, kmip_refusal* refusal) {
    const auto* ctx = static_cast<const HandlerContext*>(user);
    return answer(refusal, [&] { ctx->handler.on_put(detail::from_c(*req)); });
}

extern "C" std::uint32_t on_notify_trampoline(
    void* user, const kmip_notify_request* req, kmip_refusal* refusal) {
    const auto* ctx = static_cast<const HandlerContext*>(user);
    return answer(refusal, [&] { ctx->handler.on_notify(detail::from_c(*req)); });
}

/// Asks `function` of the handler for its answer to `req`, which starts as the library's in `out`.
template <typename Function, typename Request, typename Response>
std::uint32_t asked(
    void* user,
    const Function& function,
    const Request* req,
    std::uint32_t version,
    Response* out,
    kmip_refusal* refusal) {
    return answer(refusal, [&] {
        auto response = detail::from_c(*out);
        function(detail::from_c(*req), static_cast<Version>(version), response);
        // All of it before `out` changes: this may throw.
        Response given = *out;
        static_cast<HandlerContext*>(user)->answered.emplace().write(response, given);
        *out = given;
    });
}

extern "C" std::uint32_t on_query_trampoline(
    void* user,
    const kmip_query_request* req,
    std::uint32_t version,
    kmip_query_response* out,
    kmip_refusal* refusal) {
    const auto& function = static_cast<HandlerContext*>(user)->handler.on_query;
    return asked(user, function, req, version, out, refusal);
}

extern "C" std::uint32_t on_discover_versions_trampoline(
    void* user,
    const kmip_discover_versions_request* req,
    std::uint32_t version,
    kmip_discover_versions_response* out,
    kmip_refusal* refusal) {
    const auto& function = static_cast<HandlerContext*>(user)->handler.on_discover_versions;
    return asked(user, function, req, version, out, refusal);
}

extern "C" std::uint32_t on_set_endpoint_role_trampoline(
    void* user,
    const kmip_set_endpoint_role_request* req,
    std::uint32_t version,
    kmip_set_endpoint_role_response* out,
    kmip_refusal* refusal) {
    const auto& function = static_cast<HandlerContext*>(user)->handler.on_set_endpoint_role;
    return asked(user, function, req, version, out, refusal);
}

extern "C" std::uint32_t on_message_extensions_trampoline(
    void* user,
    std::uint32_t operation,
    const kmip_item* extensions,
    std::uint32_t version,
    kmip_item* answers,
    kmip_refusal* refusal) {
    const auto* ctx = static_cast<const HandlerContext*>(user);
    return answer(refusal, [&] {
        const Item all = detail::get_item(extensions);
        std::vector<types::MessageExtension> received;
        for (const Item& each : all.children()) {
            received.push_back(types::MessageExtension::from_item(each));
        }
        for (const auto& given : ctx->handler.on_message_extensions(
                 static_cast<spec::Operation>(operation), received, static_cast<Version>(version))) {
            kmip_item_add(answers, detail::to_c_item(given.to_item()).release());
        }
    });
}

extern "C" void on_message_trampoline(void* user, std::uint32_t version) {
    try {
        static_cast<const HandlerContext*>(user)->handler.on_message(
            static_cast<Version>(version));
    } catch (const std::exception& failure) {
        detail::log_failure("on_message failed", failure.what());
    } catch (...) {
        detail::log_failure("on_message failed", kNotAnException);
    }
}

kmip_handler make_c_handler(HandlerContext& ctx) {
    kmip_handler c = {};
    c.size = sizeof(c);
    c.user = &ctx;
    if (ctx.handler.on_put) c.on_put = &on_put_trampoline;
    if (ctx.handler.on_notify) c.on_notify = &on_notify_trampoline;
    if (ctx.handler.on_query) c.on_query = &on_query_trampoline;
    if ((ctx.handler.on_discover_versions || ctx.handler.on_set_endpoint_role)
        && kmip_handler_size() < sizeof(c)) {
        throw InvalidArgumentError(
            "this kmipkit_c does not know on_discover_versions nor on_set_endpoint_role: "
            "it is older than this package");
    }
    if (ctx.handler.on_discover_versions) {
        c.on_discover_versions = &on_discover_versions_trampoline;
    }
    if (ctx.handler.on_set_endpoint_role) {
        c.on_set_endpoint_role = &on_set_endpoint_role_trampoline;
    }
    if (ctx.handler.on_message) c.on_message = &on_message_trampoline;
    if (ctx.handler.on_message_extensions) c.on_message_extensions = &on_message_extensions_trampoline;
    return c;
}

} // namespace

ServeEnd Client::serve(const Handler& handler) {
    const detail::Use use(state_);
    HandlerContext ctx{handler, std::nullopt};
    kmip_handler c_handler = make_c_handler(ctx);
    std::uint32_t end = KMIP_SERVE_END_CLOSED;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_client_serve(use.handle(), &c_handler, &end, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return static_cast<ServeEnd>(end);
}

Connection::Connection(std::shared_ptr<detail::ConnectionState> state) noexcept
    : state_(std::move(state)) {}

Connection::Connection(Connection&& other) noexcept = default;

Connection& Connection::operator=(Connection&& other) noexcept {
    Connection taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

Connection::~Connection() noexcept {
    try {
        close();
    } catch (...) {
        // Destroyed by its own handler: serve() frees it when it ends.
    }
}

void Connection::close() {
    const auto state = state_;
    if (!state) {
        return;
    }
    // Ends the serve() in progress, which has the mutex...
    {
        const std::lock_guard<std::mutex> freeing(state->freeing);
        if (kmip_connection* open = state->handle.load()) {
            kmip_connection_close(open);
        }
        if (detail::Inside::of(state.get())) {
            state->closing = true;
            return;
        }
    }
    // ...so that it is soon had.
    const detail::Use use(state);
    const std::lock_guard<std::mutex> freeing(state->freeing);
    kmip_connection_free(use->handle.exchange(nullptr));
}

bool Connection::is_open() const noexcept {
    return state_ && !state_->closing && state_->handle.load() != nullptr;
}

std::string Connection::peer() const {
    if (!state_) {
        detail::throw_closed("Connection");
    }
    return state_->peer;
}

std::vector<std::uint8_t> Connection::peer_certificate() const {
    if (!state_) {
        detail::throw_closed("Connection");
    }
    return state_->peer_certificate;
}

Encoding Connection::encoding() const {
    if (state_) {
        const std::lock_guard<std::mutex> freeing(state_->freeing);
        if (const kmip_connection* open = state_->handle.load()) {
            return static_cast<Encoding>(kmip_connection_encoding(open));
        }
    }
    detail::throw_closed("Connection");
}

ServeEnd Connection::serve(const Handler& handler) {
    const detail::Use use(state_);
    HandlerContext ctx{handler, std::nullopt};
    kmip_handler c_handler = make_c_handler(ctx);
    std::uint32_t end = KMIP_SERVE_END_CLOSED;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_connection_serve(use.handle(), &c_handler, &end, &err);
    if (state_->closing) {
        const std::lock_guard<std::mutex> freeing(state_->freeing);
        kmip_connection_free(state_->handle.exchange(nullptr));
    }
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return static_cast<ServeEnd>(end);
}

std::optional<std::vector<std::uint8_t>> Connection::receive() {
    const detail::Use use(state_);
    detail::Buffer request;
    kmip_error* err = nullptr;
    detail::check(
        kmip_connection_receive(use.handle(), &request.value, &err), &err);
    if (request.value.data == nullptr) {
        return std::nullopt;
    }
    return request.copy();
}

void Connection::reply(std::span<const std::uint8_t> response) {
    const detail::Use use(state_);
    kmip_error* err = nullptr;
    detail::check(
        kmip_connection_reply(
            use.handle(), kmip_bytes{detail::address(response), response.size()}, &err),
        &err);
}

Listener::Listener(std::shared_ptr<detail::ListenerState> state) noexcept
    : state_(std::move(state)) {}

Listener::Listener(Listener&& other) noexcept = default;

Listener& Listener::operator=(Listener&& other) noexcept {
    Listener taken(std::move(other));
    std::swap(state_, taken.state_);
    return *this;
}

Listener::~Listener() noexcept {
    try {
        close();
    } catch (...) {
        // Destroyed while this thread accepts: accept() frees it when it ends.
    }
}

Listener Listener::bind(const ListenerOptions& options) {
    check_abi();
    detail::Arena arena;
    kmip_listener_options c_opts = arena.build_listener_options(options);
    auto state = std::make_shared<detail::ListenerState>();
    kmip_error* err = nullptr;
    const kmip_status st = kmip_listener_bind(&c_opts, &state->handle, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    state->port = kmip_listener_port(state->handle);
    state->address = detail::take_text(kmip_listener_address(state->handle));
    return Listener(std::move(state));
}

bool Listener::is_open() const noexcept {
    return state_ && !state_->closing;
}

std::uint16_t Listener::port() const noexcept {
    return state_ ? state_->port : 0;
}

std::string Listener::address() const {
    return state_ ? state_->address : std::string();
}

namespace {

void check_open(const kmip_listener* listener) {
    if (listener == nullptr) {
        std::rethrow_exception(detail::binding_error(
            ErrorKind::ListenerClosed,
            "the listener was closed",
            "the listener was closed (Listener::close()): stop accepting. To accept again, "
            "bind a new listener."));
    }
}

/// The connection `accept` gives, a function of the C library that fails as they all do.
template <typename Accept>
std::shared_ptr<detail::ConnectionState> connected(Accept accept) {
    auto state = std::make_shared<detail::ConnectionState>();
    kmip_connection* conn = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = accept(&conn, &err);
    state->handle = conn;
    detail::check(st, &err);
    state->peer = detail::take_text(kmip_connection_peer(conn));
    detail::Buffer certificate;
    kmip_connection_peer_certificate(conn, &certificate.value);
    state->peer_certificate = certificate.copy();
    return state;
}

} // namespace

Connection Listener::accept() const {
    const detail::Share listener(state_);
    check_open(listener.handle());
    return Connection(connected([&](kmip_connection** out, kmip_error** error) {
        return kmip_listener_accept(listener.handle(), out, error);
    }));
}

Incoming Listener::incoming() const {
    const detail::Share listener(state_);
    check_open(listener.handle());
    kmip_incoming* came = nullptr;
    kmip_error* err = nullptr;
    detail::check(kmip_listener_incoming(listener.handle(), &came, &err), &err);
    return Incoming(came);
}

Incoming::Incoming(kmip_incoming* incoming)
    : handle_(incoming), peer_(detail::take_text(kmip_incoming_peer(incoming))) {}

void Incoming::Free::operator()(kmip_incoming* incoming) const noexcept {
    kmip_incoming_free(incoming);
}

std::int64_t Incoming::socket() const noexcept {
    return kmip_incoming_socket(handle_.get());
}

std::vector<std::uint8_t> Incoming::read_exactly(std::size_t length) {
    if (!handle_) {
        detail::throw_closed("Incoming");
    }
    std::vector<std::uint8_t> data(length);
    kmip_error* err = nullptr;
    detail::check(
        kmip_incoming_read_exactly(handle_.get(), data.data(), length, &err), &err);
    return data;
}

Connection Incoming::handshake() {
    if (!handle_) {
        detail::throw_closed("Incoming");
    }
    return Connection(connected([&](kmip_connection** out, kmip_error** error) {
        return kmip_incoming_handshake(handle_.release(), out, error);
    }));
}

void Listener::close() {
    const auto state = state_;
    if (!state) {
        return;
    }
    if (detail::Inside::of(state.get())) {
        detail::throw_inside("Listener");
    }
    // Interrupts the accepts in progress, which share the mutex...
    {
        const detail::Share listener(state);
        kmip_listener_close(listener.handle());
    }
    state->closing = true;
    // ...so that it is soon had alone.
    const std::unique_lock<std::shared_mutex> lock(state->mutex);
    kmip_listener_free(std::exchange(state->handle, nullptr));
}

RespondResult respond(
    const Handler& handler, std::span<const std::uint8_t> request_bytes, const RespondOptions& options) {
    check_abi();
    HandlerContext ctx{handler, std::nullopt};
    kmip_handler c_handler = make_c_handler(ctx);
    kmip_bytes in{detail::address(request_bytes), request_bytes.size()};
    detail::Buffer out_buf;
    std::uint32_t role = 0u;
    kmip_error* err = nullptr;
    std::int64_t time = 0;
    if (options.time_stamp) {
        time = std::chrono::floor<std::chrono::seconds>(options.time_stamp->time_since_epoch())
                   .count();
    }
    kmip_responding how = KMIP_RESPONDING_INIT;
    how.time_stamp = options.time_stamp ? &time : nullptr;
    how.max_message_size = options.max_message_size;
    how.max_depth = options.max_depth;
    how.max_message_items = options.max_message_items;
    const kmip_status st =
        kmip_respond(&c_handler, in, &how, &out_buf.value, &role, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    RespondResult result{};
    result.response = out_buf.copy();
    result.role = static_cast<spec::EndpointRole>(role);
    return result;
}

std::size_t message_length(std::span<const std::uint8_t> header, std::size_t max_message_size) {
    std::size_t length = 0;
    kmip_error* err = nullptr;
    detail::check(kmip_message_length(detail::address(header), header.size(),
                      max_message_size, &length, &err),
        &err);
    return length;
}

} // namespace kmipkit
