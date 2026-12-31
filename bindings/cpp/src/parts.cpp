#include "kmipkit/parts.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "detail/parts.hpp"

#include <memory>
#include <utility>
#include <vector>

namespace kmipkit {

namespace detail {

/// The parts of a client, whose turn is over them too.
struct PartsState {
    std::shared_ptr<ClientState> client;
    kmip_parts* handle{nullptr};

    PartsState() = default;
    PartsState(const PartsState&) = delete;
    PartsState& operator=(const PartsState&) = delete;
    ~PartsState() noexcept { kmip_parts_free(handle); }
};

namespace {

/// Runs `call(parts, &error)` in the turn of the client.
template <typename Call>
void in_turn(const std::shared_ptr<PartsState>& state, const Call& call) {
    if (!state) {
        throw_closed("data in parts");
    }
    const Use use(state->client);
    (void)use.handle();
    if (state->handle == nullptr) {
        throw_closed("data in parts");
    }
    kmip_error* err = nullptr;
    check(call(state->handle, &err), &err);
}

/// `in_turn` for what adds. Unless it ends well the parts are closed: with what comes after, the
/// result would be of other data.
template <typename Call>
void adding(const std::shared_ptr<PartsState>& state, const Call& call) {
    try {
        in_turn(state, call);
    } catch (...) {
        if (state) {
            kmip_parts_close(state->handle);
        }
        throw;
    }
}

std::shared_ptr<PartsState> begin(const std::shared_ptr<ClientState>& client,
    spec::Operation operation, const void* request, const CallOptions& call, Arena& arena) {
    auto state = std::make_shared<PartsState>();
    state->client = client;
    const Use use(client);
    kmip_error* err = nullptr;
    check(kmip_parts_new(use.handle(), spec::to_raw(operation), request, arena.call_options(call),
              &state->handle, &err),
        &err);
    return state;
}

} // namespace
} // namespace detail

template <typename Response>
std::vector<std::uint8_t> PartsOf<Response>::add_c(
    std::span<const std::uint8_t> data, bool unverified) {
    detail::Buffer piece;
    detail::adding(state_, [&](kmip_parts* parts, kmip_error** err) {
        const auto add = unverified ? kmip_decrypt_parts_add : kmip_parts_add;
        return add(parts, data.data(), data.size(), &piece.value, err);
    });
    return piece.copy();
}

template <typename Response>
void PartsOf<Response>::add_file_c(std::string_view source, std::size_t part_size) {
    detail::Arena arena;
    detail::adding(state_, [&](kmip_parts* parts, kmip_error** err) {
        return kmip_parts_add_file(parts, arena.c_str(source), part_size, err);
    });
}

template <typename Response>
Response PartsOf<Response>::finish() {
    typename detail::ResponseOf<Response>::type answer = {};
    answer.size = sizeof(answer);
    const detail::ResponseGuard guard(&answer);
    detail::in_turn(state_, [&](kmip_parts* parts, kmip_error** err) {
        return kmip_parts_finish(parts, &answer, err);
    });
    return detail::from_c(answer);
}

template <typename Response>
void PartsOf<Response>::close() {
    if (state_) {
        const detail::Use use(state_->client);
        kmip_parts_free(std::exchange(state_->handle, nullptr));
    }
}

#define KMIPKIT_MADE(name, Name, Made)                                              \
    template class PartsOf<Name##Response>;                                         \
    Made Client::name##_parts(const Name##Request& request, const CallOptions& call) { \
        detail::Arena arena;                                                        \
        const auto* c = detail::to_c(request, arena);                               \
        return Made(detail::begin(state_, spec::Operation::Name, c, call, arena));  \
    }
KMIPKIT_PARTS(KMIPKIT_MADE)
#undef KMIPKIT_MADE

} // namespace kmipkit
