#include "kmipkit/jws.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"

#include "detail/look_up.hpp"

namespace kmipkit {

namespace detail {
struct JwsKeyState {
    kmip_jws_key* handle = nullptr;
    std::string algorithm{};
    std::string kid{};
    std::string jwk{};
    JwsKeyState() = default;
    JwsKeyState(const JwsKeyState&) = delete;
    JwsKeyState& operator=(const JwsKeyState&) = delete;
    ~JwsKeyState() noexcept {
        if (handle != nullptr) {
            KMIPKIT_C(kmip_jws_key_free)(handle);
        }
    }
};
} // namespace detail

JwsKey::JwsKey(Client& client, std::string_view public_key, std::string_view algorithm) {
    auto function = KMIPKIT_C(kmip_jws_key_read);
    auto state = std::make_shared<detail::JwsKeyState>();
    detail::Arena arena;
    const detail::Use use(client.state_);
    kmip_error* error = nullptr;
    detail::check(function(use.handle(), arena.c_str(public_key),
                      algorithm.empty() ? nullptr : arena.c_str(algorithm), &state->handle, &error),
        &error);
    state->algorithm = KMIPKIT_C(kmip_jws_key_algorithm)(state->handle);
    state->kid = KMIPKIT_C(kmip_jws_key_kid)(state->handle);
    state->jwk = KMIPKIT_C(kmip_jws_key_jwk)(state->handle);
    state_ = std::move(state);
}

const std::string& JwsKey::algorithm() const noexcept { return state_->algorithm; }
const std::string& JwsKey::kid() const noexcept { return state_->kid; }
const std::string& JwsKey::jwk() const noexcept { return state_->jwk; }

std::vector<std::uint8_t> JwsKey::sign(
    Client& client, std::string_view private_key, std::string_view signing_input) const {
    detail::Arena arena;
    const detail::Use use(client.state_);
    detail::Buffer signature;
    kmip_error* error = nullptr;
    detail::check(KMIPKIT_C(kmip_jws_key_sign)(state_->handle, use.handle(), arena.c_str(private_key),
                      reinterpret_cast<const std::uint8_t*>(signing_input.data()), signing_input.size(),
                      &signature.value, &error),
        &error);
    return {signature.value.data, signature.value.data + signature.value.len};
}

std::string JwsKey::jwk_set(const std::vector<JwsKey>& keys) {
    std::vector<const kmip_jws_key*> handles;
    handles.reserve(keys.size());
    for (const JwsKey& key : keys) {
        handles.push_back(key.state_->handle);
    }
    char* text = nullptr;
    kmip_error* error = nullptr;
    detail::check(KMIPKIT_C(kmip_jws_jwk_set)(handles.data(), handles.size(), &text, &error), &error);
    return detail::take_text(text);
}

} // namespace kmipkit
