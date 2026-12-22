#include "kmipkit/signing_key.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"

#include "detail/look_up.hpp"

namespace kmipkit {

namespace detail {
struct SigningKeyState {
    kmip_signing_key* handle = nullptr;
    std::vector<std::uint8_t> public_key{};
    SigningKeyState() = default;
    SigningKeyState(const SigningKeyState&) = delete;
    SigningKeyState& operator=(const SigningKeyState&) = delete;
    ~SigningKeyState() noexcept {
        if (handle != nullptr) {
            KMIPKIT_C(kmip_signing_key_free)(handle);
        }
    }
};
} // namespace detail

SigningKey::SigningKey(Client& client, std::string_view private_key, std::string_view public_key) {
    auto function = KMIPKIT_C(kmip_signing_key_read);
    auto state = std::make_shared<detail::SigningKeyState>();
    detail::Arena arena;
    const detail::Use use(client.state_);
    kmip_error* error = nullptr;
    detail::check(function(use.handle(), arena.c_str(private_key), arena.c_str(public_key),
                      &state->handle, &error),
        &error);
    std::size_t size = 0;
    const std::uint8_t* bytes = KMIPKIT_C(kmip_signing_key_public_key)(state->handle, &size);
    state->public_key.assign(bytes, bytes + size);
    state_ = std::move(state);
}

const std::vector<std::uint8_t>& SigningKey::public_key() const noexcept {
    return state_->public_key;
}

std::vector<std::uint8_t> SigningKey::sign(Client& client, std::optional<spec::HashingAlgorithm> hash,
    std::optional<spec::PaddingMethod> padding, std::span<const std::uint8_t> message) const {
    return signature(client, hash, padding, false, message);
}

std::vector<std::uint8_t> SigningKey::sign_digest(Client& client, spec::HashingAlgorithm hash,
    std::optional<spec::PaddingMethod> padding, std::span<const std::uint8_t> digest) const {
    return signature(client, hash, padding, true, digest);
}

std::vector<std::uint8_t> SigningKey::signature(Client& client,
    std::optional<spec::HashingAlgorithm> hash, std::optional<spec::PaddingMethod> padding,
    bool digested, std::span<const std::uint8_t> data) const {
    const detail::Use use(client.state_);
    detail::Buffer made;
    kmip_error* error = nullptr;
    detail::check(KMIPKIT_C(kmip_signing_key_sign)(state_->handle, use.handle(),
                      hash ? static_cast<std::uint32_t>(*hash) : 0,
                      padding ? static_cast<std::uint32_t>(*padding) : 0, digested, data.data(),
                      data.size(), &made.value, &error),
        &error);
    return {made.value.data, made.value.data + made.value.len};
}

} // namespace kmipkit
