#include "kmipkit/kmip_key.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"

#include "detail/look_up.hpp"

namespace kmipkit {

namespace detail {
struct KmipKeyState {
    kmip_signing_key* handle = nullptr;
    std::string private_key{};
    std::vector<std::uint8_t> public_key{};
    KmipKeyState() = default;
    KmipKeyState(const KmipKeyState&) = delete;
    KmipKeyState& operator=(const KmipKeyState&) = delete;
    ~KmipKeyState() noexcept {
        if (handle != nullptr) {
            KMIPKIT_C(kmip_signing_key_free)(handle);
        }
    }
};
} // namespace detail

KmipKey::KmipKey(Client& client, std::string_view private_key, std::string_view public_key) {
    auto function = KMIPKIT_C(kmip_signing_key_read);
    auto state = std::make_shared<detail::KmipKeyState>();
    detail::Arena arena;
    const detail::Use use(client.state_);
    kmip_error* error = nullptr;
    detail::check(function(use.handle(), arena.c_str(private_key), arena.c_str(public_key),
                      &state->handle, &error),
        &error);
    std::size_t size = 0;
    const std::uint8_t* bytes = KMIPKIT_C(kmip_signing_key_public_key)(state->handle, &size);
    state->public_key.assign(bytes, bytes + size);
    state->private_key = private_key;
    state_ = std::move(state);
}

const std::string& KmipKey::private_key() const noexcept {
    return state_->private_key;
}

const std::vector<std::uint8_t>& KmipKey::public_key() const noexcept {
    return state_->public_key;
}

std::vector<std::uint8_t> KmipKey::sign(Client& client, std::optional<spec::HashingAlgorithm> hash,
    std::optional<spec::PaddingMethod> padding, std::span<const std::uint8_t> message) const {
    return signature(client, hash, padding, false, message);
}

std::vector<std::uint8_t> KmipKey::sign_digest(Client& client, spec::HashingAlgorithm hash,
    std::optional<spec::PaddingMethod> padding, std::span<const std::uint8_t> digest) const {
    return signature(client, hash, padding, true, digest);
}

std::vector<std::uint8_t> KmipKey::signature(Client& client,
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

Secret KmipKey::decrypt(Client& client, spec::HashingAlgorithm hash,
    std::span<const std::uint8_t> ciphertext, std::optional<spec::HashingAlgorithm> mask) const {
    const detail::Use use(client.state_);
    detail::Buffer plain;
    kmip_error* error = nullptr;
    detail::check(KMIPKIT_C(kmip_signing_key_decrypt)(state_->handle, use.handle(),
                      static_cast<std::uint32_t>(hash), mask ? static_cast<std::uint32_t>(*mask) : 0,
                      ciphertext.data(), ciphertext.size(), &plain.value, &error),
        &error);
    return Secret(std::span<const std::uint8_t>(plain.value.data, plain.value.len));
}

} // namespace kmipkit
