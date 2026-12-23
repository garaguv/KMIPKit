#include "kmipkit/byok.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"

#include "detail/look_up.hpp"

namespace kmipkit {

std::vector<std::uint8_t> Byok::wrap(Client& client, std::string_view key, Cloud cloud,
    std::span<const std::uint8_t> wrapping_key, std::string_view kek_id) {
    auto function = KMIPKIT_C(kmip_byok_wrap);
    detail::Arena arena;
    const detail::Use use(client.state_);
    detail::Buffer wrapped;
    kmip_error* error = nullptr;
    detail::check(function(use.handle(), arena.c_str(key), static_cast<std::uint32_t>(cloud),
                      wrapping_key.data(), wrapping_key.size(),
                      kek_id.empty() ? nullptr : arena.c_str(kek_id), &wrapped.value, &error),
        &error);
    return {wrapped.value.data, wrapped.value.data + wrapped.value.len};
}

} // namespace kmipkit
