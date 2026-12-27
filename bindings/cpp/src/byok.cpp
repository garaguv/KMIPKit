#include "kmipkit/byok.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"


namespace kmipkit {

std::vector<std::uint8_t> Byok::wrap(Client& client, const Id& key, Cloud cloud,
    std::span<const std::uint8_t> wrapping_key, std::string_view kek_id) {
    detail::Arena arena;
    const detail::Use use(client.state_);
    detail::Buffer wrapped;
    kmip_error* error = nullptr;
    detail::check(kmip_byok_wrap(use.handle(), arena.id_pointer(key), static_cast<std::uint32_t>(cloud),
                      wrapping_key.data(), wrapping_key.size(),
                      kek_id.empty() ? nullptr : arena.c_str(kek_id), &wrapped.value, &error),
        &error);
    return {wrapped.value.data, wrapped.value.data + wrapped.value.len};
}

} // namespace kmipkit
