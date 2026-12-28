#include "kmipkit/tape.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

std::string Tape::key_identifier(TapeFormat format, std::span<const std::uint8_t> unauthenticated_kad,
    std::span<const std::uint8_t> authenticated_kad) {
    char* text = nullptr;
    kmip_error* error = nullptr;
    detail::check(kmip_tape_key_identifier(static_cast<std::uint32_t>(format), unauthenticated_kad.data(),
                      unauthenticated_kad.size(), authenticated_kad.data(), authenticated_kad.size(), &text,
                      &error),
        &error);
    return detail::take_text(text);
}

Attributes Tape::attributes_to_create(TapeFormat format, std::span<const std::uint8_t> unauthenticated_kad,
    std::span<const std::uint8_t> authenticated_kad, std::string_view barcode) {
    detail::Arena arena;
    const char* text = arena.c_str(barcode);
    const detail::Owned<kmip_attributes, kmip_attributes_free> list(kmip_attributes_new());
    kmip_error* error = nullptr;
    detail::check(kmip_tape_attributes_to_create(static_cast<std::uint32_t>(format),
                      unauthenticated_kad.data(), unauthenticated_kad.size(), authenticated_kad.data(),
                      authenticated_kad.size(), text, list.get(), &error),
        &error);
    return detail::get_attributes(list.get());
}

Attributes Tape::attributes_to_locate(TapeFormat format, std::span<const std::uint8_t> unauthenticated_kad,
    std::span<const std::uint8_t> authenticated_kad) {
    const detail::Owned<kmip_attributes, kmip_attributes_free> list(kmip_attributes_new());
    kmip_error* error = nullptr;
    detail::check(kmip_tape_attributes_to_locate(static_cast<std::uint32_t>(format),
                      unauthenticated_kad.data(), unauthenticated_kad.size(), authenticated_kad.data(),
                      authenticated_kad.size(), list.get(), &error),
        &error);
    return detail::get_attributes(list.get());
}

} // namespace kmipkit
