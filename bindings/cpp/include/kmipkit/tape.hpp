#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "kmipkit/attributes.hpp"
#include "kmipkit/enums.hpp"

namespace kmipkit {

/// The attributes of the keys of tapes, as the *Tape Library Client* profile of KMIP writes them
/// (`kmip_tape_*` in C): the barcode of a tape in an *Alternative Name*, and its *Key Associated
/// Data* (KAD), the bytes by which its key is found, in an *Application Specific Information*.
///
/// Nothing here asks the KMS: the program adds the attributes to the request it sends. docs/tape.md
/// says what is left to the program. From 1.6.0 on.
class Tape {
public:
    Tape() = delete;

    /// The key identifier of a tape: its KAD as a text, two hexadecimal digits in upper case for each
    /// byte, first those of the unauthenticated KAD and then those of the authenticated one. It is the
    /// *Application Data* of the key.
    ///
    /// Give each KAD with the length it has on the tape, not filled up to its maximum: other bytes are
    /// another key. One of the two can be empty. A KAD longer than the format allows, and both empty,
    /// throw `InvalidArgumentError`.
    [[nodiscard]] static std::string key_identifier(TapeFormat format,
        std::span<const std::uint8_t> unauthenticated_kad, std::span<const std::uint8_t> authenticated_kad);

    /// The attributes that the *Create*, or the *Register*, of the key of a tape needs: the
    /// *Alternative Name* with the `barcode`, and that of `attributes_to_locate`. The program adds the
    /// rest to the list: the algorithm, the length, the usage, and a name if it wants one. What
    /// `key_identifier` refuses, and an empty barcode, throw `InvalidArgumentError`.
    [[nodiscard]] static Attributes attributes_to_create(TapeFormat format,
        std::span<const std::uint8_t> unauthenticated_kad, std::span<const std::uint8_t> authenticated_kad,
        std::string_view barcode);

    /// The attributes that the *Locate* of the key of a tape needs: only the *Application Specific
    /// Information*. The barcode is not one of them: the profile forbids to look for the key by it,
    /// since two keys can have the same. What `key_identifier` refuses throws `InvalidArgumentError`.
    [[nodiscard]] static Attributes attributes_to_locate(TapeFormat format,
        std::span<const std::uint8_t> unauthenticated_kad, std::span<const std::uint8_t> authenticated_kad);
};

} // namespace kmipkit
