#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/client.hpp"
#include "kmipkit/enums.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Takes a key of the KMS to a cloud (*bring your own key*, `kmip_byok_wrap` in C): the KMS wraps it
/// with the public key the cloud gave, in the file that the command line of the cloud imports. The
/// key is never in clear here.
///
/// docs/byok.md has the commands of each cloud before and after, what a KMS has to support, and what
/// does not work. From 1.3.0 on (of the library too); with an older one, it throws.
class Byok {
public:
    Byok() = delete;

    /// Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, and gives the bytes of the file
    /// the cloud imports. `wrapping_key` is the public key the cloud gave, in PEM or DER; `kek_id` is
    /// its identifier in Azure (`kid`), with its version, and empty for the others.
    ///
    /// What it makes in the KMS it destroys at the end, also after an error; `key` is not changed. It
    /// throws an error of `ErrorKind::Configuration` if the cloud does not import that key or
    /// `wrapping_key` is not one of it, and nothing was made; of `ErrorKind::Server` if the KMS
    /// refused, and its hint says what it lacks; and of `ErrorKind::InvalidResponse` if it did not
    /// wrap the key as it was asked.
    [[nodiscard]] static std::vector<std::uint8_t> wrap(Client& client, const Id& key,
        Cloud cloud, std::span<const std::uint8_t> wrapping_key, std::string_view kek_id = {});
    [[nodiscard]] static std::vector<std::uint8_t> wrap(Client& client, std::string_view key,
        Cloud cloud, std::span<const std::uint8_t> wrapping_key, std::string_view kek_id = {}) {
        return wrap(client, Id::of(std::string(key)), cloud, wrapping_key, kek_id);
    }
};

} // namespace kmipkit
