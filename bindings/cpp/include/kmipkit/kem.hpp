#pragma once

/// @file kem.hpp
/// An AES key that two sides have from a KEM: `Client::encapsulate_aes_key` and
/// `Client::decapsulate_aes_key`, and those of `AsyncPool`.

#include <cstdint>
#include <optional>
#include <vector>

#include "kmipkit/errors.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// An AES key that the other side can make too. From 2.0.0 on.
struct SharedKey {
    /// The AES key, *Active* and in the server. It is not *Extractable*. Its name is random: give it
    /// another with *Modify Attribute*.
    Id key{};
    /// What the other side needs to make the same key: it is no secret. Empty for who received it.
    std::vector<std::uint8_t> encapsulated{};
    /// The key of the KEM that was used, by its identifier.
    Id kem_key{};
    /// The shared secret, if it could not be destroyed. Whoever may use it can derive this key again:
    /// destroy it. Empty: nothing was left.
    std::vector<Left> left{};
};

/// What a shared key is asked with.
struct SharedKeyOptions {
    /// What the key may be used for, if not *Encrypt* and *Decrypt*.
    std::optional<spec::CryptographicUsageMask> usage{};
    /// What each request is sent with: settings, a time limit and fields of the header. What is of
    /// one request alone is refused.
    CallOptions call{};
};

}  // namespace kmipkit
