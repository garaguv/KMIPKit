#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "kmipkit/types.hpp"

namespace kmipkit {

/// What `encrypt_aes_gcm` and `encrypt_chacha20_poly1305` give: the encrypted data and all that
/// decrypting it needs, but the additional data if there was any, and which of the two calls it was.
/// None of it is a secret. To keep
/// it, a program stores the four fields as it likes, and makes it again from them.
///
/// For files, for data of any size and for what another program has to open, there is `Envelope`,
/// which has a format of its own. From 2.0.0 on.
struct EncryptedData {
    /// The key it was encrypted with.
    Id key{};
    /// The nonce that the server made, of 12 bytes.
    std::vector<std::uint8_t> iv{};
    /// The encrypted data, as long as the data was.
    std::vector<std::uint8_t> data{};
    /// The authentication tag, of 16 bytes.
    std::vector<std::uint8_t> tag{};
};

/// What `find_by_name` found: nothing (`all` is empty), one object (`one`), or several, among which
/// the program chooses. From 2.0.0 on.
struct Found {
    /// The object, only if exactly one has the name. `std::nullopt` is not that there is none: that
    /// is an empty `all`.
    std::optional<Id> one{};
    /// Every object that the server gave. A server may have more than it gives, and then `one` is
    /// `std::nullopt` too.
    std::vector<Id> all{};
};

/// Whether a server is ready for post-quantum cryptography, as far as it says so
/// (`post_quantum_readiness`). `std::nullopt` is that it is not known. From 2.0.0 on.
struct PostQuantumReadiness {
    /// All of the three that follow: false if one is not, and `std::nullopt` if one is not known and
    /// none is false.
    std::optional<bool> ready{};
    /// Whether this connection agreed on its keys with a post-quantum group: what goes through it
    /// now is safe from who records it to open it later.
    std::optional<bool> connection{};
    /// Whether the server says that it is quantum safe: its *Quantum Safe Capability*, or the profile
    /// *Quantum Safe Server*.
    std::optional<bool> server{};
    /// Whether it can agree on a secret with ML-KEM and the like: *Encapsulate* and *Decapsulate*, of
    /// KMIP 3.0.
    std::optional<bool> encapsulation{};
    /// The same in plain words, for people.
    std::string explanation{};
};

/// What a server keeps of how long and how well an object has to protect (`get_protection`).
/// `std::nullopt` is that it does not say it, unless it is in `unread`. That it says it is not that it
/// does something with it.
/// From 2.0.0 on.
struct Protection {
    /// *Protection Period*, in seconds. A year of `protected_for` has 31,557,600.
    std::optional<std::uint32_t> period{};
    /// *Protection Level*.
    std::optional<spec::ProtectionLevel> level{};
    /// *Quantum Safe*.
    std::optional<bool> quantum_safe{};
    /// The tags of those of the three that the server gave and could not be read, since they are not of
    /// the type that KMIP says. `get_attributes` has them as they came.
    std::vector<Tag> unread{};
};

} // namespace kmipkit
