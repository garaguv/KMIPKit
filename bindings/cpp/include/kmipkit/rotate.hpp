#pragma once

/// @file rotate.hpp
/// What `Client::rotate_key` and `AsyncPool::rotate_key` did.

#include <optional>
#include <string>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Something that is not as it should be although the new key was made (`RotatedKey::problems`).
/// From 2.0.0 on.
struct KeyProblem {
    /// What it is, for a program to decide by.
    KeyProblemKind kind{};
    /// The same in words, with the identifier of the key.
    std::string message{};
};

/// What `Client::rotate_key` did: the server has the new key, whatever `problems` says. From 2.0.0
/// on.
struct RotatedKey {
    /// The new key; of a pair, the private one.
    Id unique_identifier{};
    /// Of a pair, the new public key.
    std::optional<Id> public_key{};
    /// The state of the new key, if it could be read.
    std::optional<spec::State> state{};
    /// Of a pair, the state of the new public key, if it could be read.
    std::optional<spec::State> public_state{};
    /// The key it replaces, which the server keeps: what decrypts the data that was encrypted before.
    Id replaced{};
    /// Of a pair, the public key that was replaced.
    std::optional<Id> replaced_public_key{};
    /// The state the server left the replaced key in, if it could be read.
    std::optional<spec::State> replaced_state{};
    /// Of a pair, the state of the replaced public key, if it could be read.
    std::optional<spec::State> replaced_public_state{};
    /// What is not as it should be although the new key was made. Empty if nothing is.
    std::vector<KeyProblem> problems{};
};

} // namespace kmipkit
