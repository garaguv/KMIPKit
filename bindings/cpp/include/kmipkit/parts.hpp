#pragma once

#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <ostream>
#include <span>
#include <stop_token>
#include <string_view>
#include <utility>
#include <vector>

#include "kmipkit/generated/operations.hpp"

namespace kmipkit {

class Client;
class AsyncClient;

namespace detail {
struct PartsState;
struct AsyncPartsState;
} // namespace detail

/// A piece of plaintext that nobody has verified: what `DecryptParts::add` gives.
///
/// A server may give it before it looks at the tag, and if `finish` is refused all of it is false.
/// Without a tag (CBC, CTR) nothing ever says that it is right. It does not print itself. From 2.0.0
/// on.
class Unverified {
public:
    explicit Unverified(std::vector<std::uint8_t> data) noexcept : data_(std::move(data)) {}

    /// The plaintext: to keep apart until `finish` ends well. Without a tag, nothing verifies it.
    [[nodiscard]] const std::vector<std::uint8_t>& unverified_bytes() const noexcept { return data_; }

    friend std::ostream& operator<<(std::ostream& out, const Unverified&) {
        return out << "<unverified>";
    }

private:
    std::vector<std::uint8_t> data_;
};

/// The parts of a request of a `Client`: what the three classes share. Move-only; destroying them
/// ends them.
template <typename Response>
class PartsOf {
public:
    /// Sends the last part, and gives the answer of the operation: what was left of the output, and
    /// the tag and the IV, the signature, the MAC, the digest or whether it is valid. Those are never
    /// missing: if the server gives none, it is an error.
    [[nodiscard]] Response finish();

    /// Ends the parts, finished or not. Closing twice does nothing.
    void close();

protected:
    friend class Client;

    explicit PartsOf(std::shared_ptr<detail::PartsState> state) noexcept : state_(std::move(state)) {}
    PartsOf(PartsOf&&) noexcept = default;
    PartsOf& operator=(PartsOf&&) noexcept = default;
    ~PartsOf() = default;

    std::vector<std::uint8_t> add_c(std::span<const std::uint8_t> data, bool unverified);
    void add_file_c(std::string_view source, std::size_t part_size);

private:
    std::shared_ptr<detail::PartsState> state_;
};

/// Data that goes to the server in several requests, of an operation that gives its result at the end:
/// *Sign*, *Signature Verify*, *MAC*, *MAC Verify* and *Hash*. What `Client::hash_parts` and the like
/// give.
///
///     auto parts = client.hash_parts({.cryptographic_parameters = sha256});
///     while (source.read(block)) {
///         parts.add(block);
///     }
///     const auto digest = parts.finish().data;
///
/// One part is always held back here. Meanwhile the client sends nothing else. What comes back is
/// checked, and no part is ever sent twice, whatever `RetryPolicy` says. What could not be added, for
/// any reason, closes the parts: the data has to begin again. From 2.0.0 on.
template <typename Response>
class Parts : public PartsOf<Response> {
public:
    using PartsOf<Response>::PartsOf;

    /// Adds data, of any length. The part before leaves.
    void add(std::span<const std::uint8_t> data) { (void)this->add_c(data, false); }

    /// Adds a file, from its beginning to its end, in parts of `part_size` bytes (from 16 to 16 MiB;
    /// 0: 64 KiB), and finishes.
    [[nodiscard]] Response file(std::string_view source, std::size_t part_size = 0) {
        this->add_file_c(source, part_size);
        return this->finish();
    }
};

/// An *Encrypt* in parts. The ciphertext is what each `add` gave, one after another, and then the
/// data of `finish`, which has the IV and the tag too. For a file, `Envelope` keeps them together. The
/// rest is as in `Parts`. From 2.0.0 on.
class EncryptParts : public PartsOf<EncryptResponse> {
public:
    using PartsOf<EncryptResponse>::PartsOf;

    /// Adds data, of any length. The part before leaves, and what the server gave for it comes back:
    /// often nothing, which is no sign of a failure.
    [[nodiscard]] std::vector<std::uint8_t> add(std::span<const std::uint8_t> data) {
        return add_c(data, false);
    }
};

/// A *Decrypt* in parts, whose plaintext is not verified until `finish` ends well. The rest is as in
/// `Parts`. From 2.0.0 on.
class DecryptParts : public PartsOf<DecryptResponse> {
public:
    using PartsOf<DecryptResponse>::PartsOf;

    /// Adds ciphertext, of any length. The part before leaves, and the plaintext the server gave for
    /// it comes back.
    [[nodiscard]] Unverified add(std::span<const std::uint8_t> data) {
        return Unverified(add_c(data, true));
    }
};

/// The parts of a request of an `AsyncClient`: what the three classes share.
template <typename Response>
class AsyncPartsOf {
public:
    /// Sends the last part, and gives the answer of the operation: what was left of the output, and
    /// the tag and the IV, the signature, the MAC, the digest or whether it is valid. Those are never
    /// missing: if the server gives none, it is an error.
    [[nodiscard]] std::future<Response> finish(std::stop_token stop = {});

    /// Ends the parts, finished or not. It does not wait: a part under way ends as it would.
    void close();

protected:
    friend class AsyncClient;

    explicit AsyncPartsOf(std::shared_ptr<detail::AsyncPartsState> state) noexcept
        : state_(std::move(state)) {}
    AsyncPartsOf(AsyncPartsOf&&) noexcept = default;
    AsyncPartsOf& operator=(AsyncPartsOf&&) noexcept = default;
    ~AsyncPartsOf() = default;

    template <typename Piece>
    std::future<Piece> add_c(std::span<const std::uint8_t> data, bool unverified, std::stop_token stop);
    std::future<void> add_file_c(
        std::string_view source, std::size_t part_size, std::stop_token stop);

private:
    std::shared_ptr<detail::AsyncPartsState> state_;
};

/// `Parts` without blocking, of a client that `AsyncPool::acquire` gave: every part goes over its
/// connection. The next part is added when the one before has ended; before it, its future has an
/// `InvalidArgumentError`. What was not added closes the parts: one that is refused or fails, and one
/// that `stop` cancels at any moment. From 2.0.0 on.
template <typename Response>
class AsyncParts : public AsyncPartsOf<Response> {
public:
    using AsyncPartsOf<Response>::AsyncPartsOf;

    /// Adds data, of any length. The part before leaves.
    [[nodiscard]] std::future<void> add(std::span<const std::uint8_t> data, std::stop_token stop = {}) {
        return this->template add_c<void>(data, false, std::move(stop));
    }

    /// Adds a file, from its beginning to its end, in parts of `part_size` bytes (from 16 to 16 MiB;
    /// 0: 64 KiB), read on another thread; then `finish`.
    [[nodiscard]] std::future<void> add_file(
        std::string_view source, std::size_t part_size = 0, std::stop_token stop = {}) {
        return this->add_file_c(source, part_size, std::move(stop));
    }
};

/// `EncryptParts` without blocking, as `AsyncParts`. From 2.0.0 on.
class AsyncEncryptParts : public AsyncPartsOf<EncryptResponse> {
public:
    using AsyncPartsOf<EncryptResponse>::AsyncPartsOf;

    /// Adds data, of any length. The part before leaves, and what the server gave for it comes back:
    /// often nothing.
    [[nodiscard]] std::future<std::vector<std::uint8_t>> add(
        std::span<const std::uint8_t> data, std::stop_token stop = {}) {
        return add_c<std::vector<std::uint8_t>>(data, false, std::move(stop));
    }
};

/// `DecryptParts` without blocking, as `AsyncParts`. From 2.0.0 on.
class AsyncDecryptParts : public AsyncPartsOf<DecryptResponse> {
public:
    using AsyncPartsOf<DecryptResponse>::AsyncPartsOf;

    /// Adds ciphertext, of any length. The part before leaves, and the plaintext the server gave for
    /// it comes back.
    [[nodiscard]] std::future<Unverified> add(
        std::span<const std::uint8_t> data, std::stop_token stop = {}) {
        return add_c<Unverified>(data, true, std::move(stop));
    }
};

} // namespace kmipkit
