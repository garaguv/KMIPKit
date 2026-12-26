#pragma once

#include <any>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <stop_token>
#include <variant>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/generated/operations.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

class Client;
class AsyncPool;
class Batch;

namespace detail {
struct ClientState;
struct AsyncPoolState;
} // namespace detail

/// Typed receipt returned when adding an operation to a `Batch`.
template <typename Response>
class Receipt {
public:
    /// `batch` is the number of the batch it is of. 0: any, and it is not checked.
    explicit constexpr Receipt(std::size_t index, std::uint64_t batch = 0) noexcept
        : index_(index), batch_(batch) {}
    [[nodiscard]] constexpr std::size_t index() const noexcept { return index_; }

private:
    friend class Batch;
    friend class BatchResults;

    std::size_t index_{0};
    std::uint64_t batch_{0};
};

/// Materialized results of a sent `Batch` (pure C++ values, safe for both sync and async).
class BatchResults {
public:
    BatchResults() = default;

    /// Number of operations in the batch response.
    [[nodiscard]] std::size_t count() const noexcept { return items_.size(); }

    /// Raw wire bytes of the full batch response in the given encoding, if available.
    [[nodiscard]] Secret raw(Encoding encoding) const {
        switch (encoding) {
        case Encoding::Ttlv: return raw_ttlv_;
        case Encoding::Json: return raw_json_;
        case Encoding::Xml: return raw_xml_;
        }
        return {};
    }

    /// Extracts the typed response for `receipt`, or rethrows the per-item `Error`. Throws
    /// `InvalidArgumentError` for a receipt of another batch (from 1.4.0 on).
    template <typename Response>
    [[nodiscard]] Response get(Receipt<Response> receipt) const {
        const auto& val = given(receipt);
        try {
            return std::any_cast<Response>(val);
        } catch (const std::bad_any_cast&) {
            throw InvalidArgumentError("batch receipt type does not match operation");
        }
    }

    /// The payload of a response that `get` cannot read, as the server sent it: a *Response
    /// Payload* item with every field it has. Also what `get` gives of a request of
    /// `Batch::add_operation`. Rethrows the `Error` of a request the server refused, as `get`. A
    /// response that was read is an `InvalidArgumentError`, unless the batch was told to keep the
    /// payloads (`Batch::keep_payloads`). From 1.4.0 on.
    template <typename Response>
    [[nodiscard]] Item payload(Receipt<Response> receipt) const {
        const auto kept = payloads_.find(receipt.index());
        const bool ours = receipt.batch_ == 0 || receipt.batch_ == batch_;
        if (ours && kept != payloads_.end()) {
            return kept->second;
        }
        const auto* payload = std::any_cast<Item>(&given(receipt));
        if (payload == nullptr) {
            throw InvalidArgumentError(
                "the response of the request was read: get gives it; to have its payload too, "
                "Batch::keep_payloads before sending");
        }
        return *payload;
    }

    /// The error of the request of `receipt`, or none if `get` gives its response: what `get`
    /// would throw, as a value. `kind()` says which it is. Throws `InvalidArgumentError` for a
    /// receipt of another batch. From 1.5.0 on.
    template <typename Response>
    [[nodiscard]] std::optional<Error> error(Receipt<Response> receipt) const {
        const auto* failure = std::get_if<std::exception_ptr>(&slot(receipt));
        if (failure == nullptr) {
            return std::nullopt;
        }
        try {
            std::rethrow_exception(*failure);
        } catch (const Error& error) {
            return error;
        }
    }

private:
    friend class Batch;
    friend class AsyncPool;

    using Slot = std::variant<std::any, std::exception_ptr>;

    template <typename Response>
    const Slot& slot(Receipt<Response> receipt) const {
        if (receipt.batch_ != 0 && receipt.batch_ != batch_) {
            throw InvalidArgumentError("the receipt is not of a request of this batch");
        }
        if (receipt.index() >= items_.size()) {
            throw InvalidArgumentError("batch receipt index out of range");
        }
        return items_[receipt.index()];
    }

    template <typename Response>
    const std::any& given(Receipt<Response> receipt) const {
        const auto& slot = this->slot(receipt);
        if (const auto* ex = std::get_if<std::exception_ptr>(&slot)) {
            std::rethrow_exception(*ex);
        }
        return std::get<std::any>(slot);
    }

    std::uint64_t batch_{0};
    std::vector<Slot> items_{};
    std::map<std::size_t, Item> payloads_{}; // of the responses that could not be read, or all
    Secret raw_ttlv_{};
    Secret raw_json_{};
    Secret raw_xml_{};
};

/// Builds and sends multiple KMIP operations in a single request message.
class Batch {
public:
    using Extractor = std::function<std::any(const void* c_results, std::size_t index)>;

    Batch(const Batch&) = delete;
    Batch& operator=(const Batch&) = delete;
    Batch(Batch&& other) noexcept;
    Batch& operator=(Batch&& other) noexcept;
    ~Batch() noexcept;

    /// Sets how the server continues after a failed item in the batch.
    Batch& error_continuation(spec::BatchErrorContinuationOption option);

    /// Says whether the server may answer later.
    Batch& asynchronous(spec::AsynchronousIndicator indicator);

    /// Sets per-batch call options (settings, timeout). `values_as_given`, from 1.5.0 on, is for
    /// every request of the batch; it was refused before. `extensions`, which are of one request
    /// (`Batch::extensions`), throw `InvalidArgumentError`.
    Batch& call_options(const CallOptions& call);

    /// Sets server-compatibility settings on this batch.
    Batch& settings(const Settings& s) {
        CallOptions call{};
        call.with_settings(s);
        return call_options(call);
    }

    /// Whether `BatchResults::payload` gives the payload of every answer of the batch, those `get`
    /// reads too. Off by default, as each is then kept twice: without it, only that of a request of
    /// `add_operation` and of an answer that could not be read. From 1.5.0 on.
    Batch& keep_payloads(bool keep) noexcept {
        keep_payloads_ = keep;
        return *this;
    }

    /// Adds any KMIP request to the batch and returns a typed `Receipt`.
    template <typename Request>
    [[nodiscard]] Receipt<typename OperationTraits<Request>::response_type> add(
        const Request& request);

#include "kmipkit/generated/batch_ops.inc"

    /// Adds a request of an operation by its number, of a vendor or of KMIP, as
    /// `Client::send_operation` takes it. Its result is the payload of the response, an `Item`. An
    /// operation the version of the connection does not have fails when the batch is sent, before
    /// anything is. From 1.4.0 on; the number of an operation of KMIP, from 1.5.0 on.
    [[nodiscard]] Receipt<Item> add_operation(
        std::uint32_t operation, const std::vector<Item>& payload);

    /// Lets the server perform the requests in any order, and not in the one they were added in
    /// (the *Batch Order Option*, false): for requests that do not depend on one another. None of
    /// them may name the object of another by `id_placeholder`. KMIP 2.0 and 2.1 only: in 3.0,
    /// where the field does not exist, sending the batch is an `ErrorKind::InvalidRequest` and
    /// nothing is sent. From 1.4.0 on.
    Batch& any_order();

    /// Asks the server not to return the *Data* output of the request `receipt` was given for
    /// (*Ephemeral*): what it makes stays on the server, for a later request of the batch to name
    /// (`OperationData::output_of`). So a key can be changed under encrypted data without the
    /// plaintext reaching the program: *Decrypt* with the old key, ephemeral, then *Encrypt* with
    /// the new one of the output of that *Decrypt*. The response of that request then has no
    /// data.
    ///
    /// Throws `InvalidArgumentError` if `receipt` is not of a request of this batch.
    template <typename Response>
    Batch& ephemeral(Receipt<Response> receipt) {
        if (receipt.batch_ != 0 && receipt.batch_ != number_) {
            throw InvalidArgumentError("the receipt is not of a request of this batch");
        }
        return set_ephemeral(receipt.index());
    }

    /// Adds fields of a vendor to the request `receipt` was given for, after the fields it has:
    /// what `CallOptions::extensions` is for a request sent alone. No other request of the batch
    /// has them. Called again for the same request, it adds after those of before. From 1.4.0 on.
    ///
    /// Throws `InvalidArgumentError` if `receipt` is not of a request of this batch.
    template <typename Response>
    Batch& extensions(Receipt<Response> receipt, const std::vector<Item>& fields) {
        if (receipt.batch_ != 0 && receipt.batch_ != number_) {
            throw InvalidArgumentError("the receipt is not of a request of this batch");
        }
        return set_extensions(receipt.index(), fields);
    }

    /// Sends the batch synchronously (for batches created from `Client::batch()`).
    [[nodiscard]] BatchResults send();

    /// Sends the batch asynchronously (for batches created from `AsyncPool::batch()`).
    [[nodiscard]] std::future<BatchResults> send_async(std::stop_token stop = {});

    /// `send_async` for a program that waits for no future, as `AsyncPool::send_raw_then`. From
    /// 1.4.0 on.
    void send_async_then(
        std::stop_token stop,
        std::function<void(BatchResults)> on_ok,
        std::function<void(std::exception_ptr)> on_err);

    /// Returns a placeholder `Id` referencing the previous operation's Unique Identifier.
    [[nodiscard]] static Id id_placeholder() noexcept { return Id::placeholder(); }

    /// Returns an `Id` referencing the nth Unique Identifier of the batch.
    [[nodiscard]] static Id id_at(std::int32_t index) noexcept { return Id::at_index(index); }

private:
    friend class Client;
    friend class AsyncPool;

    Batch(
        void* raw_batch,
        std::shared_ptr<detail::ClientState> client,
        std::shared_ptr<detail::AsyncPoolState> pool) noexcept;
    void* require_handle() const;
    Batch& set_ephemeral(std::size_t receipt);
    Batch& set_extensions(std::size_t receipt, const std::vector<Item>& fields);
    std::size_t add_c(std::uint32_t op, const void* c_request, Extractor extractor);
    template <typename Add>
    std::size_t add_with(Extractor extractor, Add add);
    static BatchResults materialize_c(
        const void* c_results,
        const std::vector<Extractor>& extractors,
        std::uint64_t number,
        bool keep_payloads);

    void* handle_{nullptr};
    std::uint64_t number_{0}; // Which batch of the process it is, in its receipts and its results.
    std::shared_ptr<detail::ClientState> client_;
    std::shared_ptr<detail::AsyncPoolState> async_pool_;
    std::vector<Extractor> extractors_{};
    bool keep_payloads_{false};
    std::shared_ptr<bool> gone_; // Set when this is destroyed, for a send that calls the program.
};

} // namespace kmipkit
