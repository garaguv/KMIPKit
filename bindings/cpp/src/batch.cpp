#include "kmipkit/batch.hpp"
#include "kmipkit/async_pool.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/look_up.hpp"
#include "detail/state.hpp"

#include <atomic>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

Batch::Batch(
    void* raw_batch,
    std::shared_ptr<detail::ClientState> client,
    std::shared_ptr<detail::AsyncPoolState> pool) noexcept
    : handle_(raw_batch), client_(std::move(client)), async_pool_(std::move(pool)) {
    static std::atomic<std::uint64_t> last{0};
    number_ = ++last;
}

Batch::Batch(Batch&& other) noexcept
    : handle_(std::exchange(other.handle_, nullptr)),
      number_(other.number_),
      client_(std::move(other.client_)),
      async_pool_(std::move(other.async_pool_)),
      extractors_(std::move(other.extractors_)),
      keep_payloads_(other.keep_payloads_) {}

Batch& Batch::operator=(Batch&& other) noexcept {
    Batch taken(std::move(other));
    std::swap(handle_, taken.handle_);
    std::swap(number_, taken.number_);
    client_.swap(taken.client_);
    async_pool_.swap(taken.async_pool_);
    extractors_.swap(taken.extractors_);
    std::swap(keep_payloads_, taken.keep_payloads_);
    return *this;
}

Batch::~Batch() noexcept {
    if (gone_ != nullptr) {
        *gone_ = true;
    }
    kmip_batch_free(static_cast<kmip_batch*>(handle_));
}

void* Batch::require_handle() const {
    if (handle_ == nullptr) {
        throw ClosedError("Batch has already been sent or closed");
    }
    return handle_;
}

Batch& Batch::error_continuation(spec::BatchErrorContinuationOption option) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_error_continuation(
        batch, spec::to_raw(option), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::asynchronous(spec::AsynchronousIndicator indicator) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_asynchronous(batch, spec::to_raw(indicator), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::call_options(const CallOptions& call) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_call(batch, arena.call_options(call), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::set_ephemeral(std::size_t receipt) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_ephemeral(batch, receipt, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::set_extensions(std::size_t receipt, const std::vector<Item>& fields) {
    auto function = KMIPKIT_C(kmip_batch_set_extensions);
    auto* batch = static_cast<kmip_batch*>(require_handle());
    detail::Arena arena;
    const kmip_item_list items = arena.items(fields);
    kmip_error* err = nullptr;
    detail::check(function(batch, receipt, items.items, items.count, &err), &err);
    return *this;
}

Batch& Batch::set_message_extensions(
    std::size_t receipt, const std::vector<types::MessageExtension>& given) {
    auto function = KMIPKIT_C(kmip_batch_set_message_extensions);
    auto* batch = static_cast<kmip_batch*>(require_handle());
    detail::Arena arena;
    const kmip_item_list items = arena.message_extensions(given);
    kmip_error* err = nullptr;
    detail::check(function(batch, receipt, items.items, items.count, &err), &err);
    return *this;
}

Batch& Batch::any_order() {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    kmip_error* err = nullptr;
    const kmip_status st = KMIPKIT_C(kmip_batch_set_any_order)(batch, true, &err);
    detail::check(st, &err);
    return *this;
}

namespace {

/// The payload of the answer to the request at `index`, or its error thrown.
Item payload_of(const void* results, std::size_t index) {
    kmip_item* raw_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = KMIPKIT_C(kmip_batch_get_payload)(
        static_cast<const kmip_batch_results*>(results), index, &raw_item, &err);
    const detail::ItemPtr owned(raw_item);
    detail::check(st, &err);
    return detail::get_item(raw_item);
}

} // namespace

Receipt<Item> Batch::add_operation(std::uint32_t operation, const std::vector<Item>& payload) {
    auto function = KMIPKIT_C(kmip_batch_add_operation);
    detail::Arena arena;
    const kmip_item* c_payload = arena.vendor_payload(payload);
    return Receipt<Item>(add_with(
        [](const void* results, std::size_t index) -> std::any { return payload_of(results, index); },
        [&](kmip_batch* batch, std::size_t* receipt, kmip_error** err) {
            return function(batch, operation, c_payload, receipt, err);
        }),
        number_);
}

std::size_t Batch::add_c(std::uint32_t op, const void* c_request, Extractor extractor) {
    return add_with(
        std::move(extractor), [&](kmip_batch* batch, std::size_t* receipt, kmip_error** err) {
            return kmip_batch_add(batch, op, c_request, receipt, err);
        });
}

template <typename Add>
std::size_t Batch::add_with(Extractor extractor, Add add) {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    // First: an operation the library has and this does not would be sent unknown to the program.
    extractors_.push_back(std::move(extractor));
    std::size_t receipt = 0;
    kmip_error* err = nullptr;
    const kmip_status st = add(batch, &receipt, &err);
    if (st != KMIP_STATUS_OK) {
        extractors_.pop_back();
        detail::throw_error(st, err);
    }
    return receipt;
}

BatchResults Batch::materialize_c(
    const void* c_results_raw,
    const std::vector<Extractor>& extractors,
    std::uint64_t number,
    bool keep_payloads) {
    const auto* c_results = static_cast<const kmip_batch_results*>(c_results_raw);
    BatchResults out{};
    out.batch_ = number;
    if (c_results == nullptr) {
        return out;
    }
    out.raw_ttlv_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_TTLV));
    out.raw_json_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_JSON));
    out.raw_xml_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_XML));

    const std::size_t n = kmip_batch_results_count(c_results);
    out.items_.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (i < extractors.size() && extractors[i]) {
            bool keep = keep_payloads;
            try {
                out.items_.emplace_back(extractors[i](c_results, i));
            } catch (...) {
                out.items_.emplace_back(std::current_exception());
                keep = true;
            }
            if (keep) {
                try {
                    out.payloads_.emplace(i, payload_of(c_results, i));
                } catch (const Error&) { // the server refused it, or the library is older
                }
            }
        } else {
            out.items_.emplace_back(std::make_exception_ptr(
                LibraryError(ErrorKind::Internal, "missing extractor for batch item")));
        }
    }
    return out;
}

BatchResults Batch::send() {
    auto* batch = static_cast<kmip_batch*>(require_handle());
    if (client_ == nullptr) {
        throw InvalidArgumentError("this Batch belongs to an AsyncPool; call send_async() instead");
    }
    const detail::Use client(client_);
    (void)client.handle();
    const Batch sent(std::move(*this)); // freed when this returns
    kmip_batch_results* results = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_send(batch, &results, &err);
    const detail::Owned<kmip_batch_results, kmip_batch_results_free> owned(results);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return materialize_c(results, sent.extractors_, sent.number_, sent.keep_payloads_);
}

} // namespace kmipkit
