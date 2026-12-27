#include "kmipkit/batch.hpp"
#include "kmipkit/async_pool.hpp"
#include "kmipkit/client.hpp"
#include "kmipkit/errors.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <atomic>
#include <iterator>
#include <utility>

#include "kmipkit.h"

namespace kmipkit {

namespace {

std::uint64_t next_number() noexcept {
    static std::atomic<std::uint64_t> last{0};
    return ++last;
}

} // namespace

detail::BatchState::~BatchState() noexcept {
    kmip_batch_free(handle);
}

Batch::Batch(
    void* raw_batch,
    std::shared_ptr<detail::ClientState> client,
    std::shared_ptr<detail::AsyncPoolState> pool)
    : state_(std::make_shared<detail::BatchState>()) {
    state_->client = std::move(client);
    state_->pool = std::move(pool);
    state_->number = next_number();
    state_->handle = static_cast<kmip_batch*>(raw_batch);
}

detail::BatchState& Batch::state() const {
    if (state_ == nullptr) {
        throw ClosedError("the Batch was moved to another");
    }
    return *state_;
}

std::uint64_t Batch::number() const {
    return state().number;
}

std::size_t Batch::own(std::size_t index, std::uint64_t number) const {
    if (number != state().number) {
        throw InvalidArgumentError("the receipt is not of a request of this batch");
    }
    return std::next(state().requests.begin(), static_cast<std::ptrdiff_t>(index))->first;
}

Batch& Batch::keep_payloads(bool keep) {
    // Nothing to set, but refused as any other setting of one that was sent.
    call_options(CallOptions{});
    state().keep_payloads = keep;
    return *this;
}

Batch& Batch::error_continuation(spec::BatchErrorContinuationOption option) {
    auto* batch = state().handle;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_error_continuation(
        batch, spec::to_raw(option), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::asynchronous(spec::AsynchronousIndicator indicator) {
    auto* batch = state().handle;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_asynchronous(batch, spec::to_raw(indicator), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::call_options(const CallOptions& call) {
    auto* batch = state().handle;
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
    auto* batch = state().handle;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_ephemeral(batch, receipt, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return *this;
}

Batch& Batch::set_extensions(std::size_t receipt, const std::vector<Item>& fields) {
    auto* batch = state().handle;
    detail::Arena arena;
    const kmip_item_list items = arena.items(fields);
    kmip_error* err = nullptr;
    detail::check(kmip_batch_set_extensions(batch, receipt, items.items, items.count, &err), &err);
    return *this;
}

Batch& Batch::set_message_extensions(
    std::size_t receipt, const std::vector<types::MessageExtension>& given) {
    auto* batch = state().handle;
    detail::Arena arena;
    const kmip_item_list items = arena.message_extensions(given);
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_batch_set_message_extensions(batch, receipt, items.items, items.count, &err);
    detail::check(st, &err);
    return *this;
}

Batch& Batch::any_order() {
    auto* batch = state().handle;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_set_any_order(batch, true, &err);
    detail::check(st, &err);
    return *this;
}

Batch& Batch::clear_settings() {
    auto* batch = state().handle;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_clear_settings(batch, &err);
    detail::check(st, &err);
    return *this;
}

namespace {

/// The payload of the answer to the request of `receipt`, or its error thrown.
Item payload_of(const void* results, std::size_t receipt) {
    kmip_item* raw_item = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_get_payload(
        static_cast<const kmip_batch_results*>(results), receipt, &raw_item, &err);
    const detail::ItemPtr owned(raw_item);
    detail::check(st, &err);
    return detail::get_item(raw_item);
}

} // namespace

Receipt<Item> Batch::add_operation(std::uint32_t operation, const std::vector<Item>& payload) {
    detail::Arena arena;
    const kmip_item* c_payload = arena.vendor_payload(payload);
    const std::size_t index = add_with(
        [](const void* results, std::size_t receipt) -> std::any {
            return payload_of(results, receipt);
        },
        [&](kmip_batch* batch, std::size_t* receipt, kmip_error** err) {
            return kmip_batch_add_operation(batch, operation, c_payload, receipt, err);
        });
    return {index, number()};
}

std::size_t Batch::add_c(std::uint32_t op, const void* c_request, Extractor extractor) {
    return add_with(
        std::move(extractor), [&](kmip_batch* batch, std::size_t* receipt, kmip_error** err) {
            return kmip_batch_add(batch, op, c_request, receipt, err);
        });
}

template <typename Add>
std::size_t Batch::add_with(Extractor extractor, Add add) {
    auto* batch = state().handle;
    decltype(state().requests) added;
    added.emplace_back(0, std::move(extractor));
    kmip_error* err = nullptr;
    detail::check(add(batch, &added.front().first, &err), &err);
    // After C, which refuses it while the batch is being sent: nobody reads these then.
    state().requests.splice(state().requests.end(), added);
    return state().requests.size() - 1;
}

BatchResults Batch::materialize_c(const void* c_results_raw, const detail::BatchState& sent) {
    const auto* c_results = static_cast<const kmip_batch_results*>(c_results_raw);
    BatchResults out{};
    out.batch_ = sent.number;
    if (c_results == nullptr) {
        return out;
    }
    out.raw_ttlv_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_TTLV));
    out.raw_json_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_JSON));
    out.raw_xml_ = detail::get_secret(kmip_batch_results_raw(c_results, KMIP_ENCODING_XML));

    const std::size_t n = kmip_batch_results_count(c_results);
    out.items_.reserve(n);
    auto request = sent.requests.begin();
    for (std::size_t i = 0; i < n; ++i) {
        if (request != sent.requests.end()) {
            const auto& [receipt, extractor] = *request++;
            bool keep = sent.keep_payloads;
            try {
                out.items_.emplace_back(extractor(c_results, receipt));
            } catch (...) {
                out.items_.emplace_back(std::current_exception());
                keep = true;
            }
            if (keep) {
                try {
                    out.payloads_.emplace(i, payload_of(c_results, receipt));
                } catch (const Error&) { // the server refused it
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
    auto* batch = state().handle;
    if (state().client == nullptr) {
        throw InvalidArgumentError("this Batch belongs to an AsyncPool; call send_async() instead");
    }
    const auto sent = state_; // a function called meanwhile may destroy this
    const detail::Use client(sent->client);
    (void)client.handle();
    kmip_batch_results* results = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_batch_send(batch, &results, &err);
    const detail::Owned<kmip_batch_results, kmip_batch_results_free> owned(results);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return materialize_c(results, *sent);
}

} // namespace kmipkit
