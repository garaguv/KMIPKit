#include "kmipkit/envelope.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include <exception>
#include <istream>
#include <ostream>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>

#include "kmipkit.h"

namespace kmipkit {

namespace {

using detail::check;

// The header is without kmipkit.h, and says the numbers itself.
static_assert(Envelope::default_segment_size == KMIP_ENVELOPE_SEGMENT_SIZE
    && Envelope::min_segment_size == KMIP_ENVELOPE_MIN_SEGMENT_SIZE
    && Envelope::max_segment_size == KMIP_ENVELOPE_MAX_SEGMENT_SIZE
    && Envelope::default_reuse_bytes == KMIP_ENVELOPE_REUSE_BYTES
    && Envelope::max_reuse_messages == KMIP_ENVELOPE_MAX_REUSE_MESSAGES
    && Envelope::max_reuse_bytes == KMIP_ENVELOPE_MAX_REUSE_BYTES);

const std::uint8_t* bytes(std::string_view text) {
    return reinterpret_cast<const std::uint8_t*>(text.data());
}

/// A `kmip_buffer` freed (and erased first, if `wipe`) when it goes.
struct Buffer {
    kmip_buffer buffer = KMIP_BUFFER_INIT;
    bool wipe = false;
    explicit Buffer(bool erase) : wipe(erase) {}
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    ~Buffer() noexcept {
        if (wipe && buffer.data != nullptr) {
            secure_zero(buffer.data, buffer.len);
        }
        kmip_buffer_free(&buffer);
    }
};

SealedInfo take(kmip_sealed_info* info) {
    SealedInfo out;
    out.key = info->key != nullptr ? info->key : "";
    out.segment_size = info->segment_size;
    out.header_size = info->header_size;
    out.sealed_size = info->sealed_size;
    out.plaintext_size = info->plaintext_size;
    kmip_sealed_info_free(info);
    return out;
}

/// The streams of a call, and what they threw: nothing may cross back into C.
struct Streams {
    std::istream* in;
    std::ostream* out;
    std::exception_ptr failure;
};

extern "C" std::int32_t read_stream(void* context, std::uint8_t* buffer, std::size_t capacity,
    std::size_t* read) {
    auto* streams = static_cast<Streams*>(context);
    try {
        streams->in->read(reinterpret_cast<char*>(buffer), static_cast<std::streamsize>(capacity));
        *read = static_cast<std::size_t>(streams->in->gcount());
        // One that failed and is not at its end: a file that did not open, above all.
        if (streams->in->bad() || (streams->in->fail() && !streams->in->eof())) {
            throw std::ios_base::failure("the input stream failed");
        }
        return 0;
    } catch (...) {
        streams->failure = std::current_exception();
        return 1;
    }
}

extern "C" std::int32_t write_stream(void* context, const std::uint8_t* bytes, std::size_t length) {
    auto* streams = static_cast<Streams*>(context);
    try {
        streams->out->write(reinterpret_cast<const char*>(bytes), static_cast<std::streamsize>(length));
        if (!*streams->out) {
            throw std::ios_base::failure("the output stream failed");
        }
        return 0;
    } catch (...) {
        streams->failure = std::current_exception();
        return 1;
    }
}

/// A time of the settings as C takes it: 0 is off, and a negative one a mistake.
std::uint64_t not_negative(std::chrono::milliseconds time) {
    if (time.count() < 0) {
        throw InvalidArgumentError("the time is negative");
    }
    return static_cast<std::uint64_t>(time.count());
}

} // namespace

namespace detail {
struct EnvelopeState {
    kmip_envelope* handle = nullptr;
    Id key{};
    /// Calls share the envelope; a setting has it alone.
    mutable std::shared_mutex mutex;
    /// Held while a setting changes, once it has the envelope alone, and while the data keys are
    /// cleared: that waits for neither the calls running nor a setting that waits for them.
    std::mutex changing;
    ~EnvelopeState() noexcept {
        if (handle != nullptr) {
            kmip_envelope_free(handle);
        }
    }
};
} // namespace detail

Envelope::Envelope(const Id& key) : state_(std::make_shared<detail::EnvelopeState>()) {
    check_abi();
    detail::Arena arena;
    kmip_error* error = nullptr;
    state_->key = key;
    check(kmip_envelope_new(arena.id_pointer(key), &state_->handle, &error), &error);
}

Envelope::Envelope(Envelope&& other) noexcept = default;
Envelope& Envelope::operator=(Envelope&& other) noexcept = default;
Envelope::~Envelope() noexcept = default;

namespace {
std::shared_ptr<detail::EnvelopeState> live(const std::shared_ptr<detail::EnvelopeState>& state) {
    if (!state) {
        throw InvalidArgumentError("the envelope was moved from");
    }
    return state;
}

kmip_envelope* open_handle(const std::shared_ptr<detail::EnvelopeState>& state) {
    if (!state || state->handle == nullptr) {
        throw InvalidArgumentError("the envelope was moved from");
    }
    return state->handle;
}

/// A call with the envelope shared. A function that the call calls has it already: asking again
/// could wait for a setting that waits for the call.
class Sharing {
public:
    explicit Sharing(std::shared_ptr<detail::EnvelopeState> state) : state_(std::move(state)) {
        if (!detail::Inside::of(state_.get())) {
            lock_ = std::shared_lock(state_->mutex);
        }
        inside_.emplace(state_.get());
    }

private:
    /// Kept until the call ends: a function it calls may destroy the envelope, or give it another.
    std::shared_ptr<detail::EnvelopeState> state_;
    std::shared_lock<std::shared_mutex> lock_;
    std::optional<detail::Inside> inside_;
};

/// The envelope for a setting, after the calls running; not from a function that one of them calls.
struct Alone {
    std::unique_lock<std::shared_mutex> from_calls;
    std::unique_lock<std::mutex> from_clearing;
};

Alone alone(detail::EnvelopeState& state) {
    if (detail::Inside::of(&state)) {
        detail::throw_inside("Envelope");
    }
    return Alone{std::unique_lock(state.mutex), std::unique_lock(state.changing)};
}
} // namespace

Id Envelope::key() const { return live(state_)->key; }

Envelope& Envelope::accept(const Id& key) {
    const auto lock = alone(*live(state_));
    detail::Arena arena;
    kmip_error* error = nullptr;
    check(kmip_envelope_accept(open_handle(state_), arena.id_pointer(key), &error), &error);
    return *this;
}

Envelope& Envelope::accept_any_key() {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    check(kmip_envelope_accept_any_key(open_handle(state_), &error), &error);
    return *this;
}

Envelope& Envelope::suite(std::uint32_t suite) {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    check(kmip_envelope_set_suite(open_handle(state_), suite, &error), &error);
    return *this;
}

Envelope& Envelope::segment_size(std::uint32_t bytes) {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    check(kmip_envelope_set_segment_size(open_handle(state_), bytes, &error), &error);
    return *this;
}

Envelope& Envelope::reuse_data_key(std::uint64_t messages, std::chrono::milliseconds time) {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    const std::uint64_t ms = not_negative(time);
    check(kmip_envelope_set_reuse_data_key(open_handle(state_), messages, ms, &error), &error);
    return *this;
}

Envelope& Envelope::reuse_data_key_bytes(std::uint64_t bytes) {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    check(kmip_envelope_set_reuse_data_key_bytes(open_handle(state_), bytes, &error), &error);
    return *this;
}

Envelope& Envelope::cache_data_keys(std::size_t entries, std::chrono::milliseconds time) {
    const auto lock = alone(*live(state_));
    kmip_error* error = nullptr;
    const std::uint64_t ms = not_negative(time);
    check(kmip_envelope_set_cache_data_keys(open_handle(state_), entries, ms, &error), &error);
    return *this;
}

void Envelope::clear_data_keys() const {
    const auto state = live(state_);
    const std::lock_guard lock(state->changing);
    kmip_error* error = nullptr;
    check(kmip_envelope_clear_data_keys(open_handle(state), &error), &error);
}

std::vector<std::uint8_t> Envelope::seal(
    Client& client, std::span<const std::uint8_t> data, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    Buffer out(false);
    kmip_error* error = nullptr;
    check(kmip_envelope_seal(open_handle(state_), use.handle(), data.data(), data.size(), bytes(context),
              context.size(), &out.buffer, &error),
        &error);
    return {out.buffer.data, out.buffer.data + out.buffer.len};
}

Secret Envelope::open(
    Client& client, std::span<const std::uint8_t> sealed, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    Buffer out(true);
    kmip_error* error = nullptr;
    check(kmip_envelope_open(open_handle(state_), use.handle(), sealed.data(), sealed.size(), bytes(context),
              context.size(), &out.buffer, &error),
        &error);
    return Secret(std::span<const std::uint8_t>(out.buffer.data, out.buffer.len));
}

std::vector<std::uint8_t> Envelope::rewrap(
    Client& client, std::span<const std::uint8_t> sealed, const Id& new_key) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    detail::Arena arena;
    Buffer out(false);
    kmip_error* error = nullptr;
    check(kmip_envelope_rewrap(open_handle(state_), use.handle(), sealed.data(), sealed.size(),
              arena.id_pointer(new_key), &out.buffer, &error),
        &error);
    return {out.buffer.data, out.buffer.data + out.buffer.len};
}

namespace {
template <typename Function>
void stream(Function function, kmip_envelope* envelope, kmip_client* client, std::istream& in,
    std::ostream& out, std::string_view context) {
    Streams streams{&in, &out, nullptr};
    kmip_error* error = nullptr;
    const kmip_status status = function(envelope, client, read_stream, &streams, write_stream,
        &streams, bytes(context), context.size(), &error);
    if (streams.failure) {
        std::optional<ConfigurationError> whole;
        try {
            check(status, &error);
        } catch (const ConfigurationError& failure) {
            whole = failure;
        }
        try {
            std::rethrow_exception(streams.failure);
        } catch (const Error&) {
            // It is of another call: what was sent, the envelope says.
            if (whole) {
                std::throw_with_nested(*whole);
            }
            throw;
        }
    }
    check(status, &error);
}
} // namespace

void Envelope::seal_stream(
    Client& client, std::istream& in, std::ostream& out, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    stream(kmip_envelope_seal_stream, open_handle(state_), use.handle(), in, out, context);
}

void Envelope::open_stream(
    Client& client, std::istream& in, std::ostream& out, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    stream(kmip_envelope_open_stream, open_handle(state_), use.handle(), in, out, context);
}

void Envelope::seal_file(Client& client, std::string_view source,
    std::string_view target, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    detail::Arena arena;
    kmip_error* error = nullptr;
    check(kmip_envelope_seal_file(open_handle(state_), use.handle(), arena.c_str(source),
              arena.c_str(target), bytes(context), context.size(), &error),
        &error);
}

void Envelope::open_file(Client& client, std::string_view source,
    std::string_view target, std::string_view context) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    detail::Arena arena;
    kmip_error* error = nullptr;
    check(kmip_envelope_open_file(open_handle(state_), use.handle(), arena.c_str(source),
              arena.c_str(target), bytes(context), context.size(), &error),
        &error);
}

void Envelope::rewrap_file(Client& client, std::string_view source,
    std::string_view target, const Id& new_key) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    detail::Arena arena;
    kmip_error* error = nullptr;
    check(kmip_envelope_rewrap_file(open_handle(state_), use.handle(), arena.c_str(source),
              arena.c_str(target), arena.id_pointer(new_key), &error),
        &error);
}

RewrapReport Envelope::rewrap_files(
    Client& client, const std::vector<std::string>& files) const {
    const Sharing sharing(live(state_));
    const detail::Use use(client.state_);
    detail::Arena arena;
    std::vector<const char*> texts;
    texts.reserve(files.size());
    for (const auto& file : files) {
        texts.push_back(arena.c_str(file));
    }
    kmip_rewrap_report* report = nullptr;
    kmip_error* error = nullptr;
    check(kmip_envelope_rewrap_files(open_handle(state_), use.handle(), texts.data(), texts.size(),
              &report, &error),
        &error);
    const detail::Owned<kmip_rewrap_report, kmip_rewrap_report_free> owned(report);
    RewrapReport out;
    out.rewrapped = kmip_rewrap_report_rewrapped(report);
    out.already = kmip_rewrap_report_already(report);
    const std::size_t count = kmip_rewrap_report_failed_count(report);
    for (std::size_t i = 0; i < count; i++) {
        const kmip_error* lent = kmip_rewrap_report_failed_error(report, i);
        out.failed.emplace_back(kmip_rewrap_report_failed_path(report, i),
            detail::make_error_ptr(kmip_error_status(lent), lent));
    }
    return out;
}

SealedInfo Envelope::info(std::span<const std::uint8_t> sealed) {
    kmip_sealed_info* info = nullptr;
    kmip_error* error = nullptr;
    check(kmip_envelope_info(sealed.data(), sealed.size(), &info, &error), &error);
    return take(info);
}

SealedInfo Envelope::info_file(std::string_view path) {
    detail::Arena arena;
    kmip_sealed_info* info = nullptr;
    kmip_error* error = nullptr;
    check(kmip_envelope_info_file(arena.c_str(path), &info, &error), &error);
    return take(info);
}

namespace detail {
struct BlindIndexState {
    kmip_blind_index* handle = nullptr;
    ~BlindIndexState() noexcept {
        if (handle != nullptr) {
            kmip_blind_index_free(handle);
        }
    }
};
} // namespace detail

BlindIndex::BlindIndex(const Envelope& envelope, Client& client,
    std::span<const std::uint8_t> sealed_key, std::string_view context)
    : state_(std::make_unique<detail::BlindIndexState>()) {
    const Sharing sharing(live(envelope.state_));
    const detail::Use use(client.state_);
    kmip_error* error = nullptr;
    check(kmip_blind_index_open(open_handle(envelope.state_), use.handle(), sealed_key.data(), sealed_key.size(),
              bytes(context), context.size(), &state_->handle, &error),
        &error);
}

BlindIndex::BlindIndex(std::unique_ptr<detail::BlindIndexState> state) noexcept : state_(std::move(state)) {}

BlindIndex BlindIndex::open_bound(const Envelope& envelope, Client& client,
    std::span<const std::uint8_t> sealed_key, std::string_view context) {
    auto opened = std::make_unique<detail::BlindIndexState>();
    const Sharing sharing(live(envelope.state_));
    const detail::Use use(client.state_);
    kmip_error* error = nullptr;
    check(kmip_blind_index_open_bound(open_handle(envelope.state_), use.handle(), sealed_key.data(),
              sealed_key.size(), bytes(context), context.size(), &opened->handle, &error),
        &error);
    return BlindIndex(std::move(opened));
}

BlindIndex::BlindIndex(BlindIndex&& other) noexcept = default;
BlindIndex& BlindIndex::operator=(BlindIndex&& other) noexcept = default;
BlindIndex::~BlindIndex() noexcept = default;

std::vector<std::uint8_t> BlindIndex::new_key_for_any_column(const Envelope& envelope, Client& client) {
    const Sharing sharing(live(envelope.state_));
    const detail::Use use(client.state_);
    Buffer out(false);
    kmip_error* error = nullptr;
    check(kmip_blind_index_new_key_for_any_column(
              open_handle(envelope.state_), use.handle(), &out.buffer, &error),
        &error);
    return {out.buffer.data, out.buffer.data + out.buffer.len};
}

std::vector<std::uint8_t> BlindIndex::new_key(
    const Envelope& envelope, Client& client, std::string_view context) {
    const Sharing sharing(live(envelope.state_));
    const detail::Use use(client.state_);
    Buffer out(false);
    kmip_error* error = nullptr;
    check(kmip_blind_index_new_key(open_handle(envelope.state_), use.handle(), bytes(context),
              context.size(), &out.buffer, &error),
        &error);
    return {out.buffer.data, out.buffer.data + out.buffer.len};
}

std::vector<std::uint8_t> BlindIndex::bind_key(const Envelope& envelope, Client& client,
    std::span<const std::uint8_t> sealed_key, std::string_view context) {
    const Sharing sharing(live(envelope.state_));
    const detail::Use use(client.state_);
    Buffer out(false);
    kmip_error* error = nullptr;
    check(kmip_blind_index_bind_key(open_handle(envelope.state_), use.handle(), sealed_key.data(),
              sealed_key.size(), bytes(context), context.size(), &out.buffer, &error),
        &error);
    return {out.buffer.data, out.buffer.data + out.buffer.len};
}

std::string BlindIndex::fingerprint(std::span<const std::uint8_t> value) const {
    if (!state_) {
        throw InvalidArgumentError("the blind index was moved from");
    }
    char* text = nullptr;
    kmip_error* error = nullptr;
    check(kmip_blind_index_fingerprint(state_->handle, value.data(), value.size(), &text, &error), &error);
    const detail::Owned<char, kmip_string_free> owned(text);
    return text;
}

std::string BlindIndex::fingerprint(std::string_view value) const {
    return fingerprint(std::span(bytes(value), value.size()));
}

} // namespace kmipkit
