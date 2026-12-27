#include "kmipkit/errors.hpp"
#include "detail/convert.hpp"
#include "detail/look_up.hpp"

#include <cctype>
#include <string>

#include "kmipkit.h"

namespace kmipkit {

namespace {

std::string format_what(const Error::Fields& f) {
    std::string out = f.message;
    if (!f.hint.empty()) {
        if (!out.empty()) {
            out += " (hint: ";
            out += f.hint;
            out += ')';
        } else {
            out = f.hint;
        }
    }
    return out;
}

bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

} // namespace

Error::Error(Fields fields)
    : std::runtime_error(format_what(fields)), fields_(std::move(fields)) {}

namespace {

Error::Fields make_library_fields(ErrorKind kind, const std::string& message, std::string hint) {
    Error::Fields f{};
    f.kind = kind;
    f.origin = ErrorOrigin::Library;
    f.message = "KMIPKit: " + message; // As every message of the library.
    f.hint = std::move(hint);
    f.nothing_was_sent = kind == ErrorKind::InvalidArgument || kind == ErrorKind::ListenerClosed;
    return f;
}

} // namespace

LibraryError::LibraryError(ErrorKind kind, const std::string& message, std::string hint)
    : Error(make_library_fields(kind, message, std::move(hint))) {}

namespace detail {

std::string translate_c_names(std::string_view text) {
    if (text.empty()) {
        return {};
    }
    const auto table = generated_c_names();
    std::string out(text);
    for (const auto& entry : table) {
        const std::string_view needle(entry.c_name);
        const std::string_view repl(entry.cpp_name);
        if (needle.empty() || needle == repl) {
            continue;
        }
        std::size_t pos = 0;
        while ((pos = out.find(needle, pos)) != std::string::npos) {
            const bool left_ok = (pos == 0) || !is_ident_char(out[pos - 1]);
            const std::size_t end = pos + needle.size();
            const bool right_ok = (end == out.size()) || !is_ident_char(out[end]);
            if (left_ok && right_ok) {
                out.replace(pos, needle.size(), repl);
                pos += repl.size();
            } else {
                pos = end;
            }
        }
    }
    return out;
}

namespace {

/// None for 0, which is no value of any enumeration here.
template <typename Enum>
std::optional<Enum> known(std::uint32_t value) {
    return value != 0 ? std::optional<Enum>(static_cast<Enum>(value)) : std::nullopt;
}

/// None with a kmipkit_c that is older than the function: an error is made with any.
std::optional<ErrorValues> error_values(const kmip_error* err) {
    const auto get = reinterpret_cast<decltype(&kmip_error_get_values)>(find("kmip_error_get_values"));
    const kmip_error_values* v = get != nullptr ? get(err) : nullptr;
    if (v == nullptr) {
        return std::nullopt;
    }
    ErrorValues values{};
    values.requested_identifier = get_text(v->requested_identifier);
    values.answered_identifier = get_text(v->answered_identifier);
    values.unreadable_attributes = get_u32_list<Tag>(v->unreadable_attributes);
    values.server_versions = get_texts(v->server_versions);
    if (v->waited_ms >= 0) {
        values.waited = std::chrono::milliseconds(v->waited_ms);
    }
    values.item_name = get_text(v->item_name);
    values.kmip_version = get_text(v->kmip_version);
    values.product = get_text(v->product);
    values.product_version = get_text(v->product_version);
    values.product_versions = get_texts(v->product_versions);
    values.tag = known<Tag>(v->tag);
    values.parent_tag = known<Tag>(v->parent_tag);
    values.expected_tag = known<Tag>(v->expected_tag);
    values.expected_type = known<ItemType>(v->expected_type);
    values.found_type = known<ItemType>(v->found_type);
    values.ttlv_problem = known<TtlvProblem>(v->ttlv_problem);
    // Zero is a value when it is what is wrong.
    if (v->ttlv_problem == KMIP_TTLV_PROBLEM_INVALID_TAG) {
        values.tag = static_cast<Tag>(v->tag);
    }
    if (v->ttlv_problem == KMIP_TTLV_PROBLEM_UNKNOWN_ITEM_TYPE) {
        values.found_type = static_cast<ItemType>(v->found_type);
    }
    values.ttlv_value = v->ttlv_value;
    if (v->ttlv_offset >= 0) {
        values.ttlv_offset = static_cast<std::uint64_t>(v->ttlv_offset);
    }
    values.item_path = get_text(v->item_path);
    values.problem = get_text(v->problem);
    values.step = get_text(v->step);
    values.profile_file = get_text(v->profile_file);
    values.profile_line = v->profile_line;
    values.profile_column = v->profile_column;
    values.profile_key = get_text(v->profile_key);
    values.missing = v->missing;
    values.unexpected = v->unexpected;
    values.setting = get_text(v->setting);
    return values;
}

Error::Fields build_error_fields(kmip_status status, const kmip_error* err) {
    Error::Fields fields{};
    fields.kind = static_cast<ErrorKind>(err != nullptr ? kmip_error_status(err) : status);
    const std::uint32_t raw_origin =
        err != nullptr ? kmip_error_origin(err) : kmip_status_origin(status);
    fields.origin = raw_origin == KMIP_ORIGIN_SERVER ? ErrorOrigin::Server : ErrorOrigin::Library;

    if (err != nullptr) {
        if (const char* msg = kmip_error_message(err); msg != nullptr) {
            // A server's is as it is: the names in it, if any, are its own words.
            fields.message =
                fields.origin == ErrorOrigin::Server ? std::string(msg) : translate_c_names(msg);
        }
        if (const char* det = kmip_error_detail(err); det != nullptr) {
            fields.detail = det;
        }
        if (const char* h = kmip_error_hint(err); h != nullptr) {
            fields.hint = translate_c_names(h);
        }
        if (const std::uint32_t rs = kmip_error_result_status(err); rs != 0u) {
            fields.result_status = static_cast<spec::ResultStatus>(rs);
        }
        if (const std::uint32_t rr = kmip_error_result_reason(err); rr != 0u) {
            fields.result_reason = static_cast<spec::ResultReason>(rr);
        }
        if (const char* rm = kmip_error_result_message(err); rm != nullptr) {
            fields.result_message = rm;
        }
        fields.correlation_value = get_bytes(kmip_error_correlation_value(err));
        fields.nothing_was_sent = kmip_error_nothing_was_sent(err);
        fields.connection_failure = kmip_error_is_connection_failure(err);
        fields.not_in_version = kmip_error_is_not_in_version(err);
        if (const auto closed =
                reinterpret_cast<decltype(&kmip_error_closed_here)>(find("kmip_error_closed_here"))) {
            fields.closed_here = closed(err);
        }
        fields.values = error_values(err);

        const kmip_bytes unread = kmip_error_unread_answer(err);
        const std::size_t orig_len = kmip_error_unread_answer_length(err);
        // The text is there whenever an answer was kept, also one of 0 bytes.
        if (const char* unread_txt = kmip_error_unread_answer_text(err); unread_txt != nullptr) {
            fields.unread_answer.emplace(
                std::span(unread.data, unread.data != nullptr ? unread.len : 0),
                orig_len,
                static_cast<Encoding>(kmip_error_unread_answer_encoding(err)),
                std::string_view(unread_txt));
        }
    }

    if (fields.message.empty()) {
        const char* sname = kmip_status_name(static_cast<kmip_status>(fields.kind));
        fields.message = sname != nullptr ? std::string(sname) : "KMIPKit error";
    }
    return fields;
}

[[noreturn]] void throw_fields(Error::Fields fields) {
    switch (fields.kind) {
    case ErrorKind::Configuration: throw ConfigurationError(std::move(fields));
    case ErrorKind::Connection: throw ConnectionError(std::move(fields));
    case ErrorKind::Timeout: throw TimeoutError(std::move(fields));
    case ErrorKind::Tls: throw TlsError(std::move(fields));
    case ErrorKind::Http: throw HttpError(std::move(fields));
    case ErrorKind::InvalidRequest: throw InvalidRequestError(std::move(fields));
    case ErrorKind::InvalidResponse: throw InvalidResponseError(std::move(fields));
    case ErrorKind::Server: throw ServerError(std::move(fields));
    case ErrorKind::Pending: throw PendingError(std::move(fields));
    case ErrorKind::NotPerformed: throw NotPerformedError(std::move(fields));
    case ErrorKind::PoolTimeout: throw PoolTimeoutError(std::move(fields));
    case ErrorKind::NoCommonVersion: throw NoCommonVersionError(std::move(fields));
    case ErrorKind::ListenerClosed: throw ListenerClosedError(std::move(fields));
    case ErrorKind::Refused: throw RefusedError(std::move(fields));
    case ErrorKind::Integrity: throw IntegrityError(std::move(fields));
    case ErrorKind::InvalidArgument: throw InvalidArgumentError(std::move(fields));
    case ErrorKind::Cancelled: throw CancelledError(std::move(fields));
    case ErrorKind::Internal:
    case ErrorKind::Ok:
    default: throw InternalError(std::move(fields));
    }
}

} // namespace

[[noreturn]] void throw_error(kmip_status status, kmip_error* err) {
    const Owned<kmip_error, kmip_error_free> owned(err);
    throw_fields(build_error_fields(status, err));
}

std::exception_ptr make_error_ptr(kmip_status status, const kmip_error* err) {
    try {
        throw_fields(build_error_fields(status, err));
    } catch (...) {
        return std::current_exception();
    }
}

void throw_argument(const std::string& message) {
    throw_fields(make_library_fields(ErrorKind::InvalidArgument, message, {}));
}

std::exception_ptr binding_error(ErrorKind kind, const std::string& message, std::string hint) {
    try {
        throw_fields(make_library_fields(kind, message, std::move(hint)));
    } catch (...) {
        return std::current_exception();
    }
}

std::exception_ptr cancelled_error() {
    try {
        auto fields = make_library_fields(
            ErrorKind::Cancelled, "the request was cancelled before it was sent", {});
        fields.nothing_was_sent = true;
        throw_fields(std::move(fields));
    } catch (...) {
        return std::current_exception();
    }
}

} // namespace detail

} // namespace kmipkit
