#include "kmipkit/errors.hpp"
#include "detail/convert.hpp"
#include "detail/purge.hpp"
#include "detail/kem.hpp"

#include <algorithm>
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

namespace {

/// The C++ name of a name of C, or null. The table has the longest names first, and those of one
/// length in their order.
const char* cpp_name(std::string_view name) {
    const auto table = generated_c_names();
    const auto found = std::lower_bound(table.begin(), table.end(), name,
        [](const CNameMapping& entry, std::string_view wanted) {
            const std::string_view c_name(entry.c_name);
            return c_name.size() != wanted.size() ? c_name.size() > wanted.size() : c_name < wanted;
        });
    return found != table.end() && found->c_name == name ? found->cpp_name : nullptr;
}

/// `name` without its underscores and in lower case.
std::string plain(std::string_view name) {
    std::string out;
    for (const char c : name) {
        if (c != '_') {
            out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    }
    return out;
}

/// The type of the constants that begin with `prefix`, with its `::` (`KMIP_ENCODING_` is
/// `Encoding::`); empty if there is none, or more than one. A constant counts if its name in C++
/// ends with what follows the prefix, so that `KMIP_ENCODING_OPTION_*` is no `Encoding`.
std::string_view cpp_group(std::string_view prefix) {
    std::string_view group;
    for (const CNameMapping& entry : generated_c_names()) {
        const std::string_view c_name(entry.c_name);
        const std::string_view name(entry.cpp_name);
        const std::size_t scope = name.rfind("::");
        if (!c_name.starts_with(prefix) || scope == std::string_view::npos ||
            !plain(name.substr(scope + 2)).ends_with(plain(c_name.substr(prefix.size())))) {
            continue;
        }
        const std::string_view type = name.substr(0, scope + 2);
        if (!group.empty() && group != type) {
            return {};
        }
        group = type;
    }
    return group;
}

/// Where the word that begins at `from` ends: `from` itself if none does.
std::size_t word_end(std::string_view text, std::size_t from) {
    while (from < text.size() && is_ident_char(text[from])) {
        ++from;
    }
    return from;
}

} // namespace

std::string translate_c_names(std::string_view text) {
    if (text.size() > kLongestTranslated) {
        return std::string(text);
    }
    std::string out;
    std::size_t at = 0;
    while (at < text.size()) {
        std::size_t end = word_end(text, at);
        if (end == at) {
            out += text[at++];
            continue;
        }
        const char* name = cpp_name(text.substr(at, end - at));
        // A field with a name of its own: `kmip_options.timeout_ms`.
        if (name != nullptr && end < text.size() && text[end] == '.') {
            const std::size_t field_end = word_end(text, end + 1);
            if (const char* field = cpp_name(text.substr(at, field_end - at)); field != nullptr) {
                name = field;
                end = field_end;
            }
        }
        const std::string_view word = text.substr(at, end - at);
        std::string_view group;
        if (word.starts_with("KMIP_") && word != "KMIP_" && word.ends_with('_') && end < text.size() &&
            text[end] == '*') {
            group = cpp_group(word); // Any constant of a group: the * stays.
        }
        if (name != nullptr) {
            out += name;
        } else {
            out += group.empty() ? word : group;
        }
        at = end;
    }
    return out;
}

std::vector<Left> get_left(const kmip_left_list& list) {
    std::vector<Left> all;
    for (const kmip_left& left : std::span(list.items, list.count)) {
        all.push_back({left.has_object ? std::optional(get_id(left.object)) : std::nullopt,
            get_optional_text(left.name), static_cast<spec::ObjectType>(left.object_type), left.sure,
            get_text(left.why)});
    }
    return all;
}

namespace {

/// None for 0, which is no value of any enumeration here.
template <typename Enum>
std::optional<Enum> known(std::uint32_t value) {
    return value != 0 ? std::optional<Enum>(static_cast<Enum>(value)) : std::nullopt;
}

std::optional<ErrorValues> error_values(const kmip_error* err) {
    const kmip_error_values* v = kmip_error_get_values(err);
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
    values.interrupted = v->interrupted;
    values.during = known<spec::Operation>(v->during);
    values.may_repeat = v->may_repeat;
    values.done = get_done(v->done);
    values.left = get_left(v->left);
    return values;
}

std::vector<LoadProblem> load_problems(const kmip_error* err) {
    std::vector<LoadProblem> problems(kmip_error_problem_count(err));
    for (std::size_t i = 0; i < problems.size(); ++i) {
        const kmip_load_problem& p = *kmip_error_problem_at(err, i);
        problems[i] = {p.line, p.column, get_text(p.key), get_text(p.message)};
    }
    return problems;
}

std::optional<Sent> sent_of(const kmip_error* err) {
    const kmip_sent* s = kmip_error_sent(err);
    if (s == nullptr) {
        return std::nullopt;
    }
    Sent sent{};
    sent.operation = known<spec::Operation>(s->operation);
    if (s->encoding != KMIP_ENCODING_UNKNOWN) sent.encoding = static_cast<Encoding>(s->encoding);
    sent.settings = get_settings(*s->settings);
    if (s->profile != nullptr) {
        sent.profile = profile_from_c(s->profile);
    }
    return sent;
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
        fields.closed_here = kmip_error_closed_here(err);
        fields.values = error_values(err);
        fields.problems = load_problems(err);
        fields.sent = sent_of(err);

        if (kmip_error_has_unread_answer(err)) {
            fields.unread_encoding = static_cast<Encoding>(kmip_error_unread_encoding(err));
        }
        const kmip_bytes unread = kmip_error_unread_answer(err);
        const std::size_t orig_len = kmip_error_unread_answer_length(err);
        // The text is there whenever an answer was kept, also one of 0 bytes.
        if (const char* unread_txt = kmip_error_unread_answer_text(err); unread_txt != nullptr) {
            fields.unread_answer.emplace(
                std::span(unread.data, unread.data != nullptr ? unread.len : 0),
                orig_len,
                static_cast<Encoding>(kmip_error_unread_encoding(err)),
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
    case ErrorKind::PlanChanged: throw PlanChangedError(std::move(fields));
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
