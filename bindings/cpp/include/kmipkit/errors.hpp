#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "kmipkit/enums.hpp"
#include "kmipkit/generated/constants.hpp"
#include "kmipkit/profile.hpp"
#include "kmipkit/secret.hpp"
#include "kmipkit/types.hpp"

namespace kmipkit {

/// Raw bytes of a response the library could not read, kept when
/// `keep_unread_answer` is enabled for diagnosis.
class UnreadAnswer {
public:
    static constexpr std::size_t kMaxBytes = 1048576u;

    UnreadAnswer() = default;

    UnreadAnswer(
        std::vector<std::uint8_t> bytes,
        std::size_t original_length,
        Encoding encoding,
        std::string text)
        : bytes_(std::move(bytes)),
          original_length_(original_length),
          encoding_(encoding),
          text_(std::move(text)) {}

    /// Copies them: what was copied is erased if the rest cannot be.
    UnreadAnswer(
        std::span<const std::uint8_t> bytes,
        std::size_t original_length,
        Encoding encoding,
        std::string_view text)
        : UnreadAnswer() {
        original_length_ = original_length;
        encoding_ = encoding;
        bytes_.assign(bytes.begin(), bytes.end());
        text_ = text;
    }

    UnreadAnswer(const UnreadAnswer& other)
        : UnreadAnswer(other.bytes_, other.original_length_, other.encoding_, other.text_) {}
    UnreadAnswer(UnreadAnswer&&) noexcept = default;
    /// The bytes and text it had are erased with `other`.
    UnreadAnswer& operator=(UnreadAnswer other) noexcept {
        std::swap(bytes_, other.bytes_);
        std::swap(original_length_, other.original_length_);
        std::swap(encoding_, other.encoding_);
        std::swap(text_, other.text_);
        return *this;
    }

    ~UnreadAnswer() noexcept { erase(); }

    /// Overwrites the kept bytes and formatted text with zeros in place.
    void erase() noexcept {
        secure_zero(bytes_.data(), bytes_.size());
        secure_erase(text_);
    }

    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::size_t length() const noexcept { return original_length_; }
    [[nodiscard]] bool truncated() const noexcept { return original_length_ > bytes_.size(); }
    [[nodiscard]] Encoding encoding() const noexcept { return encoding_; }
    [[nodiscard]] const std::string& text() const noexcept { return text_; }

private:
    std::vector<std::uint8_t> bytes_;
    std::size_t original_length_{0};
    Encoding encoding_{Encoding::Ttlv};
    std::string text_;
};

/// Something a call of several requests did to an object of the program (`ErrorValues::done`). From
/// 2.0.0 on.
struct Done {
    /// What was asked for.
    spec::Operation operation{};
    /// The object, if it is of one.
    std::optional<Id> object{};
    /// False if its answer did not come.
    bool sure{false};
};

/// Something a call of several requests made and could not take away (`ErrorValues::left`). From
/// 2.0.0 on.
struct Left {
    /// Its identifier, if it is known: if not, look for its name.
    std::optional<Id> object{};
    /// Its *Name*, if the call gave it one.
    std::optional<std::string> name{};
    /// What it is.
    spec::ObjectType object_type{};
    /// False if it may exist, now or in a while.
    bool sure{false};
    /// Why it was not taken away.
    std::string why{};
};

/// What an error knows as values, apart from its text (`Error::values`). What is not of the failure
/// is empty or 0.
struct ErrorValues {
    /// The answer is about another object: the identifier the request named.
    std::string requested_identifier{};
    /// The identifier that answer carries.
    std::string answered_identifier{};
    /// The tags of the attributes of the answer that are not as KMIP defines them.
    std::vector<Tag> unreadable_attributes{};
    /// No version of KMIP in common: those the server offered, as `"1.4"`.
    std::vector<std::string> server_versions{};
    /// Every connection of the pool was in use: how long the call waited.
    std::optional<std::chrono::milliseconds> waited{};
    /// The version of KMIP (`kmip_version`), or that of the vendor's product (`product_version`),
    /// lacks something of the request: the name of the field, tag or value.
    std::string item_name{};
    /// The version of KMIP that lacks it, or the one of a message the library does not support:
    /// `"2.1"`.
    std::string kmip_version{};
    /// The vendor's product, or the one a profile was asked for.
    std::string product{};
    /// Its version: `"5.30.0"`.
    std::string product_version{};
    /// The profile is not prepared for that version: those it knows.
    std::vector<std::string> product_versions{};
    /// The tag of the item that is wrong, missing or not expected in a message.
    std::optional<Tag> tag{};
    /// The tag of the structure that lacks it, or that it does not belong in.
    std::optional<Tag> parent_tag{};
    /// The tag that was expected instead of `tag`.
    std::optional<Tag> expected_tag{};
    /// The type KMIP gives the item, which has another.
    std::optional<ItemType> expected_type{};
    /// The type the item has, or the number that is none.
    std::optional<ItemType> found_type{};
    /// What is wrong with the TTLV.
    std::optional<TtlvProblem> ttlv_problem{};
    /// The number `ttlv_problem` is about: the length, the boolean, or the levels a message to send
    /// can have.
    std::uint64_t ttlv_value{0};
    /// The byte of the message where the TTLV is wrong, from 0.
    std::optional<std::uint64_t> ttlv_offset{};
    /// Where the JSON or XML is wrong: `"ResponseMessage/BatchItem/Operation"`.
    std::string item_path{};
    /// What is wrong, alone: with a value of an item, a JSON or XML document or a profile.
    std::string problem{};
    /// What a call of several requests was doing when it stopped, and how to go on (`interrupted`).
    /// The other values are those of that failure.
    std::string step{};
    /// A profile was refused: its file, if it was read from one.
    std::string profile_file{};
    /// The line, from 1; 0 when it is about the whole profile.
    std::size_t profile_line{0};
    /// The column, from 1; 0 with no line.
    std::size_t profile_column{0};
    /// The key the problem is in: `"settings[2].value"`.
    std::string profile_key{};
    /// Whether the item `tag` is missing in the structure `parent_tag`.
    bool missing{false};
    /// Whether the item `tag` does not belong in the structure `parent_tag`, or is in it more times
    /// than KMIP allows.
    bool unexpected{false};
    /// A setting of TLS cannot be used: which, by the name of its field in C (`"key_passphrase"`), the
    /// same word in every language. From 1.5.0 on.
    std::string setting{};
    /// A call of several requests stopped after one of them did something, or may have: the next four
    /// say what. From 2.0.0 on.
    bool interrupted{false};
    /// The request that did not go well. From 2.0.0 on.
    std::optional<spec::Operation> during{};
    /// Whether making the same call again can do nothing twice. From 2.0.0 on.
    bool may_repeat{false};
    /// What was done to objects of the program, in order. From 2.0.0 on.
    std::vector<Done> done{};
    /// What the call made and is in the server, or may be. From 2.0.0 on.
    std::vector<Left> left{};
};

/// One thing that is wrong in the file of a vendor or of a profile (`Error::problems`). From 1.6.0 on.
struct LoadProblem {
    /// The line, from 1; 0 when it is about the whole file.
    std::size_t line{0};
    /// The column, from 1; 0 with no line.
    std::size_t column{0};
    /// The key it is in: `"tags[0].value"`. Empty if none.
    std::string key{};
    /// What is wrong.
    std::string message{};
};

/// How a request was written that the server refused (`Error::sent`): what tells whether a setting of
/// the connection may be why. From 1.6.0 on.
struct Sent {
    /// The operation refused; empty if it is not known.
    std::optional<spec::Operation> operation{};
    /// The encoding of the connection; empty if it is not known.
    std::optional<Encoding> encoding{};
    /// The settings that wrote the request: the call's, then the connection's, then its profile's.
    /// What none says is the standard's.
    Settings settings{};
    /// The profile of the connection, if it has one.
    std::optional<Profile> profile{};
};

class Error;

namespace detail {
/// Says of `error` that the call it ends had sent other requests before: `nothing_was_sent()` is false. For
/// another library of KMIPKit (`kmipkit::agility`). Not for programs.
void set_later_request(Error& error) noexcept;
} // namespace detail

/// Base exception thrown for all KMIPKit errors.
class Error : public std::runtime_error {
public:
    struct Fields {
        ErrorKind kind{ErrorKind::Internal};
        ErrorOrigin origin{ErrorOrigin::Library};
        std::string message;
        std::string detail;
        std::string hint;
        std::optional<spec::ResultStatus> result_status;
        std::optional<spec::ResultReason> result_reason;
        std::string result_message;
        std::vector<std::uint8_t> correlation_value;
        bool nothing_was_sent{false};
        bool connection_failure{false};
        bool not_in_version{false};
        std::optional<UnreadAnswer> unread_answer;
        std::optional<ErrorValues> values;
        bool closed_here{false};
        std::optional<Encoding> unread_encoding;
        std::vector<LoadProblem> problems{};
        std::optional<Sent> sent{};
    };

    explicit Error(Fields fields);

    [[nodiscard]] ErrorKind kind() const noexcept { return fields_.kind; }
    [[nodiscard]] ErrorOrigin origin() const noexcept { return fields_.origin; }
    [[nodiscard]] bool from_server() const noexcept { return fields_.origin == ErrorOrigin::Server; }
    [[nodiscard]] bool from_library() const noexcept { return fields_.origin == ErrorOrigin::Library; }
    [[nodiscard]] const std::string& message() const noexcept { return fields_.message; }
    [[nodiscard]] const std::string& detail() const noexcept { return fields_.detail; }
    [[nodiscard]] const std::string& hint() const noexcept { return fields_.hint; }
    [[nodiscard]] std::optional<spec::ResultStatus> result_status() const noexcept {
        return fields_.result_status;
    }
    [[nodiscard]] std::optional<spec::ResultReason> result_reason() const noexcept {
        return fields_.result_reason;
    }
    [[nodiscard]] const std::string& result_message() const noexcept {
        return fields_.result_message;
    }
    [[nodiscard]] const std::vector<std::uint8_t>& correlation_value() const noexcept {
        return fields_.correlation_value;
    }
    [[nodiscard]] bool nothing_was_sent() const noexcept { return fields_.nothing_was_sent; }
    [[nodiscard]] bool is_connection_failure() const noexcept { return fields_.connection_failure; }
    /// Whether the `Connection` of a listener ended because this program closed it
    /// (`Connection::close`), and not because it was lost: the end that was asked for. From 1.5.0
    /// on.
    [[nodiscard]] bool closed_here() const noexcept { return fields_.closed_here; }
    [[nodiscard]] bool is_not_in_version() const noexcept { return fields_.not_in_version; }
    /// What the error knows as values, apart from its text: the identifiers of an answer about
    /// another object, the versions the server offered, where a profile is wrong... None if it has
    /// none of them.
    [[nodiscard]] const std::optional<ErrorValues>& values() const noexcept {
        return fields_.values;
    }
    /// All that is wrong in the file of a vendor that was refused (`load_vendor`, `validate_vendor`),
    /// in the order of the file; of a profile that was, the first thing only. Empty for any other
    /// error. From 1.6.0 on.
    [[nodiscard]] const std::vector<LoadProblem>& problems() const noexcept {
        return fields_.problems;
    }
    /// How the request that the server refused was written: its operation, the encoding, the settings
    /// in use and the profile. None if the server did not refuse it, or if this library did not write
    /// it. From 1.6.0 on.
    [[nodiscard]] const std::optional<Sent>& sent() const noexcept { return fields_.sent; }
    [[nodiscard]] const std::optional<UnreadAnswer>& unread_answer() const noexcept {
        return fields_.unread_answer;
    }
    [[nodiscard]] std::optional<UnreadAnswer>& unread_answer() noexcept {
        return fields_.unread_answer;
    }
    /// The encoding that an answer that could not be read arrived in, kept (`unread_answer`) or
    /// not; none for any other error. From 1.6.0 on.
    [[nodiscard]] std::optional<Encoding> unread_encoding() const noexcept {
        return fields_.unread_encoding;
    }

private:
    friend void detail::set_later_request(Error& error) noexcept;

    Fields fields_;
};

inline void detail::set_later_request(Error& error) noexcept { error.fields_.nothing_was_sent = false; }

/// An error of the library, with no KMIP answer to act on: its own refusal, the settings, the
/// network, a time that ran out. The other family is `ServerError`. One that has no class below is
/// of the binding: a `kmipkit_c` it cannot match, or a function that one does not have.
class LibraryError : public Error {
public:
    explicit LibraryError(Fields fields) : Error(std::move(fields)) {}
    LibraryError(ErrorKind kind, const std::string& message, std::string hint = {});
};

/// The KMIP server answered, and it was not a success. The other family is `LibraryError`.
class ServerError : public Error {
public:
    using Error::Error;
};

class ConfigurationError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class ConnectionError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class TimeoutError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

/// The `std::stop_token` of the call was stopped: no time ran out, and its `kind()` is
/// `ErrorKind::Cancelled`.
class CancelledError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class TlsError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class HttpError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class InvalidRequestError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class InvalidResponseError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class PendingError : public ServerError {
public:
    using ServerError::ServerError;
};

class NotPerformedError : public ServerError {
public:
    using ServerError::ServerError;
};

class PoolTimeoutError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class NoCommonVersionError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

class ListenerClosedError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

/// The request hook (`ClientOptions::request_hook`) refused the request, or gave back one that
/// changes what the program wrote. Nothing was sent; the message carries the hook's reason.
class RefusedError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

/// Sealed data of an `Envelope` does not open: it was changed, or the context or the key is not
/// the one it was sealed with, or it is not sealed data. One message for all. From 1.1.0 on.
class IntegrityError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

/// What a plan says is not so any more: the object of a `PurgePlan`, the server or the connection is
/// another, and the message says how. Nothing was touched: make another plan. From 2.0.0 on.
class PlanChangedError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

/// A mistake of the program: a value that cannot be, or a handle misused. Nothing was sent.
class InvalidArgumentError : public LibraryError {
public:
    explicit InvalidArgumentError(Fields fields) : LibraryError(std::move(fields)) {}
    explicit InvalidArgumentError(const std::string& message)
        : LibraryError(ErrorKind::InvalidArgument, message) {}
};

/// An object used after its `close()`, or a `Batch` after it was sent. From 1.4.0 on.
class ClosedError : public InvalidArgumentError {
public:
    using InvalidArgumentError::InvalidArgumentError;
};

class InternalError : public LibraryError {
public:
    using LibraryError::LibraryError;
};

} // namespace kmipkit
