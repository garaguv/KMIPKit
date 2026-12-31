#include "detail/call.hpp"

#include <optional>
#include <utility>

#include "detail/access.hpp"
#include "detail/ids.hpp"
#include "detail/read.hpp"
#include "detail/steps.hpp"

namespace kmipkit::agility::detail {

namespace {

/// The identifiers `next` gives of `error`, up to its null.
std::vector<Id> identifiers(
    const kmip_id* (*next)(const kmip_agility_error*, std::size_t),
    const kmip_agility_error* error) {
    std::vector<Id> keys;
    while (const kmip_id* key = next(error, keys.size())) {
        keys.push_back(id_of(*key).value_or(Id{}));
    }
    return keys;
}

} // namespace

Left left_of(const kmip_left& left) {
    return Left{
        left.has_object ? id_of(left.object) : std::nullopt,
        left.name != nullptr ? std::optional(text(left.name)) : std::nullopt,
        static_cast<spec::ObjectType>(left.object_type), left.sure, text(left.why)};
}

void throw_error(kmip_status status, kmip_agility_error* error, std::exception_ptr cause) {
    const Owned<kmip_agility_error, kmip_agility_error_free> owned(error);
    AgilityError::Fields fields{};
    fields.status = static_cast<Status>(status);
    if (error == nullptr) {
        fields.message = "kmipkit-agility: status " + std::to_string(status);
        throw AgilityError(std::move(fields));
    }
    fields.message = text(kmip_agility_error_message(error));
    fields.line = kmip_agility_error_line(error);
    fields.column = kmip_agility_error_column(error);
    fields.key = text(kmip_agility_error_key(error));
    if (fields.status == Status::Unfinished) {
        const kmip_id* named = kmip_agility_error_named(error);
        fields.unfinished = Unfinished{
            named != nullptr ? id_of(*named) : std::nullopt,
            identifiers(kmip_agility_error_replaced, error),
            identifiers(kmip_agility_error_waiting, error)};
    }
    fields.several = identifiers(kmip_agility_error_several, error);
    if (const std::uint32_t during = kmip_agility_error_during(error); during != 0) {
        fields.during = static_cast<spec::Operation>(during);
    }
    fields.may_repeat = kmip_agility_error_may_repeat(error);
    while (const kmip_left* left = kmip_agility_error_left(error, fields.left.size())) {
        fields.left.push_back(left_of(*left));
    }
    fields.cause = std::move(cause);
    const std::uint32_t one = kmip_agility_error_check(error, 0);
    const std::uint32_t other = kmip_agility_error_check(error, 1);
    if (one != 0 || other != 0) {
        fields.checks = {
            signature_check_of(one, kmip_agility_error_check_why(error, 0)),
            signature_check_of(other, kmip_agility_error_check_why(error, 1))};
    }
    throw AgilityError(std::move(fields));
}

void fail(Status status, const std::string& message) {
    AgilityError::Fields fields{};
    fields.status = status;
    fields.message = "kmipkit-agility: " + message;
    throw AgilityError(std::move(fields));
}

void check_abi(std::uint32_t found) {
    if (found != KMIP_AGILITY_ABI_VERSION) {
        fail(Status::Internal,
             "kmipkit_agility_c has ABI " + std::to_string(found) + ", and this program was built for ABI " +
                 std::to_string(KMIP_AGILITY_ABI_VERSION) +
                 ": install a matching kmipkit_agility_c, or build the program again against its headers");
    }
    // The first thing the package does with the library: its logs go where the program said, and
    // what the program loads into the core is loaded here too.
    static const bool joined = (kmipkit::detail::logs_too(&kmip_agility_log_set),
                                kmip_loaded_also(&kmip_agility_loaded),
                                true);
    static_cast<void>(joined);
}

std::string c_text(std::string_view value) {
    if (value.find('\0') != std::string_view::npos) {
        fail(Status::InvalidArgument, "a text has a zero byte");
    }
    return std::string(value);
}

std::uint64_t c_millis(std::chrono::milliseconds value, const char* what) {
    if (value.count() < 0) {
        fail(Status::InvalidArgument, std::string(what) + " is negative");
    }
    return static_cast<std::uint64_t>(value.count());
}

std::string owned_text(char* value) {
    const Owned<char, kmip_agility_string_free> owned(value);
    return text(value);
}

std::vector<std::string> owned_texts(kmip_agility_strings* strings) {
    const Owned<kmip_agility_strings, kmip_agility_strings_free> owned(strings);
    std::vector<std::string> texts;
    const std::size_t count = kmip_agility_strings_count(strings);
    for (std::size_t index = 0; index < count; ++index) {
        texts.push_back(text(kmip_agility_strings_at(strings, index)));
    }
    return texts;
}

std::vector<kmip_agility_trusted_key*> c_keys(const std::vector<TrustedKey>& keys) {
    std::vector<kmip_agility_trusted_key*> pointers;
    for (const TrustedKey& key : keys) {
        pointers.push_back(Access::get(key));
    }
    return pointers;
}

CConnection::CConnection(const Connection& connection)
    : host_(c_text(connection.host)),
      certificate_(c_text(connection.certificate_file)),
      key_(c_text(connection.key_file)),
      ca_(c_text(connection.ca_file)),
      product_(c_text(connection.profile_product)),
      version_(c_text(connection.profile_version)) {
    if (certificate_.empty() || key_.empty()) {
        fail(Status::InvalidArgument,
             "a Connection needs certificate_file and key_file: every connection is mutual TLS");
    }
    value_.host = host_.c_str();
    value_.port = connection.port;
    value_.ca_file = c_str(ca_);
    value_.certificate_file = certificate_.c_str();
    value_.key_file = key_.c_str();
    value_.version = connection.version ? static_cast<std::uint32_t>(*connection.version) : 0;
    value_.profile_product = c_str(product_);
    value_.profile_version = c_str(version_);
    value_.timeout_ms = c_millis(connection.timeout, "the timeout");
}

namespace {

/// Refuses the fields that `options`, or `client`, say already.
void refuse_more(const Connection& connection) {
    if (!connection.host.empty() || connection.port != 0 || connection.ca_file ||
        !connection.certificate_file.empty() || !connection.key_file.empty() ||
        connection.version || connection.profile_product || connection.profile_version ||
        connection.timeout.count() != 0 || (connection.options && connection.client)) {
        fail(Status::InvalidArgument,
             "a Connection with options, or with a client, takes everything from them");
    }
}

} // namespace

bool needs_a_client(const Connection& connection) {
    return connection.options && (connection.options->trace || connection.options->request_hook);
}

std::optional<Client> client_of(const Connection& connection) {
    if (!connection.client && !needs_a_client(connection)) {
        return std::nullopt;
    }
    refuse_more(connection);
    if (connection.client) {
        return std::move(*connection.client);
    }
    return Client::connect(*connection.options);
}

void with_connection(
    const Connection& connection,
    const std::function<void(const kmip_agility_connection*)>& use) {
    if (connection.client) {
        fail(Status::InvalidArgument,
             "a client is for one connection, and a store opens several: give a function that makes one "
             "each time");
    }
    if (!connection.options) {
        const CConnection given(connection);
        use(given.get());
        return;
    }
    refuse_more(connection);
    // The credentials are items of the other library: this one takes them in TTLV.
    ClientOptions given = *connection.options;
    std::optional<Secret> credentials;
    if (!given.credentials.empty()) {
        Item all = Item::structure(Tag::Authentication, std::move(given.credentials));
        given.credentials.clear();
        credentials = Secret(all.encode(Encoding::Ttlv));
        all.wipe();
    }
    kmipkit::detail::with_c_options(given, [&](const kmip_options* options) {
        kmip_agility_connection whole = KMIP_AGILITY_CONNECTION_INIT;
        whole.options = options;
        whole.credentials = c_bytes(credentials);
        use(&whole);
    });
}

} // namespace kmipkit::agility::detail

namespace kmipkit::agility {

void load_profile(std::string_view path) {
    const std::string file = detail::c_text(path);
    detail::call_c([&](auto error) { return kmip_agility_profile_load_file(file.c_str(), error); });
}

void load_profile_text(std::string_view text) {
    const std::string yaml = detail::c_text(text);
    detail::call_c([&](auto error) { return kmip_agility_profile_load_text(yaml.c_str(), error); });
}

} // namespace kmipkit::agility
