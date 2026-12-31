#include "detail/arena.hpp"
#include "detail/convert.hpp"
#include "detail/state.hpp"

#include "kmipkit.h"
#include "kmipkit/version.hpp"

#include <algorithm>

namespace kmipkit::detail {

namespace {

/// A timeout as the library takes it: 0 is not given, negative is for ever.
std::int64_t timeout(const std::optional<std::chrono::milliseconds>& given, const char* name) {
    if (!given) {
        return 0;
    }
    if (given->count() == 0) {
        throw_argument(std::string(name) + " of zero would fail at once: a negative duration "
                       "waits for ever, none is the default");
    }
    return given->count();
}

/// 0 is not given there, and a negative number keeps nothing.
std::int64_t kept(std::int64_t bytes) {
    if (bytes < 0) {
        throw_argument("keep_unread_answer cannot be negative: zero keeps nothing");
    }
    return bytes == 0 ? -1 : bytes;
}

} // namespace

std::int64_t pool_wait(const std::optional<std::chrono::milliseconds>& given) {
    if (!given) return 0;
    if (given->count() == 0) return KMIP_NO_WAIT;
    return given->count() < 0 ? -1 : given->count();
}

const kmip_header_fields* Arena::header_fields(const std::optional<HeaderFields>& fields) {
    if (!fields.has_value()) {
        return nullptr;
    }
    auto* c = alloc<kmip_header_fields>();
    c->size = sizeof(kmip_header_fields);
    if (fields->maximum_response_size) {
        if (*fields->maximum_response_size <= 0) {
            throw_argument("maximum_response_size must be above 0");
        }
        c->maximum_response_size = *fields->maximum_response_size;
    }
    c->attestation_capable = optional_bool(fields->attestation_capable);
    c->attestation_types = u32_list(fields->attestation_types);
    c->server_correlation_value = optional_text(fields->server_correlation_value);
    if (fields->time_stamp) c->time_stamp = static_cast<std::uint32_t>(*fields->time_stamp);
    c->time_stamp_at = fields->time_stamp_at.time_since_epoch().count();
    return c;
}

const kmip_item* Arena::vendor_payload(const std::vector<Item>& payload) {
    return item(Item::structure(spec::Tag::RequestPayload, payload));
}

kmip_item_list Arena::message_extensions(const std::vector<types::MessageExtension>& given) {
    std::vector<Item> list;
    list.reserve(given.size());
    for (const auto& extension : given) {
        list.push_back(extension.to_item());
    }
    return items(list);
}

kmip_wait* Arena::wait(std::optional<std::chrono::milliseconds> up_to, const WaitOptions& how) {
    const auto above_0 = [](std::chrono::milliseconds time, const char* what) {
        if (time.count() <= 0) {
            throw_argument(std::string(what) + " is above 0");
        }
        return static_cast<std::int64_t>(time.count());
    };
    auto* c = alloc<kmip_wait>();
    c->size = sizeof(kmip_wait);
    // A negative, a time that has ended, stays so.
    c->up_to_ms = !up_to                ? KMIP_NO_LIMIT
                  : up_to->count() == 0 ? KMIP_NO_WAIT
                                        : std::max<std::int64_t>(up_to->count(), -1);
    c->every_ms = how.every ? above_0(*how.every, "every") : 0;
    c->silence_ms = how.silence ? above_0(*how.silence, "silence") : KMIP_NO_LIMIT;
    return c;
}

const kmip_call* Arena::call_options(const CallOptions& call) {
    auto* c = alloc<kmip_call>();
    c->size = sizeof(kmip_call);
    if (call.asynchronous.has_value()) {
        c->asynchronous = spec::to_raw(*call.asynchronous);
    }
    c->extensions = items(call.extensions);
    c->values_as_given = call.values_as_given;
    c->send_once = call.internal_send_once;
    if (call.tag_names) c->tag_names = static_cast<std::uint32_t>(*call.tag_names);
    if (call.enumeration_names) {
        c->enumeration_names = static_cast<std::uint32_t>(*call.enumeration_names);
    }
    if (call.mask_names) c->mask_names = static_cast<std::uint32_t>(*call.mask_names);
    if (call.extension_names) {
        c->extension_names = static_cast<std::uint32_t>(*call.extension_names);
    }
    if (call.json_numbers) c->json_numbers = static_cast<std::uint32_t>(*call.json_numbers);
    if (call.json_date_times) {
        c->json_date_times = static_cast<std::uint32_t>(*call.json_date_times);
    }
    if (call.structure_types) {
        c->structure_types = static_cast<std::uint32_t>(*call.structure_types);
    }
    if (call.xml_namespace) c->xml_namespace = static_cast<std::uint32_t>(*call.xml_namespace);
    if (call.text_reading) c->text_reading = static_cast<std::uint32_t>(*call.text_reading);
    if (call.unreadable_attributes) {
        c->unreadable_attributes = static_cast<std::uint32_t>(*call.unreadable_attributes);
    }
    if (call.keep_unread_answer.has_value()) {
        c->keep_unread_answer = kept(*call.keep_unread_answer);
    }
    if (call.identifier_check) {
        c->identifier_check = static_cast<std::uint32_t>(*call.identifier_check);
    }
    c->exchange_timeout_ms = timeout(call.exchange_timeout, "exchange_timeout");
    c->client_correlation_value = optional_text(call.client_correlation_value);
    c->header_fields = header_fields(call.header_fields);
    c->message_extensions = message_extensions(call.message_extensions);
    return c;
}

const kmip_settings* Arena::settings(const Settings& s) {
    auto* c = alloc<kmip_settings>();
    c->size = sizeof(kmip_settings);
    if (s.tag_names) c->tag_names = static_cast<std::uint32_t>(*s.tag_names);
    if (s.enumeration_names) {
        c->enumeration_names = static_cast<std::uint32_t>(*s.enumeration_names);
    }
    if (s.mask_names) c->mask_names = static_cast<std::uint32_t>(*s.mask_names);
    if (s.extension_names) c->extension_names = static_cast<std::uint32_t>(*s.extension_names);
    if (s.json_numbers) c->json_numbers = static_cast<std::uint32_t>(*s.json_numbers);
    if (s.json_date_times) c->json_date_times = static_cast<std::uint32_t>(*s.json_date_times);
    if (s.structure_types) c->structure_types = static_cast<std::uint32_t>(*s.structure_types);
    if (s.xml_namespace) c->xml_namespace = static_cast<std::uint32_t>(*s.xml_namespace);
    if (s.text_reading) c->text_reading = static_cast<std::uint32_t>(*s.text_reading);
    if (s.unreadable_attributes) {
        c->unreadable_attributes = static_cast<std::uint32_t>(*s.unreadable_attributes);
    }
    if (s.keep_unread_answer.has_value()) {
        c->keep_unread_answer = kept(*s.keep_unread_answer);
    }
    if (s.identifier_check) c->identifier_check = static_cast<std::uint32_t>(*s.identifier_check);
    return c;
}

const kmip_naming* Arena::naming(const Naming& n) {
    auto* c = alloc<kmip_naming>();
    c->size = sizeof(kmip_naming);
    c->vendors = texts(n.vendors);
    c->vendor_names = n.vendor_names;
    c->hexadecimal_enumerations = n.hexadecimal_enumerations;
    c->hexadecimal_tags = n.hexadecimal_tags;
    c->mask_numbers = n.mask_numbers;
    c->hexadecimal_numbers = n.hexadecimal_numbers;
    c->hexadecimal_date_times = n.hexadecimal_date_times;
    c->structure_types = n.structure_types;
    c->xml_namespace = n.xml_namespace;
    c->strict_reading = n.strict_reading;
    return c;
}

const kmip_retry* Arena::retry(const std::optional<RetryPolicy>& r) {
    if (!r.has_value()) {
        return nullptr;
    }
    auto* c = alloc<kmip_retry>();
    c->size = sizeof(kmip_retry);
    if (r->delay.count() < 0 || r->max_delay.count() < 0) {
        throw_argument("the delays of a retry cannot be negative");
    }
    if (r->backoff == 0) {
        throw_argument("the backoff of a retry cannot be zero: 1 waits the same every time");
    }
    if (r->attempts == 0) {
        if (r->delay.count() != 0 || r->backoff != 2 || r->max_delay != RetryPolicy{}.max_delay ||
            !r->also.empty()) {
            throw_argument("a retry without attempts never retries: what else it says means nothing");
        }
        return c;
    }
    c->attempts = r->attempts;
    // 0 is the default for the longest wait there: with a zero, no first wait, and so none.
    c->delay_ms = r->max_delay.count() == 0 ? 0 : static_cast<std::uint64_t>(r->delay.count());
    c->backoff = r->backoff;
    c->max_delay_ms = static_cast<std::uint64_t>(r->max_delay.count());
    c->also = u32_list(r->also);
    return c;
}

kmip_options Arena::build_options(
    const ClientOptions& opts, const TraceCallback& trace, const RequestHook& hook) {
    kmip_options c = {};
    c.size = sizeof(c);
    if (!opts.host.empty()) {
        c.host = c_str(opts.host);
    }
    if (opts.port) {
        if (*opts.port == 0) {
            throw_argument("the port cannot be zero: leave it out for 5696");
        }
        c.port = *opts.port;
    }
    c.ca_file = optional_text(opts.ca_file);
    c.ca_files = texts(opts.ca_files);
    c.ca_pem = optional_bytes(opts.ca_pem);
    c.certificate_file = optional_text(opts.certificate_file);
    c.key_file = optional_text(opts.key_file);
    c.certificate_pem = optional_bytes(opts.certificate_pem);
    c.key_pem = optional_secret(opts.key_pem);
    c.key_passphrase = optional_secret_text(opts.key_passphrase);
    c.pkcs12 = optional_secret(opts.pkcs12);
    c.pkcs12_password = optional_secret_text(opts.pkcs12_password);
    c.server_name = optional_text(opts.server_name);
    c.insecure_skip_verification = opts.insecure_skip_verification;
    c.allow_common_name = opts.allow_common_name;
    c.cipher_list = optional_text(opts.cipher_list);
    c.cipher_suites = optional_text(opts.cipher_suites);
    c.groups = optional_text(opts.groups);
    c.signature_algorithms = optional_text(opts.signature_algorithms);
    c.crl_file = optional_text(opts.crl_file);
    c.crl_files = texts(opts.crl_files);
    c.crl_pem = optional_bytes(opts.crl_pem);
    c.disable_tls_session_reuse = opts.disable_tls_session_reuse;
    if (opts.minimum_tls_version) {
        c.minimum_tls_version = static_cast<std::uint32_t>(*opts.minimum_tls_version);
    }
    if (opts.maximum_tls_version) {
        c.maximum_tls_version = static_cast<std::uint32_t>(*opts.maximum_tls_version);
    }
    c.https = opts.https;
    c.https_path = optional_text(opts.https_path);
    c.encoding = static_cast<std::uint32_t>(opts.encoding);
    if (opts.version) {
        c.version = static_cast<std::uint32_t>(*opts.version);
    }
    c.versions = u32_list(opts.versions);
    c.timeout_ms = timeout(opts.timeout, "timeout");
    c.connect_timeout_ms = timeout(opts.connect_timeout, "connect_timeout");
    c.exchange_timeout_ms = timeout(opts.exchange_timeout, "exchange_timeout");
    c.pool_wait_ms = pool_wait(opts.pool_wait);
    c.max_message_size = opts.max_message_size;
    c.max_depth = opts.max_depth;
    c.max_message_items = opts.max_message_items;
    c.username = optional_text(opts.username);
    c.password = optional_secret_text(opts.password);

    if (!opts.credentials.empty()) {
        c.credentials = items(opts.credentials);
    }

    if (!opts.vendors.empty()) {
        auto* arr = alloc_array<kmip_vendor>(opts.vendors.size());
        for (std::size_t i = 0; i < opts.vendors.size(); ++i) {
            fill_vendor(arr[i], opts.vendors[i]);
        }
        c.vendors.items = arr;
        c.vendors.count = opts.vendors.size();
    }

    if (opts.connection) c.connection = static_cast<std::uint32_t>(*opts.connection);
    c.retry = retry(opts.retry);
    c.connect_retry = retry(opts.connect_retry);
    c.header_fields = header_fields(opts.header_fields);
    if (trace) {
        c.trace = &kmipkit_cpp_trace;
        c.trace_user = const_cast<TraceCallback*>(&trace);
    }
    if (hook) {
        c.request_hook = &kmipkit_cpp_request_hook;
        c.request_hook_user = const_cast<RequestHook*>(&hook);
    }
    c.profile_product = optional_text(opts.profile_product);
    c.profile_version = optional_text(opts.profile_version);

    if (opts.tag_names) c.tag_names = static_cast<std::uint32_t>(*opts.tag_names);
    if (opts.enumeration_names) {
        c.enumeration_names = static_cast<std::uint32_t>(*opts.enumeration_names);
    }
    if (opts.mask_names) c.mask_names = static_cast<std::uint32_t>(*opts.mask_names);
    if (opts.extension_names) {
        c.extension_names = static_cast<std::uint32_t>(*opts.extension_names);
    }
    if (opts.json_numbers) c.json_numbers = static_cast<std::uint32_t>(*opts.json_numbers);
    if (opts.json_date_times) {
        c.json_date_times = static_cast<std::uint32_t>(*opts.json_date_times);
    }
    if (opts.structure_types) {
        c.structure_types = static_cast<std::uint32_t>(*opts.structure_types);
    }
    if (opts.xml_namespace) c.xml_namespace = static_cast<std::uint32_t>(*opts.xml_namespace);
    if (opts.text_reading) c.text_reading = static_cast<std::uint32_t>(*opts.text_reading);
    if (opts.unreadable_attributes) {
        c.unreadable_attributes = static_cast<std::uint32_t>(*opts.unreadable_attributes);
    }
    if (opts.negotiation) c.negotiation = static_cast<std::uint32_t>(*opts.negotiation);
    if (opts.keep_unread_answer.has_value()) {
        c.keep_unread_answer = kept(*opts.keep_unread_answer);
    }
    if (opts.identifier_check) {
        c.identifier_check = static_cast<std::uint32_t>(*opts.identifier_check);
    }
    return c;
}

void with_c_options(
    const ClientOptions& options, const std::function<void(const kmip_options*)>& use) {
    if (options.trace || options.request_hook) {
        throw_argument("a trace or a request hook is of a client: nobody would call it here");
    }
    Arena arena;
    const kmip_options given = arena.build_options(options, {}, {});
    use(&given);
}

kmip_listener_options Arena::build_listener_options(const ListenerOptions& opts) {
    kmip_listener_options c = {};
    c.size = sizeof(c);
    c.address = c_str(opts.address);
    c.certificate_file = optional_text(opts.certificate_file);
    c.key_file = optional_text(opts.key_file);
    c.certificate_pem = optional_bytes(opts.certificate_pem);
    c.key_pem = optional_secret(opts.key_pem);
    c.key_passphrase = optional_secret_text(opts.key_passphrase);
    c.pkcs12 = optional_secret(opts.pkcs12);
    c.pkcs12_password = optional_secret_text(opts.pkcs12_password);
    c.ca_file = optional_text(opts.ca_file);
    c.ca_files = texts(opts.ca_files);
    c.ca_pem = optional_bytes(opts.ca_pem);
    c.insecure_accept_anyone = opts.insecure_accept_anyone;
    c.encoding = static_cast<std::uint32_t>(opts.encoding);
    c.https = opts.https;
    c.https_path = optional_text(opts.https_path);
    c.timeout_ms = timeout(opts.timeout, "timeout");
    if (opts.accept_timeout && opts.accept_timeout->count() == 0) {
        c.accept_timeout_ms = KMIP_NO_WAIT;
    } else {
        c.accept_timeout_ms = timeout(opts.accept_timeout, "accept_timeout");
    }
    c.handshake_timeout_ms = timeout(opts.handshake_timeout, "handshake_timeout");
    c.message_timeout_ms = timeout(opts.message_timeout, "message_timeout");
    if (opts.minimum_tls_version) {
        c.minimum_tls_version = static_cast<std::uint32_t>(*opts.minimum_tls_version);
    }
    c.cipher_list = optional_text(opts.cipher_list);
    c.cipher_suites = optional_text(opts.cipher_suites);
    c.max_message_size = opts.max_message_size;
    c.max_depth = opts.max_depth;
    if (opts.naming.has_value()) {
        c.naming = naming(*opts.naming);
    }
    c.hand_over_unreadable = opts.hand_over_unreadable;
    c.server_names = texts(opts.server_names);
    c.allow_common_name = opts.allow_common_name;
    c.crl_file = optional_text(opts.crl_file);
    c.crl_files = texts(opts.crl_files);
    c.crl_pem = optional_bytes(opts.crl_pem);
    c.max_handshakes = opts.max_handshakes;
    c.max_handshakes_per_address = opts.max_handshakes_per_address;
    c.max_message_items = opts.max_message_items;
    return c;
}

Settings get_settings(const kmip_settings& c) {
    Settings s{};
    if (c.tag_names != 0u) s.tag_names = static_cast<TagNames>(c.tag_names);
    if (c.enumeration_names != 0u) {
        s.enumeration_names = static_cast<EnumerationNames>(c.enumeration_names);
    }
    if (c.mask_names != 0u) s.mask_names = static_cast<MaskNames>(c.mask_names);
    if (c.extension_names != 0u) s.extension_names = static_cast<ExtensionNames>(c.extension_names);
    if (c.json_numbers != 0u) s.json_numbers = static_cast<JsonNumbers>(c.json_numbers);
    if (c.json_date_times != 0u) s.json_date_times = static_cast<JsonDateTimes>(c.json_date_times);
    if (c.structure_types != 0u) s.structure_types = static_cast<StructureTypes>(c.structure_types);
    if (c.xml_namespace != 0u) s.xml_namespace = static_cast<XmlNamespace>(c.xml_namespace);
    if (c.text_reading != 0u) s.text_reading = static_cast<TextReading>(c.text_reading);
    if (c.unreadable_attributes != 0u) {
        s.unreadable_attributes = static_cast<UnreadableAttributes>(c.unreadable_attributes);
    }
    if (c.keep_unread_answer < 0) {
        s.keep_unread_answer = 0;
    } else if (c.keep_unread_answer > 0) {
        s.keep_unread_answer = c.keep_unread_answer;
    }
    if (c.identifier_check != 0u) {
        s.identifier_check = static_cast<IdentifierCheck>(c.identifier_check);
    }
    return s;
}

} // namespace kmipkit::detail

namespace kmipkit {

void ClientOptions::check_tls() const {
    check_abi();
    detail::Arena arena;
    const kmip_options options = arena.build_options(*this, {}, {});
    kmip_error* err = nullptr;
    const kmip_status st = kmip_options_check_tls(&options, &err);
    detail::check(st, &err);
}

} // namespace kmipkit
