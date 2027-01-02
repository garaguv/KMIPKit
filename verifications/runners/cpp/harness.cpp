/*
 * The session of the checks, and what the C harness asks of the library
 * (connection.c in the C program): connecting as the options say, who the
 * server is, and destroying what a check made.
 */

#include "harness.hpp"

#include <chrono>
#include <cstdlib>
#include <memory>

namespace kmipkit::verify {

namespace {

const char* or_null(const std::string& text) {
    return text.empty() ? nullptr : text.c_str();
}

std::string or_empty(const char* text) {
    return text != nullptr ? text : "";
}

outcome classified(const std::string& step, const Error& error) {
    failure f{};
    f.status = static_cast<kmip_status>(error.kind());
    f.message = or_null(error.message());
    f.detail = or_null(error.detail());
    f.result_reason = error.result_reason() ? to_raw(*error.result_reason()) : 0u;
    f.result_message = or_null(error.result_message());
    f.not_in_version = error.is_not_in_version();
    return classify(step.c_str(), &f);
}

std::optional<std::string> given(const char* name) {
    const char* value = option(name);
    return value != nullptr ? std::optional<std::string>(value) : std::nullopt;
}

/// The options of the run, changed as `r` says.
ClientOptions client_options(transport t, std::uint32_t version, way w, const reach& r) {
    ClientOptions options;
    options.host = or_empty(option("host"));
    if (r.minimum_tls != 0) {
        options.minimum_tls_version = static_cast<TlsVersion>(r.minimum_tls);
    }
    if (r.maximum_tls != 0) {
        options.maximum_tls_version = static_cast<TlsVersion>(r.maximum_tls);
    }
    options.ca_file = given("ca");
    if (option("cert") != nullptr && option("key") != nullptr) {
        options.certificate_file = given("cert");
        options.key_file = given("key");
    }
    if (option("pkcs12") != nullptr) {
        std::size_t length = 0;
        const std::unique_ptr<std::uint8_t, decltype(&std::free)> archive(
            read_file(option("pkcs12"), &length), &std::free);
        options.pkcs12 = Secret(std::span<const std::uint8_t>(archive.get(), length));
        secure_zero(archive.get(), length);
        options.pkcs12_password = Secret(std::string_view(or_empty(option("pkcs12-password"))));
    }
    options.server_name = given("server-name");
    if (r.address != nullptr) {
        if (!options.server_name) {
            // The certificate is still checked against the name of --host.
            options.server_name = options.host;
        }
        options.host = r.address;
    }
    options.cipher_list = given("cipher-list");
    if (r.groups != nullptr) {
        options.groups = r.groups;
    }
    options.insecure_skip_verification = option("insecure") != nullptr;
    options.allow_common_name = option("allow-common-name") != nullptr;
    if (const std::int64_t timeout = timeout_option(); timeout != 0) {
        options.timeout = std::chrono::milliseconds(timeout);
    }
    options.connection = static_cast<ConnectionMode>(connection_option());
    if (version != 0) {
        options.version = static_cast<Version>(version);
    }
    options.https = t != TRANSPORT_TTLV_TLS;
    options.port = r.port != 0 ? r.port : transport_port(t);
    if (options.https) {
        options.https_path = https_path();
    }
    if (t == TRANSPORT_JSON_HTTPS) {
        options.encoding = Encoding::Json;
    } else if (t == TRANSPORT_XML_HTTPS) {
        options.encoding = Encoding::Xml;
    }
    if (w == WAY_FLEXIBLE) {
        const kmip_profile* profile = options_profile();
        if (profile != nullptr) {
            options.profile_product = or_empty(kmip_profile_product(profile));
            options.profile_version = or_empty(kmip_profile_version(profile));
        } else {
            options.enumeration_names = EnumerationNames::Hexadecimal;
            options.mask_names = MaskNames::Number;
            options.unreadable_attributes = UnreadableAttributes::Keep;
        }
        if (option("vendor") != nullptr) {
            options.vendors = {Vendor::of(option("vendor"))};
            if (profile == nullptr) {
                options.extension_names = ExtensionNames::ByName;
            }
        }
    }
    if (option("username") != nullptr && !r.no_credential) {
        options.username = given("username");
        if (const char* password = option("password"); password != nullptr) {
            options.password = Secret(std::string_view(password));
        }
    }
    return options;
}

void replace(char*& old, const std::string& text) {
    std::free(old);
    old = copy_text(text.c_str());
}

} // namespace

// ---- Fail ----

Fail::Fail(outcome taken, std::string message)
    : kind_(taken.kind),
      step_(or_empty(taken.step)),
      reason_(or_empty(taken.reason)),
      text_(or_empty(taken.text)),
      message_(std::move(message)) {
    drop_aside(taken);
}

Fail::Fail(const std::string& step, const Error& error)
    : Fail(classified(step, error), error.result_message()) {}

Fail::Fail(session* recorded) : Fail(set_aside(recorded), {}) {}

Fail Fail::wrong(const std::string& what) {
    return Fail(
        outcome{OUTCOME_WRONG, nullptr, nullptr, format_text("wrong result: %s", what.c_str())}, {});
}

Fail Fail::not_in_version(const std::string& what) {
    return Fail(
        outcome{
            OUTCOME_NOT_IN_VERSION,
            nullptr,
            nullptr,
            format_text("not in this version: %s", what.c_str())},
        {});
}

Fail Fail::not_run(const std::string& why) {
    return Fail(
        outcome{OUTCOME_NOT_RUN, nullptr, nullptr, format_text("not run: %s", why.c_str())}, {});
}

Fail Fail::unreadable(const std::string& step, const std::string& what) {
    return Fail(::unreadable(step.c_str(), what.c_str()), {});
}

Fail Fail::refused(
    const std::string& step, std::optional<ResultReason> reason, const std::string& message) {
    failure f{};
    f.status = KMIP_STATUS_SERVER;
    f.result_reason = reason ? to_raw(*reason) : 0u;
    f.result_message = or_null(message);
    return Fail(classify(step.c_str(), &f), message);
}

const std::string& Fail::refusal() const {
    if (!was_refused()) {
        throw Fail(*this);
    }
    return reason_;
}

void Fail::record(session* s) const {
    outcome o{kind_, nullptr, nullptr, copy_text(text_.c_str())};
    if (!step_.empty()) {
        o.step = copy_text(step_.c_str());
    }
    if (!reason_.empty()) {
        o.reason = copy_text(reason_.c_str());
    }
    set_failure(s, o);
}

// ---- Session ----

Client& Session::client() {
    void* client = session_client(raw_);
    if (client == nullptr) {
        throw Fail(raw_);
    }
    return *static_cast<Client*>(client);
}

Client Session::another_client(way behaving) const {
    const struct reach unchanged{};
    const config& c = raw_->config;
    return Client::connect(client_options(c.transport, c.version, behaving, unchanged));
}

ClientOptions Session::options() const {
    const config& c = raw_->config;
    return client_options(c.transport, c.version, raw_->way, raw_->reach);
}

void Session::with_credential(const Item& credential) {
    reconnect();
    Client& c = client();
    try {
        c.add_credential(credential);
    } catch (const Error& error) {
        throw Fail("Credential", error);
    }
}

std::string Session::name() {
    return new_name(raw_);
}

Fail Session::failed(const std::string& step, const Error& error) {
    if (is_transport_failure(static_cast<kmip_status>(error.kind()))) {
        reconnect();
    }
    return Fail(step, error);
}

void Session::check(
    area table,
    const std::string& row,
    const std::string& variant,
    const std::string& sent,
    const Body& body) {
    check_if(table, row, variant, sent, nullptr, body);
}

void Session::check_if(
    area table,
    const std::string& row,
    const std::string& variant,
    const std::string& sent,
    const char* const* needs,
    const Body& body) {
    ::check_if(
        raw_, table, row.c_str(), variant.c_str(), sent.c_str(), needs, &Session::run, &body);
}

bool Session::run(session* raw, const void* body) noexcept {
    Session s(raw);
    try {
        (*static_cast<const Body*>(body))(s);
        return true;
    } catch (const Fail& fail) {
        fail.record(raw);
    } catch (const Error& error) {
        // A call the body made outside go(): what it means, as for any other.
        s.failed("a call of the check", error).record(raw);
    } catch (const std::exception& error) {
        // A mistake in the suite, not in the server.
        fail_wrong(raw, "the check stopped on %s", error.what());
    }
    return false;
}

Sealed seal(
    Session& s,
    const EVP_CIPHER* cipher,
    const Bytes& key,
    const Bytes& iv,
    const Bytes& aad,
    const Bytes& plaintext) {
    kmip_bytes ciphertext{};
    kmip_bytes tag{};
    const bool worked = local_seal(
        s.raw(),
        cipher,
        local_argument(key),
        local_argument(iv),
        local_argument(aad),
        local_argument(plaintext),
        &ciphertext,
        &tag);
    if (!local_ok(s.raw(), worked)) {
        throw Fail(s.raw());
    }
    return {
        Bytes(ciphertext.data, ciphertext.data + ciphertext.len),
        Bytes(tag.data, tag.data + tag.len)};
}

} // namespace kmipkit::verify

// ---- What verify.h asks of each program ----

using namespace kmipkit;

bool connection_open(
    transport t,
    std::uint32_t version,
    way w,
    const reach* r,
    void** client,
    char** problem,
    char** hint) {
    try {
        const reach unchanged{};
        *client = new Client(Client::connect(
            verify::client_options(t, version, w, r != nullptr ? *r : unchanged)));
        return true;
    } catch (const Error& error) {
        *problem = copy_text(error.message().c_str());
        if (hint != nullptr && !error.hint().empty()) {
            *hint = copy_text(error.hint().c_str());
        }
        return false;
    }
}

void connection_close(void* client) {
    delete static_cast<Client*>(client);
}

void connection_identify(void* client, server_identity* server) {
    Client& c = *static_cast<Client*>(client);
    try {
        std::string listed;
        for (const Item& item : c.discover_versions(DiscoverVersionsRequest{}).protocol_versions) {
            const ProtocolVersion version = item.as_protocol_version().value_or(ProtocolVersion{});
            listed += std::format(
                "{}{}.{}", listed.empty() ? "" : ", ", version.major, version.minor);
        }
        verify::replace(server->versions, listed);
    } catch (const Error&) {
        // It stays empty.
    }
    try {
        const QueryResponse answer = c.query(
            QueryRequest{.query_functions = {spec::QueryFunction::QueryServerInformation}});
        if (answer.vendor_identification) {
            verify::replace(server->vendor, *answer.vendor_identification);
        }
        const auto text = [&](Tag tag, char*& into) {
            const Item* child =
                answer.server_information ? answer.server_information->child(tag) : nullptr;
            if (child != nullptr && child->as_text()) {
                verify::replace(into, std::string(*child->as_text()));
            }
        };
        text(Tag::ServerName, server->name);
        text(Tag::ServerVersion, server->version);
    } catch (const Error&) {
        // They stay empty.
    }
}

void connection_operations(void* client, strings* listed) {
    try {
        const QueryResponse answer = static_cast<Client*>(client)->query(
            QueryRequest{.query_functions = {spec::QueryFunction::QueryOperations}});
        for (const spec::Operation operation : answer.operations) {
            strings_add(listed, std::string(spec::to_string(operation)).c_str());
        }
    } catch (const Error&) {
        // It does not say.
    }
}

/// Whether a server says with this error that it does not have the object.
static bool is_not_there(const Error& error) {
    const auto reason = error.result_reason();
    return error.kind() == ErrorKind::Server &&
        (reason == spec::ResultReason::ItemNotFound ||
         reason == spec::ResultReason::ObjectNotFound ||
         reason == spec::ResultReason::ObjectDestroyed);
}

/// Destroy. The record of what is destroyed already, which some servers still answer for, counts as
/// destroyed.
static kmip_status destroy_once(Client& c, const char* id) {
    try {
        (void)c.destroy(id).send();
    } catch (const Error& error) {
        if (!is_not_there(error)) {
            return static_cast<kmip_status>(error.kind());
        }
    }
    return KMIP_STATUS_OK;
}

kmip_status connection_destroy(void* client, const char* id) {
    Client& c = *static_cast<Client*>(client);
    try {
        // Only an active object needs revoking; the result does not matter.
        (void)c.revoke(id, Structures::revocation_reason(
                               spec::RevocationReasonCode::CessationOfOperation))
            .send();
    } catch (const Error&) {
        // Not active, or gone already.
    }
    const kmip_status status = destroy_once(c, id);
    if (status != KMIP_STATUS_SERVER) {
        return status;
    }
    try {
        // An archived object is not destroyed until it is recovered.
        (void)c.recover(RecoverRequest{.unique_identifier = Id::of(id)});
    } catch (const Error&) {
        return status;
    }
    return destroy_once(c, id);
}

bool connection_exists(void* client, const char* id) {
    Client& c = *static_cast<Client*>(client);
    try {
        const Attributes found = c.get_attributes(id).attribute(Tag::State).send().attributes;
        for (const Item& each : found.items()) {
            if (each.tag() == Tag::State &&
                (each.as_enumeration() == to_raw(spec::State::Destroyed) ||
                 each.as_enumeration() == to_raw(spec::State::DestroyedCompromised))) {
                return false;
            }
        }
        return true;
    } catch (const Error& error) {
        return !is_not_there(error);
    }
}

bool connection_obliterate(void* client, const char* id) {
    Client& c = *static_cast<Client*>(client);
    try {
        (void)c.destroy(id).send();
        return true;
    } catch (const Error&) {
        // Obliterate may do it.
    }
    try {
        (void)c.obliterate(ObliterateRequest{.unique_identifier = Id::of(id)});
        return true;
    } catch (const Error&) {
        return false;
    }
}
