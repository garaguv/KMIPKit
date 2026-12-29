// Apart from the rest: a program that does not use these links with a C library without them.

#include "kmipkit/agility/certificates.hpp"

#include <utility>

#include "detail/call.hpp"
#include "detail/ids.hpp"
#include "detail/read.hpp"
#include "detail/steps.hpp"

namespace kmipkit::agility {

static_assert(kRenewingSuffix == KMIP_AGILITY_RENEWING_SUFFIX);

namespace {

using detail::Json;

std::optional<std::chrono::sys_seconds> date_of(const Json& json) {
    return json.is_null() ? std::nullopt
                          : std::optional(std::chrono::sys_seconds(std::chrono::seconds(
                                static_cast<std::int64_t>(json.number()))));
}

std::vector<std::string> texts_of(const Json& json) {
    std::vector<std::string> texts;
    for (const Json& text : json.array()) {
        texts.push_back(text.text());
    }
    return texts;
}

InventoryCertificate certificate_of(const Json& json) {
    InventoryCertificate one{};
    one.unique_identifier = detail::id_in(json, "unique_identifier").value_or(Id{});
    one.names = texts_of(json["names"]);
    one.state = json["state"].optional_number<spec::State>();
    one.subject = json["subject"].optional_text();
    one.alternative_names = texts_of(json["alternative_names"]);
    one.issuer = json["issuer"].optional_text();
    one.serial_number = json["serial_number"].optional_text();
    one.not_before = date_of(json["not_before"]);
    one.not_after = date_of(json["not_after"]);
    one.public_key = detail::id_in(json, "public_key");
    one.replaced_by = detail::id_in(json, "replaced_by");
    if (const Json& expiring = json["expiring"]; !expiring.is_null()) {
        one.expiring = expiring.boolean();
    }
    one.error = json["error"].optional_text();
    one.signature_algorithm = json["signature_algorithm"].optional_text();
    one.key_algorithm = json["key_algorithm"].optional_text();
    one.key_length = json["key_length"].optional_number<std::int32_t>();
    return one;
}

CertificateInventory certificates_in(detail::Done done) {
    const Json json = Json::read(done.json);
    CertificateInventory found{};
    for (const Json& one : json["certificates"].array()) {
        found.certificates.push_back(certificate_of(one));
    }
    found.complete = json["complete"].boolean();
    found.json = std::move(done.json);
    return found;
}

Renewed renewed_in(const detail::Done& done) {
    const Json json = Json::read(done.json);
    return Renewed{
        certificate_of(json["created"]), certificate_of(json["replaced"]),
        detail::problems_of(json["problems"])};
}

// What each function does, with a `detail::Now` or a `detail::Later`.

template <typename By>
auto certificates_by(
    const By& by, std::chrono::seconds within, std::uint32_t page_size,
    std::chrono::milliseconds time_limit) {
    if (within.count() < 0) {
        detail::fail(Status::InvalidArgument, "the time is negative");
    }
    const auto options = detail::c_listing(page_size, time_limit);
    return by(
        false,
        [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_certificates_start_with(
                static_cast<std::uint64_t>(within.count()), &options, version, out, error);
        },
        certificates_in);
}

template <typename By>
auto renew_by(const By& by, const Id& certificate, const RenewOptions& options) {
    if (certificate.kind != IdKind::Text && certificate.kind != IdKind::Reference) {
        detail::fail(
            Status::InvalidArgument, "the certificate is an identifier or a reference, not another Id");
    }
    const std::string id = detail::c_text(certificate.text);
    const auto public_key = detail::c_text(options.public_key);
    const std::uint32_t offset = options.offset ? detail::c_offset(*options.offset) : 0;
    const auto attributes = options.attributes.empty()
        ? std::nullopt
        : detail::c_item(Item::structure(Tag::Attributes, options.attributes.items()));
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate = detail::c_id(id.c_str(), certificate.kind == IdKind::Reference);
    renewal.offset = options.offset ? &offset : nullptr;
    renewal.public_key = detail::c_id(detail::c_str(public_key), options.public_key_reference);
    renewal.certificate_request = detail::c_bytes(options.certificate_request);
    renewal.attributes = detail::c_bytes(attributes);
    return by(
        true,
        [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_renewal_start(&renewal, version, out, error);
        },
        renewed_in);
}

} // namespace

CertificateInventory certificates(
    Client& client, std::chrono::seconds within, std::uint32_t page_size,
    std::chrono::milliseconds time_limit) {
    return certificates_by(detail::Now{client}, within, page_size, time_limit);
}

std::future<CertificateInventory> certificates_async(
    AsyncPool& pool, std::chrono::seconds within, std::uint32_t page_size, std::stop_token stop,
    std::chrono::milliseconds time_limit) {
    return detail::later([&] {
        return certificates_by(
            detail::Later{pool, std::move(stop)}, within, page_size, time_limit);
    });
}

Renewed renew_certificate(
    Client& client, std::string_view certificate, const RenewOptions& options) {
    return renew_certificate(client, Id::of(std::string(certificate)), options);
}

Renewed renew_certificate(Client& client, const Id& certificate, const RenewOptions& options) {
    return renew_by(detail::Now{client}, certificate, options);
}

std::future<Renewed> renew_certificate_async(
    AsyncPool& pool, std::string_view certificate, const RenewOptions& options,
    std::stop_token stop) {
    return renew_certificate_async(
        pool, Id::of(std::string(certificate)), options, std::move(stop));
}

std::future<Renewed> renew_certificate_async(
    AsyncPool& pool, const Id& certificate, const RenewOptions& options, std::stop_token stop) {
    return detail::later([&] {
        return renew_by(detail::Later{pool, std::move(stop)}, certificate, options);
    });
}

Steps<CertificateInventory> certificates_steps(
    Version version, std::chrono::seconds within, std::uint32_t page_size,
    std::chrono::milliseconds time_limit) {
    return certificates_by(detail::Stepwise{version}, within, page_size, time_limit);
}

Steps<Renewed> renew_certificate_steps(
    Version version, const Id& certificate, const RenewOptions& options) {
    return renew_by(detail::Stepwise{version}, certificate, options);
}

} // namespace kmipkit::agility
