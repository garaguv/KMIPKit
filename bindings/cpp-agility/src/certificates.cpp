// Apart from the rest: a program that does not use these links with a C library without them.

#include "kmipkit/agility/certificates.hpp"

#include <utility>

#include "detail/call.hpp"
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
    one.unique_identifier = json["unique_identifier"].text();
    one.names = texts_of(json["names"]);
    one.state = json["state"].optional_number<spec::State>();
    one.subject = json["subject"].optional_text();
    one.alternative_names = texts_of(json["alternative_names"]);
    one.issuer = json["issuer"].optional_text();
    one.serial_number = json["serial_number"].optional_text();
    one.not_before = date_of(json["not_before"]);
    one.not_after = date_of(json["not_after"]);
    one.public_key = json["public_key"].optional_text();
    one.replaced_by = json["replaced_by"].optional_text();
    if (const Json& expiring = json["expiring"]; !expiring.is_null()) {
        one.expiring = expiring.boolean();
    }
    one.error = json["error"].optional_text();
    one.signature_algorithm = json["signature_algorithm"].optional_text();
    one.key_algorithm = json["key_algorithm"].optional_text();
    one.key_length = json["key_length"].optional_number<std::int32_t>();
    return one;
}

} // namespace

CertificateInventory certificates(
    Client& client, std::chrono::seconds within, std::uint32_t page_size) {
    if (within.count() < 0) {
        detail::fail(Status::InvalidArgument, "the time is negative");
    }
    auto done = detail::run(
        detail::sender_of(client), false, [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_certificates_start(
                static_cast<std::uint64_t>(within.count()), page_size, version, out, error);
        });
    const Json json = Json::read(done.json);
    CertificateInventory found{};
    for (const Json& one : json["certificates"].array()) {
        found.certificates.push_back(certificate_of(one));
    }
    found.complete = json["complete"].boolean();
    found.json = std::move(done.json);
    return found;
}

Renewed renew_certificate(
    Client& client, std::string_view certificate, const RenewOptions& options) {
    const std::string id = detail::c_text(certificate);
    const auto public_key = detail::c_text(options.public_key);
    const std::uint32_t offset = options.offset ? detail::c_offset(*options.offset) : 0;
    const auto attributes = options.attributes.empty()
        ? std::nullopt
        : detail::c_item(Item::structure(Tag::Attributes, options.attributes.items()));
    kmip_agility_renewal renewal = KMIP_AGILITY_RENEWAL_INIT;
    renewal.certificate = id.c_str();
    renewal.offset = options.offset ? &offset : nullptr;
    renewal.public_key = detail::c_str(public_key);
    renewal.certificate_request = detail::c_bytes(options.certificate_request);
    renewal.attributes = detail::c_bytes(attributes);
    const auto done = detail::run(
        detail::sender_of(client), true, [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_renewal_start(&renewal, version, out, error);
        });
    const Json json = Json::read(done.json);
    return Renewed{
        certificate_of(json["created"]), certificate_of(json["replaced"]),
        detail::problems_of(json["problems"])};
}

} // namespace kmipkit::agility
