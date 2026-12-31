#include "kmipkit/profile.hpp"
#include "kmipkit/version.hpp"
#include "detail/arena.hpp"
#include "detail/convert.hpp"

#include "kmipkit.h"

namespace kmipkit {

Profile profile_from_c_impl(const void* raw) {
    const auto* p = static_cast<const kmip_profile*>(raw);
    Profile out{};
    if (p == nullptr) {
        return out;
    }
    out.product_ = detail::get_text(kmip_profile_product(p));
    out.version_ = detail::get_text(kmip_profile_version(p));
    out.name_ = detail::get_text(kmip_profile_name(p));
    out.vendor_ = detail::get_text(kmip_profile_vendor(p));
    out.source_ = detail::get_text(kmip_profile_source(p));
    out.built_in_ = kmip_profile_built_in(p);

    kmip_profile_identity ident = {};
    ident.size = sizeof(ident);
    if (kmip_profile_identifies(p, &ident)) {
        ProfileIdentity pi{};
        pi.vendor_identification = detail::get_text(ident.vendor_identification);
        pi.server_name = detail::get_text(ident.server_name);
        pi.product_name = detail::get_text(ident.product_name);
        pi.version_from = static_cast<VersionFrom>(ident.version_from);
        out.identifies_ = std::move(pi);
    }

    const std::size_t count = kmip_profile_entry_count(p);
    out.entries_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const kmip_profile_entry* e = kmip_profile_entry_at(p, i);
        if (e == nullptr) {
            continue;
        }
        ProfileEntry entry{};
        entry.setting = detail::get_text(e->setting);
        entry.value = e->value;
        entry.value_name = detail::get_text(e->value_name);
        entry.since = detail::get_text(e->since);
        entry.until = detail::get_text(e->until);
        entry.note.date = detail::get_text(e->date);
        entry.note.change = detail::get_text(e->change);
        entry.note.reason = detail::get_text(e->reason);
        entry.note.standard = detail::get_text(e->standard);
        entry.note.tested = detail::get_text(e->tested);
        out.entries_.push_back(std::move(entry));
    }

    kmip_settings cs = {};
    cs.size = sizeof(cs);
    kmip_error* err = nullptr;
    if (kmip_profile_settings(p, &cs, &err) == KMIP_STATUS_OK) {
        out.settings_ = detail::get_settings(cs);
    } else if (err != nullptr) {
        kmip_error_free(err);
    }

    const std::uint32_t neg = kmip_profile_negotiation(p);
    if (neg != 0u) {
        out.negotiation_ = static_cast<Negotiation>(neg);
    }
    return out;
}

namespace detail {

Profile profile_from_c(const kmip_profile* p) {
    return profile_from_c_impl(p);
}

PostQuantumReadiness readiness_from_c(const kmip_readiness* readiness) {
    const auto answer = [readiness](std::uint32_t of) -> std::optional<bool> {
        const std::uint32_t said = kmip_readiness_answer(readiness, of);
        return said == KMIP_READINESS_NOT_KNOWN ? std::nullopt
                                                : std::optional<bool>(said == KMIP_READINESS_YES);
    };
    return PostQuantumReadiness{
        answer(KMIP_READINESS_OF_ALL), answer(KMIP_READINESS_OF_CONNECTION),
        answer(KMIP_READINESS_OF_SERVER), answer(KMIP_READINESS_OF_ENCAPSULATION),
        get_text(kmip_readiness_explanation(readiness))};
}

DetectedProfile detected_from_c(const kmip_detected* d) {
    DetectedProfile out{};
    if (d == nullptr) {
        return out;
    }
    out.product = get_text(kmip_detected_product(d));
    out.version = get_text(kmip_detected_version(d));
    out.vendor_identification = get_text(kmip_detected_vendor_identification(d));
    out.server_name = get_text(kmip_detected_server_name(d));
    out.product_name = get_text(kmip_detected_product_name(d));
    out.server_version = get_text(kmip_detected_server_version(d));
    out.text = get_text(kmip_detected_text(d));

    const std::size_t n = kmip_detected_profile_count(d);
    out.profiles.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (const kmip_profile* p = kmip_detected_profile_at(d, i); p != nullptr) {
            out.profiles.push_back(profile_from_c(p));
        }
    }
    if (const kmip_profile* nearest = kmip_detected_nearest(d); nearest != nullptr) {
        out.nearest = profile_from_c(nearest);
    }
    return out;
}

void Arena::write(const QueryResponse& answer, kmip_query_response& c) {
    c.operations = u32_list(answer.operations);
    c.object_types = u32_list(answer.object_types);
    c.vendor_identification = optional_text(answer.vendor_identification);
    c.server_information = optional_item(answer.server_information);
    c.application_namespaces = texts(answer.application_namespaces);
    c.extension_information = items(answer.extension_information);
    c.attestation_types = u32_list(answer.attestation_types);
    c.rng_parameters = items(answer.rng_parameters);
    c.profile_information = items(answer.profile_information);
    c.validation_information = items(answer.validation_information);
    c.capability_information = items(answer.capability_information);
    c.client_registration_methods = u32_list(answer.client_registration_methods);
    c.defaults_information = optional_item(answer.defaults_information);
    c.protection_storage_masks = optional_u32_list(answer.protection_storage_masks);
    c.credential_information = optional_item(answer.credential_information);
    c.extensions = items(answer.info.extensions);
}

void Arena::write(const DiscoverVersionsResponse& answer, kmip_discover_versions_response& c) {
    c.protocol_versions = items(answer.protocol_versions);
    c.extensions = items(answer.info.extensions);
}

void Arena::write(const SetEndpointRoleResponse& answer, kmip_set_endpoint_role_response& c) {
    c.endpoint_role = spec::to_raw(answer.endpoint_role);
    c.extensions = items(answer.info.extensions);
}

} // namespace detail

std::vector<Profile> Profile::all() {
    check_abi();
    const std::size_t n = kmip_profile_count();
    std::vector<Profile> out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (const kmip_profile* p = kmip_profile_at(i); p != nullptr) {
            out.push_back(detail::profile_from_c(p));
        }
    }
    return out;
}

Profile Profile::find(std::string_view product, std::string_view version) {
    check_abi();
    detail::Arena arena;
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st =
        kmip_profile_find(arena.c_str(product), arena.c_str(version), &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

void Profile::check(std::string_view product, std::string_view version) {
    check_abi();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_check(arena.c_str(product), arena.c_str(version), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

Profile Profile::from_file(std::string_view path, std::string_view version) {
    check_abi();
    detail::Arena arena;
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_load_file(
        arena.c_str(path), arena.c_str(version), &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

Profile Profile::from_string(std::string_view yaml, std::string_view version) {
    check_abi();
    detail::Arena arena;
    const kmip_profile* out = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_load_text(
        arena.c_str(yaml), arena.c_str(version), &out, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::profile_from_c(out);
}

void Profile::load(std::string_view path) {
    check_abi();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_load_file(
        arena.c_str(path), nullptr, nullptr, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Profile::load_text(std::string_view yaml) {
    check_abi();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_load_text(
        arena.c_str(yaml), nullptr, nullptr, &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

void Profile::validate(std::string_view yaml) {
    check_abi();
    detail::Arena arena;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_validate(arena.c_str(yaml), &err);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
}

DetectedProfile Profile::identify(const QueryResponse& answer) {
    check_abi();
    detail::Arena arena;
    kmip_query_response c_res = {};
    c_res.size = sizeof(c_res);
    // Only what it is identified by: nothing is asked of the rest.
    QueryResponse says;
    says.vendor_identification = answer.vendor_identification;
    says.server_information = answer.server_information;
    arena.write(says, c_res);

    kmip_detected* detected = nullptr;
    kmip_error* err = nullptr;
    const kmip_status st = kmip_profile_identify(&c_res, &detected, &err);
    const detail::Owned<kmip_detected, kmip_detected_free> owned(detected);
    if (st != KMIP_STATUS_OK) {
        detail::throw_error(st, err);
    }
    return detail::detected_from_c(detected);
}

} // namespace kmipkit
