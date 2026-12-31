#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "arena.hpp"
#include "convert.hpp"
#include "kmipkit/purge.hpp"

namespace kmipkit::detail {

/// A copy of a `kmip_done_list`.
inline std::vector<Done> get_done(kmip_done_list list) {
    std::vector<Done> all;
    for (const kmip_done& done : std::span(list.items, list.count)) {
        all.push_back({static_cast<spec::Operation>(done.operation),
            done.has_object ? std::optional(get_id(done.object)) : std::nullopt, done.sure});
    }
    return all;
}

/// The two structures of a purge, read, and the plan written.
struct Purging {
    static PurgePlan plan(const kmip_purge_plan& c) {
        PurgePlan plan;
        plan.kmip_version = get_text(c.kmip_version);
        plan.vendor_identification = get_optional_text(c.vendor_identification);
        plan.server_name = get_optional_text(c.server_name);
        plan.server_serial_number = get_optional_text(c.server_serial_number);
        plan.unique_identifier = get_id(c.unique_identifier);
        plan.object_type = static_cast<spec::ObjectType>(c.object_type);
        plan.initial_date = c.initial_date;
        plan.state = static_cast<spec::State>(c.state);
        plan.names = get_texts(c.names);
        if (c.cryptographic_algorithm != 0) {
            plan.cryptographic_algorithm = static_cast<spec::CryptographicAlgorithm>(c.cryptographic_algorithm);
        }
        if (c.cryptographic_length != 0) {
            plan.cryptographic_length = c.cryptographic_length;
        }
        for (const kmip_purge_link& link : std::span(c.links.items, c.links.count)) {
            plan.links.push_back({static_cast<spec::LinkType>(link.link_type), get_id(link.object)});
        }
        if (c.reason_code != 0) {
            plan.reason_code = static_cast<spec::RevocationReasonCode>(c.reason_code);
        }
        plan.reason_message = get_optional_text(c.reason_message);
        plan.steps = get_u32_list<spec::Operation>(c.steps);
        plan.text = get_text(c.text);
        plan.plan_.assign(c.plan.data, c.plan.data + c.plan.len);
        return plan;
    }

    /// Of it the library reads the plan alone, which `plan` keeps.
    static kmip_purge_plan write(const PurgePlan& plan) {
        kmip_purge_plan c = {};
        c.size = sizeof(c);
        c.plan = {plan.plan_.data(), plan.plan_.size()};
        return c;
    }

    static Purged purged(const kmip_purged& c) {
        return {get_id(c.unique_identifier), get_done(c.done), c.confirmed};
    }
};

} // namespace kmipkit::detail
