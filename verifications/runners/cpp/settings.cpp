/*
 * The Constraints and the defaults of the server, which it applies to every
 * request without being asked: reading them, writing them back, and saying them
 * in words. What the program does with them is in ../c/settings.c.
 */

#include "checks.hpp"

namespace kmipkit::verify {

std::optional<Item> read_setting(Client& client, setting what) {
    const auto whole = [](auto answer) {
        if (!answer.info.unread_attributes.empty()) {
            throw LibraryError(
                ErrorKind::InvalidResponse,
                "a part of the answer could not be read");
        }
        return answer;
    };
    const std::optional<Item> had =
        what == SETTING_CONSTRAINTS
            ? whole(client.get_constraints(GetConstraintsRequest{})).constraints
            : whole(client.query(QueryRequest{
                        .query_functions = {QueryFunction::QueryDefaultsInformation}}))
                  .defaults_information;
    return had && had->count() > 0 ? had : std::nullopt;
}

void write_setting(Client& client, setting what, const std::optional<Item>& had) {
    if (what == SETTING_DEFAULTS) {
        (void)client.set_defaults(SetDefaultsRequest{.defaults_information = had});
        return;
    }
    try {
        (void)client.set_constraints(SetConstraintsRequest{.constraints = had});
    } catch (const Error&) {
        if (had) {
            throw;
        }
        (void)client.set_constraints(
            SetConstraintsRequest{.constraints = Item::structure(Tag::Constraints)});
    }
}

namespace {

std::string name_of_value(Tag tag, std::uint32_t value) {
    const char* name = kmip_value_name(to_raw(tag), value);
    return name != nullptr ? name : std::format("0x{:08X}", value);
}

/// An attribute, with its value only if it says nothing of anybody.
std::string attribute_in_words(const Item& attribute) {
    const char* known = kmip_tag_name(to_raw(attribute.tag()));
    const std::string name =
        known != nullptr ? known : std::format("0x{:06X}", to_raw(attribute.tag()));
    if (attribute.tag() == Tag::CryptographicAlgorithm && attribute.as_enumeration()) {
        return std::format("{} {}", name, name_of_value(attribute.tag(), *attribute.as_enumeration()));
    }
    if (attribute.tag() == Tag::CryptographicLength && attribute.as_integer()) {
        return std::format("{} {}", name, *attribute.as_integer());
    }
    if ((attribute.tag() == Tag::Sensitive || attribute.tag() == Tag::Extractable) &&
        attribute.as_boolean()) {
        return std::format("{} {}", name, *attribute.as_boolean());
    }
    return name + ", whose value is not shown";
}

/// A constraint, or a default, in words: the types of object and the attributes. The names of the
/// groups, and the values that may say something of somebody, are not in them.
std::string in_words(const Item& one) {
    std::vector<std::string> types;
    const auto add = [&](const Item& type) {
        if (type.as_enumeration()) {
            types.push_back(name_of_value(Tag::ObjectType, *type.as_enumeration()));
        }
    };
    add(kit::child(one, Tag::ObjectType));
    for (const Item& type : kit::child(one, Tag::ObjectTypes).children()) {
        add(type);
    }
    std::string words = types.empty() ? "every type of object" : kit::join(types);
    if (const Item* groups = one.child(Tag::ObjectGroups); groups != nullptr) {
        words += std::format(" in {} object groups", groups->count());
    }
    std::vector<std::string> attributes;
    for (const Item& attribute : kit::child(one, Tag::Attributes).children()) {
        attributes.push_back(attribute_in_words(attribute));
    }
    return attributes.empty() ? words : words + " (" + kit::join(attributes) + ")";
}

} // namespace

} // namespace kmipkit::verify

found connection_look(void* client, setting what) {
    using namespace kmipkit::verify;
    try {
        const auto had = read_setting(*static_cast<kmipkit::Client*>(client), what);
        if (!had) {
            return {FOUND_NONE, nullptr, nullptr};
        }
        std::vector<std::string> words;
        for (const kmipkit::Item& one : had->children()) {
            words.push_back(in_words(one));
        }
        return {
            FOUND_SOME,
            copy_text(kit::join(words, "; ").c_str()),
            copy_text(had->describe().c_str())};
    } catch (const kmipkit::Error& error) {
        const auto reason = error.result_reason();
        if (error.is_not_in_version()) {
            return {FOUND_NOT_IN_VERSION, nullptr, nullptr};
        }
        if (reason == ResultReason::OperationNotSupported ||
            reason == ResultReason::FeatureNotSupported) {
            return {FOUND_NO_FUNCTION, nullptr, nullptr};
        }
        return {FOUND_UNREADABLE, copy_text(error.message().c_str()), nullptr};
    }
}
