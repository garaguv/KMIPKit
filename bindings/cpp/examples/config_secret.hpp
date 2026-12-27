// A setting of a program that comes from the KMS: the configuration has the name of the secret
// (name=database-password) and the program reads its value once, when it starts.
//
// Copy this file. config_secret.cpp uses it, and docs/config-secrets.md says what to look after.
#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include <kmipkit/kmipkit.hpp>

/// The text of the secret that `reference` names: `name=NAME`, or a Unique Identifier. It throws if
/// there is not exactly one, if it was revoked, if its state cannot be read, if it is empty or if it
/// is not text; no error has the value. Whoever catches it must not start the program without it.
inline std::string config_secret(kmipkit::Client& client, const std::string& reference) {
    using namespace kmipkit;
    const auto failed = [&](std::string_view why) {
        return std::runtime_error(reference + ": " + std::string(why));
    };
    try {
        Id id = Id::of(reference);
        if (reference.starts_with("name=")) {
            const auto located = client.locate().name(reference.substr(5)).send();
            const auto& found = located.unique_identifiers;
            std::size_t count = found.size();
            // A server may give the first alone, and say how many there are.
            if (count == 1 && located.located_items.value_or(1) > 1) {
                count = static_cast<std::size_t>(*located.located_items);
            }
            if (count != 1) {
                throw failed("the KMS has " + std::to_string(count) + " objects with that name");
            }
            id = found.front();
        }
        const auto read = client.get_attributes(id).attribute(spec::Tag::State).send();
        // Set apart, and not an error, with UnreadableAttributes::Keep or a profile that has it.
        for (const Item& item : read.info.unread_attributes) {
            if (item.tag() == spec::Tag::State) {
                throw failed("its state cannot be read");
            }
        }
        if (const auto state = read.attributes.state();
            state && *state != spec::State::PreActive && *state != spec::State::Active) {
            throw failed("it was revoked or destroyed");
        }
        const auto got = client.get(id).send();
        if (got.object.tag() != spec::Tag::SecretData) {
            throw failed("it is not a Secret Data");
        }
        std::string text = client.key_bytes(got.object).to_utf8();
        if (text.empty()) {
            throw failed("it is empty");
        }
        try {
            // Written as a Text String, which takes UTF-8 only.
            const Secret written(Item::text(spec::Tag::Comment, text).encode(Encoding::Ttlv));
        } catch (const std::exception&) {
            throw failed("it is not text in UTF-8");
        }
        return text;
    } catch (const Error& error) {
        throw failed(error.what());
    }
}
