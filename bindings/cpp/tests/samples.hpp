#pragma once

// The values of the lists of samples that Rust writes (crates/kmipkit-ffi/tests/types.txt and
// operations.txt), as the values of this library.

#include <algorithm>
#include <charconv>
#include <map>
#include <type_traits>

#include "test_harness.hpp"
#include "types_fields.hpp"

namespace kmipkit::test {

struct Line {
    std::string field;
    std::string kind;
    std::string value;
};

struct Sample {
    std::vector<Line> lines;
    std::vector<std::uint8_t> ttlv;
};

inline std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> bytes(text.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const char* at = text.data() + i * 2;
        KMIP_CHECK(std::from_chars(at, at + 2, bytes[i], 16).ec == std::errc{});
    }
    return bytes;
}

/// The values of the list, by name ("Name full").
inline const std::map<std::string, Sample>& samples() {
    static const std::map<std::string, Sample> all = [] {
        std::ifstream in("crates/kmipkit-ffi/tests/types.txt", std::ios::binary);
        std::map<std::string, Sample> read;
        std::string name;
        std::string text;
        while (std::getline(in, text)) {
            if (!text.empty() && text.back() == '\r') {
                text.pop_back();
            }
            if (text.starts_with('[')) {
                name = text.substr(1, text.size() - 2);
            } else if (text.starts_with("= ")) {
                read[name].ttlv = hex(std::string_view(text).substr(2));
            } else if (!text.empty() && !text.starts_with('#')) {
                const auto kind = text.find(' ') + 1;
                const auto value = text.find(' ', kind);
                read[name].lines.push_back({text.substr(0, kind - 1),
                    text.substr(kind, value - kind),
                    value == std::string::npos ? "" : text.substr(value + 1)});
            }
        }
        return read;
    }();
    return all;
}

inline std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> parts;
    std::istringstream in(text);
    for (std::string part; std::getline(in, part, '|');) {
        parts.push_back(part);
    }
    return parts;
}

inline Item item_of(const std::string& text) { return Item::decode(Encoding::Ttlv, hex(text)); }

template <typename T>
struct Inside {
    static constexpr bool optional = false;
    static constexpr bool list = false;
};
template <typename T>
struct Inside<std::optional<T>> {
    static constexpr bool optional = true;
    static constexpr bool list = false;
};
template <typename T>
struct Inside<std::vector<T>> {
    static constexpr bool optional = false;
    static constexpr bool list = !std::is_same_v<T, std::uint8_t>;
};

template <typename T>
T build(const std::string& name);

/// Sets a field to what a line of the list says.
template <typename T>
void put(T& into, const std::string& kind, const std::string& value) {
    if constexpr (Inside<T>::optional) {
        put(into.emplace(), kind, value);
    } else if constexpr (Inside<T>::list) {
        for (const std::string& part : split(value)) {
            put(into.emplace_back(), kind, part);
        }
    } else if constexpr (std::is_same_v<T, std::string>) {
        into = value;
    } else if constexpr (std::is_same_v<T, std::vector<std::uint8_t>>) {
        into = hex(value);
    } else if constexpr (std::is_same_v<T, Secret>) {
        into = kind.starts_with("text") ? Secret(std::string_view(value)) : Secret(hex(value));
    } else if constexpr (std::is_same_v<T, bool>) {
        into = value == "true";
    } else if constexpr (std::is_enum_v<T>) {
        into = static_cast<T>(std::stoul(value));
    } else if constexpr (std::is_integral_v<T>) {
        into = static_cast<T>(std::stoll(value));
    } else if constexpr (std::is_same_v<T, Id>) {
        into = Id::of(value);
    } else if constexpr (std::is_same_v<T, OperationData>) {
        into = OperationData::of(Secret(hex(value)));
    } else if constexpr (std::is_same_v<T, Item>) {
        into = item_of(value);
    } else if constexpr (std::is_same_v<T, Attributes>) {
        for (const std::string& part : split(value)) {
            into.add_item(item_of(part));
        }
    } else {
        into = build<T>(value);
    }
}

template <typename T>
T build(const std::string& name) {
    T made{};
    std::size_t set = 0;
    const Sample& sample = samples().at(name);
    each_field(made, [&](std::string_view field, auto& into) {
        for (const Line& line : sample.lines) {
            if (line.field == field) {
                put(into, line.kind, line.value);
                ++set;
            }
        }
    });
    KMIP_CHECK_EQ(set, sample.lines.size());
    return made;
}

template <typename T>
bool same(const T& one, const T& other) {
    if constexpr (Inside<T>::optional) {
        return one.has_value() == other.has_value() && (!one.has_value() || same(*one, *other));
    } else if constexpr (Inside<T>::list) {
        return std::equal(one.begin(), one.end(), other.begin(), other.end(),
            [](const auto& a, const auto& b) { return same(a, b); });
    } else if constexpr (std::is_same_v<T, Secret>) {
        return std::ranges::equal(one.span(), other.span());
    } else if constexpr (std::is_same_v<T, OperationData>) {
        return one.kind == other.kind && one.number == other.number && same(one.bytes, other.bytes);
    } else if constexpr (std::is_same_v<T, Attributes>) {
        bool equal = one.size() == other.size();
        for (std::size_t i = 0; equal && i < one.size(); ++i) {
            equal = one.at(i) == other.at(i);
        }
        return equal;
    } else if constexpr (requires { one.to_item(); }) {
        return one.to_item() == other.to_item();
    } else {
        return one == other;
    }
}

} // namespace kmipkit::test
