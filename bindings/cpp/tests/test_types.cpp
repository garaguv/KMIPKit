// The structures of KMIP as structures of C++ (kmipkit::types): every one is built from
// crates/kmipkit-ffi/tests/types.txt, compared with the bytes Rust writes and read back.

#include <algorithm>
#include <charconv>
#include <map>
#include <type_traits>

#include "test_harness.hpp"
#include "types_fields.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

struct Line {
    std::string field;
    std::string kind;
    std::string value;
};

struct Sample {
    std::vector<Line> lines;
    std::vector<std::uint8_t> ttlv;
};

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> bytes(text.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const char* at = text.data() + i * 2;
        KMIP_CHECK(std::from_chars(at, at + 2, bytes[i], 16).ec == std::errc{});
    }
    return bytes;
}

/// The values of the list, by name ("Name full").
const std::map<std::string, Sample>& samples() {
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

std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> parts;
    std::istringstream in(text);
    for (std::string part; std::getline(in, part, '|');) {
        parts.push_back(part);
    }
    return parts;
}

Item item_of(const std::string& text) { return Item::decode(Encoding::Ttlv, hex(text)); }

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

void every_structure_is_written_as_rust_does_and_read_back() {
    KMIP_CHECK(samples().size() > 150);
    for (const auto& [name, sample] : samples()) {
        const std::string type = name.substr(0, name.find(' '));
        if (type == "ProtocolVersion") {
            continue; // kmipkit::ProtocolVersion, which is not one of them.
        }
        try {
            with_type(type, [&, &name = name, &sample = sample](auto empty) {
                using T = decltype(empty);
                T made = build<T>(name);
                const Item item = made.to_item();
                KMIP_CHECK(item.encode(Encoding::Ttlv) == sample.ttlv);
                T read = T::from_item(item);
                each_field(read, [&](std::string_view field, auto& value) {
                    std::remove_cvref_t<decltype(value)> expected{};
                    for (const Line& line : sample.lines) {
                        if (line.field == field) {
                            put(expected, line.kind, line.value);
                        }
                    }
                    if (!same(value, expected)) {
                        throw AssertionFailed("read otherwise: " + std::string(field));
                    }
                });
                read.wipe();
            });
        } catch (const std::exception& failed) {
            throw AssertionFailed(name + ": " + failed.what());
        }
    }
}

void a_wrapping_specification() {
    types::KeyInformation with;
    with.unique_identifier = Id::of("wrapping");
    with.cryptographic_parameters = CryptographicParameters{
        .block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap};
    types::KeyWrappingSpecification how;
    how.wrapping_method = spec::WrappingMethod::Encrypt;
    how.encryption_key_information = with;
    how.encoding_option = spec::EncodingOption::NoEncoding;

    // What the function there was before gives.
    KMIP_CHECK(how.to_item() ==
        Structures::key_wrapping_specification(spec::WrappingMethod::Encrypt, "wrapping",
            with.cryptographic_parameters, spec::EncodingOption::NoEncoding));
    const auto read = types::KeyWrappingSpecification::from_item(how.to_item());
    KMIP_CHECK_EQ(read.encryption_key_information->unique_identifier.text, "wrapping");
    KMIP_CHECK(read.encryption_key_information->cryptographic_parameters->block_cipher_mode ==
        spec::BlockCipherMode::NISTKeyWrap);
}

void what_has_no_place_is_an_error_that_names_it() {
    types::UsageLimits limits;
    limits.total = 100;
    limits.unit = static_cast<spec::UsageLimitsUnit>(0x80000001); // of no version: its number
    Item item = limits.to_item();
    KMIP_CHECK(types::UsageLimits::from_item(item).unit == limits.unit);
    item.add(Item::integer(static_cast<Tag>(0x540001), 7));
    const auto more = error_of<InvalidArgumentError>([&] { (void)types::UsageLimits::from_item(item); });
    KMIP_CHECK(std::string(more.what()).find("540001") != std::string::npos);
    const auto less = error_of<InvalidArgumentError>(
        [] { (void)types::UsageLimits::from_item(Item::structure(Tag::UsageLimits)); });
    KMIP_CHECK(std::string(less.what()).find("Usage Limits Total") != std::string::npos);
    (void)error_of<InvalidArgumentError>([] { (void)types::UsageLimits::from_item(Item::structure(Tag::Name)); });
    (void)error_of<InvalidArgumentError>([] { (void)types::KeyInformation{}.to_item(); });
}

} // namespace

int main() {
    return run_suite("test_types", {
        {"every structure is written as Rust does and read back",
            every_structure_is_written_as_rust_does_and_read_back},
        {"a wrapping specification", a_wrapping_specification},
        {"what has no place is an error that names it",
            what_has_no_place_is_an_error_that_names_it},
    });
}
