#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kmipkit::agility::detail {

/// The JSON the library gives: the standard library has no reader of it. Whole numbers only, as
/// the library writes no others, and not a checker of what is JSON. What is not as expected is
/// `Status::Internal`.
class Json {
public:
    [[nodiscard]] static Json read(std::string_view text);

    [[nodiscard]] bool is_null() const noexcept {
        return std::holds_alternative<std::monostate>(value_);
    }
    /// The value of the key `name` of an object; null if it has none.
    [[nodiscard]] const Json& operator[](std::string_view name) const;
    /// The values of an array.
    [[nodiscard]] const std::vector<Json>& array() const { return as<std::vector<Json>>(); }
    [[nodiscard]] const std::string& text() const { return as<std::string>(); }
    [[nodiscard]] bool boolean() const { return as<bool>(); }
    /// A number; a negative one, as its bits.
    [[nodiscard]] std::uint64_t number() const { return as<std::uint64_t>(); }

    [[nodiscard]] std::optional<std::string> optional_text() const {
        return is_null() ? std::nullopt : std::optional(text());
    }
    /// A number of `T`, as the constants of KMIP; none for null.
    template <typename T>
    [[nodiscard]] std::optional<T> optional_number() const {
        return is_null() ? std::nullopt
                         : std::optional(static_cast<T>(static_cast<std::uint32_t>(number())));
    }

    /// The text of it, as the library writes it; of an object, but for the key `without`. The numbers
    /// are those without a sign.
    [[nodiscard]] std::string write(std::string_view without = {}) const;

private:
    friend class JsonReader;
    using Object = std::vector<std::pair<std::string, Json>>;

    [[noreturn]] static void unexpected();

    template <typename T>
    const T& as() const {
        if (const T* value = std::get_if<T>(&value_)) {
            return *value;
        }
        unexpected();
    }

    std::variant<std::monostate, bool, std::uint64_t, std::string, std::vector<Json>, Object>
        value_{};
};

/// A text in JSON, with its quotes.
[[nodiscard]] std::string json_text(std::string_view text);

} // namespace kmipkit::agility::detail
