#include "detail/json.hpp"

#include <charconv>
#include <cstddef>

#include "detail/call.hpp"

namespace kmipkit::agility::detail {

class JsonReader {
public:
    explicit JsonReader(std::string_view text) noexcept : text_(text) {}

    Json whole() {
        Json value = any();
        blanks();
        if (at_ != text_.size()) {
            broken();
        }
        return value;
    }

private:
    [[noreturn]] void broken() const {
        fail(Status::Internal, "the library's JSON cannot be read at " + std::to_string(at_));
    }

    void blanks() noexcept {
        while (at_ < text_.size() && std::string_view(" \t\r\n").find(text_[at_]) != std::string_view::npos) {
            ++at_;
        }
    }

    /// Whether `next` comes next, then passed.
    bool passed(std::string_view next) noexcept {
        blanks();
        if (!text_.substr(at_).starts_with(next)) {
            return false;
        }
        at_ += next.size();
        return true;
    }

    void expect(std::string_view next) {
        if (!passed(next)) {
            broken();
        }
    }

    char next() {
        if (at_ == text_.size()) {
            broken();
        }
        return text_[at_++];
    }

    Json any() {
        Json read;
        if (passed("{")) {
            Json::Object object;
            if (!passed("}")) {
                do {
                    std::string key = string();
                    expect(":");
                    object.emplace_back(std::move(key), any());
                } while (passed(","));
                expect("}");
            }
            read.value_ = std::move(object);
        } else if (passed("[")) {
            std::vector<Json> array;
            if (!passed("]")) {
                do {
                    array.push_back(any());
                } while (passed(","));
                expect("]");
            }
            read.value_ = std::move(array);
        } else if (passed("true")) {
            read.value_ = true;
        } else if (passed("false")) {
            read.value_ = false;
        } else if (text_.substr(at_).starts_with('"')) {
            read.value_ = string();
        } else if (!passed("null")) {
            read.value_ = number();
        }
        return read;
    }

    /// The serial of a policy is an unsigned number of 64 bits.
    std::uint64_t number() {
        const char* const begin = text_.data() + at_;
        const char* const end = text_.data() + text_.size();
        std::uint64_t value = 0;
        std::from_chars_result result{};
        if (text_.substr(at_).starts_with('-')) {
            std::int64_t negative = 0;
            result = std::from_chars(begin, end, negative);
            value = static_cast<std::uint64_t>(negative);
        } else {
            result = std::from_chars(begin, end, value);
        }
        if (result.ec != std::errc{}) {
            broken();
        }
        at_ += static_cast<std::size_t>(result.ptr - begin);
        return value;
    }

    std::string string() {
        expect("\"");
        std::string read;
        for (char found = next(); found != '"'; found = next()) {
            if (found != '\\') {
                read += found;
                continue;
            }
            switch (found = next()) {
            case 'b': read += '\b'; break;
            case 'f': read += '\f'; break;
            case 'n': read += '\n'; break;
            case 'r': read += '\r'; break;
            case 't': read += '\t'; break;
            case 'u': append(read, code_point()); break;
            default: read += found; break;
            }
        }
        return read;
    }

    std::uint32_t hexadecimal() {
        const std::string_view digits = text_.substr(at_, 4);
        std::uint32_t value = 0;
        const auto result = std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
        if (digits.size() != 4 || result.ptr != digits.data() + 4) {
            broken();
        }
        at_ += 4;
        return value;
    }

    /// The character of a `\u`, whose second half follows in another one if it has two.
    std::uint32_t code_point() {
        const std::uint32_t first = hexadecimal();
        if (first < 0xD800 || first > 0xDFFF) {
            return first;
        }
        if (first < 0xDC00 && text_.substr(at_).starts_with("\\u")) {
            at_ += 2;
            const std::uint32_t second = hexadecimal();
            if (second >= 0xDC00 && second <= 0xDFFF) {
                return 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
            }
        }
        broken();
    }

    static void append(std::string& text, std::uint32_t code) {
        if (code < 0x80) {
            text += static_cast<char>(code);
            return;
        }
        const int more = code < 0x800 ? 1 : code < 0x10000 ? 2 : 3;
        const std::uint32_t head = more == 1 ? 0xC0 : more == 2 ? 0xE0 : 0xF0;
        text += static_cast<char>(head | (code >> (6 * more)));
        for (int left = more - 1; left >= 0; --left) {
            text += static_cast<char>(0x80 | ((code >> (6 * left)) & 0x3F));
        }
    }

    std::string_view text_;
    std::size_t at_{0};
};

Json Json::read(std::string_view text) { return JsonReader(text).whole(); }

std::string json_text(std::string_view text) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out = "\"";
    for (const char each : text) {
        const auto byte = static_cast<unsigned char>(each);
        if (each == '"' || each == '\\') {
            out += '\\';
            out += each;
        } else if (byte < 0x20) {
            out += "\\u00";
            out += kDigits[byte >> 4];
            out += kDigits[byte & 15];
        } else {
            out += each;
        }
    }
    return out + '"';
}

std::string Json::write(std::string_view without) const {
    const auto joined = [](const auto& values, char open, char close, const auto& each) {
        std::string out(1, open);
        for (const auto& value : values) {
            const std::string text = each(value);
            if (!text.empty() && out.size() > 1) {
                out += ',';
            }
            out += text;
        }
        return out + close;
    };
    if (is_null()) {
        return "null";
    }
    if (const bool* value = std::get_if<bool>(&value_)) {
        return *value ? "true" : "false";
    }
    if (const auto* value = std::get_if<std::uint64_t>(&value_)) {
        return std::to_string(*value);
    }
    if (const auto* value = std::get_if<std::string>(&value_)) {
        return json_text(*value);
    }
    if (const auto* values = std::get_if<std::vector<Json>>(&value_)) {
        return joined(*values, '[', ']', [](const Json& value) { return value.write(); });
    }
    return joined(as<Object>(), '{', '}', [&](const auto& field) {
        return field.first == without && !without.empty() ? std::string()
                                                          : json_text(field.first) + ':' + field.second.write();
    });
}

void Json::unexpected() {
    fail(Status::Internal, "the library's JSON does not have what this package expects");
}

const Json& Json::operator[](std::string_view name) const {
    static const Json none{};
    for (const auto& [key, value] : as<Object>()) {
        if (key == name) {
            return value;
        }
    }
    return none;
}

} // namespace kmipkit::agility::detail
