// The data of the common tests (tests/common/cases.txt). The tests run in the root of the repository.
#pragma once

#include <cstdint>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace kmipkit::test {

/// The bytes that a line has in hexadecimal, as a text; `-` is none.
inline std::string unhex(const std::string& digits) {
    std::string out;
    for (std::size_t i = 0; digits != "-" && i + 1 < digits.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(digits.substr(i, 2), nullptr, 16)));
    }
    return out;
}

/// The same, as bytes.
inline std::vector<std::uint8_t> unhex_bytes(const std::string& digits) {
    const std::string text = unhex(digits);
    return {text.begin(), text.end()};
}

/// The fields of each `data` line of the case `name`.
inline std::vector<std::vector<std::string>> rows(const std::string& name) {
    std::ifstream list("tests/common/cases.txt");
    std::vector<std::vector<std::string>> found;
    bool inside = false;
    for (std::string line; std::getline(list, line);) {
        std::istringstream words(line);
        std::string what;
        words >> what;
        if (what == "case") {
            std::string which;
            words >> which;
            inside = which == name;
        } else if (inside && what == "data") {
            found.emplace_back();
            for (std::string word; words >> word;) {
                found.back().push_back(word);
            }
        }
    }
    if (found.empty()) {
        throw std::runtime_error("no data of " + name);
    }
    return found;
}

} // namespace kmipkit::test
