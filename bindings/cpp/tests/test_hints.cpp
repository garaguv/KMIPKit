// Every hint of the library, as C writes it (crates/kmipkit-ffi/tests/hints.txt, kept by the
// tests of the C library), is read with the names of C++; and a library of another ABI is refused.
#include <fstream>
#include <iostream>
#include <string>

#include "detail/convert.hpp"
#include "kmipkit/errors.hpp"
#include "kmipkit/version.hpp"

namespace {
bool another_abi_is_refused() {
    kmipkit::detail::check_abi(kmipkit::kExpectedAbiVersion);
    try {
        kmipkit::detail::check_abi(1);
    } catch (const kmipkit::LibraryError& refused) {
        const std::string said = refused.what();
        return said.find("loaded 1") != std::string::npos &&
            said.find("install a release of kmipkit_c with ABI 2") != std::string::npos;
    }
    return false;
}

/// What a text becomes, and a text longer than any of the library stays as it is.
bool texts_are_translated() {
    using kmipkit::detail::translate_c_names;
    const std::string pairs[][2] = {
        {"`kmip_options.timeout_ms`, kmip_options.encoding.",
            "`ClientOptions.timeout`, ClientOptions.encoding."},
        {"kmip_options.timeout_ms_x kmip_locate", "ClientOptions.timeout_ms_x Client::locate"},
        {"KMIP_ENCODING_*, KMIP_TAPE_FORMAT_* KMIP_MASK_NAMES_*", "Encoding::*, TapeFormat::* MaskNames::*"},
        {"KMIP_DATA_*, KMIP_ID_*; KMIP_DATA_OUTPUT_OF KMIP_DATA_DECRYPT",
            "DataKind::*, IdKind::*; DataKind::OutputOf spec::Data::Decrypt"},
        {"KMIP_* KMIP_NOTHING_* KMIP_ENCODING_", "KMIP_* KMIP_NOTHING_* KMIP_ENCODING_"},
        {"akmip_locate kmip_locates kmip_", "akmip_locate kmip_locates kmip_"},
        {"", ""},
    };
    bool good = true;
    for (const auto& [c_text, expected] : pairs) {
        const std::string read = translate_c_names(c_text);
        if (read != expected) {
            std::cerr << c_text << " is " << read << ", not " << expected << '\n';
            good = false;
        }
    }
    std::string longest = "kmip_locate";
    longest.resize(kmipkit::detail::kLongestTranslated, ' ');
    const std::string longer = longest + ' ';
    return good && translate_c_names(longest).starts_with("Client::locate ") &&
        translate_c_names(longer) == longer;
}
} // namespace

int main() {
    std::ifstream file("crates/kmipkit-ffi/tests/hints.txt");
    std::string line;
    int hints = 0;
    int failed = 0;
    while (std::getline(file, line)) {
        if (line.empty() || line.front() == '#') {
            continue;
        }
        ++hints;
        const std::string read = kmipkit::detail::translate_c_names(line);
        if (read.find("kmip_") != std::string::npos || read.find("KMIP_") != std::string::npos) {
            std::cerr << "a name of C is left: " << read << '\n';
            ++failed;
        }
    }
    std::cout << hints << " hints, " << failed << " with a name of C\n";
    const bool refused = another_abi_is_refused();
    std::cout << "a library of another ABI is " << (refused ? "" : "not ") << "refused\n";
    const bool translated = texts_are_translated();
    std::cout << "the texts are " << (translated ? "" : "not ") << "as they should\n";
    return hints >= 30 && failed == 0 && refused && translated ? 0 : 1;
}
