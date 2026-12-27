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
    return hints >= 30 && failed == 0 && refused ? 0 : 1;
}
