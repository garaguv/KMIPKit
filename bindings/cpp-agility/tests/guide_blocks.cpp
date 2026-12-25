// Writes the C++ of the pages of the guide as one source, whose compilation is a test of them:
// each block is the body of a function with a client, a guard and a policy; its #include lines go
// first.

#include <iostream>

#include "guide.hpp"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: " << argv[0] << " <the source to write> <page>...\n";
        return 2;
    }
    std::string includes;
    std::string functions;
    int count = 0;
    for (int index = 2; index < argc; ++index) {
        for (const auto& block : guide::blocks_of(argv[index])) {
            // Those of an example are compiled with it.
            if (block.language != "cpp" || !block.mark.empty()) {
                continue;
            }
            functions += "\nvoid block" + std::to_string(count++) +
                "([[maybe_unused]] Client& client, [[maybe_unused]] agility::Guard& guard,\n"
                "    [[maybe_unused]] AsyncPool& pool) {\n";
            for (const auto& line : block.lines) {
                (line.starts_with("#include") ? includes : functions) += line + "\n";
            }
            functions += "}\n";
        }
    }
    std::ofstream out(argv[1], std::ios::trunc);
    out << "// Written by guide_blocks from the guide.\n"
        << "#include <chrono>\n#include <iostream>\n#include <kmipkit/agility/agility.hpp>\n"
        << "#include <kmipkit/kmipkit.hpp>\n" << includes
        << "\nusing namespace kmipkit;\nusing namespace std::chrono_literals;\n\n"
        << "int guide_blocks() { return " << count << "; }\n\nnamespace blocks {\n"
        << functions << "\n} // namespace blocks\n";
    out.close();
    return out ? 0 : 1;
}
