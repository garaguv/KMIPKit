// The example of post-quantum keys runs against the server of the tests that does ML-DSA and ML-KEM
// for real, and prints what docs/post-quantum.md shows. Its program is the argument.

#include <cstdio>

#include "test_harness.hpp"

using namespace kmipkit::test;

namespace {

/// What CTest takes as skipped (SKIP_RETURN_CODE).
constexpr int kSkipped = 77;

void set_variable(const char* name, const std::string& value) {
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

/// What the program prints, which must succeed.
std::string output_of(const std::string& program) {
#ifdef _WIN32
    // cmd takes off the first and the last quote.
    std::FILE* const out = _popen(("\"\"" + program + "\"\"").c_str(), "r");
#else
    std::FILE* const out = popen(("\"" + program + "\"").c_str(), "r");
#endif
    KMIP_CHECK(out != nullptr);
    std::string printed;
    for (int next = std::fgetc(out); next != EOF; next = std::fgetc(out)) {
        if (next != '\r') {
            printed += static_cast<char>(next);
        }
    }
#ifdef _WIN32
    const int status = _pclose(out);
#else
    const int status = pclose(out);
#endif
    if (status != 0) {
        throw AssertionFailed("the example failed:\n" + printed);
    }
    return printed;
}

/// The block of the page after its marker.
std::string shown() {
    std::ifstream file("docs/post-quantum.md");
    std::stringstream read;
    read << file.rdbuf();
    const std::string page = read.str();
    const std::string marker = "<!-- output: post_quantum -->\n```text\n";
    const auto start = page.find(marker);
    KMIP_CHECK(start != std::string::npos);
    const auto text = start + marker.size();
    return page.substr(text, page.find("```", text) - text);
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <the program of the example>\n";
        return 2;
    }
    auto server = TestServer::start();
    std::istringstream answer(server.ask_server("post-quantum"));
    std::string word;
    std::string port;
    answer >> word >> port;
    if (port == "0") {
        std::cerr << "SKIPPED: the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)\n";
        return kSkipped;
    }
    const std::string program = argv[1];
    return run_suite("post_quantum", {{"the_example_prints_what_the_page_shows", [&] {
        set_variable("KMIP_HOST", "localhost");
        set_variable("KMIP_PORT", port);
        set_variable("KMIP_CA", (server.dir / "ca.pem").string());
        set_variable("KMIP_CERT", (server.dir / "client.pem").string());
        set_variable("KMIP_KEY", (server.dir / "client.key").string());
        const std::string printed = output_of(program);
        if (printed != shown()) {
            throw AssertionFailed("it printed:\n" + printed);
        }
        KMIP_CHECK_EQ(server.ask_server("post-quantum"), "post-quantum " + port + " 0");
    }}});
}
