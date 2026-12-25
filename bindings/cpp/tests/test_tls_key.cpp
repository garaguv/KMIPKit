// A TLS server whose private key stays in the KMS (docs/platform-keys.md), against the server of the
// tests whose signatures are real. The programs of the examples, that of C++ and that of C, are the
// arguments: each joins the key to BoringSSL, and its client checks the certificate and the signature.
#include "test_harness.hpp"

using namespace kmipkit::test;

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: " << argv[0] << " <the example of C++> <the example of C>\n";
        return 2;
    }
    auto server = TestServer::start();
    const std::string signing = server.ask_server("signing");
    name_server(server, signing.substr(8, signing.find(' ', 8) - 8));
    const auto prints_the_line_of_every_language = [&](const std::string& program) {
        KMIP_CHECK_EQ(output_of(program), std::string("TLSv1.3, and the server says: hello, signed by the KMS\n"));
        KMIP_CHECK_EQ(server.ask_server("signing"), signing);
    };
    return run_suite("tls_key", {
        {"the_example_of_cpp_serves_tls", [&] { prints_the_line_of_every_language(argv[1]); }},
        {"the_example_of_c_serves_tls", [&] { prints_the_line_of_every_language(argv[2]); }},
    });
}
