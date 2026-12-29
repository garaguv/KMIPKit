// The examples that a user copies, run as they run them: what each prints, and that it leaves no
// object behind. Those of the envelope, the keys of a cloud, the tokens... have tests of their own.
#include "kmipkit/kmipkit.hpp"
#include "test_harness.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

int main(int argc, char** argv) {
    KMIP_CHECK(argc > 1);
    // The others are beside this one.
    const std::filesystem::path quickstart = argv[1];
    const auto program = [&](const std::string& name) {
        return (quickstart.parent_path() / ("example_" + name)).replace_extension(quickstart.extension()).string();
    };
    auto server = TestServer::start();
    const std::uint16_t acme = server.identity_ports.at(2); // its Encrypt authenticates
    const auto prints = [&](const std::string& name, std::uint16_t port,
                            const std::vector<std::string>& wanted) {
        return std::pair<std::string, std::function<void()>>{name, [&server, program, name, port, wanted] {
            name_server(server, std::to_string(port));
            // The test server adds an attribute that is not as KMIP defines it, as Cosmian KMS does.
            set_variable("KMIP_PROFILE", name == "key_lifecycle" ? "Cosmian KMS 5.30.0" : "");
            const std::string printed = output_of(program(name));
            for (const auto& each : wanted) {
                if (printed.find(each) == std::string::npos) {
                    throw AssertionFailed(each + " is not in:\n" + printed);
                }
            }
            KMIP_CHECK_EQ(server.ask_server(""), std::string("stored 0"));
        }};
    };

    return run_suite("examples", {
        prints("quickstart", server.port,
            {"connected, speaking KMIP ", "read it back: 32 bytes of key"}),
        prints("connect", server.port,
            {"connected to localhost, speaking KMIP ", "TLS: TLSv1.3, "}),
        prints("key_lifecycle", server.port, {"found by name: ", "state: Active", "rotated: "}),
        prints("encrypt", acme, {"decrypted: the invoice of March", "refused ("}),
        prints("batch", server.port,
            {"returned its 32 bytes", "destroy: done", "after destroy: refused ("}),
        // As many connections as were needed: a thread may end before the next one begins.
        prints("pool", server.port, {"80 messages encrypted by 8 threads over "}),
        prints("async_pool", server.port,
            {"80 messages encrypted by 8 tasks over 3 connections in "}),
        prints("tape", server.port, {"key identifier: ", "found the key of the tape: 256 bits"}),
        prints("diagnostics", server.port,
            {"--- what would be sent ---", "--- not valid in KMIP ", "the server refused; kind: "}),
        {"profiles", [&] {
            name_server(server, std::to_string(server.port));
            set_variable("KMIP_PROFILE", "");
            set_variable("KMIP_PROFILE_PORT", std::to_string(server.https_port));
            set_variable("KMIP_PROFILE_HTTPS", "1");
            const std::string printed = output_of(program("profiles"));
            KMIP_CHECK(printed.rfind("the standard:\n", 0) == 0);
            KMIP_CHECK(printed.find("\nCosmian KMS 5.30.0") != std::string::npos);
        }},
        {"probe", [&] {
            const std::string ports = server.ask_server("probe cosmian").substr(std::string("probe ").size());
            const auto space = ports.find(' ');
            name_server(server, ports.substr(0, space));
            set_variable("KMIP_PROFILE", "");
            set_variable("KMIP_HTTPS_PORT", ports.substr(space + 1));
            // It writes its report where it runs.
            const auto before = std::filesystem::current_path();
            std::filesystem::current_path(server.dir);
            const std::string printed = output_of(program("probe"));
            std::filesystem::current_path(before);
            KMIP_CHECK(printed.find("Cosmian KMS") != std::string::npos);
            KMIP_CHECK(std::filesystem::exists(server.dir / "profile.yaml"));
            KMIP_CHECK(!std::filesystem::exists(server.dir / "kmipkit-probe.ledger"));
        }},
    });
}
