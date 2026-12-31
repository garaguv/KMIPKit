// A key wrapped for a cloud (docs/byok.md), by a server that wraps for real.
#include "kmipkit/kmipkit.hpp"
#include "test_harness.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

constexpr const char* kKekId = "https://v.vault.azure.net/keys/kek/1";

std::vector<std::uint8_t> read(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

std::string hex(const std::vector<std::uint8_t>& bytes) {
    std::string out;
    for (const auto byte : bytes) {
        out += "0123456789abcdef"[byte >> 4];
        out += "0123456789abcdef"[byte & 15];
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const std::string program = argc > 1 ? argv[1] : "";
    auto server = TestServer::start();
    /// A new server that wraps as `how` says (docs/testing.md): its port.
    const auto wraps = [&](const std::string& how) {
        return server.ask_server("wraps " + how).substr(std::string("wraps ").size());
    };
    const auto connected = [&](const std::string& port) {
        return Client::connect(server.tls_options(static_cast<std::uint16_t>(std::stoul(port))));
    };
    const auto public_key = [&] { return read(server.dir / "wrapping-key.pem"); };

    return run_suite("byok", {
        {"each_cloud_opens_the_key", [&] {
            const std::string port = wraps("well");
            auto client = connected(port);
            const std::string key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text;
            const std::pair<Cloud, std::string> clouds[] = {
                {Cloud::Aws, "aws"}, {Cloud::Azure, "azure"}, {Cloud::Google, "google"}};
            for (const auto& [cloud, name] : clouds) {
                const auto wrapped =
                    Byok::wrap(client, key, cloud, public_key(), cloud == Cloud::Azure ? kKekId : "");
                KMIP_CHECK_EQ(server.ask_server("opens " + port + " " + name + " " + key + " " + hex(wrapped)),
                    std::string("opens yes 1"));
            }
            refused(ErrorKind::InvalidArgument, [&] { (void)Byok::wrap(client, key, Cloud::Azure, public_key()); });
            refused(ErrorKind::InvalidArgument,
                [&] { (void)Byok::wrap(client, key, Cloud::Aws, public_key(), kKekId); });
            const std::vector<std::uint8_t> wrong{1};
            refused(ErrorKind::Configuration, [&] { (void)Byok::wrap(client, key, Cloud::Google, wrong); });
        }},
        {"a_kms_that_does_not_wrap_says_what_it_lacks", [&] {
            const std::pair<std::string, std::string> kinds[] = {
                {"only-with-aes", "RSA public key"}, {"in-clear", "the key is not given"}};
            for (const auto& [how, hint] : kinds) {
                auto client = connected(wraps(how));
                const std::string key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text;
                bool thrown = false;
                try {
                    (void)Byok::wrap(client, key, Cloud::Aws, public_key());
                } catch (const Error& error) {
                    thrown = true;
                    KMIP_CHECK(error.kind()
                        == (how == "in-clear" ? ErrorKind::InvalidResponse : ErrorKind::Server));
                    KMIP_CHECK(std::string(error.hint()).find(hint) != std::string::npos);
                }
                KMIP_CHECK(thrown);
            }
        }},
        {"the_example_writes_the_file_for_aws", [&] {
            name_server(server, wraps("well"));
            set_variable("WRAPPING_KEY", (server.dir / "wrapping-key.pem").string());
            KMIP_CHECK_EQ(output_of(program), std::string("wrote 384 bytes for AWS KMS\n"));
            KMIP_CHECK_EQ(read(server.dir / "EncryptedKeyMaterial.bin").size(), std::size_t{384});
        }},
    });
}
