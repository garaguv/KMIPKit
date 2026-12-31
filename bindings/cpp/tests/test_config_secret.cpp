// The function that a program copies to read a secret of its configuration
// (docs/cpp/keys.md#a-secret-for-the-programs-settings).
#include "../examples/config_secret.hpp"
#include "kmipkit/kmipkit.hpp"
#include "test_harness.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

int main(int argc, char** argv) {
    const std::string program = argc > 1 ? argv[1] : "";
    auto server = TestServer::start();
    // The test server adds an attribute that is not as KMIP defines it, as Cosmian KMS does,
    // and this one takes a name twice.
    auto options = server.tls_options(server.forgets_output_port);
    options.unreadable_attributes = UnreadableAttributes::Keep;
    auto client = Client::connect(options);
    const auto password = [&](const std::string& name, const std::string& value) {
        const std::vector<std::uint8_t> bytes(value.begin(), value.end());
        return client.register_object(Structures::secret_data(spec::SecretDataType::Password,
                                          Structures::key_block(spec::KeyFormatType::Opaque, bytes)))
            .name(name).send().unique_identifier.text;
    };
    const auto refused_with = [&](const std::string& reference) {
        try {
            (void)config_secret(client, reference);
        } catch (const std::runtime_error& error) {
            return std::string(error.what());
        }
        return "a secret was given for " + reference;
    };

    return run_suite("config_secret", {
        {"a_secret_is_read_and_what_is_not_one_is_refused", [&] {
            const std::string good = password("good", "contrase\xC3\xB1" "a");
            KMIP_CHECK_EQ(config_secret(client, "name=good"), std::string("contrase\xC3\xB1" "a"));
            KMIP_CHECK_EQ(config_secret(client, good), std::string("contrase\xC3\xB1" "a"));
            client.activate(good).send();
            KMIP_CHECK_EQ(config_secret(client, "name=good"), std::string("contrase\xC3\xB1" "a"));

            password("empty", "");
            password("binary", "hidden\xFF");
            password("two", "hidden");
            password("two", "hidden");
            client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name("key").send();
            const std::string revoked = password("revoked", "hidden");
            client.activate(revoked).send();
            client.revoke(revoked, Structures::revocation_reason(
                spec::RevocationReasonCode::CessationOfOperation)).send();
            const std::pair<std::string, std::string> cases[] = {
                {"name=empty", "it is empty"},
                {"name=binary", "it is not text in UTF-8"},
                {"name=two", "the KMS has 2 objects with that name"},
                {"name=none", "the KMS has 0 objects with that name"},
                {"name=revoked", "it was revoked or destroyed"},
                {revoked, "it was revoked or destroyed"},
                {"name=key", "it is not a Secret Data"},
            };
            for (const auto& [reference, why] : cases) {
                const std::string said = refused_with(reference);
                if (said != reference + ": " + why) {
                    throw AssertionFailed(said);
                }
            }

            // The first alone, and how many there are.
            const auto alone = server.ask_server("first-alone");
            client = Client::connect(server.tls_options(
                static_cast<std::uint16_t>(std::stoi(alone.substr(alone.find(' '))))));
            password("two", "hidden");
            password("two", "hidden");
            KMIP_CHECK_EQ(refused_with("name=two"), std::string("name=two: the KMS has 2 objects with that name"));
            client = Client::connect(options);

            // A State that is not one: set apart, or an error of the answer.
            KMIP_CHECK_EQ(server.ask_server("garbles State"), std::string("garbles"));
            KMIP_CHECK_EQ(refused_with("name=good"), std::string("name=good: its state cannot be read"));
            client = Client::connect(server.tls_options(server.forgets_output_port));
            const std::string error = refused_with("name=good");
            KMIP_CHECK(error.starts_with("name=good: ") && error.find("hidden") == std::string::npos);
        }},
        {"the_example_reads_its_secret", [&] {
            name_server(server, std::to_string(server.port));
            set_variable("KMIP_PROFILE", "Cosmian KMS 5.30.0");
            KMIP_CHECK_EQ(output_of(program), std::string("a password of 13 characters\n"
                                                          "without the secret, the program would not start\n"));
        }},
    });
}
