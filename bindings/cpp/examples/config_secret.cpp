// A setting of a program that comes from the KMS: the configuration has the name of the secret, and
// if it cannot be read the program does not start. The function to copy is in config_secret.hpp; the
// rest registers a secret to read, and destroys it at the end.
//
//     example_config_secret
//
// common.hpp says which variables name the server.
#include "common.hpp"
#include "config_secret.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace kmipkit;

void example(Client& client) {
    const std::string name = examples::unique_name("database-password");
    auto password = Structures::secret_data(
        spec::SecretDataType::Password,
        Structures::key_block(spec::KeyFormatType::Opaque, examples::bytes("correct horse")));
    const examples::Made kept(
        client, client.register_object(std::move(password)).name(name).send().unique_identifier.text);

    std::cout << "a password of " << config_secret(client, "name=" + name).size() << " characters\n";
    try {
        (void)config_secret(client, "name=" + name + "-of-another-program");
    } catch (const std::runtime_error&) {
        std::cout << "without the secret, the program would not start\n";
        return;
    }
    throw std::runtime_error("a secret that is not there was read");
}

} // namespace

int main() { return examples::run(example); }
