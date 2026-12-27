// Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it with the public key
// AWS gives, and the program writes the file that `aws kms import-key-material` takes. For Azure and
// Google it is the same call with another `Cloud` (docs/byok.md has the commands of each). From 1.3.0
// on.
//
// WRAPPING_KEY names the file with the public key; the result is written beside it.
#include "common.hpp"

#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

std::vector<std::uint8_t> read(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot read " + path.string());
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

void write(const std::filesystem::path& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream file(path, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    if (!file.flush()) {
        throw std::runtime_error("cannot write " + path.string());
    }
}

/// The key to take to the cloud, removed at the end whatever happens; yours is there already.
struct Key {
    Client& client;
    std::string id;

    explicit Key(Client& owner)
        : client(owner),
          id(owner.create_aes_key(256).usage(Mask::Encrypt | Mask::Decrypt).send().unique_identifier.text) {}
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() {
        try {
            client.retire(id, examples::revocation_reason());
        } catch (const std::exception& error) {
            std::cerr << "could not destroy " << examples::escaped(id) << ": "
                      << examples::escaped(error.what()) << '\n';
        }
    }
};

void example(Client& client, const std::filesystem::path& file) {
    const std::vector<std::uint8_t> wrapping_key = read(file);
    const Key key(client);

    const auto wrapped = Byok::wrap(client, key.id, Cloud::Aws, wrapping_key);

    write(file.parent_path() / "EncryptedKeyMaterial.bin", wrapped);
    std::cout << "wrote " << wrapped.size() << " bytes for AWS KMS\n";
}

} // namespace

int main() {
    const std::string file = examples::env_or("WRAPPING_KEY");
    if (file.empty()) {
        std::cerr << "WRAPPING_KEY is not set: the file with the public key the cloud gave\n";
        return 1;
    }
    try {
        auto client = Client::connect(examples::options_from_env());
        example(client, file);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
