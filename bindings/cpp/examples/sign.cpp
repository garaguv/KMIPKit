// Sign with a private key that never leaves the server, and verify the signature.
//
//     example_sign
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

using namespace kmipkit;
using examples::bytes;
using examples::Made;
using Mask = spec::CryptographicUsageMask;

/// RSASSA-PSS with SHA-256. Saying it in every request, instead of relying on what the server does by
/// default, gives the same signature scheme on every server.
CryptographicParameters pss() {
    CryptographicParameters parameters{};
    parameters.padding_method = spec::PaddingMethod::PSS;
    parameters.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    parameters.salt_length = 32; // that of the digest
    parameters.mask_generator = spec::MaskGenerator::MGF1;
    parameters.mask_generator_hashing_algorithm = spec::HashingAlgorithm::SHA256;
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::RSA;
    return parameters;
}

/// Whether `signature` is the signature of `data`, as the server says.
bool verify(
    Client& client,
    const std::string& public_key,
    std::string_view data,
    std::span<const std::uint8_t> signature) {
    const auto verified = client.signature_verify(public_key, bytes(data), signature)
                              .cryptographic_parameters(pss())
                              .send();
    return verified.validity_indicator == spec::ValidityIndicator::Valid;
}

void example(Client& client) {
    // A key pair is two objects: the private key signs, the public key verifies. The algorithm and
    // the length are for both; each key gets its own usage mask.
    const auto pair = client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048)
                          .usage(Mask::Sign, Mask::Verify)
                          .send();
    const Made public_key(client, pair.public_key_unique_identifier.text);
    const Made private_key(client, pair.private_key_unique_identifier.text);
    client.activate(private_key.id()).send();
    client.activate(public_key.id()).send();

    const std::string_view document = "pay 100 to Ana";
    const auto signed_document =
        client.sign(private_key.id(), bytes(document)).cryptographic_parameters(pss()).send();
    if (!signed_document.signature_data) {
        throw std::runtime_error("the server did not return the signature");
    }
    const auto& signature = *signed_document.signature_data;
    std::cout << "signature of " << signature.size() << " bytes\n" << std::boolalpha;

    // Anyone with the public key can verify: here the server does. (The public key can also be
    // fetched with `get` and used locally.)
    std::cout << "the document: valid = " << verify(client, public_key.id(), document, signature)
              << '\n';
    std::cout << "another document: valid = "
              << verify(client, public_key.id(), "pay 900 to Ana", signature) << '\n';
}

} // namespace

int main() { return examples::run(example); }
