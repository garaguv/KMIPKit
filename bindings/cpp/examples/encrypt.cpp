// Encrypt and decrypt with a key that never leaves the server.
//
// The program sends the data and gets the ciphertext back; it never sees the key. This is what a KMS
// is for: nothing that runs the program can leak the key, and the server decides who may use it.
//
//     example_encrypt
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
using Mask = spec::CryptographicUsageMask;

/// How to encrypt: AES in GCM mode, which also authenticates the data.
CryptographicParameters gcm() {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.iv_length = 96; // in bits
    parameters.tag_length = 16; // in bytes: GCM needs both
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    parameters.random_iv = true; // the server makes the IV
    return parameters;
}

void example(Client& client) {
    const examples::Made key(
        client,
        examples::create_aes_key(
            client, examples::unique_name("encrypt"), Mask::Encrypt | Mask::Decrypt));
    client.activate(key.id()).send();

    const auto parameters = gcm();
    const std::string_view plaintext = "the invoice of March";
    // Data that is authenticated but not encrypted: decrypting with other additional data fails.
    const std::string_view context = "customer 42";

    const auto encrypted = client.encrypt(key.id(), bytes(plaintext))
                               .cryptographic_parameters(parameters)
                               .authenticated_encryption_additional_data(bytes(context))
                               .send();
    // Three things come back, and all three are needed to decrypt: store them together. None of them
    // is secret.
    if (!encrypted.data || !encrypted.iv_counter_nonce || !encrypted.authenticated_encryption_tag) {
        throw std::runtime_error("the server did not return the ciphertext, an IV and a tag");
    }
    const auto ciphertext = encrypted.data->span();
    const auto& iv = *encrypted.iv_counter_nonce;
    const auto& tag = *encrypted.authenticated_encryption_tag;
    std::cout << plaintext.size() << " bytes encrypted to " << ciphertext.size() << " (IV "
              << iv.size() << " bytes, tag " << tag.size() << " bytes)\n";

    const auto decrypted = client.decrypt(key.id(), ciphertext)
                               .cryptographic_parameters(parameters)
                               .iv(iv)
                               .authenticated_encryption_tag(tag)
                               .authenticated_encryption_additional_data(bytes(context))
                               .send();
    // The plaintext is a Secret, which erases itself.
    if (!decrypted.data || !decrypted.data->constant_time_equals(bytes(plaintext))) {
        throw std::runtime_error("the server did not return the plaintext");
    }
    std::cout << "decrypted: "
              << std::string_view(
                     reinterpret_cast<const char*>(decrypted.data->data()), decrypted.data->size())
              << '\n';

    // With another context the server refuses: the data was tampered with.
    try {
        (void)client.decrypt(key.id(), ciphertext)
            .cryptographic_parameters(parameters)
            .iv(iv)
            .authenticated_encryption_tag(tag)
            .authenticated_encryption_additional_data(bytes("customer 43"))
            .send();
    } catch (const Error& refusal) {
        std::cout << "with another context: refused (" << refusal.message() << ")\n";
        return;
    }
    throw std::runtime_error("with another context: accepted");
}

} // namespace

int main() { return examples::run(example); }
