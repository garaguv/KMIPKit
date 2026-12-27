// Change the key under encrypted data without the plaintext reaching the program: one batch that
// decrypts with the old key and encrypts with the new one, on the server.
//
// The Decrypt is marked ephemeral (`batch.ephemeral(receipt)`): the server keeps its output
// instead of returning it, and the Encrypt after it in the batch names that output instead of
// bytes (`OperationData::output_of(spec::Data::Decrypt)`). What comes back is only the new
// ciphertext. This is how data moves to a new key, or a new algorithm, without the plaintext ever
// travelling.

#include "common.hpp"

#include <algorithm>
#include <iostream>
#include <string_view>

namespace {

using namespace kmipkit;

/// An active AES key that encrypts and decrypts.
std::string new_key(Client& client) {
    const std::string key = client.create_aes_key(256)
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send()
        .unique_identifier.text;
    client.activate(key).send();
    return key;
}

/// AES in GCM mode, which needs the length of its tag, in bytes, with an IV the server makes.
Item gcm() {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.tag_length = 16;
    parameters.random_iv = true;
    return parameters.to_item();
}

/// What decrypting needs is kept together: the ciphertext, its IV and its tag.
DecryptRequest decrypt_request(const std::string& key, const EncryptResponse& stored) {
    return {
        .unique_identifier = Id::of(key),
        .cryptographic_parameters = gcm(),
        .data = OperationData::of(stored.data.value()),
        .iv_counter_nonce = stored.iv_counter_nonce,
        .authenticated_encryption_tag = stored.authenticated_encryption_tag,
    };
}

void reencrypt(Client& client, const std::string& old_key, const std::string& fresh_key) {
    // 1. Data encrypted some time ago with the old key: what a program has stored.
    const Secret plaintext("the payroll of December");
    const EncryptResponse stored =
        client.encrypt(old_key, plaintext.span()).cryptographic_parameters(gcm()).send();

    // 2. One message: decrypt with the old key, and encrypt with the new one what that decrypt
    //    produced. The IV and the tag the server chose (AES-GCM has both) go back with the
    //    ciphertext.
    auto batch = client.batch();
    const auto decrypted = batch.add(decrypt_request(old_key, stored));
    const auto encrypted = batch.add(EncryptRequest{
        .unique_identifier = Id::of(fresh_key),
        .cryptographic_parameters = gcm(),
        .data = OperationData::output_of(spec::Data::Decrypt),
    });
    // The plaintext stays on the server: the answer to the decrypt has no data.
    batch.ephemeral(decrypted);
    const auto results = batch.send();

    const EncryptResponse moved = results.get(encrypted);
    std::cout << "the plaintext came back: " << std::boolalpha
              << results.get(decrypted).data.has_value() << '\n';
    std::cout << "encrypted again with the new key: " << moved.data.value().size() << " bytes\n";

    // 3. The new ciphertext opens with the new key; the old key can now be retired.
    const Secret opened = client.send(decrypt_request(fresh_key, moved)).data.value();
    if (opened != plaintext) {
        throw std::runtime_error("the new key did not open it");
    }
    std::cout << "the new key opens it: " << opened.to_utf8() << '\n';
}

} // namespace

int main() {
    auto client = Client::connect(examples::options_from_env());
    const std::string old_key = new_key(client);
    const std::string fresh_key = new_key(client);
    reencrypt(client, old_key, fresh_key);
    client.retire(old_key, examples::revocation_reason());
    client.retire(fresh_key, examples::revocation_reason());
    return 0;
}
