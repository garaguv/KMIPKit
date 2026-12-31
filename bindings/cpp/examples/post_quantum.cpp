// Post-quantum keys that never leave the server: sign and verify with ML-DSA, and agree on an AES
// key with ML-KEM.
//
// It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor Encapsulate and
// Decapsulate, and the library then refuses the first request without sending it. From 1.2.0 on.
#include "common.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

std::vector<std::uint8_t> bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

/// What was made, to remove it at the end whatever happens.
struct Made {
    Client& client;
    std::vector<Id> ids{};

    explicit Made(Client& owner) : client(owner) {}
    Made(const Made&) = delete;
    Made& operator=(const Made&) = delete;
    ~Made() {
        for (auto id = ids.rbegin(); id != ids.rend(); ++id) {
            try {
                client.retire(*id, examples::revocation_reason());
            } catch (const std::exception& error) {
                // A server may refuse the reason, which KMIP 3.0 lets a Deactivate leave out.
                try {
                    client.deactivate(*id).send();
                } catch (const std::exception&) {
                    // It may be out of use already: Destroy says it.
                }
                try {
                    client.destroy(*id).send();
                } catch (const std::exception&) {
                    std::cerr << "could not destroy " << examples::escaped(id->text) << ": "
                              << examples::escaped(error.what()) << '\n';
                }
            }
        }
    }
    Id keep(const Id& id) {
        ids.push_back(id);
        return id;
    }
};

/// A new key pair, Active: its private key and its public key. The algorithm says the parameter
/// set, which fixes the sizes: there is no Cryptographic Length to give, so the request is written
/// with its fields, and not with client.create_key_pair(algorithm, length, kmipkit::KeyPurpose::Sign).
std::pair<Id, Id> active_pair(
    Client& client, Made& made, spec::CryptographicAlgorithm algorithm, Mask private_usage, Mask public_usage) {
    CreateKeyPairRequest request{};
    request.common_attributes = Attributes{}.cryptographic_algorithm(algorithm);
    request.private_key_attributes = Attributes{}.usage(private_usage);
    request.public_key_attributes = Attributes{}.usage(public_usage);
    const auto pair = client.create_key_pair(request);
    const auto private_key = made.keep(pair.private_key_unique_identifier);
    const auto public_key = made.keep(pair.public_key_unique_identifier);
    client.activate(private_key).send();
    client.activate(public_key).send();
    return {private_key, public_key};
}

/// ML-DSA (FIPS 204): the private key signs, the public key verifies.
void signatures(Client& client, Made& made) {
    const auto [private_key, public_key] =
        active_pair(client, made, spec::CryptographicAlgorithm::MLDSA65, Mask::Sign, Mask::Verify);
    const auto document = bytes("pay 100 to Ana");
    const auto signature = client.sign(private_key, document).send().signature_data.value();
    std::cout << "ML-DSA-65: a signature of " << signature.size() << " bytes\n";

    for (const auto& [what, data] : {std::pair{"the document", document},
                                     std::pair{"an altered document", bytes("pay 900 to Ana")}}) {
        const auto verified = client.signature_verify(public_key, data, signature).send();
        const bool valid = verified.validity_indicator == spec::ValidityIndicator::Valid;
        std::cout << what << ": valid = " << (valid ? "true" : "false") << '\n';
    }
}

/// How the AES key comes from the secret: HKDF (RFC 5869), as is usual with ML-KEM. For a server
/// without it, another that derives from a Secret Data, such as HMAC: both sides use the same one.
constexpr auto derivation = spec::DerivationMethod::HKDF;

/// An AES-256 key derived from a shared secret with `derivation` and SHA-256. The same secret and
/// the same Derivation Data give the same key on both sides.
Id aes_key(Client& client, Made& made, const Id& secret) {
    DeriveKeyRequest request{};
    request.object_type = spec::ObjectType::SymmetricKey;
    request.unique_identifiers = {secret};
    request.derivation_method = derivation;
    CryptographicParameters sha256{};
    sha256.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    request.derivation_parameters = Item::structure(
        spec::Tag::DerivationParameters,
        {Structures::cryptographic_parameters(sha256),
         Item::bytes(spec::Tag::DerivationData, bytes("kmipkit example, messages"))});
    request.attributes = Attributes{}
                             .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
                             .cryptographic_length(256)
                             .usage(Mask::Encrypt | Mask::Decrypt)
                             .activation_date(std::chrono::system_clock::now());
    return made.keep(client.derive_key(request).unique_identifier);
}

/// ML-KEM (FIPS 203): the sender, with the public key, and the receiver, with the private key, end
/// with the same secret, and an AES key from it. Here one program is both.
void key_agreement(Client& client, Made& made) {
    const auto [private_key, public_key] = active_pair(
        client, made, spec::CryptographicAlgorithm::MLKEM768, Mask::KeyAgreement, Mask::KeyAgreement);

    // The secret is a Secret Data object that other keys are derived from.
    CryptographicParameters kem{};
    kem.kem_algorithm = spec::KEMAlgorithm::MLKEM;
    const auto attributes =
        Attributes{}.usage(Mask::DeriveKey).activation_date(std::chrono::system_clock::now());

    EncapsulateRequest encapsulate{};
    encapsulate.unique_identifier = public_key;
    encapsulate.cryptographic_parameters = Structures::cryptographic_parameters(kem);
    encapsulate.attributes = attributes;
    const auto sent = client.encapsulate(encapsulate);
    const auto sender_secret = made.keep(sent.unique_identifier);
    std::cout << "ML-KEM-768: " << sent.data.size() << " bytes to send\n";

    // Only sent.data travels from one to the other.
    DecapsulateRequest decapsulate{};
    decapsulate.unique_identifier = private_key;
    decapsulate.cryptographic_parameters = Structures::cryptographic_parameters(kem);
    decapsulate.data = sent.data;
    decapsulate.attributes = attributes;
    const auto receiver_secret = made.keep(client.decapsulate(decapsulate).unique_identifier);

    const auto sender_key = aes_key(client, made, sender_secret);
    const auto receiver_key = aes_key(client, made, receiver_secret);

    // AES-GCM decrypts only with the key it was encrypted with. That is also the check that both
    // have the same secret: ML-KEM gives no error, but another secret, when what was sent arrives
    // changed.
    CryptographicParameters gcm{};
    gcm.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.iv_length = 96; // in bits
    gcm.tag_length = 16; // in bytes: GCM needs both
    gcm.random_iv = true; // the server makes the IV
    const auto encrypted =
        client.encrypt(sender_key, bytes("hello, receiver")).cryptographic_parameters(gcm).send();
    const auto decrypted = client.decrypt(receiver_key, encrypted.data.value().span())
                               .cryptographic_parameters(gcm)
                               .iv(encrypted.iv_counter_nonce.value())
                               .authenticated_encryption_tag(encrypted.authenticated_encryption_tag.value())
                               .send();
    const auto text = decrypted.data.value().span();
    std::cout << "the receiver reads: " << examples::escaped({reinterpret_cast<const char*>(text.data()), text.size()})
              << '\n';
}

} // namespace

int main() {
    try {
        auto client = Client::connect(examples::options_from_env());
        Made made(client);
        signatures(client, made);
        key_agreement(client, made);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
