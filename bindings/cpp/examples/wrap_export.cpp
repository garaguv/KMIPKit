// Take a key out of the server safely: wrapped (encrypted) with another key, so that it never travels
// or rests in the clear.
//
// The usual reason is moving a key to another system that holds the same wrapping key, or keeping a
// backup that is useless without the server.
//
//     example_wrap_export
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace kmipkit;
using examples::Made;
using Mask = spec::CryptographicUsageMask;

/// How to wrap: encrypt the key bytes with the wrapping key, using AES Key Wrap (RFC 3394), the
/// algorithm made for this.
Item specification(const Client& client, const std::string& wrapping_key) {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap;
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    return Structures::key_wrapping_specification(
        spec::WrappingMethod::Encrypt,
        wrapping_key,
        parameters,
        // Wrap the key bytes alone, not a TTLV structure around them: what any other implementation
        // of RFC 3394 unwraps.
        spec::EncodingOption::NoEncoding,
        // Inside an item, an identifier has the type the version of KMIP of the connection gives it.
        client.version());
}

void example(Client& client) {
    // The wrapping key: it may wrap and unwrap other keys, nothing else.
    const Made wrapping_key(
        client,
        examples::create_aes_key(
            client, examples::unique_name("wrapping"), Mask::WrapKey | Mask::UnwrapKey));
    // The key to take out.
    const Made data_key(
        client,
        examples::create_aes_key(
            client, examples::unique_name("data"), Mask::Encrypt | Mask::Decrypt));
    client.activate(wrapping_key.id()).send();
    client.activate(data_key.id()).send();

    const auto wrapped = client.get(data_key.id())
                             .key_wrapping_specification(specification(client, wrapping_key.id()))
                             .send();
    // The object is an item: a Symmetric Key, with a Key Block inside. The *Key Value* of a wrapped
    // key is a Byte String; of one in the clear, a structure with the Key Material in it.
    const Item* block = wrapped.object.child(Tag::KeyBlock);
    const Item* value = block != nullptr ? block->child(Tag::KeyValue) : nullptr;
    const auto wrapped_bytes = value != nullptr ? value->as_bytes() : std::nullopt;
    if (!wrapped_bytes) {
        throw std::runtime_error("the server returned the key unwrapped");
    }
    // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
    std::cout << "the key, wrapped: " << wrapped_bytes->size() << " bytes\n";

    // The key block says how it was wrapped, for whoever unwraps it.
    const Item* how = block->child(Tag::KeyWrappingData);
    const Item* method = how != nullptr ? how->child(Tag::WrappingMethod) : nullptr;
    const auto number = method != nullptr ? method->as_enumeration() : std::nullopt;
    if (!number) {
        throw std::runtime_error("the wrapped key does not say how it was wrapped");
    }
    std::cout << "wrapping method: "
              << spec::to_string(static_cast<spec::WrappingMethod>(*number)) << '\n';

    // For comparison, the same key in the clear. A server lets a key out like this only if it is
    // extractable and not sensitive; many keys should be neither.
    const auto plain = client.get(data_key.id()).send();
    // The bytes of the key, whatever the format the server sent it in.
    const Secret key = client.key_bytes(plain.object);
    std::cout << "the key, in the clear: " << key.size() << " bytes\n";
}

} // namespace

int main() { return examples::run(example); }
