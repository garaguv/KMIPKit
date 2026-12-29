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

/// AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A server wraps only as the
/// *Cryptographic Parameters* of the wrapping key say (KMIP 2.1, *Key Wrapping Specification*), so
/// the key is made with them.
CryptographicParameters key_wrap() {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap;
    parameters.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    return parameters;
}

/// How to wrap: encrypt the key bytes with the wrapping key.
Item specification(const Id& wrapping_key) {
    types::KeyInformation with;
    with.unique_identifier = wrapping_key;
    with.cryptographic_parameters = key_wrap();
    types::KeyWrappingSpecification how;
    how.wrapping_method = spec::WrappingMethod::Encrypt;
    how.encryption_key_information = with;
    // Wrap the key bytes alone, not a TTLV structure around them: what any other implementation of
    // RFC 3394 unwraps.
    how.encoding_option = spec::EncodingOption::NoEncoding;
    return how.to_item();
}

void example(Client& client) {
    // The wrapping key: it may wrap and unwrap other keys, nothing else.
    const Made wrapping_key(
        client,
        client.create_aes_key(256)
            .name(examples::unique_name("wrapping"))
            .usage(Mask::WrapKey | Mask::UnwrapKey)
            .attribute(key_wrap().to_item())
            .send()
            .unique_identifier);
    // The key to take out.
    const Made data_key(
        client,
        examples::create_aes_key(
            client, examples::unique_name("data"), Mask::Encrypt | Mask::Decrypt));
    client.activate(wrapping_key.id()).send();
    client.activate(data_key.id()).send();

    const auto wrapped = client.get(data_key.id())
                             .key_wrapping_specification(specification(wrapping_key.id()))
                             .send();
    const types::KeyBlock block = types::SymmetricKey::from_item(wrapped.object).key_block;
    // The key block says how it was wrapped, for whoever unwraps it.
    if (!block.wrapped_key_value || !block.key_wrapping_data) {
        throw std::runtime_error("the server returned the key unwrapped");
    }
    // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
    std::cout << "the key, wrapped: " << block.wrapped_key_value->size() << " bytes\n";
    std::cout << "wrapping method: " << spec::to_string(block.key_wrapping_data->wrapping_method)
              << '\n';

    // For comparison, the same key in the clear. A server lets a key out like this only if it is
    // extractable and not sensitive; many keys should be neither.
    const auto plain = client.get(data_key.id()).send();
    // The bytes of the key, whatever the format the server sent it in.
    const Secret key = client.key_bytes(plain.object);
    std::cout << "the key, in the clear: " << key.size() << " bytes\n";
}

} // namespace

int main() { return examples::run(example); }
