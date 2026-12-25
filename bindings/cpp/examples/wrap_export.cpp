#include "common.hpp"

#include <iostream>

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    auto kek = client.create_aes_key(256)
        .name("wrap-kek")
        .usage(spec::CryptographicUsageMask::WrapKey | spec::CryptographicUsageMask::UnwrapKey)
        .send();
    auto dek = client.create_aes_key(256)
        .name("wrap-dek")
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
        .send();

    client.activate(kek.unique_identifier.text).send();
    client.activate(dek.unique_identifier.text).send();

    // Encrypt the key with the wrapping key, using AES Key Wrap (RFC 3394).
    types::KeyInformation with;
    with.unique_identifier = kek.unique_identifier;
    with.cryptographic_parameters = CryptographicParameters{
        .block_cipher_mode = spec::BlockCipherMode::NISTKeyWrap};
    types::KeyWrappingSpecification how;
    how.wrapping_method = spec::WrappingMethod::Encrypt;
    how.encryption_key_information = with;
    // The bytes of the key alone, as any other program unwraps them.
    how.encoding_option = spec::EncodingOption::NoEncoding;

    auto got = client.get(dek.unique_identifier.text)
        .key_wrapping_specification(how.to_item())
        .send();
    const auto wrapped = types::SymmetricKey::from_item(got.object);
    if (wrapped.key_block.wrapped_key_value) {
        std::cout << "Wrapped key: " << wrapped.key_block.wrapped_key_value->size()
                  << " bytes\n";
    } else {
        std::cout << "The server gave the key in the clear\n";
    }

    client.retire(dek.unique_identifier.text);
    client.retire(kek.unique_identifier.text);
    return 0;
}
