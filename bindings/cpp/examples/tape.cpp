// The key of a tape, as the *Tape Library Client* profile of KMIP asks: made with the barcode of the
// cartridge and with the bytes (the KAD) by which the tape names it, and found again with what the
// tape says (docs/tape.md). From 1.6.0 on.
#include "common.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>

namespace {

using namespace kmipkit;
using Mask = spec::CryptographicUsageMask;

/// The tape is back in the drive: which is its key?
void find(Client& client, std::span<const std::uint8_t> kad) {
    std::cout << "key identifier: " << Tape::key_identifier(TapeFormat::Lto6, kad, {}) << '\n';
    // By the KAD, never by the barcode: two keys can have the same.
    LocateRequest request{};
    request.attributes = Tape::attributes_to_locate(TapeFormat::Lto6, kad, {})
                             .object_type(spec::ObjectType::SymmetricKey);
    const auto keys = client.locate(request).unique_identifiers;
    if (keys.size() != 1) {
        throw std::runtime_error(std::to_string(keys.size()) + " keys for this tape, and not one");
    }
    const Secret key = client.key_bytes(client.get(keys.front()).send().object);
    std::cout << "found the key of the tape: " << key.size() * 8 << " bits\n";
}

void example(Client& client) {
    // The program chooses it, writes it on the tape and never repeats it: at most 32 bytes of
    // unauthenticated KAD and 60 of authenticated in LTO-6.
    // This one is new for each moment only: enough here, where its key is destroyed.
    const std::string name = examples::unique_name("tape").substr(sizeof "kmipkit-example-" - 1);
    const auto kad = examples::bytes(name);
    CreateRequest request{};
    request.object_type = spec::ObjectType::SymmetricKey;
    request.attributes = Tape::attributes_to_create(TapeFormat::Lto6, kad, {}, "XXA012L6")
                             .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
                             .cryptographic_length(256)
                             .usage(Mask::Encrypt | Mask::Decrypt);
    const examples::Made key(client, client.create(request).unique_identifier);
    find(client, kad);
}

} // namespace

int main() {
    try {
        auto client = Client::connect(examples::options_from_env());
        example(client);
    } catch (const Error& error) {
        return examples::report(error);
    } catch (const std::exception& error) {
        std::cerr << "error: " << examples::escaped(error.what()) << '\n';
        return 1;
    }
    return 0;
}
