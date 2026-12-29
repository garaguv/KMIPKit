// The policy changes, and the program follows it: a key of 128 bits is replaced by one of 256,
// what it encrypted is encrypted again, and a document gets two signatures, of two algorithms. It
// destroys at the end only the keys it made. The server is named as for every example
// (common.hpp).

#include <array>
#include <vector>

#include "common.hpp"

using namespace kmipkit;

static constexpr const char* kArchive = R"(format: 1
name: archive
recipes:
  archive-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 128
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  archive-rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  archive-ed25519:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
)";

/// An Active key, or a pair, by recipe. `mine` receives each key made, for `main` to destroy.
static Id make(
    Client& client, const agility::Guard& guard, const std::string& recipe,
    const std::string& name, std::vector<Id>& mine) {
    const auto made = guard.create_key(client, recipe, name);
    mine.push_back(made.unique_identifier);
    if (made.public_key) {
        mine.push_back(*made.public_key);
    }
    client.activate(made.unique_identifier).send();
    if (made.public_key) {
        client.activate(*made.public_key).send();
    }
    return made.unique_identifier;
}

static void data(
    Client& client, agility::Guard& guard, const std::string& name,
    std::vector<Id>& mine) {
    const Id old = make(client, guard, "archive-dek", name, mine);
    const Secret letter("letter 1: dear all");
    const std::vector<std::uint8_t> shelf{'s', 'h', 'e', 'l', 'f', ' ', '7'};
    CryptographicParameters with{};
    with.block_cipher_mode = spec::BlockCipherMode::GCM;
    with.iv_length = 96; // in bits
    with.tag_length = 16; // in bytes: GCM needs both
    with.cryptographic_algorithm = spec::CryptographicAlgorithm::AES;
    const Item gcm = with.to_item();
    // To encrypt, the server makes the IV, and returns it.
    with.random_iv = true;
    const Item gcm_random_iv = with.to_item();
    EncryptRequest encrypt{};
    encrypt.unique_identifier = old;
    encrypt.data = OperationData::of(letter);
    encrypt.cryptographic_parameters = gcm_random_iv;
    encrypt.authenticated_encryption_additional_data = shelf;
    // What the program keeps: all that Decrypt needs.
    const auto kept = agility::Encrypted::of(client.send(encrypt), shelf, gcm);

    // The policy asks for 256 bits from now on.
    guard.set_policy(
        agility::Policy::from_yaml(examples::replaced(kArchive, "Length: 128", "Length: 256")));

    // [migrate]
    if (const auto migrated = guard.migrate(client, "archive-dek", name)) {
        mine.push_back(migrated->created.unique_identifier);
        // The new key was made all the same: with a problem that the name did not move, migrate
        // again goes on with it.
        std::cout << "migrated, with " << migrated->problems.size() << " problems\n";
        for (const auto& problem : migrated->problems) {
            std::cout << "problem: " << to_string(problem.kind) << ": "
                      << examples::escaped(problem.message) << '\n';
        }
    }
    const auto again = guard.migrate(client, "archive-dek", name);
    std::cout << "there is nothing more to migrate: " << !again.has_value() << '\n';
    // [/migrate]

    // [reencrypt]
    // First without the plaintext leaving the server; if it cannot, this program accepts that it
    // comes and goes back.
    agility::ReencryptOptions options{.cryptographic_parameters = gcm_random_iv};
    std::optional<agility::Encrypted> moved;
    try {
        moved = guard.reencrypt(client, "archive-dek", name, kept, options);
    } catch (const agility::AgilityError& why) {
        if (why.status() != agility::Status::PlaintextNeeded) {
            throw;
        }
        std::cout << "the server needs the plaintext to come to the program\n";
        options.through_the_client = true;
        moved = guard.reencrypt(client, "archive-dek", name, kept, options);
    }
    if (moved) {
        // Here a program stores all of `moved`, and only then drops `kept`.
        DecryptRequest decrypt{};
        decrypt.unique_identifier = moved->id();
        decrypt.data = OperationData::of(moved->data);
        decrypt.cryptographic_parameters = gcm;
        decrypt.iv_counter_nonce = moved->iv_counter_nonce;
        decrypt.authenticated_encryption_tag = moved->authenticated_encryption_tag;
        decrypt.authenticated_encryption_additional_data =
            moved->authenticated_encryption_additional_data;
        std::cout << "the letter is read with the new key: "
                  << (client.send(decrypt).data == letter) << '\n';
    }
    // [/reencrypt]
}

static std::string shown(const std::array<agility::SignatureCheck, 2>& checks) {
    return std::string(to_string(checks[0].state)) + ", " +
        std::string(to_string(checks[1].state));
}

static void signatures(
    Client& client, const agility::Guard& guard, const std::string& rsa,
    const std::string& ed25519) {
    // [sign]
    const std::vector<std::uint8_t> contract{'c', 'o', 'n', 't', 'r', 'a', 'c', 't', ' ', '1'};
    // An RSA key has to be told how it signs; Ed25519 has one way.
    CryptographicParameters pss{};
    pss.cryptographic_algorithm = spec::CryptographicAlgorithm::RSA;
    pss.padding_method = spec::PaddingMethod::PSS;
    pss.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    pss.salt_length = 32; // that of the digest
    pss.mask_generator = spec::MaskGenerator::MGF1;
    pss.mask_generator_hashing_algorithm = spec::HashingAlgorithm::SHA256;
    const std::array<agility::SignWith, 2> keys{
        agility::SignWith{
            .recipe = "archive-rsa", .name = rsa, .cryptographic_parameters = pss.to_item()},
        agility::SignWith{.recipe = "archive-ed25519", .name = ed25519},
    };
    const auto signed_by_both = guard.sign_dual(client, keys, contract);
    // It returns only if both are good.
    auto checks = guard.verify_dual(client, contract, signed_by_both);
    std::cout << "the two signatures: " << shown(checks) << '\n';
    // [/sign]

    // [altered]
    // One that is not right is enough to refuse both, by default.
    auto altered = signed_by_both;
    altered[0].signature.at(0) ^= 1;
    try {
        guard.verify_dual(client, contract, altered);
    } catch (const agility::AgilityError& why) {
        if (!why.checks()) {
            throw;
        }
        std::cout << "with one altered, refused: " << shown(*why.checks()) << '\n';
    }
    checks = guard.verify_dual(client, contract, altered, {.one_is_enough = true});
    std::cout << "if one is enough: " << shown(checks) << '\n';
    // [/altered]
}

int main() {
    return examples::run([] {
        std::cout << std::boolalpha;
        agility::Guard guard(agility::Policy::from_yaml(kArchive), agility::Mode::Enforce);
        auto options = examples::options();
        options.request_hook = guard.hook();
        auto client = Client::connect(options);
        std::vector<Id> mine;
        const int outcome = examples::run([&] {
            data(client, guard, examples::unique_name("archive"), mine);
            const std::string rsa = examples::unique_name("rsa");
            const std::string ed25519 = examples::unique_name("ed25519");
            make(client, guard, "archive-rsa", rsa, mine);
            make(client, guard, "archive-ed25519", ed25519, mine);
            signatures(client, guard, rsa, ed25519);
            return 0;
        });
        for (const auto& key : mine) {
            examples::retire(client, key);
        }
        return outcome;
    });
}
