// Accept only policies signed by whoever administers them: a store given a public key refuses a
// version that is not signed with its private key, or that was changed after it was signed, or
// that is older than the one in force, and keeps the previous one. The policy is
// docs/agility/samples/payments.yaml, copied to a folder of the example's own.
//
// The two keys are PEM files, of any algorithm OpenSSL signs with:
//
//     openssl genpkey -algorithm ed25519 -out signing.pem
//     openssl pkey -in signing.pem -pubout -out trusted.pem
//     bindings/cpp-agility/build/examples/agility_example_policy_signed signing.pem trusted.pem
//
// A real program has only the public key; whoever signs the policies has the private one, and
// signs them elsewhere.

#include "common.hpp"

using namespace kmipkit;

static int example(
    const std::string& folder, const std::string& first, const agility::SigningKey& signing,
    const agility::TrustedKey& trusted) {
    // [signed]
    // 1. The policy, signed: its last line is the signature.
    const std::string signed_policy = signing.sign(first);
    examples::write_policy(folder, signed_policy);

    // 2. A store that takes only what the trusted key signed.
    agility::StoreOptions how;
    how.signed_by = {trusted};
    const agility::Store store(agility::Source::folder(folder), how);
    const auto guard = store.guard(agility::Mode::Enforce);
    auto options = examples::options();
    options.request_hook = guard.hook();
    auto client = Client::connect(options);
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text)
              << " as the signed recipe says\n";
    examples::retire(client, key.unique_identifier);

    // 3. Someone changes the file without the private key, to let 128-bit AES keys in: refused,
    //    and the signed version stays.
    examples::write_policy(
        folder, examples::replaced(signed_policy, "at_least: 256", "at_least: 128"));
    const auto changes = store.refresh();
    if (changes.size() != 1 || changes[0].kind != agility::Change::Kind::Invalid) {
        std::cerr << "an unsigned change was put in force\n";
        return 1;
    }
    std::cout << "the store says: " << examples::escaped(changes[0].message) << '\n';
    try {
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::AES, 128));
        std::cerr << "an unsigned change was put in force\n";
        examples::retire(client, made.unique_identifier);
        return 1;
    } catch (const RefusedError&) {
        std::cout << "AES-128 is still refused\n";
    }

    // 4. A new version, with a higher serial, signed with the private key: put in force. A signed
    //    version is replaced only by a later one.
    examples::write_policy(
        folder,
        signing.sign(examples::replaced(
            examples::replaced(first, "serial: 1", "serial: 2"), "[DES, 3DES, RC4]",
            "[DES, 3DES, RC4, ChaCha20]")));
    for (const auto& change : store.refresh()) {
        if (change.kind == agility::Change::Kind::Applied) {
            std::cout << "the store put the new signed version in force\n";
        }
    }

    // 5. The first version again, as whoever took the folder over would put it back: its
    //    signature is good, its serial is not higher. Refused.
    examples::write_policy(folder, signed_policy);
    for (const auto& change : store.refresh()) {
        std::cout << "the store says of the older signed version: "
                  << examples::escaped(change.message) << '\n';
    }
    return 0;
    // [/signed]
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: " << argv[0] << " <signing.pem> <trusted.pem>\n";
        return 2;
    }
    return examples::run([&] {
        const auto signing = agility::SigningKey::from_pem(examples::read_file(argv[1]));
        const auto trusted = agility::TrustedKey::from_pem(examples::read_file(argv[2]));
        const std::string first = examples::read_file("docs/agility/samples/payments.yaml");
        // The folder the policies are kept in; a real program is given one.
        const auto folder =
            std::filesystem::temp_directory_path() / examples::unique_name("signed");
        if (!std::filesystem::create_directory(folder)) {
            // It is removed at the end: not one that was there.
            throw std::runtime_error(folder.string() + " exists already");
        }
        const int outcome =
            examples::run([&] { return example(folder.string(), first, signing, trusted); });
        std::filesystem::remove_all(folder);
        return outcome;
    });
}
