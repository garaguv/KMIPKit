// Envelope encryption: seal data here with a key of its own, used once, that a key of the KMS
// protects. The KMS sees 32 bytes per message, never the data, and its key never leaves it.
// The context is not stored: data opens only with the context it was sealed with. Many values
// then share a data key, for fewer calls to the KMS. Then the KMS key is rotated: a folder of
// sealed files moves to a new KMS key with rewrap_files. docs/envelope.md says when to use this,
// and how.
#include "common.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

/// An Active AES key that may Encrypt and Decrypt: a KMS key.
kmipkit::Id kms_key(kmipkit::Client& client, const std::string& name) {
    const kmipkit::Id key = client.create_aes_key(256)
        .name(name)
        .usage(kmipkit::spec::CryptographicUsageMask::Encrypt |
               kmipkit::spec::CryptographicUsageMask::Decrypt)
        .send()
        .unique_identifier;
    client.activate(key).send();
    return key;
}

/// A program that seals many values: they share a data key for up to 1000 values, 16 MiB or 5
/// minutes, and the keys it opened are kept as long. What that costs in safety is in
/// docs/envelope.md.
void many_values(kmipkit::Client& client, const kmipkit::Id& key) {
    kmipkit::Envelope envelope{key};
    envelope.reuse_data_key(1000, std::chrono::minutes(5))
        .reuse_data_key_bytes(16 * 1024 * 1024)
        .cache_data_keys(100, std::chrono::minutes(5));
    std::atomic<int> calls{0};
    client.set_trace([&calls](const kmipkit::TraceEvent& event) {
        calls += event.kind == kmipkit::EventKind::Call ? 1 : 0;
    });
    const std::string iban = "ES91 2100 0418";
    const std::vector<std::uint8_t> value(iban.begin(), iban.end());
    for (int row = 0; row < 100; ++row) {
        // Each value still has its own context, and a key derived for it.
        const std::string context = "users.iban." + std::to_string(row);
        (void)envelope.open(client, envelope.seal(client, value, context), context);
    }
    client.set_trace(nullptr); // `calls` ends with this function.
    std::cout << "100 values sealed and opened with " << calls << " calls to the KMS\n";
    // When the KMS key is revoked, do not wait the 5 minutes.
    envelope.clear_data_keys();
}

/// After a rotation of the KMS key: sealed files move from the `old` key to the `new_key`, in
/// place. Only the data keys are encrypted again.
void rotate_files(kmipkit::Client& client, const kmipkit::Id& old, const kmipkit::Id& new_key) {
    namespace fs = std::filesystem;
    const fs::path folder = fs::temp_directory_path() / "kmipkit-envelope-files";
    fs::create_directories(folder);
    const std::vector<std::string> files = {
        (folder / "a.sealed").string(), (folder / "b.sealed").string()};
    const std::string backup = "a backup";
    const kmipkit::Envelope sealing{old};
    for (const std::string& file : files) {
        const auto sealed = sealing.seal(
            client, std::vector<std::uint8_t>(backup.begin(), backup.end()), "backups");
        std::ofstream(file, std::ios::binary)
            .write(reinterpret_cast<const char*>(sealed.data()),
                   static_cast<std::streamsize>(sealed.size()));
    }

    // The new key seals; the old one is still accepted, to open what it sealed.
    kmipkit::Envelope envelope{new_key};
    envelope.accept(old);
    const kmipkit::RewrapReport report = envelope.rewrap_files(client, files);
    std::cout << "rewrap_files: " << report.rewrapped << " rewrapped, " << report.failed.size()
              << " failed\n";
    // A second run (as after a stop) finds by their header that they are done.
    const kmipkit::RewrapReport again = envelope.rewrap_files(client, files);
    std::cout << "again: " << again.rewrapped << " rewrapped, " << again.already
              << " already done\n";
    fs::remove_all(folder);
}

/// Revokes and destroys the key; a refusal is told, and does not end the example.
void retire(kmipkit::Client& client, const kmipkit::Id& key) {
    try {
        client.retire(key, examples::revocation_reason());
    } catch (const kmipkit::Error& error) {
        std::cerr << "could not destroy " << key.text << ": " << error.what() << "\n";
    }
}

} // namespace

int main() {
    using namespace kmipkit;
    auto client = Client::connect(examples::options_from_env());

    const kmipkit::Id key = kms_key(client, "envelope-demo");

    int status = 0;
    try {
        const std::string iban = "ES91 2100 0418 4502 0005 1332";
        const Envelope envelope{key};
        // One Encrypt of the KMS: it encrypts the data key, not the data.
        const std::vector<std::uint8_t> sealed = envelope.seal(
            client, std::vector<std::uint8_t>(iban.begin(), iban.end()), "table=users;column=iban");
        // What the sealed data says of itself, without the KMS.
        const SealedInfo info = Envelope::info(sealed);
        std::cout << iban.size() << " bytes sealed to " << sealed.size() << ", under the KMS key "
                  << (info.key == key.text ? std::string("created here") : info.key) << "\n";

        // One Decrypt of the KMS. A Secret erases itself.
        const Secret opened = envelope.open(client, sealed, "table=users;column=iban");
        std::cout << "opened: "
                  << std::string(reinterpret_cast<const char*>(opened.data()), opened.size()) << "\n";

        // The suite 2: the nonces are made inside the cryptographic module. Any
        // envelope reads both suites. docs/envelope.md says when to use it.
        Envelope second{key};
        second.suite(2);
        const std::vector<std::uint8_t> other = second.seal(
            client, std::vector<std::uint8_t>(iban.begin(), iban.end()), "table=users;column=iban");
        std::cout << "with suite 2: "
                  << envelope.open(client, other, "table=users;column=iban").size()
                  << " bytes open too\n";

        // With another context it does not open.
        try {
            (void)envelope.open(client, sealed, "table=users;column=name");
            std::cout << "with another context: opened\n";
            status = 1;
        } catch (const IntegrityError& moved) {
            std::cout << "with another context: " << to_string(moved.kind()) << "\n";
        }

        const kmipkit::Id new_key = kms_key(client, "envelope-demo-new");
        try {
            many_values(client, key);
            rotate_files(client, key, new_key);
        } catch (const Error&) {
            retire(client, new_key);
            throw;
        }
        retire(client, new_key);
    } catch (const Error& error) {
        std::cerr << "error: " << error.what() << "\n";
        status = 1;
    }
    retire(client, key);
    return status;
}
