/*
 * Envelope encryption (kmipkit::Envelope, docs/envelope.md) against the server: data sealed here
 * with a data key that a KMS key protects with Encrypt and Decrypt in AES-GCM, opened again,
 * refused when changed, and moved to another KMS key, one message or a folder of files at once.
 * The library does the work: a check that does not pass says what a program that seals data
 * cannot do on this server.
 *
 * The counterpart of ../c/checks_envelope.c: the same checks, in the same order, with the same
 * rows, variants and texts.
 */

#include "checks.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>

#include <kmipkit/envelope.hpp>

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_AGILITY;

/// The data the checks seal.
Bytes plaintext() {
    return kit::text_bytes("kmipkit envelope");
}

/// The context the data is sealed with.
constexpr std::string_view CONTEXT = "table=users;column=iban";

/// An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends.
std::string kms_key(Session& s) {
    return kit::active_aes(s, 256, kit::cipher_usage);
}

std::vector<std::uint8_t> seal(Session& s, const Envelope& envelope) {
    Client& client = s.client();
    return s.settle("Seal", [&] { return envelope.seal(client, plaintext(), CONTEXT); });
}

/// Opens `sealed` with the context of the checks and fails unless it is the data sealed.
void opens(Session& s, const std::string& step, const Envelope& envelope,
           std::span<const std::uint8_t> sealed, const std::string& what) {
    Client& client = s.client();
    const Secret opened = s.settle(step, [&] { return envelope.open(client, sealed, CONTEXT); });
    ensure(kit::same(opened.span(), plaintext()), what);
}

/// An Open that must be refused as not authentic, and not for another reason.
void refused(Session& s, const std::string& step, const Envelope& envelope,
             std::span<const std::uint8_t> sealed, std::string_view context) {
    Client& client = s.client();
    try {
        (void)envelope.open(client, sealed, context);
    } catch (const Error& error) {
        if (error.kind() == ErrorKind::Integrity) {
            return;
        }
        throw s.failed(step, error);
    }
    throw Fail::wrong(std::format("{} was not refused", step));
}

void seal_and_open(Session& s) {
    const Envelope envelope(kms_key(s));
    const auto sealed = seal(s, envelope);
    opens(s, "Open", envelope, sealed, "the data opened is not the data sealed");
}

void changed(Session& s) {
    const Envelope envelope(kms_key(s));
    auto sealed = seal(s, envelope);
    refused(s, "Open with another context", envelope, sealed, "another context");
    sealed.back() ^= 1;
    refused(s, "Open of a changed byte", envelope, sealed, CONTEXT);
}

void rewrap(Session& s) {
    const std::string first_key = kms_key(s);
    const std::string second_key = kms_key(s);
    const Envelope first(first_key);
    const Envelope second(second_key);
    const auto sealed = seal(s, first);
    Client& client = s.client();
    const auto rewrapped =
        s.settle("Rewrap", [&] { return first.rewrap(client, sealed, second_key); });
    opens(s, "Open with the second key", second, rewrapped,
          "the data opened after the rewrap is not the data sealed");
}

/// Seals three files with one key, rewraps them to another, and runs the rewrap again with the
/// same journal.
void files_moved(Session& s, const std::filesystem::path& folder) {
    const std::string old_key = kms_key(s);
    const std::string new_key = kms_key(s);
    const Envelope first(old_key);
    Envelope moving(new_key);
    moving.accept(old_key);
    std::filesystem::create_directories(folder);
    std::vector<std::string> files;
    for (int index = 0; index < 3; index++) {
        const std::string file = (folder / std::format("{}.sealed", index)).string();
        const auto sealed = seal(s, first);
        std::ofstream out(file, std::ios::binary);
        out.write(reinterpret_cast<const char*>(sealed.data()),
                  static_cast<std::streamsize>(sealed.size()));
        ensure(static_cast<bool>(out), "a sealed file cannot be written");
        files.push_back(file);
    }
    const std::string journal = (folder / "journal.txt").string();
    Client& client = s.client();
    const RewrapReport report =
        s.settle("Rewrap the files", [&] { return moving.rewrap_files(client, files, journal); });
    if (!report.failed.empty()) {
        std::string why;
        try {
            std::rethrow_exception(report.failed.front().second);
        } catch (const std::exception& error) {
            why = error.what();
        }
        throw Fail::wrong(std::format("{} of the files failed, {}: {}", report.failed.size(),
                                      report.failed.front().first, why));
    }
    ensure(report.rewrapped == files.size(), [&] {
        return std::format("{} files rewrapped of {}", report.rewrapped, files.size());
    });
    const RewrapReport again = s.settle(
        "Rewrap the files again", [&] { return moving.rewrap_files(client, files, journal); });
    ensure(again.rewrapped == 0 && again.failed.empty(), [&] {
        return std::format("the second run rewrapped {} files and failed {}", again.rewrapped,
                           again.failed.size());
    });
    std::ifstream in(files.front(), std::ios::binary);
    const std::vector<std::uint8_t> sealed{std::istreambuf_iterator<char>(in),
                                           std::istreambuf_iterator<char>()};
    opens(s, "Open with the new key", moving, sealed,
          "a file opened after the rewrap is not the data sealed");
}

void rewrap_files(Session& s) {
    const auto folder = std::filesystem::temp_directory_path() / s.name();
    try {
        files_moved(s, folder);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove_all(folder, ignored);
        throw;
    }
    std::error_code ignored;
    std::filesystem::remove_all(folder, ignored);
}

} // namespace

} // namespace kmipkit::verify

void checks_envelope(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    s.check(AREA, "Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", seal_and_open);
    s.check(AREA, "Envelope: a changed byte or another context is refused",
            "an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", changed);
    s.check(AREA, "Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
            "Decrypt",
            rewrap);
    s.check(AREA, "Envelope: rewrap of files, resumable with its journal",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
            "Decrypt",
            rewrap_files);
}
