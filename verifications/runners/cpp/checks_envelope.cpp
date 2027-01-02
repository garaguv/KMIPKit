/*
 * Envelope encryption (kmipkit::Envelope, docs/envelope.md) against the server: data sealed here
 * with a data key that a KMS key protects with Encrypt and Decrypt in AES-GCM, opened again,
 * refused when changed, and moved to another KMS key, one message or a folder of files at once.
 * The library does the work: a check that does not pass says what a program that seals data
 * cannot do on this server.
 *
 * The counterpart of ../rust/src/checks/envelope.rs: the same checks, in the same order, with the
 * same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <sstream>

#include <kmipkit/envelope.hpp>

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_ENVELOPE;

/// The data the checks seal.
Bytes plaintext() {
    return kit::text_bytes("kmipkit envelope");
}

/// The context the data is sealed with.
constexpr std::string_view CONTEXT = "table=users;column=iban";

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

/// The bytes 0, 1, 2... 255, 0...
Bytes data(std::size_t size) {
    Bytes out(size);
    for (std::size_t i = 0; i < size; i++) {
        out[i] = static_cast<std::uint8_t>(i);
    }
    return out;
}

SealedInfo info_of(Session& s, std::span<const std::uint8_t> sealed) {
    return s.settle("Read the header", [&] { return Envelope::info(sealed); });
}

void seal_and_open(Session& s) {
    const Envelope envelope(kms_key(s));
    const auto sealed = seal(s, envelope);
    opens(s, "Open", envelope, sealed, "the data opened is not the data sealed");
}

void changed(Session& s) {
    const Envelope envelope(kms_key(s));
    auto sealed = seal(s, envelope);
    Client& client = s.client();
    refused(s, "Open with another context",
            [&] { (void)envelope.open(client, sealed, "another context"); });
    sealed.back() ^= 1;
    refused(s, "Open of a changed byte", [&] { (void)envelope.open(client, sealed, CONTEXT); });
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

/// Seals three files with one key, rewraps them to another, and runs the rewrap again.
void rewrap_files(Session& s) {
    const Folder folder(s);
    const std::string old_key = kms_key(s);
    const std::string new_key = kms_key(s);
    const Envelope first(old_key);
    Envelope moving(new_key);
    moving.accept(old_key);
    std::vector<std::string> files;
    for (int index = 0; index < 3; index++) {
        const std::string file = folder.file(std::format("{}.sealed", index));
        write_file(file, seal(s, first));
        files.push_back(file);
    }
    Client& client = s.client();
    const RewrapReport report =
        s.settle("Rewrap the files", [&] { return moving.rewrap_files(client, files); });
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
        "Rewrap the files again", [&] { return moving.rewrap_files(client, files); });
    ensure(again.rewrapped == 0 && again.failed.empty(), [&] {
        return std::format("the second run rewrapped {} files and failed {}", again.rewrapped,
                           again.failed.size());
    });
    std::ifstream in(files.front(), std::ios::binary);
    const std::vector<std::uint8_t> sealed{std::istreambuf_iterator<char>(in),
                                           std::istreambuf_iterator<char>()};
    const Envelope only_new(new_key);
    opens(s, "Open with the new key", only_new, sealed,
          "a file opened after the rewrap is not the data sealed");
}

void two_suites(Session& s) {
    const std::string key = kms_key(s);
    for (const auto& [suite, takes] : {std::pair{1u, 16u}, std::pair{2u, 28u}}) {
        const auto sealed = seal(s, Envelope(key).suite(suite));
        const SealedInfo info = info_of(s, sealed);
        // The tag of its only segment and, in the suite 2, the nonce.
        const std::uint64_t more = info.sealed_size - info.header_size - info.plaintext_size;
        ensure(more == takes, [&] {
            return std::format("the suite {} takes {} bytes in a segment, not {}", suite, more,
                               takes);
        });
        // Who opens does not say which: the data does.
        opens(s, "Open", Envelope(key), sealed,
              std::format("what was sealed with the suite {} is not what was opened", suite));
    }
}

/// Runs `body`, and says how many Encrypt it sent.
int encrypts(Session& s, const std::function<void()>& body) {
    const auto count = std::make_shared<std::atomic<int>>(0);
    s.client().set_request_hook([count](const Item& message) {
        for (const Item* item : message.children_with(Tag::BatchItem)) {
            *count += kit::child_enumeration<Operation>(*item, Tag::Operation) ==
                      Operation::Encrypt;
        }
        return Verdict::send();
    });
    std::exception_ptr failed;
    try {
        body();
    } catch (...) {
        failed = std::current_exception();
    }
    // The connection has the hook: no other check has to inherit it.
    s.reconnect();
    if (failed) {
        std::rethrow_exception(failed);
    }
    return *count;
}

/// A data key for more than one message.
void data_key_again(Session& s) {
    Envelope envelope(kms_key(s));
    envelope.reuse_data_key(5, std::chrono::seconds(60));
    std::vector<Bytes> sealed;
    const int asked = encrypts(s, [&] {
        for (int i = 0; i < 5; i++) {
            sealed.push_back(seal(s, envelope));
        }
    });
    ensure(asked == 1, [&] {
        return std::format("5 messages asked the server to encrypt {} data keys, not 1", asked);
    });
    for (const Bytes& each : sealed) {
        opens(s, "Open", envelope, each, "a message is not what was sealed");
    }
}

// ---- Streams that give or take what they want: the common cases envelope_streams_in_pieces,
// ---- _written_in_parts, _writer_that_fails, _reader_that_fails and _cleared_from_a_stream.

/// Gives at most `most` bytes in each read.
struct Pieces : std::streambuf {
    Pieces(const Bytes& data, std::size_t each) : left(data), most(each) {}

    int_type underflow() override {
        if (left.empty()) {
            return traits_type::eof();
        }
        const auto next = left.first(std::min(most, left.size()));
        left = left.subspan(next.size());
        piece.assign(next.begin(), next.end());
        setg(piece.data(), piece.data(), piece.data() + piece.size());
        return traits_type::to_int_type(piece.front());
    }

    std::span<const std::uint8_t> left;
    std::size_t most;
    std::string piece;
};

/// Keeps what it is given, after calling `before`.
struct Kept : std::streambuf {
    std::streamsize xsputn(const char* data, std::streamsize size) override {
        if (before) {
            before();
        }
        const std::streamsize taken = std::min(size, most);
        kept.insert(kept.end(), data, data + taken);
        return taken;
    }
    int_type overflow(int_type next) override {
        const char one = traits_type::to_char_type(next);
        return xsputn(&one, 1) == 1 ? next : traits_type::eof();
    }

    std::function<void()> before;
    std::streamsize most = std::numeric_limits<std::streamsize>::max();
    Bytes kept;
};

/// Takes, or gives, 1000 bytes and then fails.
struct Fails : std::streambuf {
    explicit Fails(const char* words) : why(words) {}

    std::streamsize xsputn(const char*, std::streamsize size) override {
        // A stream does not say that it took a part: it fails with the piece that does not fit.
        if (size > left) {
            throw std::runtime_error(why);
        }
        left -= size;
        return size;
    }
    int_type underflow() override {
        if (left == 0) {
            throw std::runtime_error(why);
        }
        setg(piece.data(), piece.data(), piece.data() + left);
        left = 0;
        return traits_type::to_int_type(piece.front());
    }

    const char* why;
    std::streamsize left = 1000;
    std::string piece = std::string(1000, 'x');
};

/// Runs `call`, which has to fail with these words, in the error or in its cause.
void says(const std::string& words, const std::function<void()>& call) {
    std::string said;
    try {
        call();
    } catch (const std::exception& error) {
        said = error.what();
    }
    ensure(!said.empty(), [&] { return std::format("it did not fail with \"{}\"", words); });
    ensure(said.find(words) != std::string::npos, [&] {
        return std::format("the error does not say \"{}\": {}", words, said);
    });
}

void streams_in_pieces(Session& s) {
    const std::string key = kms_key(s);
    strings lines = common_data("envelope_streams_in_pieces");
    const std::vector<std::string> rows(lines.items, lines.items + lines.count);
    strings_free(&lines);
    ensure(!rows.empty(), "this program does not find tests/common/cases.txt");
    for (const std::string& row : rows) {
        std::istringstream fields(row);
        std::uint32_t segment = 0;
        std::size_t size = 0;
        std::size_t most = 0;
        std::string digits;
        fields >> segment >> size >> most >> digits;
        std::string context;
        for (std::size_t i = 0; digits != "-" && i + 1 < digits.size(); i += 2) {
            context.push_back(static_cast<char>(std::stoi(digits.substr(i, 2), nullptr, 16)));
        }
        Envelope envelope(key);
        envelope.segment_size(segment);
        const Bytes plain = data(size);
        Client& client = s.client();
        const auto through = [&](const std::string& step, const Bytes& from, auto call) {
            Pieces source(from, most);
            Kept target;
            std::istream in(&source);
            std::ostream out(&target);
            s.settle(step, [&] { (envelope.*call)(client, in, out, context); });
            return target.kept;
        };
        const Bytes sealed = through("Seal", plain, &Envelope::seal_stream);
        const Bytes opened = through("Open", sealed, &Envelope::open_stream);
        ensure(opened == plain, [&] { return row + ": what was opened is not what was sealed"; });
        const SealedInfo info = info_of(s, sealed);
        ensure(info.segment_size == segment && info.plaintext_size == size,
               [&] { return row + ": the header says others"; });
        context.push_back('\0');
        refused(s, "Open with a byte more of context",
                [&] { (void)envelope.open(client, sealed, context); });
    }
}

/// A stream of C++ that takes less than it is given has failed, and the call says so: it must not
/// end well with less.
void written_in_parts(Session& s) {
    const Envelope envelope(kms_key(s));
    const Bytes plain = data(100'000);
    Client& client = s.client();
    Pieces source(plain, plain.size());
    Kept sealed;
    sealed.most = 1000;
    std::istream in(&source);
    std::ostream out(&sealed);
    try {
        envelope.seal_stream(client, in, out, "");
    } catch (const std::ios_base::failure&) {
        s.note("a part taken is an error");
        return;
    }
    const Secret opened = s.settle("Open", [&] { return envelope.open(client, sealed.kept, ""); });
    ensure(kit::same(opened, plain), "what was opened is not what was sealed");
}

void writer_that_fails(Session& s) {
    const Envelope envelope(kms_key(s));
    const Bytes plain = data(100'000);
    Client& client = s.client();
    Pieces source(plain, plain.size());
    Fails target("the disk is full");
    std::istream in(&source);
    std::ostream out(&target);
    out.exceptions(std::ios::badbit); // To throw what the buffer throws.
    says(target.why, [&] { envelope.seal_stream(client, in, out, ""); });
}

void reader_that_fails(Session& s) {
    const Envelope envelope(kms_key(s));
    Client& client = s.client();
    Fails source("the line was cut");
    std::istream in(&source);
    std::ostringstream out;
    in.exceptions(std::ios::badbit);
    says(source.why, [&] { envelope.seal_stream(client, in, out, ""); });
}

void cleared_from_a_stream(Session& s) {
    Envelope envelope(kms_key(s));
    envelope.reuse_data_key(10, std::chrono::seconds(60));
    const Bytes plain = data(1000);
    Client& client = s.client();
    Pieces source(plain, plain.size());
    Kept target;
    target.before = [&] { envelope.clear_data_keys(); };
    std::istream in(&source);
    std::ostream out(&target);
    s.settle("Seal", [&] { envelope.seal_stream(client, in, out, ""); });
    const Secret opened = s.settle("Open", [&] { return envelope.open(client, target.kept, ""); });
    ensure(kit::same(opened, plain), "what was opened is not what was sealed");
}

// ---- The common cases envelope_of_a_large_file and envelope_same_file_twice.

/// The bytes of data(), in a file: up to 1 GiB, so not in memory.
void write_data(const std::string& path, std::uint64_t size) {
    std::ofstream file(path, std::ios::binary);
    const Bytes piece = data(1 << 16);
    for (std::uint64_t left = size; left > 0;) {
        const auto some = std::min<std::uint64_t>(left, piece.size());
        file.write(reinterpret_cast<const char*>(piece.data()), static_cast<std::streamsize>(some));
        left -= some;
    }
    file.close();
    ensure(!file.fail(), "a file of this program: it cannot be written");
}

bool same_files(const std::string& one, const std::string& other) {
    if (std::filesystem::file_size(one) != std::filesystem::file_size(other)) {
        return false;
    }
    std::ifstream first(one, std::ios::binary);
    std::ifstream second(other, std::ios::binary);
    std::string a(1 << 16, '\0');
    std::string b(1 << 16, '\0');
    while (first && second) {
        first.read(a.data(), static_cast<std::streamsize>(a.size()));
        second.read(b.data(), static_cast<std::streamsize>(b.size()));
        const auto read = static_cast<std::size_t>(first.gcount());
        if (first.gcount() != second.gcount() || a.compare(0, read, b, 0, read) != 0) {
            return false;
        }
    }
    return first.eof() && second.eof();
}

void large_file(Session& s) {
    const Envelope envelope(kms_key(s));
    const Folder folder(s);
    const std::string plain = folder.file("plain");
    const std::string sealed = folder.file("sealed");
    const std::string opened = folder.file("opened");
    const std::string none = folder.file("none");
    write_data(plain, option_number("file-size", 5 * 1024 * 1024 + 1));
    Client& client = s.client();
    s.settle("Seal", [&] { envelope.seal_file(client, plain, sealed, "a file"); });
    s.settle("Open", [&] { envelope.open_file(client, sealed, opened, "a file"); });
    ensure(same_files(plain, opened), "the file that was opened is not the one that was sealed");
    refused(s, "Open with another context",
            [&] { envelope.open_file(client, sealed, none, "another"); });
    ensure(!std::filesystem::exists(none), "a file that does not open was left");
}

void same_file_twice(Session& s) {
    const std::string old_key = kms_key(s);
    const std::string new_key = kms_key(s);
    const Folder folder(s);
    const std::string sealed = folder.file("sealed");
    const std::string broken = folder.file("broken");
    write_file(sealed, seal(s, Envelope(old_key)));
    write_file(broken, kit::text_bytes("no sealed data"));
    Envelope moving(new_key);
    moving.accept(old_key);
    Client& client = s.client();
    const RewrapReport report = s.settle("Rewrap the files", [&] {
        return moving.rewrap_files(client, {sealed, broken, sealed, broken});
    });
    ensure(report.rewrapped == 1 && report.already == 0 && report.failed.size() == 1, [&] {
        return std::format("rewrapped, already and failed are ({}, {}, {}), not (1, 0, 1)",
                           report.rewrapped, report.already, report.failed.size());
    });
}

} // namespace

std::string kms_key(Session& s) {
    return kit::active_aes(s, 256, kit::cipher_usage);
}

Folder::Folder(Session& s) : path_(std::filesystem::temp_directory_path() / s.name()) {
    std::filesystem::create_directory(path_);
}

Folder::~Folder() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
}

void write_file(const std::string& path, std::span<const std::uint8_t> bytes) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    out.close();
    ensure(!out.fail(), "a file of this program: it cannot be written");
}

} // namespace kmipkit::verify

void checks_envelope(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    const auto check = [&](const char* row, const char* variant, const char* sent, auto body) {
        s.check_if(AREA, row, variant, sent, ENVELOPE_NEEDS, body);
    };
    // [data-envelope/seal-and-open]
    // What is sealed with a new data key, which a key of the KMS encrypts, is opened again.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: seal and open", "an Active AES-256 key",
            "Create; Activate; Encrypt (the data key, AES-GCM); Decrypt", seal_and_open);
    // [data-envelope/a-changed-byte-or-another-context]
    // Sealed data are refused if one byte changes, or if they are opened for something else than
    // they were sealed for.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    check("Envelope: a changed byte or another context is refused",
            "an Active AES-256 key", "Create; Activate; Encrypt; Decrypt (twice)", changed);
    // [data-envelope/rewrap-to-another-key]
    // The data key goes to another key of the KMS, and the data are opened with it without being
    // encrypted again.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: rewrap to another key", "two Active AES-256 keys",
            "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
            "Decrypt",
            rewrap);
    // [data-envelope/rewrap-of-files-resumable]
    // Files that are moved to another key of the KMS, and a run that was stopped goes on where it
    // was.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    check("Envelope: rewrap of files, resumable",
            "three files sealed with one Active AES-256 key, moved to another",
            "Create; Activate (two keys); Encrypt (three files); Decrypt and Encrypt (each file); "
            "Decrypt",
            rewrap_files);
    // [data-envelope/the-two-suites]
    // Both formats of sealed data are opened, and each has the size that is documented.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: the two suites", "an Active AES-256 key",
          "Create; Activate; Encrypt and Decrypt (for each suite)", two_suites);
    // [data-envelope/a-data-key-used-again]
    // Five messages with one data key ask the KMS to encrypt once, and the five are opened.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: a data key used again", "5 messages with one data key",
          "Create; Activate; Encrypt (one data key); Decrypt (5 times)", data_key_again);
    // [data-envelope/streams-read-in-pieces]
    // A stream of any size, read in pieces of any length, is opened as it was, and is refused in
    // another context.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000000010"/>
    //   </RequestPayload>
    check("Envelope: streams read in pieces", "the 11 sizes of the common test",
          "Create; Activate; Encrypt; Decrypt (for each size)", streams_in_pieces);
    // [data-envelope/a-writer-that-takes-a-part-each-time]
    // A destination that takes a part of what it is given each time has it all at the end.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: a writer that takes a part each time", "100000 bytes, 1000 at most each time",
          "Create; Activate; Encrypt; Decrypt", written_in_parts);
    // [data-envelope/a-writer-that-fails]
    // When the destination fails, the program has its error, and not one of the library.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: a writer that fails", "after 1000 bytes of 100000",
          "Create; Activate; Encrypt", writer_that_fails);
    // [data-envelope/a-reader-that-fails]
    // When the source fails, the program has its error, and not one of the library.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: a reader that fails", "after 1000 bytes", "Create; Activate; Encrypt",
          reader_that_fails);
    // [data-envelope/data-keys-forgotten-in-the-middle]
    // A stream that began goes on though the program tells the envelope to forget its data keys.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: data keys forgotten in the middle of a stream",
          "a writer that forgets them each time", "Create; Activate; Encrypt; Decrypt",
          cleared_from_a_stream);
    // [data-envelope/a-large-file]
    // A file of --file-size bytes is sealed and opened in pieces, the same. In another context it
    // is refused, and nothing is left of it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //   </RequestPayload>
    check("Envelope: a large file", "of --file-size bytes",
          "Create; Activate; Encrypt; Decrypt (twice)", large_file);
    // [data-envelope/the-same-file-twice-in-a-rewrap]
    // A file that is named twice is moved once, and one that is no sealed data is told as a failure
    // each time.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <IVLength type="Integer" value="96"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString"
    //         value="4B4B45560101000000010000"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    check("Envelope: the same file twice in a rewrap", "with a file that is no sealed data, twice",
          "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key)",
          same_file_twice);
}
