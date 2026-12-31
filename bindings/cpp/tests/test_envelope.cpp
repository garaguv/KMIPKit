// Envelope encryption through the C library, against the server of the test server that
// authenticates its Encrypt and Decrypt (it says it is Acme KMS).
#include "cases.hpp"
#include "test_harness.hpp"

#include <fstream>
#include <functional>
#include <future>
#include <optional>
#include <sstream>
#include <thread>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

std::vector<std::uint8_t> bytes(std::size_t size) {
    std::vector<std::uint8_t> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::uint8_t>(i);
    }
    return out;
}

bool same(const Secret& opened, const std::vector<std::uint8_t>& expected) {
    return std::vector<std::uint8_t>(opened.data(), opened.data() + opened.size()) == expected;
}

std::string kms_key(Client& client) {
    const Id id = client.create_aes_key(256)
                      .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                      .send()
                      .unique_identifier;
    (void)client.activate(id).send();
    return id.text;
}

/// The same bytes in two sealed values when they share a data key.
std::vector<std::uint8_t> key_part(const std::vector<std::uint8_t>& sealed) {
    return {sealed.begin() + 76,
        sealed.begin() + static_cast<std::ptrdiff_t>(Envelope::info(sealed).header_size)};
}

constexpr std::string_view kContext = "table=users;column=iban";

/// `-` or hexadecimal digits, as bytes.
std::string from_hex(const std::string& digits) {
    std::string out;
    for (std::size_t i = 0; digits != "-" && i + 1 < digits.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoi(digits.substr(i, 2), nullptr, 16)));
    }
    return out;
}

std::vector<std::uint8_t> as_bytes(const std::string& text) { return {text.begin(), text.end()}; }

/// Data that comes when the data keys are cleared, or after 10 seconds.
struct Late : std::streambuf {
    std::promise<void> reading;
    std::promise<void> cleared;
    bool in_time = false;
    int underflow() override {
        reading.set_value();
        in_time = cleared.get_future().wait_for(std::chrono::seconds(10)) == std::future_status::ready;
        return traits_type::eof();
    }
};

/// A stream that calls a function, and is at its end.
struct Calls : std::streambuf {
    std::function<void()> function;
    int underflow() override {
        function();
        return traits_type::eof();
    }
};

/// A stream whose writes fail.
struct Broken : std::streambuf {
    int overflow(int) override { return traits_type::eof(); }
};

} // namespace

int main() {
    auto server = TestServer::start();
    const auto options = server.tls_options(server.identity_ports.at(2)); // acme|Acme KMS|1.0.0

    return run_suite("Envelope", {
        {"every_size_opens_and_every_change_is_refused", [&] {
            auto client = Client::connect(options);
            Envelope envelope(kms_key(client));
            envelope.segment_size(16);
            for (std::size_t size : {0u, 1u, 15u, 16u, 17u, 33u, 100u}) {
                const auto sealed = envelope.seal(client, bytes(size), kContext);
                KMIP_CHECK(same(envelope.open(client, sealed, kContext), bytes(size)));
                const SealedInfo info = Envelope::info(sealed);
                KMIP_CHECK_EQ(info.plaintext_size, size);
                KMIP_CHECK_EQ(info.segment_size, 16u);
                KMIP_CHECK_EQ(info.sealed_size, sealed.size());
            }
            auto sealed = envelope.seal(client, bytes(17), kContext);
            for (std::size_t bit = 0; bit < sealed.size() * 8; ++bit) {
                sealed[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
                try {
                    (void)envelope.open(client, sealed, kContext);
                    KMIP_CHECK(false);
                } catch (const Error& refused) {
                    KMIP_CHECK(refused.kind() == ErrorKind::Integrity ||
                               refused.kind() == ErrorKind::Configuration);
                }
                sealed[bit / 8] ^= static_cast<std::uint8_t>(1u << (bit % 8));
            }
            const auto other = error_of<IntegrityError>(
                [&] { (void)envelope.open(client, sealed, "elsewhere"); }, ErrorKind::Integrity);
            KMIP_CHECK(other.message().find("it was changed, or the context or the key") !=
                       std::string::npos);
        }},
        {"another_key_is_accepted_only_when_said_and_rewrap_moves_the_data", [&] {
            auto client = Client::connect(options);
            const std::string old = kms_key(client);
            const std::string rotated = kms_key(client);
            const auto sealed = Envelope(old).seal(client, bytes(40), kContext);
            const Envelope strict(rotated);
            Envelope accepting(rotated);
            accepting.accept(old);
            Envelope any(rotated);
            any.accept_any_key();
            (void)error_of<ConfigurationError>(
                [&] { (void)strict.open(client, sealed, kContext); }, ErrorKind::Configuration);
            KMIP_CHECK(same(accepting.open(client, sealed, kContext), bytes(40)));
            KMIP_CHECK(same(any.open(client, sealed, kContext), bytes(40)));
            const auto rewrapped = accepting.rewrap(client, sealed, rotated);
            KMIP_CHECK_EQ(Envelope::info(rewrapped).key, rotated);
            KMIP_CHECK(same(strict.open(client, rewrapped, kContext), bytes(40)));
        }},
        {"common_envelope_stream_fails_with_another_call", [&] {
            struct Fails : std::streambuf {
                int overflow(int) override { throw InvalidArgumentError("of another call"); }
            };
            auto client = Client::connect(options);
            for (const bool keeps : {false, true}) {
                Envelope envelope(kms_key(client));
                if (keeps) {
                    envelope.reuse_data_key(100, std::chrono::hours(1));
                    (void)envelope.seal(client, bytes(5), kContext);
                }
                std::istringstream plain("ten bytes.");
                Fails fails;
                std::ostream sealed(&fails);
                sealed.exceptions(std::ios::badbit);
                bool nested = false;
                try {
                    envelope.seal_stream(client, plain, sealed, kContext);
                } catch (const ConfigurationError& failure) {
                    KMIP_CHECK_EQ(failure.nothing_was_sent(), keeps);
                    try {
                        std::rethrow_if_nested(failure);
                    } catch (const InvalidArgumentError& other) {
                        nested = other.nothing_was_sent();
                    }
                }
                KMIP_CHECK(nested);
            }
        }},
        {"streams_and_files", [&] {
            auto client = Client::connect(options);
            Envelope envelope(kms_key(client));
            envelope.segment_size(64);
            const auto data = bytes(1000);
            std::istringstream plain(std::string(data.begin(), data.end()));
            std::ostringstream sealed;
            envelope.seal_stream(client, plain, sealed, kContext);
            std::istringstream again(sealed.str());
            std::ostringstream opened;
            envelope.open_stream(client, again, opened, kContext);
            KMIP_CHECK(opened.str() == std::string(data.begin(), data.end()));
            // A file that is not there is not an empty document.
            std::ifstream missing("no-such-file.pdf", std::ios::binary);
            std::ostringstream nothing;
            bool said = false;
            try {
                envelope.seal_stream(client, missing, nothing, kContext);
            } catch (const std::ios_base::failure&) {
                said = true;
            }
            KMIP_CHECK(said);
            // And one that has nothing is.
            std::istringstream empty;
            envelope.seal_stream(client, empty, nothing, kContext);
            (void)error_of<InvalidArgumentError>(
                [&] { envelope.reuse_data_key(5, std::chrono::milliseconds(-1)); });
            (void)error_of<InvalidArgumentError>(
                [&] { envelope.cache_data_keys(5, std::chrono::milliseconds(-1)); });
            Broken broken;
            std::ostream nowhere(&broken);
            std::istringstream third(sealed.str());
            bool threw = false;
            try {
                envelope.open_stream(client, third, nowhere, kContext);
            } catch (const std::ios_base::failure&) {
                threw = true;
            }
            KMIP_CHECK(threw);

            const auto directory = server.dir / "envelope";
            std::filesystem::create_directory(directory);
            const auto source = directory / "plain", file = directory / "sealed",
                       target = directory / "opened";
            std::ofstream(source, std::ios::binary).write(reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
            envelope.seal_file(client, source.string(), file.string(), kContext);
            envelope.open_file(client, file.string(), target.string(), kContext);
            KMIP_CHECK(read_file_bytes(target) == data);
            KMIP_CHECK_EQ(Envelope::info_file(file.string()).plaintext_size, 1000u);
            std::ofstream(target, std::ios::trunc) << "before";
            (void)error_of<IntegrityError>(
                [&] { envelope.open_file(client, file.string(), target.string(), "x"); }, ErrorKind::Integrity);
            KMIP_CHECK(read_file_bytes(target) == std::vector<std::uint8_t>({'b', 'e', 'f', 'o', 'r', 'e'}));
            std::size_t files = 0;
            for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator(directory)) {
                ++files;
            }
            KMIP_CHECK_EQ(files, std::size_t{3});
        }},
        // Without the refusal it waits for ever: CTest ends it (TIMEOUT).
        {"what_a_call_calls_cannot_change_its_envelope_but_may_use_it", [&] {
            auto client = Client::connect(options);
            auto other = Client::connect(options);
            Envelope envelope(kms_key(client));
            int refused = 0;
            const auto tries = [&] {
                const std::vector<std::function<void()>> changes = {
                    [&] { envelope.accept("another"); },
                    [&] { envelope.accept_any_key(); },
                    [&] { envelope.segment_size(64); },
                    [&] { envelope.reuse_data_key(5, std::chrono::minutes(1)); },
                    [&] { envelope.reuse_data_key_bytes(5); },
                    [&] { envelope.cache_data_keys(5, std::chrono::minutes(1)); },
                };
                for (const auto& change : changes) {
                    const auto error = error_of(change);
                    KMIP_CHECK(error.message().find("Envelope is in a call") != std::string::npos);
                    ++refused;
                }
            };
            Calls calls;
            calls.function = [&] {
                tries();
                (void)envelope.seal(other, bytes(10), kContext);
                // Still in the first call.
                tries();
            };
            std::istream in(&calls);
            std::ostringstream out;
            envelope.seal_stream(client, in, out, kContext);
            KMIP_CHECK_EQ(refused, 12);
            client.set_trace([&](const auto&) { tries(); });
            (void)envelope.seal(client, bytes(10), kContext);
            client.set_trace({});
            KMIP_CHECK(refused >= 18 && refused % 6 == 0);
            // Once the call ends the settings change.
            envelope.segment_size(64);
            KMIP_CHECK_EQ(Envelope::info(envelope.seal(client, bytes(10), kContext)).segment_size, 64u);
        }},
        {"an_envelope_destroyed_by_a_function_of_its_call_lives_until_the_call_ends", [&] {
            auto client = Client::connect(options);
            const std::string other = kms_key(client);
            std::optional<Envelope> envelope(std::in_place, kms_key(client));
            Calls destroys;
            destroys.function = [&] { envelope.reset(); };
            std::istream gone(&destroys);
            std::ostringstream out;
            envelope->seal_stream(client, gone, out, kContext);
            KMIP_CHECK(!envelope.has_value());
            KMIP_CHECK(!out.str().empty());
            // Or given another: what is sealed is of the one the call began with.
            envelope.emplace(kms_key(client));
            Calls replaces;
            replaces.function = [&] { *envelope = Envelope(other); };
            std::istream replaced(&replaces);
            std::ostringstream first;
            envelope->seal_stream(client, replaced, first, kContext);
            const std::string text = first.str();
            const std::vector<std::uint8_t> sealed(text.begin(), text.end());
            KMIP_CHECK(Envelope::info(sealed).key != other);
            KMIP_CHECK(Envelope::info(envelope->seal(client, bytes(10), kContext)).key == other);
        }},
        {"files_move_to_the_new_key_and_a_stopped_run_goes_on", [&] {
            auto client = Client::connect(options);
            const std::string old = kms_key(client);
            const std::string rotated = kms_key(client);
            const auto directory = server.dir / "rewrap";
            std::filesystem::remove_all(directory);
            std::filesystem::create_directory(directory);
            std::vector<std::string> files;
            const Envelope first(old);
            for (int n = 0; n < 3; ++n) {
                const auto file = directory / ("file" + std::to_string(n));
                const auto sealed = first.seal(client, bytes(40), kContext);
                std::ofstream(file, std::ios::binary)
                    .write(reinterpret_cast<const char*>(sealed.data()),
                        static_cast<std::streamsize>(sealed.size()));
                files.push_back(file.string());
            }
            const auto broken = (directory / "broken").string();
            std::ofstream(broken) << "not sealed data";
            Envelope envelope(rotated);
            envelope.accept(old);
            KMIP_CHECK_EQ(envelope.rewrap_files(client, {files[0]}).rewrapped, 1u);
            std::vector<std::string> all = files;
            all.insert(all.begin() + 1, broken);
            // One given twice is done, and reported, once.
            all.push_back(broken);
            all.push_back(files[0]);
            const RewrapReport report = envelope.rewrap_files(client, all);
            KMIP_CHECK_EQ(report.rewrapped, 2u);
            KMIP_CHECK_EQ(report.already, 1u);
            KMIP_CHECK_EQ(report.failed.size(), std::size_t{1});
            KMIP_CHECK_EQ(report.failed[0].first, broken);
            (void)error_of<IntegrityError>(
                [&] { std::rethrow_exception(report.failed[0].second); }, ErrorKind::Integrity);
            for (const auto& file : files) {
                KMIP_CHECK_EQ(Envelope::info_file(file).key, rotated);
                KMIP_CHECK(same(envelope.open(client, read_file_bytes(file), kContext), bytes(40)));
            }
        }},
        {"the_limits_and_the_key_are_public", [&] {
            Envelope envelope("a-key");
            KMIP_CHECK_EQ(envelope.key().text, std::string("a-key"));
            envelope.segment_size(Envelope::default_segment_size)
                .reuse_data_key(Envelope::max_reuse_messages, std::chrono::hours(1))
                .reuse_data_key_bytes(Envelope::max_reuse_bytes);
            KMIP_CHECK(Envelope::default_segment_size == 65536 && Envelope::min_segment_size == 16
                && Envelope::max_segment_size == 16 << 20);
            KMIP_CHECK(Envelope::default_reuse_bytes == std::uint64_t{1} << 30
                && Envelope::max_reuse_messages == std::uint64_t{1} << 32
                && Envelope::max_reuse_bytes == std::uint64_t{1} << 40);
        }},
        {"common_envelope_vectors", [&] {
            const std::filesystem::path vectors = "docs/envelope/vectors";
            std::ifstream list(vectors / "vectors.txt");
            std::string line;
            int checked = 0;
            while (std::getline(list, line)) {
                if (line.empty() || line[0] == '#') {
                    continue;
                }
                std::istringstream fields(line);
                std::string what, name, segment, key, salt, context, plaintext;
                fields >> what >> name >> segment >> key >> salt >> context >> plaintext;
                if (what == "invalid") {
                    (void)error_of<IntegrityError>(
                        [&] { (void)Envelope::info(read_file_bytes(vectors / name)); },
                        ErrorKind::Integrity);
                } else {
                    const SealedInfo info = Envelope::info_file((vectors / name).string());
                    KMIP_CHECK_EQ(info.key, std::string("vector-kms-key"));
                    KMIP_CHECK_EQ(std::to_string(info.segment_size), segment);
                    KMIP_CHECK_EQ(info.plaintext_size, plaintext == "-" ? 0u : plaintext.size() / 2);
                }
                ++checked;
            }
            KMIP_CHECK(checked >= 17);
        }},
        {"a_suite_is_written_when_set_and_read_without_saying", [&] {
            auto client = Client::connect(options);
            const std::string key = kms_key(client);
            const std::string other = kms_key(client);
            const Envelope plain(key);
            const Envelope of_other(other);
            Envelope second(key);
            second.suite(2).segment_size(16);
            KMIP_CHECK_EQ(int{plain.seal(client, bytes(40), kContext)[5]}, 1);
            const auto sealed = second.seal(client, bytes(40), kContext);
            KMIP_CHECK_EQ(int{sealed[5]}, 2);
            const SealedInfo info = Envelope::info(sealed);
            KMIP_CHECK_EQ(info.plaintext_size, 40u);
            KMIP_CHECK_EQ(info.sealed_size - info.header_size, 40u + 3 * 28);
            KMIP_CHECK(same(plain.open(client, sealed, kContext), bytes(40)));
            const auto moved = plain.rewrap(client, sealed, other);
            KMIP_CHECK_EQ(int{moved[5]}, 2);
            KMIP_CHECK(same(of_other.open(client, moved, kContext), bytes(40)));
            second.suite(3);
            (void)error_of<ConfigurationError>(
                [&] { (void)second.seal(client, bytes(1), kContext); }, ErrorKind::Configuration);
        }},
        {"the_vectors_of_suite_2_open_through_a_kms", [&] {
            const int port = std::stoi(server.ask_server("envelope").substr(std::string("envelope ").size()));
            auto client = Client::connect(server.tls_options(static_cast<std::uint16_t>(port)));
            const Envelope envelope("vector-kms-key");
            const std::filesystem::path vectors = "docs/envelope/vectors/suite-2";
            std::ifstream list(vectors / "vectors.txt");
            std::string line;
            int opened = 0;
            int refused = 0;
            while (std::getline(list, line)) {
                std::istringstream words(line);
                std::string what, name, field;
                words >> what >> name;
                if (what == "#" || what == "kms-key" || what.empty()) {
                    continue;
                }
                std::vector<std::string> fields;
                while (words >> field) {
                    fields.push_back(field);
                }
                const auto sealed = read_file_bytes(vectors / name);
                if (what == "valid") {
                    const Secret out = envelope.open(client, sealed, from_hex(fields.at(3)));
                    KMIP_CHECK(same(out, as_bytes(from_hex(fields.at(4)))));
                    ++opened;
                } else {
                    const std::string context = from_hex(fields.at(0));
                    (void)error_of<IntegrityError>(
                        [&] { (void)envelope.open(client, sealed, context); }, ErrorKind::Integrity);
                    ++refused;
                }
            }
            KMIP_CHECK_EQ(opened, 11);
            KMIP_CHECK_EQ(refused, 19);
        }},
        {"common_blind_index_vectors", [&] {
            auto client = Client::connect(options);
            const Envelope envelope(kms_key(client));
            std::ifstream list("docs/blind-index/vectors.txt");
            std::string line;
            std::vector<std::uint8_t> key;
            int checked = 0;
            while (std::getline(list, line)) {
                std::istringstream fields(line);
                std::string what, first, value, expected;
                fields >> what >> first >> value >> expected;
                if (what == "#") {
                    continue;
                }
                if (what == "key") {
                    key = envelope.seal(client, as_bytes(from_hex(first)), "kmipkit blind index key 1");
                    continue;
                }
                const BlindIndex index(envelope, client, key, from_hex(first));
                KMIP_CHECK_EQ(index.fingerprint(from_hex(value)), expected);
                KMIP_CHECK_EQ(index.fingerprint(as_bytes(from_hex(value))), expected);
                ++checked;
            }
            KMIP_CHECK_EQ(checked, 15);
        }},
        {"common_made_by_an_older_version", [&] {
            const int port = std::stoi(server.ask_server("envelope").substr(std::string("envelope ").size()));
            auto client = Client::connect(server.tls_options(static_cast<std::uint16_t>(port)));
            const Envelope envelope("vector-kms-key");
            for (const auto& row : rows("made_by_an_older_version")) {
                const auto made = as_bytes(from_hex(row[3]));
                const std::string column = from_hex(row[1]), value = from_hex(row[2]);
                if (row[0] == "value") {
                    KMIP_CHECK(same(envelope.open(client, made, column), as_bytes(value)));
                    continue;
                }
                KMIP_CHECK_EQ(BlindIndex(envelope, client, made, column).fingerprint(value), row[4]);
                const auto bound = [&] { return BlindIndex::open_bound(envelope, client, made, column); };
                if (row[0] == "any") {
                    (void)error_of<IntegrityError>([&] { (void)bound(); }, ErrorKind::Integrity);
                } else {
                    KMIP_CHECK_EQ(bound().fingerprint(value), row[4]);
                }
            }
        }},
        {"common_blind_index_key_of_a_column", [&] {
            auto client = Client::connect(options);
            const Envelope envelope(kms_key(client));
            const std::string iban = "customers.iban", email = "customers.email";
            // The fingerprint of `a` with the key, taking any and only one of the column; empty if it
            // is not of the column.
            const auto of = [&](std::span<const std::uint8_t> key, const std::string& column) {
                std::pair<std::string, std::string> made;
                try {
                    made.first = BlindIndex(envelope, client, key, column).fingerprint("a");
                } catch (const IntegrityError&) {
                }
                try {
                    made.second = BlindIndex::open_bound(envelope, client, key, column).fingerprint("a");
                } catch (const IntegrityError&) {
                }
                return made;
            };
            const std::pair<std::string, std::string> none;
            const auto of_iban = BlindIndex::new_key(envelope, client, iban);
            const auto opened = of(of_iban, iban);
            KMIP_CHECK(!opened.first.empty() && opened.first == opened.second);
            KMIP_CHECK(of(of_iban, email) == none);
            const auto of_any = BlindIndex::new_key_for_any_column(envelope, client);
            KMIP_CHECK(!of(of_any, iban).first.empty() && of(of_any, iban).second.empty());
            const std::string before = of(of_any, email).first;
            KMIP_CHECK(!before.empty());
            const auto of_email = BlindIndex::bind_key(envelope, client, of_any, email);
            KMIP_CHECK(of(of_email, email) == std::pair(before, before));
            KMIP_CHECK(of(of_email, iban) == none);
            (void)error_of<Error>(
                [&] { (void)BlindIndex::new_key(envelope, client, ""); }, ErrorKind::Configuration);
            (void)error_of<Error>(
                [&] { (void)BlindIndex::bind_key(envelope, client, of_any, ""); }, ErrorKind::Configuration);
            (void)error_of<Error>(
                [&] { (void)BlindIndex::open_bound(envelope, client, of_iban, ""); },
                ErrorKind::Configuration);
            const std::vector<std::uint8_t> key(32, 7);
            for (const auto& row : rows("blind_index_key_of_a_column")) {
                const auto made = of(envelope.seal(client, key, from_hex(row[0])), iban);
                KMIP_CHECK_EQ(made.first, row[1] == "-" ? std::string() : row[2]);
                KMIP_CHECK_EQ(made.second, row[1] == "bound" ? row[2] : std::string());
            }
        }},
        {"a_new_key_of_a_blind_index_outlives_its_kms_key_and_what_is_no_key_does_not_open", [&] {
            auto client = Client::connect(options);
            const std::string rotated = kms_key(client);
            const Envelope first(kms_key(client));
            const Envelope second(rotated);
            const auto key = BlindIndex::new_key_for_any_column(first, client);
            BlindIndex index(first, client, key, "t.c");
            const BlindIndex moved(second, client, first.rewrap(client, key, rotated), "t.c");
            KMIP_CHECK_EQ(moved.fingerprint("a value"), index.fingerprint("a value"));
            const BlindIndex taken = std::move(index);
            KMIP_CHECK_EQ(taken.fingerprint("a value"), moved.fingerprint("a value"));
            (void)error_of<Error>([&] { (void)index.fingerprint("a value"); }, ErrorKind::InvalidArgument);
            const auto value = first.seal(client, bytes(32), "t.c");
            (void)error_of<IntegrityError>(
                [&] { const BlindIndex none(first, client, value, "t.c"); }, ErrorKind::Integrity);
        }},
        {"data_keys_are_kept_up_to_their_bytes_and_until_cleared", [&] {
            auto client = Client::connect(options);
            const std::string key = kms_key(client);
            Envelope envelope(key);
            envelope.reuse_data_key(100, std::chrono::hours(1))
                .reuse_data_key_bytes(20)
                .cache_data_keys(100, std::chrono::hours(1));
            const auto first = envelope.seal(client, bytes(10), kContext);
            const auto second = envelope.seal(client, bytes(10), kContext);
            const auto third = envelope.seal(client, bytes(10), kContext);
            KMIP_CHECK(key_part(first) == key_part(second));
            KMIP_CHECK(key_part(first) != key_part(third));
            (void)envelope.open(client, first, kContext);
            (void)client.retire(key, no_longer_used());
            // The window docs/envelope.md warns of: until it is cleared.
            KMIP_CHECK(same(envelope.open(client, second, kContext), bytes(10)));
            envelope.clear_data_keys();
            try {
                (void)envelope.open(client, second, kContext);
                KMIP_CHECK(false);
            } catch (const Error& refused) {
                KMIP_CHECK(refused.kind() == ErrorKind::Server);
            }
        }},
        {"common_envelope_cleared_while_calls_run", [&] {
            std::vector<Client> clients;
            for (int t = 0; t < 5; ++t) {
                clients.push_back(Client::connect(options));
            }
            Envelope envelope(kms_key(clients[0]));
            envelope.reuse_data_key(100, std::chrono::hours(1));
            Late late;
            std::atomic<bool> done{false};
            std::atomic<int> failures{0};
            std::vector<std::thread> threads;
            for (std::size_t t = 1; t < clients.size(); ++t) {
                threads.emplace_back([&, t] {
                    try {
                        while (!done) {
                            (void)envelope.seal(clients[t], bytes(10), kContext);
                        }
                    } catch (...) {
                        ++failures;
                    }
                });
            }
            threads.emplace_back([&] {
                try {
                    std::istream in(&late);
                    std::ostringstream out;
                    envelope.seal_stream(clients[0], in, out, kContext);
                } catch (...) {
                    ++failures;
                }
                done = true;
            });
            late.reading.get_future().wait();
            // It waits for the calls running.
            threads.emplace_back([&] {
                try {
                    envelope.segment_size(1024);
                } catch (...) {
                    ++failures;
                }
            });
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            envelope.clear_data_keys();
            late.cleared.set_value();
            for (auto& thread : threads) {
                thread.join();
            }
            KMIP_CHECK_EQ(failures.load(), 0);
            KMIP_CHECK(late.in_time);
        }},
        {"threads_share_an_envelope_and_a_pool", [&] {
            std::string key;
            {
                auto client = Client::connect(options);
                key = kms_key(client);
            }
            auto pool = Pool::open(options, 3);
            Envelope envelope(key);
            envelope.reuse_data_key(5, std::chrono::minutes(1)).cache_data_keys(5, std::chrono::minutes(1));
            std::vector<std::thread> threads;
            std::atomic<int> failures{0};
            for (int t = 0; t < 6; ++t) {
                threads.emplace_back([&] {
                    try {
                        for (std::size_t i = 0; i < 10; ++i) {
                            auto client = pool.acquire();
                            const auto sealed = envelope.seal(client, bytes(i), kContext);
                            if (!same(envelope.open(client, sealed, kContext), bytes(i))) {
                                ++failures;
                            }
                        }
                    } catch (...) {
                        ++failures;
                    }
                });
            }
            for (auto& thread : threads) {
                thread.join();
            }
            KMIP_CHECK_EQ(failures.load(), 0);
        }},
    });
}
