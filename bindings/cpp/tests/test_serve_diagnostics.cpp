#include "test_harness.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <mutex>
#include <array>
#include <span>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>

#include "../../../crates/kmipkit-ffi/tests/c/relay.h"
#endif

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

std::string hexadecimal(const std::string& bytes) {
    std::string out;
    for (unsigned char byte : bytes) {
        out += "0123456789abcdef"[byte >> 4];
        out += "0123456789abcdef"[byte & 15];
    }
    return out;
}

/// Without the padding.
std::string base64(const std::string& bytes) {
    std::string out;
    unsigned bits = 0;
    int held = 0;
    const auto put = [&](unsigned value) {
        out += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[value & 63];
    };
    for (unsigned char byte : bytes) {
        bits = (bits << 8 | byte) & 0xffff;
        for (held += 8; held >= 6; held -= 6) {
            put(bits >> (held - 6));
        }
    }
    if (held > 0) {
        put(bits << (6 - held));
    }
    return out;
}

ListenerOptions listening(const TestServer& server) {
    ListenerOptions opts{};
    opts.address = "127.0.0.1:0";
    opts.certificate_file = (server.dir / "server.pem").string();
    opts.key_file = (server.dir / "server.key").string();
    opts.ca_file = (server.dir / "ca.pem").string();
    opts.accept_timeout = std::chrono::seconds(30);
    return opts;
}

const std::string POSTED = "posts 200:application/octet-stream";

/// What a client that posts to `listener` is answered; the failure of accepting it goes in
/// `refused`.
std::string posted(TestServer& server, const Listener& listener, const std::string& what,
                   std::string* refused = nullptr) {
    auto posting = std::async(std::launch::async, [&] {
        return server.ask_server("posts " + std::to_string(listener.port()) + " " + what);
    });
    try {
        auto connection = listener.accept();
        KMIP_CHECK(connection.serve(Handler{}) == ServeEnd::Closed);
    } catch (const TlsError& error) {
        if (refused != nullptr) *refused = error.what();
    }
    return posting.get();
}

std::vector<std::uint8_t> file_bytes(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("ServeAndDiagnostics", {
        {"unread_answer_captures_bytes_and_erases", [&] {
            auto opts = server.tls_options(server.unreadable_port);
            opts.version = Version::V2_1;
            opts.encoding = Encoding::Json;
            opts.keep_unread_answer = 4096;
            auto client = Client::connect(opts);

            bool caught = false;
            try {
                (void)client.query({});
            } catch (Error& err) {
                caught = true;
                KMIP_CHECK(err.from_library());
                KMIP_CHECK(err.unread_answer().has_value());
                KMIP_CHECK(!err.unread_answer()->bytes().empty());
                KMIP_CHECK(err.unread_answer()->length() > 0);
                err.unread_answer()->erase();
                for (std::uint8_t b : err.unread_answer()->bytes()) {
                    KMIP_CHECK_EQ(b, std::uint8_t{0});
                }
            }
            KMIP_CHECK(caught);
        }},
        {"identifier_check_detects_mismatch_and_can_be_disabled", [&] {
            auto opts = server.tls_options(server.other_identifier_port);
            auto client = Client::connect(opts);

            auto created = client.create_aes_key(256).send();
            const std::string id = created.unique_identifier.text;

            bool mismatch_caught = false;
            try {
                (void)client.activate(id).send();
            } catch (const Error& err) {
                mismatch_caught = (err.kind() == ErrorKind::InvalidResponse);
                KMIP_CHECK(err.values().has_value());
                KMIP_CHECK_EQ(err.values()->requested_identifier, id);
                KMIP_CHECK_EQ(err.values()->answered_identifier, id + "-other");
                KMIP_CHECK(!err.values()->waited.has_value());
            }
            KMIP_CHECK(mismatch_caught);

            CallOptions off{};
            off.identifier_check = IdentifierCheck::Off;
            auto res = client.get(id).call(off).send();
            KMIP_CHECK_EQ(res.unique_identifier.text, id + "-other");
        }},
        {"error_origins_and_native_logging", [&] {
            std::atomic<int> log_count{0};
            {
                ScopedLogger guard(LogLevel::Debug, [&](const LogRecord& rec) {
                    if (!rec.message.empty()) {
                        log_count.fetch_add(1);
                    }
                });
                KMIP_CHECK_EQ(log_level(), LogLevel::Debug);

                auto client = Client::connect(server.tls_options());
                bool server_err = false;
                try {
                    (void)client.get("does-not-exist-cpp").send();
                } catch (const ServerError& err) {
                    server_err = err.from_server() && err.result_reason().has_value();
                }
                KMIP_CHECK(server_err);
            }
            KMIP_CHECK_EQ(log_level(), LogLevel::Off);
            KMIP_CHECK(log_count.load() > 0);
        }},
        {"logs_have_every_level_and_no_secret", [&] {
            const std::string password = "a-password-that-must-not-leak";
            const std::string plaintext = "PLAINTEXT-THAT-MUST-NOT-LEAK";
            const std::string missing = "no-object-of-the-logs";
            std::mutex mutex;
            std::vector<LogRecord> records;
            const LogCallback keep = [&](const LogRecord& rec) {
                const std::lock_guard<std::mutex> lock(mutex);
                records.push_back(rec);
            };
            // A key's whole life and a refused Get: the bytes of the key.
            const auto lifecycle = [&](Encoding encoding) {
                auto opts = server.https_options(encoding);
                opts.username = "logs";
                opts.password = Secret(password);
                auto client = Client::connect(opts);
                const Id key = client.create_aes_key(256)
                                   .usage(spec::CryptographicUsageMask::Encrypt |
                                          spec::CryptographicUsageMask::Decrypt)
                                   .send()
                                   .unique_identifier;
                client.activate(key).send();
                (void)client.encrypt(key, std::span(
                    reinterpret_cast<const std::uint8_t*>(plaintext.data()), plaintext.size()))
                    .send();
                const auto material = client.key_bytes(client.get(key).send().object);
                (void)error_of<ServerError>(
                    [&] { (void)client.get(missing).send(); }, ErrorKind::Server);
                (void)client.retire(key.text, Structures::revocation_reason(
                    spec::RevocationReasonCode::CessationOfOperation));
                return material.to_utf8();
            };
            const auto at = [&](LogLevel level) {
                return std::count_if(records.begin(), records.end(),
                    [level](const LogRecord& rec) { return rec.level == level; });
            };

            std::vector<std::string> secrets{password, plaintext};
            {
                const ScopedLogger logger(LogLevel::Trace, keep);
                std::vector<std::future<std::string>> lives;
                for (Encoding encoding : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                    lives.push_back(std::async(std::launch::async, lifecycle, encoding));
                }
                for (auto& life : lives) {
                    secrets.push_back(life.get());
                }
            }
            std::string text;
            int refusals = 0;
            bool call = false;
            for (const auto& rec : records) {
                KMIP_CHECK(rec.target.starts_with("kmipkit::"));
                KMIP_CHECK(rec.message.starts_with("conn="));
                call = call || rec.message.find(" call=") != std::string::npos;
                if (rec.level == LogLevel::Error) {
                    ++refusals;
                    KMIP_CHECK(rec.message.find("KMIP server: Get refused") != std::string::npos);
                    // The hint names what C++ knows, not C.
                    KMIP_CHECK(rec.message.find("kmip_") == std::string::npos);
                }
                text += rec.message + '\n';
            }
            KMIP_CHECK_EQ(refusals, 3);
            KMIP_CHECK(call);
            for (LogLevel level : {LogLevel::Info, LogLevel::Debug, LogLevel::Trace}) {
                KMIP_CHECK(at(level) > 0);
            }
            std::string lower = text;
            std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            for (const auto& secret : secrets) {
                KMIP_CHECK(secret.size() > 16);
                KMIP_CHECK(text.find(secret) == std::string::npos);
                KMIP_CHECK(lower.find(hexadecimal(secret)) == std::string::npos);
                KMIP_CHECK(text.find(base64(secret)) == std::string::npos);
            }

            // A level leaves out what is more detailed, and off is off.
            records.clear();
            {
                const ScopedLogger logger(LogLevel::Info, keep);
                (void)lifecycle(Encoding::Ttlv);
            }
            KMIP_CHECK(at(LogLevel::Info) > 0);
            KMIP_CHECK_EQ(at(LogLevel::Debug) + at(LogLevel::Trace), 0);
            records.clear();
            (void)lifecycle(Encoding::Ttlv);
            KMIP_CHECK(records.empty());
        }},
        {"listener_accept_timeout_and_close_interrupt", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            opts.accept_timeout = std::chrono::milliseconds(150);

            auto bound = Listener::bind(opts);
            Listener listener(std::move(bound)); // It is the same after it moves.
            KMIP_CHECK(listener.port() > 0);

            bool timed_out = false;
            try {
                (void)listener.accept();
            } catch (const TimeoutError&) {
                timed_out = true;
            }
            KMIP_CHECK(timed_out);

            opts.accept_timeout = std::chrono::milliseconds(-1);
            auto waited = Listener::bind(opts);
            std::atomic<bool> accepting{false};
            std::thread accepts([&] {
                accepting = true;
                (void)error_of<ListenerClosedError>(
                    [&] { (void)waited.accept(); }, ErrorKind::ListenerClosed);
            });
            while (!accepting) {
                std::this_thread::yield();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            waited.close();
            accepts.join();
            (void)error_of<ListenerClosedError>(
                [&] { (void)waited.accept(); }, ErrorKind::ListenerClosed);
            KMIP_CHECK(waited.port() != 0);
            waited.close();
        }},
        {"common_async_pool_opening_that_is_ended", [&] {
            // Nobody accepts what connects to it.
            const auto silent = Listener::bind(listening(server));
            ClientOptions options{};
            options.host = "127.0.0.1";
            options.port = silent.port();
            options.timeout = std::chrono::minutes(1);
            options.connect_timeout = std::chrono::minutes(1);
            std::stop_source ending;
            const auto started = std::chrono::steady_clock::now();
            auto opening = AsyncPool::open_async(options, 1, ending.get_token());
            KMIP_CHECK(opening.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
            ending.request_stop();
            (void)error_of<CancelledError>([&] { (void)opening.get(); }, ErrorKind::Cancelled);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(20));
        }},
        {"the_handshake_timeout_bounds_a_silent_server", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            opts.handshake_timeout = std::chrono::milliseconds(0);
            (void)error_of<InvalidArgumentError>(
                [&] { (void)Listener::bind(opts); }, ErrorKind::InvalidArgument);
#ifndef _WIN32
            opts.handshake_timeout = std::chrono::milliseconds(300);
            auto listener = Listener::bind(opts);
            const int silent = socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(listener.port());
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            KMIP_CHECK_EQ(connect(silent, reinterpret_cast<const sockaddr*>(&to), sizeof(to)), 0);
            const auto started = std::chrono::steady_clock::now();
            bool failed = false;
            try {
                (void)listener.accept();
            } catch (const Error&) {
                failed = true;
            }
            close(silent);
            // Long before the 30 seconds of `timeout`.
            KMIP_CHECK(failed);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(10));
#endif
        }},
        {"a_listener_chooses_its_minimum_tls_version_and_its_ciphers", [&] {
            const auto listening = [&] {
                ListenerOptions opts{};
                opts.address = "127.0.0.1:0";
                opts.certificate_file = (server.dir / "server.pem").string();
                opts.key_file = (server.dir / "server.key").string();
                opts.ca_files = {(server.dir / "ca.pem").string()};
                opts.timeout = std::chrono::seconds(10);
                return opts;
            };
            // One connection from a client to a listener: whether TLS agreed. If not, both
            // sides say so with a `TlsError`.
            const auto handshake = [&](const ListenerOptions& opts, ClientOptions client) {
                auto listener = Listener::bind(opts);
                auto accepting = std::async(std::launch::async, [&] {
                    try {
                        (void)listener.accept();
                        return true;
                    } catch (const TlsError&) {
                        return false;
                    }
                });
                // One version of KMIP: connecting is the TLS handshake and no more.
                client.port = listener.port();
                client.version = Version::V2_1;
                // The client stays until the listener has accepted. In TLS 1.3 its handshake
                // ends first, and a listener whose peer hangs up before it has written its
                // session tickets says, on Windows, that the handshake failed.
                std::optional<Client> peer;
                try {
                    peer.emplace(Client::connect(client));
                } catch (const TlsError&) {
                }
                const bool accepted = accepting.get();
                KMIP_CHECK_EQ(accepted, peer.has_value());
                return accepted;
            };
            auto at_most_1_2 = server.tls_options(0);
            at_most_1_2.maximum_tls_version = TlsVersion::Tls1_2;
            auto only_1_3_client = server.tls_options(0);
            only_1_3_client.minimum_tls_version = TlsVersion::Tls1_3;

            KMIP_CHECK(handshake(listening(), at_most_1_2));
            auto only_1_3 = listening();
            only_1_3.minimum_tls_version = TlsVersion::Tls1_3;
            KMIP_CHECK(!handshake(only_1_3, at_most_1_2));
            KMIP_CHECK(handshake(only_1_3, server.tls_options(0)));

            // The certificates of the tests have elliptic curve keys.
            auto one_cipher = listening();
            one_cipher.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
            at_most_1_2.cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256";
            KMIP_CHECK(!handshake(one_cipher, at_most_1_2));
            at_most_1_2.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
            KMIP_CHECK(handshake(one_cipher, at_most_1_2));

            auto one_suite = listening();
            one_suite.cipher_suites = "TLS_AES_256_GCM_SHA384";
            only_1_3_client.cipher_suites = "TLS_AES_128_GCM_SHA256";
            KMIP_CHECK(!handshake(one_suite, only_1_3_client));
            only_1_3_client.cipher_suites = "TLS_AES_256_GCM_SHA384";
            KMIP_CHECK(handshake(one_suite, only_1_3_client));

            // A list OpenSSL does not have is said when the listener is made.
            one_cipher.cipher_list = "NO-SUCH-CIPHER";
            (void)error_of<ConfigurationError>(
                [&] { (void)Listener::bind(one_cipher); }, ErrorKind::Configuration);
        }},
#ifndef _WIN32 // the relay
        {"a_message_has_a_deadline_however_its_bytes_are_spread", [&] {
            // A client whose bytes trickle, each well within the timeout, is cut at the message
            // timeout; one that is only slow is served.
            for (const bool honest : {false, true}) {
                ListenerOptions opts{};
                opts.address = "127.0.0.1:0";
                opts.certificate_file = (server.dir / "server.pem").string();
                opts.key_file = (server.dir / "server.key").string();
                opts.ca_file = (server.dir / "ca.pem").string();
                opts.timeout = std::chrono::seconds(60);
                opts.message_timeout = std::chrono::seconds(honest ? 60 : 1);
                auto listener = Listener::bind(opts);
                relay between;
                KMIP_CHECK(relay_start(&between, listener.port()));
                int asked = 0;
                Handler handler{};
                handler.on_query = [&](const QueryRequest&, Version, QueryResponse&) { ++asked; };
                auto accepting = std::async(std::launch::async, [&] { return listener.accept(); });
                auto options = server.tls_options(between.port);
                options.version = Version::V2_1;
                options.retry = RetryPolicy{.attempts = 0};
                {
                    auto peer = Client::connect(options);
                    auto connection = accepting.get();
                    relay_trickle(&between, honest ? 1 : 100);
                    auto serving = std::async(std::launch::async, [&] {
                        if (honest) {
                            KMIP_CHECK(connection.serve(handler) == ServeEnd::Closed);
                            return;
                        }
                        const auto started = std::chrono::steady_clock::now();
                        const auto slow = error_of<TimeoutError>(
                            [&] { (void)connection.serve(handler); }, ErrorKind::Timeout);
                        KMIP_CHECK(std::chrono::steady_clock::now() - started
                                   < std::chrono::seconds(15));
                        KMIP_CHECK(slow.hint().find("ListenerOptions.message_timeout")
                                   != std::string::npos);
                    });
                    if (honest) {
                        (void)peer.query(query_operations());
                    } else {
                        (void)error_of<ConnectionError>(
                            [&] { (void)peer.query(query_operations()); }, ErrorKind::Connection);
                    }
                    peer.close();
                    serving.get();
                }
                relay_end(&between);
                KMIP_CHECK_EQ(asked, honest ? 1 : 0);
            }
        }},
#endif
        {"the_length_of_a_message_from_its_header", [] {
            const std::array<std::uint8_t, 8> header{0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0x10};
            KMIP_CHECK_EQ(message_length(header), 24u);
            KMIP_CHECK_EQ(message_length(header, 24), 24u);
            (void)error_of([&] { (void)message_length(header, 23); });
            (void)error_of([&] { (void)message_length(std::span(header).first(7)); });
        }},
        {"closing_a_connection_ends_a_serve_that_waits", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            opts.timeout = std::chrono::milliseconds(-1);
            opts.message_timeout = std::chrono::milliseconds(-1);
            auto listener = Listener::bind(opts);
            auto accepting = std::async(std::launch::async, [&] { return listener.accept(); });
            auto options = server.tls_options(listener.port());
            options.version = Version::V2_1;
            auto peer = Client::connect(options);
            auto connection = accepting.get();
            auto serving = std::async(std::launch::async, [&] {
                const auto closed = error_of<ConnectionError>(
                    [&] { (void)connection.serve(Handler{}); }, ErrorKind::Connection);
                KMIP_CHECK(std::string(closed.what()).find("closed by this program")
                           != std::string::npos);
                KMIP_CHECK(closed.hint().find("Connection::close") != std::string::npos);
                KMIP_CHECK(closed.closed_here());
            });
            // Answered: it serves, and waits for the next one.
            (void)peer.query(query_operations());
            const auto closing = std::chrono::steady_clock::now();
            connection.close();
            serving.get();
            KMIP_CHECK(std::chrono::steady_clock::now() - closing < std::chrono::seconds(15));
            connection.close();
            KMIP_CHECK(!connection.is_open() && listener.is_open());
            KMIP_CHECK(!connection.peer().empty() && !connection.peer_certificate().empty());
            listener.close();
            KMIP_CHECK(!listener.is_open());
        }},
        {"an_accept_that_does_not_wait", [&] {
            auto opts = listening(server);
            opts.accept_timeout = std::chrono::milliseconds(0);
            auto listener = Listener::bind(opts);
            const auto started = std::chrono::steady_clock::now();
            (void)error_of<TimeoutError>([&] { (void)listener.accept(); }, ErrorKind::Timeout);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
        }},
        {"receive_and_reply_one_by_one", [&] {
            auto listener = Listener::bind(listening(server));
            auto answering = std::async(std::launch::async, [&] {
                auto connection = listener.accept();
                int answered = 0;
                for (; const auto request = connection.receive(); ++answered) {
                    connection.reply(respond(Handler{}, *request).response);
                }
                return answered;
            });
            auto options = server.tls_options(listener.port());
            options.version = Version::V2_1;
            {
                auto peer = Client::connect(options);
                (void)peer.query(query_operations());
                (void)peer.query(query_operations());
            }
            KMIP_CHECK_EQ(answering.get(), 2);
        }},
        // The header of a balancer, before the TLS handshake.
        {"common_listener_behind_a_balancer", [&] {
            for (const std::string what : {"balanced", "cut", "slow"}) {
                auto options = listening(server);
                options.https = true;
                if (what == "slow") {
                    options.handshake_timeout = std::chrono::milliseconds(300);
                }
                auto listener = Listener::bind(options);
                auto posting = std::async(std::launch::async, [&] {
                    return server.ask_server(
                        "posts " + std::to_string(listener.port()) + " " + what);
                });
                auto incoming = listener.incoming();
#ifndef _WIN32
                sockaddr_in local{};
                socklen_t local_size = sizeof(local);
                KMIP_CHECK_EQ(getsockname(static_cast<int>(incoming.socket()),
                                  reinterpret_cast<sockaddr*>(&local), &local_size), 0);
                KMIP_CHECK_EQ(ntohs(local.sin_port), listener.port());
#endif
                KMIP_CHECK(incoming.read_exactly(0).empty());
                const auto start = [&] { return incoming.read_exactly(16); };
                if (what == "balanced") {
                    const auto first = start();
                    KMIP_CHECK_EQ(std::string(first.begin(), first.end()),
                                  std::string("\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c", 16));
                    const auto rest = incoming.read_exactly(first[14] * 256U + first[15]);
                    KMIP_CHECK_EQ(std::string(rest.begin(), rest.end()),
                                  std::string("\xc0\0\x02\x07\xc0\0\x02\x01\x9d\x78\x16\x40", 12));
                    auto connection = incoming.handshake();
                    KMIP_CHECK(connection.serve(Handler{}) == ServeEnd::Closed);
                } else if (what == "cut") {
                    (void)error_of<ConnectionError>([&] { (void)start(); }, ErrorKind::Connection);
                    incoming.close();
                } else {
                    (void)error_of<TimeoutError>([&] { (void)start(); }, ErrorKind::Timeout);
                    incoming.close();
                }
                bool closed = false;
                try {
                    (void)start();
                } catch (const LibraryError&) {
                    closed = true;
                }
                KMIP_CHECK(closed);
                KMIP_CHECK_EQ(incoming.socket(), -1);
                KMIP_CHECK_EQ(posting.get(), what == "balanced"
                                                 ? "posts 200:application/octet-stream"
                                                 : "posts closed");
            }
        }},
        // A client that comes back, with a TLS session of another server to offer.
        {"common_listener_whose_client_comes_back", [&] {
            auto options = listening(server);
            options.https = true;
            auto listener = Listener::bind(options);
            for (const std::string session : {"ticket-1.3", "ticket-1.2", "id-1.2"}) {
                auto coming = std::async(std::launch::async, [&] {
                    return server.ask_server(
                        "posts " + std::to_string(listener.port()) + " " + session);
                });
                std::vector<std::vector<std::uint8_t>> certificates;
                for (int i = 0; i < 2; ++i) {
                    auto connection = listener.accept();
                    certificates.push_back(connection.peer_certificate());
                    KMIP_CHECK(connection.serve(Handler{}) == ServeEnd::Closed);
                }
                KMIP_CHECK(!certificates[0].empty() && certificates[0] == certificates[1]);
                KMIP_CHECK_EQ(coming.get(), "posts 200:application/octet-stream "
                                            "200:application/octet-stream");
            }
        }},
        // The client of the tests has the Common Name `client`, and no host name.
        {"common_listener_that_knows_its_servers", [&] {
            using Names = std::vector<std::string>;
            for (const auto& names : {Names{"client"}, Names{"kms.example.com", "client"}}) {
                auto options = listening(server);
                options.https = true;
                options.server_names = names;
                options.allow_common_name = true;
                const auto listener = Listener::bind(options);
                KMIP_CHECK_EQ(posted(server, listener, "once"), POSTED);
            }
            for (const bool allowed : {true, false}) {
                auto options = listening(server);
                options.https = true;
                options.server_names = {allowed ? "kms.example.com" : "client"};
                options.allow_common_name = allowed;
                const auto listener = Listener::bind(options);
                std::string refused;
                KMIP_CHECK_EQ(posted(server, listener, "once", &refused), "posts closed");
                const char* why = allowed ? "ostname mismatch" : "Subject Alternative Name";
                KMIP_CHECK(refused.find(why) != std::string::npos);
            }
        }},
        // The file of the lists is read again for each connection.
        {"common_listener_that_looks_for_what_was_revoked", [&] {
            const auto none = file_bytes(server.dir / "ca.crl");
            const auto revoked = file_bytes(server.dir / "revoked.crl");
            const auto lists = server.dir / "listener.crl";
            const auto write = [&](const std::vector<std::uint8_t>& bytes) {
                std::ofstream file(lists, std::ios::binary | std::ios::trunc);
                file.write(reinterpret_cast<const char*>(bytes.data()),
                           static_cast<std::streamsize>(bytes.size()));
            };
            write(none);
            auto options = listening(server);
            options.https = true;
            options.crl_file = lists.string();
            {
                const auto listener = Listener::bind(options);
                KMIP_CHECK_EQ(posted(server, listener, "once"), POSTED);
                write(revoked);
                std::string refused;
                KMIP_CHECK_EQ(posted(server, listener, "once", &refused), "posts closed");
                KMIP_CHECK(refused.find("certificate revoked") != std::string::npos);
                write(none);
                KMIP_CHECK_EQ(posted(server, listener, "once"), POSTED);
            }
            options.crl_file.reset();
            options.crl_pem = none;
            KMIP_CHECK_EQ(posted(server, Listener::bind(options), "once"), POSTED);
            options.crl_pem = revoked;
            KMIP_CHECK_EQ(posted(server, Listener::bind(options), "once"), "posts closed");
            options.crl_pem.reset();
            options.crl_files = {(server.dir / "ca.crl").string()};
            KMIP_CHECK_EQ(posted(server, Listener::bind(options), "once"), POSTED);
            options.crl_files = {(server.dir / "revoked.crl").string()};
            KMIP_CHECK_EQ(posted(server, Listener::bind(options), "once"), "posts closed");
            auto both = file_bytes(server.dir / "ca.pem");
            both.insert(both.end(), none.begin(), none.end());
            auto wrong = listening(server);
            wrong.ca_file.reset();
            wrong.ca_pem = both;
            std::string setting;
            try {
                (void)Listener::bind(wrong);
            } catch (const ConfigurationError& error) {
                setting = error.values()->setting;
            }
            KMIP_CHECK_EQ(setting, "ca_pem");
        }},
        // A connection that says nothing, and one that posts beside it.
        {"common_listener_that_nobody_holds", [&] {
            auto options = listening(server);
            options.https = true;
            KMIP_CHECK_EQ(posted(server, Listener::bind(options), "silent"), POSTED);
            options.max_handshakes = 1;
            options.max_handshakes_per_address = 1;
            options.accept_timeout = std::chrono::milliseconds(300);
            const auto listener = Listener::bind(options);
            auto posting = std::async(std::launch::async, [&] {
                return server.ask_server("posts " + std::to_string(listener.port()) + " silent");
            });
            while (posting.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
                // Its time ends, or the handshake of the one that says nothing.
                bool ended = false;
                try {
                    (void)listener.accept();
                } catch (const TimeoutError&) {
                    ended = true;
                } catch (const TlsError&) {
                    ended = true;
                }
                KMIP_CHECK(ended);
            }
            KMIP_CHECK_EQ(posting.get(), "posts closed");
        }},
        // A request of more items than the listener takes, and the same with no such limit.
        {"common_listener_that_takes_so_many_items", [&] {
            for (const std::size_t most : {2, 0}) {
                auto options = listening(server);
                options.https = true;
                options.max_message_items = most;
                const auto listener = Listener::bind(options);
                auto posting = std::async(std::launch::async, [&] {
                    return server.ask_server("posts " + std::to_string(listener.port()) + " once");
                });
                bool heard = false;
                Handler handler{};
                handler.on_message = [&](Version) { heard = true; };
                {
                    auto connection = listener.accept();
                    KMIP_CHECK(connection.serve(handler) == ServeEnd::Closed);
                }
                KMIP_CHECK_EQ(posting.get(), POSTED);
                KMIP_CHECK(heard == (most == 0));
            }
        }},
        // What a listener over HTTPS answers to requests that cannot be read, and what the program
        // is told.
        {"common_listener_that_reads_what_it_cannot", [&] {
            struct Case {
                const char* what;
                const char* answers;
                bool hand_over;
            };
            for (const Case& each : {
                     Case{"unreadable",
                          "200:application/json 200:text/xml 200:application/octet-stream", true},
                     Case{"unreadable",
                          "400:text/plain 400:text/plain 200:application/octet-stream", false},
                     Case{"head", "400:text/plain", false},
                     Case{"large", "413:text/plain", false},
                 }) {
                auto options = listening(server);
                options.https = true;
                options.hand_over_unreadable = each.hand_over;
                auto listener = Listener::bind(options);
                auto posting = std::async(std::launch::async, [&] {
                    return server.ask_server(
                        "posts " + std::to_string(listener.port()) + " " + each.what);
                });
                auto connection = listener.accept();
                KMIP_CHECK(connection.encoding() == Encoding::Ttlv);
                std::optional<Encoding> inside;
                Handler handler{};
                handler.on_message = [&](Version) { inside = connection.encoding(); };
                if (each.hand_over) {
                    // What cannot be read is answered as what is not KMIP.
                    const std::vector<std::uint8_t> nothing(1);
                    const auto failure = respond(handler, nothing).response;
                    const auto json = error_of<InvalidResponseError>(
                        [&] { (void)connection.serve(handler); }, ErrorKind::InvalidResponse);
                    KMIP_CHECK(std::string(json.what()).find("\"secret\"") == std::string::npos);
                    KMIP_CHECK(connection.encoding() == Encoding::Json);
                    connection.reply(failure);
                    (void)error_of<InvalidResponseError>(
                        [&] { (void)connection.receive(); }, ErrorKind::InvalidResponse);
                    KMIP_CHECK(connection.encoding() == Encoding::Xml);
                    connection.reply(failure);
                }
                if (each.what == std::string("unreadable")) {
                    KMIP_CHECK(connection.serve(handler) == ServeEnd::Closed);
                    KMIP_CHECK(inside == Encoding::Ttlv);
                } else {
                    (void)error_of<Error>([&] { (void)connection.receive(); }, ErrorKind::Http);
                    KMIP_CHECK(!connection.receive());
                }
                KMIP_CHECK_EQ(posting.get(), std::string("posts ") + each.answers);
                connection.close();
                (void)error_of<ClosedError>([&] { (void)connection.encoding(); });
            }
        }},
        {"a_handler_closes_its_connection", [&] {
            auto listener = Listener::bind(listening(server));
            auto serving = std::async(std::launch::async, [&] {
                auto connection = listener.accept();
                listener.close(); // the client cannot connect again
                bool closed_inside = false;
                Handler handler{};
                handler.on_message = [&](Version) {
                    (void)error_of([&] { (void)connection.receive(); });
                    connection.close();
                    closed_inside = !connection.is_open();
                };
                const auto ended = error_of<ConnectionError>(
                    [&] { (void)connection.serve(handler); }, ErrorKind::Connection);
                KMIP_CHECK(ended.closed_here());
                KMIP_CHECK(closed_inside);
                (void)error_of<ClosedError>([&] { (void)connection.receive(); });
                connection.close();
            });
            auto options = server.tls_options(listener.port());
            options.version = Version::V2_1;
            auto peer = Client::connect(options);
            (void)error_of<ConnectionError>(
                [&] { (void)peer.query(query_operations()); }, ErrorKind::Connection);
            serving.get();
        }},
        // The first to connect says nothing: it holds no other, because the handshakes are apart.
        {"a_handshake_holds_no_other_connection", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            auto listener = Listener::bind(opts);
            KMIP_CHECK(listener.address() == "127.0.0.1:" + std::to_string(listener.port()));
            auto options = server.tls_options(listener.port());
            options.version = Version::V2_1;
            options.retry = RetryPolicy{.attempts = 0};
            auto silent = std::async(std::launch::async, [&] { return Client::connect(options); });
            auto first = std::make_unique<Incoming>(listener.incoming());
            auto connecting = std::async(std::launch::async, [&] { return Client::connect(options); });
            auto second = listener.incoming();
            KMIP_CHECK(first->peer().rfind("127.0.0.1:", 0) == 0 && first->peer() != second.peer());
            KMIP_CHECK(second.is_open());
            auto connection = second.handshake();
            auto peer = connecting.get();
            KMIP_CHECK(!second.is_open() && first->is_open());
            KMIP_CHECK(connection.is_open() && connection.peer() == second.peer());
            (void)error_of<LibraryError>([&] { (void)second.handshake(); }, ErrorKind::InvalidArgument);
            // Its handshake is never made: closing it ends the wait of the one that connected.
            first->close();
            KMIP_CHECK(!first->is_open());
            first.reset();
            bool refused = false;
            try {
                (void)silent.get();
            } catch (const Error&) {
                refused = true;
            }
            KMIP_CHECK(refused);
            const auto address = listener.address();
            const auto port = listener.port();
            listener.close();
            KMIP_CHECK(port != 0 && listener.port() == port && listener.address() == address);
            (void)error_of<Error>([] { (void)Listener::bind(ListenerOptions{}); }, ErrorKind::Configuration);
            (void)error_of<ListenerClosedError>(
                [&] { (void)listener.incoming(); }, ErrorKind::ListenerClosed);
        }},
        {"the_client_correlation_value_arrives", [&] {
            struct Keeping : CustomTransport {
                explicit Keeping(std::string& last) : sent(last) {}
                std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
                    sent.assign(request.begin(), request.end());
                    return respond(Handler{}, request).response;
                }
                std::string& sent;
            };
            std::string sent;
            const auto has = [&](const char* text) { return sent.find(text) != std::string::npos; };
            auto client = Client::over(std::make_unique<Keeping>(sent), Version::V2_1);
            (void)client.query(query_operations());
            KMIP_CHECK(!has("order-1234"));
            CallOptions call{};
            call.client_correlation_value = "order-1234";
            (void)client.send(query_operations(), call);
            KMIP_CHECK(has("order-1234"));
            auto batch = client.batch();
            call.client_correlation_value = "order-5678";
            batch.call_options(call);
            (void)batch.add(query_operations());
            (void)batch.send();
            KMIP_CHECK(has("order-5678"));
        }},
        {"the_fields_of_the_header_a_program_says_arrive", [&] {
            struct Keeping : CustomTransport {
                explicit Keeping(std::vector<Item>& all) : sent(all) {}
                std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
                    sent.push_back(*Item::decode(Encoding::Ttlv, request).child(Tag::RequestHeader));
                    return respond(Handler{}, request).response;
                }
                std::vector<Item>& sent;
            };
            std::vector<Item> sent;
            HeaderFields fields{};
            fields.maximum_response_size = 4096;
            fields.attestation_capable = false;
            fields.attestation_types = {spec::AttestationType::TPMQuote};
            fields.server_correlation_value = "answer-1";
            fields.time_stamp = TimeStamp::At;
            fields.time_stamp_at = std::chrono::sys_seconds(std::chrono::seconds(7));
            CallOptions call{};
            call.header_fields = fields;
            {
                auto client = Client::over(std::make_unique<Keeping>(sent), Version::V2_1);
                (void)client.query(query_operations());
                (void)client.send(query_operations(), call);
                auto batch = client.batch();
                batch.call_options(call).any_order();
                (void)batch.add(query_operations());
                (void)batch.send();
            }
            KMIP_CHECK_EQ(sent.size(), std::size_t{3});
            KMIP_CHECK(sent[0].child(Tag::MaximumResponseSize) == nullptr);
            KMIP_CHECK(sent[0].child(Tag::TimeStamp) == nullptr);
            for (std::size_t i = 1; i < 3; ++i) {
                KMIP_CHECK(sent[i].child(Tag::MaximumResponseSize)->as_integer() == 4096);
                KMIP_CHECK(sent[i].child(Tag::AttestationCapableIndicator)->as_boolean() == false);
                KMIP_CHECK(
                    sent[i].child(Tag::AttestationType)->as_enumeration() ==
                    spec::to_raw(spec::AttestationType::TPMQuote));
                KMIP_CHECK(sent[i].child(Tag::ServerCorrelationValue)->as_text() == "answer-1");
                KMIP_CHECK(sent[i].child(Tag::TimeStamp) != nullptr);
            }
            KMIP_CHECK(sent[1].child(Tag::BatchOrderOption) == nullptr);
            KMIP_CHECK(sent[2].child(Tag::BatchOrderOption)->as_boolean() == false);

            // KMIP 3.0 has no Batch Order Option.
            auto newer = Client::over(std::make_unique<Keeping>(sent), Version::V3_0);
            auto refused = newer.batch();
            (void)refused.any_order().add(query_operations());
            (void)error_of<InvalidRequestError>(
                [&] { (void)refused.send(); }, ErrorKind::InvalidRequest);
            call.header_fields->maximum_response_size = 0;
            (void)error_of<InvalidArgumentError>(
                [&] { (void)newer.send(query_operations(), call); });
            KMIP_CHECK_EQ(sent.size(), std::size_t{3});

            // A time limit of zero would be over before anything is sent.
            CallOptions at_once{};
            at_once.exchange_timeout = std::chrono::milliseconds(0);
            (void)error_of<InvalidArgumentError>(
                [&] { newer.validate_request(query_operations(), at_once); });
            KMIP_CHECK_EQ(sent.size(), std::size_t{3});

            // ML-KEM is of KMIP 3.0: in 2.1, only in a batch that sends the values as given.
            auto older = Client::over(std::make_unique<Keeping>(sent), Version::V2_1);
            LocateRequest later{};
            later.attributes.add_enumeration(
                Tag::CryptographicAlgorithm, spec::to_raw(spec::CryptographicAlgorithm::MLKEM768));
            for (const bool as_given : {false, true}) {
                auto batch = older.batch();
                CallOptions values{};
                values.values_as_given = as_given;
                batch.call_options(values);
                if (as_given) {
                    (void)batch.add(later);
                    (void)batch.send();
                } else {
                    (void)error_of<InvalidRequestError>(
                        [&] { (void)batch.add(later); }, ErrorKind::InvalidRequest);
                }
            }
            KMIP_CHECK_EQ(sent.size(), std::size_t{4});
        }},
        {"the_fields_of_a_vendor_go_in_one_request_of_a_batch", [&] {
            constexpr auto tag = static_cast<Tag>(0x54FFFF);
            const auto field = [](std::int32_t value) { return Item::integer(tag, value); };
            struct Whole : CustomTransport {
                Whole(Handler asked, std::vector<Item>& all) : handler(std::move(asked)), sent(all) {}
                std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
                    sent.push_back(Item::decode(Encoding::Ttlv, request));
                    return respond(handler, request).response;
                }
                Handler handler;
                std::vector<Item>& sent;
            };
            Handler handler{};
            handler.on_query = [&](const QueryRequest&, Version, QueryResponse& answer) {
                answer.info.extensions = {field(9)};
            };
            std::vector<Item> sent;
            auto client = Client::over(std::make_unique<Whole>(handler, sent), Version::V2_1);
            auto batch = client.batch();
            auto other = client.batch();
            const auto first = batch.add(query_operations());
            const auto second = batch.add(query_operations());
            const auto asked =
                batch.add_operation(0x80000001, {Item::text(Tag::Comment, "hello")});
            // The second time, added after those of before.
            batch.extensions(second, {field(1), field(2)}).extensions(second, {field(3)});
            batch.extensions(asked, {field(4)}).ephemeral(asked);
            const auto stray = other.add(query_operations());
            (void)error_of<InvalidArgumentError>([&] { batch.extensions(stray, {field(5)}); });
            const auto results = batch.send();
            // Those of a response are read there too.
            KMIP_CHECK(results.get(first).info.extensions == std::vector{field(9)});
            (void)error_of<InvalidRequestError>([&] { batch.extensions(first, {field(6)}); }, ErrorKind::InvalidRequest);

            const auto items = sent.at(0).children_with(Tag::BatchItem);
            KMIP_CHECK_EQ(items.size(), std::size_t{3});
            const auto payload = [&](std::size_t i) { return items[i]->child(Tag::RequestPayload); };
            KMIP_CHECK(payload(0)->children_with(tag).empty());
            const auto& extended = payload(1)->children();
            KMIP_CHECK_EQ(extended.size(), payload(0)->children().size() + 3);
            KMIP_CHECK(std::vector(extended.end() - 3, extended.end()) ==
                       std::vector({field(1), field(2), field(3)}));
            KMIP_CHECK(payload(2)->children() ==
                       std::vector({Item::text(Tag::Comment, "hello"), field(4)}));
            KMIP_CHECK(items[2]->child(Tag::Ephemeral) != nullptr);
        }},
        {"a_handler_knows_who_asks_and_cannot_use_its_connection", [&] {
            ListenerOptions opts{};
            opts.address = "127.0.0.1:0";
            opts.certificate_file = (server.dir / "server.pem").string();
            opts.key_file = (server.dir / "server.key").string();
            opts.ca_file = (server.dir / "ca.pem").string();
            auto listener = Listener::bind(opts);
            int refused = 0;
            std::thread serves([&] {
                auto connection = listener.accept();
                Handler handler{};
                handler.on_query = [&](const QueryRequest&, Version, QueryResponse&) {
                    (void)error_of([&] { (void)connection.serve(Handler{}); });
                    KMIP_CHECK(connection.is_open());
                    KMIP_CHECK(connection.peer().starts_with("127.0.0.1:"));
                    KMIP_CHECK(!connection.peer_certificate().empty());
                    ++refused;
                };
                KMIP_CHECK(connection.serve(handler) == ServeEnd::Closed);
                KMIP_CHECK(!connection.peer().empty());
                KMIP_CHECK(!connection.peer_certificate().empty());
            });
            auto options = server.tls_options(listener.port());
            options.version = Version::V2_1;
            {
                auto peer = Client::connect(options);
                (void)peer.query(query_operations());
            }
            serves.join();
            KMIP_CHECK_EQ(refused, 1);
        }},
        {"a_query_handler_changes_the_answer_of_the_library", [&] {
            std::vector<Version> told;
            Handler handler{};
            handler.on_message = [&](Version version) { told.push_back(version); };
            handler.on_query = [&](const QueryRequest&, Version, QueryResponse& answer) {
                KMIP_CHECK(told == std::vector{Version::V2_1});
                KMIP_CHECK(!answer.operations.empty());
                answer.vendor_identification = "mine";
                answer.info.extensions = {Item::text(static_cast<Tag>(0x540001), "ours")};
            };
            auto client = Client::over(std::make_unique<LoopBack>(handler), Version::V2_1);
            auto answer = client.query(query_operations());
            KMIP_CHECK(answer.vendor_identification == std::optional<std::string>("mine"));
            KMIP_CHECK_EQ(answer.info.extensions.size(), 1u);
            KMIP_CHECK(answer.info.extensions[0].as_text() == "ours");
            KMIP_CHECK(!answer.operations.empty());

            // A field of KMIP 3.0.
            const Item capabilities = Item::structure(
                Tag::CapabilityInformation, {Item::boolean(Tag::PerformsCRLChecks, true)});
            Handler kmip3{};
            kmip3.on_query = [&](const QueryRequest&, Version, QueryResponse& given) {
                given.capability_information = {capabilities};
            };
            auto newer = Client::over(std::make_unique<LoopBack>(kmip3), Version::V3_0);
            KMIP_CHECK(newer.query(query_operations()).capability_information ==
                std::vector{capabilities});
        }},
        {"a_handler_changed_while_it_serves_goes_on_as_it_was", [&] {
            struct Shares : CustomTransport {
                explicit Shares(const Handler& given) : handler(given) {}
                std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
                    return respond(handler, request).response;
                }
                const Handler& handler;
            };
            Handler handler{};
            int asked = 0;
            handler.on_query = [&](const QueryRequest&, Version, QueryResponse&) { ++asked; };
            handler.on_message = [&](Version) { handler.on_query = nullptr; };
            auto client = Client::over(std::make_unique<Shares>(handler), Version::V2_1);
            KMIP_CHECK(!client.query(query_operations()).operations.empty());
            KMIP_CHECK_EQ(asked, 1);
        }},
        {"message_extensions_of_the_server", [&] {
            const auto extension = [](const char* vendor, bool critical) {
                return Item::structure(Tag::MessageExtension,
                    {Item::text(Tag::VendorIdentification, vendor),
                     Item::boolean(Tag::CriticalityIndicator, critical),
                     Item::structure(Tag::VendorExtension, {Item::text(Tag::Comment, "ticket")})});
            };
            // The answer to a Discover Versions with an extension of "acme" and one of `vendor`.
            const auto answered = [&](const Handler& handler, const char* vendor, bool critical) {
                const Item request = Item::structure(Tag::RequestMessage,
                    {Item::structure(Tag::RequestHeader,
                         {Item::structure(Tag::ProtocolVersion,
                              {Item::integer(Tag::ProtocolVersionMajor, 2),
                               Item::integer(Tag::ProtocolVersionMinor, 1)}),
                          Item::integer(Tag::BatchCount, 1)}),
                     Item::structure(Tag::BatchItem,
                         {Item::enumeration(Tag::Operation, spec::Operation::DiscoverVersions),
                          Item::structure(Tag::RequestPayload), extension("acme", true),
                          extension(vendor, critical)})});
                const auto reply = respond(handler, request.encode(Encoding::Ttlv)).response;
                return *Item::decode(Encoding::Ttlv, reply).child(Tag::BatchItem);
            };
            const auto refused = [&](const Item& answer, spec::ResultReason reason) {
                KMIP_CHECK(answer.child(Tag::ResultReason)->as_enumeration() == spec::to_raw(reason));
                KMIP_CHECK(answer.children_with(Tag::MessageExtension).empty());
            };
            int asked = 0;
            Handler acme{};
            acme.on_message_extensions = [&](spec::Operation operation,
                                             const std::vector<types::MessageExtension>& given,
                                             Version version) -> std::vector<types::MessageExtension> {
                KMIP_CHECK(operation == spec::Operation::DiscoverVersions);
                KMIP_CHECK(version == Version::V2_1);
                ++asked;
                KMIP_CHECK_EQ(given.size(), std::size_t{2});
                if (given[1].vendor_identification == "broken") {
                    throw std::runtime_error("a secret of the program");
                }
                if (given[1].criticality_indicator == true) {
                    throw Refusal(spec::ResultReason::UnknownMessageExtension);
                }
                return {given[0]};
            };
            const Item answer = answered(acme, "other", false);
            // Once for the request, with both.
            KMIP_CHECK_EQ(asked, 1);
            KMIP_CHECK(answer.child(Tag::ResultReason) == nullptr);
            const auto extensions = answer.children_with(Tag::MessageExtension);
            KMIP_CHECK(extensions.size() == 1 && *extensions[0] == extension("acme", true));
            // One it does not understand and is critical refuses the message; so does a failure.
            refused(answered(acme, "other", true), spec::ResultReason::UnknownMessageExtension);
            refused(answered(acme, "broken", false), spec::ResultReason::GeneralFailure);
            // Without the function none is understood, and that of "acme" is critical.
            refused(answered(Handler{}, "other", false),
                spec::ResultReason::UnknownMessageExtension);
        }},
        {"a_logger_may_be_changed_from_anywhere", [&] {
            // From the callback itself, and while another thread waits for that callback.
            std::atomic<int> lines{0};
            std::atomic<bool> inside{false};
            std::atomic<bool> replacing{false};
            set_logger(LogLevel::Trace, [&](const LogRecord&) {
                if (lines.fetch_add(1) == 0) {
                    inside = true;
                    while (!replacing) {
                        std::this_thread::yield();
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    set_logger(LogLevel::Off);
                }
            });
            std::thread logs([&] {
                (void)Client::over(std::make_unique<LoopBack>(), Version::V2_1).query(query_operations());
            });
            while (!inside) {
                std::this_thread::yield();
            }
            replacing = true;
            set_logger(LogLevel::Trace, [&](const LogRecord&) { lines.fetch_add(1); });
            logs.join();
            set_logger(LogLevel::Off);

            // The last one given stays, also when it is assigned.
            ScopedLogger logger(LogLevel::Error, [](const LogRecord&) {});
            logger = ScopedLogger(LogLevel::Debug, [](const LogRecord&) {});
            KMIP_CHECK_EQ(log_level(), LogLevel::Debug);
            // Without a function they go to the standard error, as in C.
            set_logger(LogLevel::Error);
            KMIP_CHECK_EQ(log_level(), LogLevel::Error);
        }},
        {"a_logger_that_goes_may_change_the_logs", [&] {
            struct Off {
                ~Off() { set_logger(LogLevel::Off); }
            };
            set_logger(LogLevel::Error, [kept = std::make_shared<Off>()](const LogRecord&) {});
            set_logger(LogLevel::Error, [](const LogRecord&) {});
            KMIP_CHECK_EQ(log_level(), LogLevel::Off);
        }},
        {"a_logger_is_not_called_for_what_it_does", [&] {
            Handler failing{};
            failing.on_message = [](Version) { throw 1; };
            int lines = 0;
            const ScopedLogger logger(LogLevel::Error, [&](const LogRecord&) {
                ++lines;
                (void)Client::over(std::make_unique<LoopBack>(failing), Version::V2_1).query(query_operations());
            });
            (void)Client::over(std::make_unique<LoopBack>(failing), Version::V2_1).query(query_operations());
            KMIP_CHECK_EQ(lines, 1);
        }},
        {"a_logger_that_is_refused_changes_nothing", [&] {
            int lines = 0;
            const ScopedLogger logger(LogLevel::Trace, [&](const LogRecord&) { ++lines; });
            (void)error_of<Error>(
                [] { set_logger(static_cast<LogLevel>(99), [](const LogRecord&) {}); });
            (void)Client::over(std::make_unique<LoopBack>(), Version::V2_1).query(query_operations());
            KMIP_CHECK(lines > 0);
        }},
        {"the_last_logger_is_the_one_the_library_calls", [&] {
            // A change from inside a callback does not wait for one from outside.
            for (int round = 0; round < 200; ++round) {
                std::atomic<bool> inside{false};
                std::atomic<int> first{0};
                std::atomic<int> second{0};
                set_logger(LogLevel::Trace, [&](const LogRecord&) {
                    if (!inside.exchange(true)) {
                        set_logger(LogLevel::Debug, [&](const LogRecord&) { ++first; });
                    }
                });
                std::thread logs([&] {
                    (void)Client::over(std::make_unique<LoopBack>(), Version::V2_1).query(query_operations());
                });
                while (!inside) {
                    std::this_thread::yield();
                }
                set_logger(LogLevel::Trace, [&](const LogRecord&) { ++second; });
                logs.join();
                first = second = 0;
                (void)Client::over(std::make_unique<LoopBack>(), Version::V2_1).query(query_operations());
                // Level and callback are of the same change.
                const bool traces = log_level() == LogLevel::Trace;
                const bool right = traces ? second > 0 && first == 0 : second == 0;
                set_logger(LogLevel::Off);
                KMIP_CHECK(right);
            }
        }},
        {"set_logger_waits_for_the_line_of_a_handler", [&] {
            Handler failing{};
            failing.on_message = [](Version) { throw std::runtime_error("failed"); };
            std::promise<void> inside;
            std::atomic<bool> ended{false};
            const ScopedLogger logger(LogLevel::Error, [&](const LogRecord&) {
                inside.set_value();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                ended = true;
            });
            const auto serves = std::async(std::launch::async, [&] {
                (void)Client::over(std::make_unique<LoopBack>(failing), Version::V2_1).query(query_operations());
            });
            KMIP_CHECK(inside.get_future().wait_for(std::chrono::seconds(10)) ==
                       std::future_status::ready);
            set_logger(LogLevel::Off);
            KMIP_CHECK(ended);
            serves.wait();

            // From the line itself it does not wait.
            int lines = 0;
            set_logger(LogLevel::Error, [&](const LogRecord&) {
                ++lines;
                set_logger(LogLevel::Off);
            });
            (void)Client::over(std::make_unique<LoopBack>(failing), Version::V2_1).query(query_operations());
            KMIP_CHECK_EQ(lines, 1);
            KMIP_CHECK_EQ(log_level(), LogLevel::Off);
        }},
        {"what_a_server_says_is_not_translated", [&] {
            Handler handler{};
            handler.on_put = [](const PutRequest&) {
                throw Refusal(spec::ResultReason::PermissionDenied, "kmip_connect KMIP_TLS_1_2");
            };
            auto client = Client::over(std::make_unique<LoopBack>(handler), Version::V2_1);
            std::string traced;
            client.set_trace([&](const TraceEvent& event) {
                traced += event.error;
            });
            PutRequest put{};
            put.unique_identifier = Id::of("k");
            put.put_function = spec::PutFunction::New;
            put.object = Structures::symmetric_key(Structures::key_block(
                spec::KeyFormatType::Raw,
                std::vector<std::uint8_t>(16),
                spec::CryptographicAlgorithm::AES,
                128));
            const auto error =
                error_of<ServerError>([&] { (void)client.put(put); }, ErrorKind::Server);
            KMIP_CHECK(error.message().find("kmip_connect KMIP_TLS_1_2") != std::string::npos);
            KMIP_CHECK(traced.find("kmip_connect KMIP_TLS_1_2") != std::string::npos);
        }},
        {"handler_answers_server_requests_and_redacts_unexpected_exceptions", [&] {
            // Build a KMIP 2.1 Notify request TTLV message
            Item header = Item::structure(Tag::RequestHeader);
            Item pv = Item::structure(Tag::ProtocolVersion);
            pv.add(Item::integer(Tag::ProtocolVersionMajor, 2));
            pv.add(Item::integer(Tag::ProtocolVersionMinor, 1));
            header.add(std::move(pv));
            header.add(Item::integer(Tag::BatchCount, 1));

            Item payload = Item::structure(Tag::RequestPayload);
            payload.add(Item::text(Tag::UniqueIdentifier, "notify-obj-1"));
            payload.add(Item::structure(Tag::Attributes));

            Item batch_item = Item::structure(Tag::BatchItem);
            batch_item.add(Item::enumeration(Tag::Operation, spec::Operation::Notify));
            batch_item.add(std::move(payload));

            Item msg = Item::structure(Tag::RequestMessage);
            msg.add(std::move(header));
            msg.add(std::move(batch_item));
            auto raw_req = msg.encode(Encoding::Ttlv);

            // 1. Happy path
            std::string received_id;
            Handler ok_handler{};
            ok_handler.on_notify = [&](const NotifyRequest& req) {
                received_id = req.unique_identifier.text;
            };
            auto ok_res = respond(ok_handler, raw_req);
            KMIP_CHECK_EQ(received_id, std::string("notify-obj-1"));
            KMIP_CHECK(!ok_res.response.empty());
            KMIP_CHECK(ok_res.role == spec::EndpointRole::Server);

            msg.children()[1] = Item::structure(
                Tag::BatchItem,
                {Item::enumeration(Tag::Operation, spec::Operation::SetEndpointRole),
                 Item::structure(
                     Tag::RequestPayload,
                     {Item::enumeration(Tag::EndpointRole, spec::EndpointRole::Client)})});
            KMIP_CHECK(
                respond(ok_handler, msg.encode(Encoding::Ttlv)).role ==
                spec::EndpointRole::Client);

            // The time and the limits.
            const auto stamped = Item::decode(
                Encoding::Ttlv,
                respond(ok_handler, raw_req,
                    {.time_stamp = std::chrono::system_clock::time_point(
                         std::chrono::seconds(1'700'000'000))})
                    .response);
            KMIP_CHECK(stamped.find(Tag::TimeStamp)->as_date_time() == 1'700'000'000);
            const auto too_large = Item::decode(
                Encoding::Ttlv, respond(ok_handler, raw_req, {.max_message_size = 40}).response);
            KMIP_CHECK(
                too_large.find(Tag::ResultReason)->as_enumeration() ==
                spec::to_raw(spec::ResultReason::InvalidMessage));

            // 2. Unexpected exception must be redacted (never leak secret message)
            Handler fail_handler{};
            fail_handler.on_notify = [](const NotifyRequest&) {
                throw std::runtime_error("TOP-SECRET-INTERNAL-DB-PASSWORD");
            };
            // Why is for this side alone: a line of the logs.
            std::vector<LogRecord> records;
            RespondResult fail_res{};
            {
                const ScopedLogger logger(
                    LogLevel::Error, [&](const LogRecord& rec) { records.push_back(rec); });
                fail_res = respond(fail_handler, raw_req);
                fail_handler.on_message = [](Version) { throw 1; };
                (void)respond(fail_handler, raw_req);
                // What it quotes stays on its line, as in the lines of the library.
                fail_handler.on_message = [](Version) {
                    throw std::runtime_error(
                        "C:\\k\n\r\t\x1b[0m\x7f\xc2\x9b\xe2\x80\xa8\xe2\x80\xa9\xc3\xb1\xe2");
                };
                (void)respond(fail_handler, raw_req);
            }
            KMIP_CHECK_EQ(records.size(), std::size_t{5});
            KMIP_CHECK_EQ(
                records[3].message,
                std::string("on_message failed: C:\\k\\n\\r\\t\\u{1b}[0m\\u{7f}\\u{9b}\\u{2028}\\u{2029}"
                            "\xc3\xb1\xe2"));
            for (const auto& rec : records) {
                KMIP_CHECK_EQ(rec.level, LogLevel::Error);
                KMIP_CHECK_EQ(rec.target, std::string("kmipkit"));
            }
            KMIP_CHECK_EQ(
                records[0].message,
                std::string("a handler failed; the request is refused: "
                            "TOP-SECRET-INTERNAL-DB-PASSWORD"));
            KMIP_CHECK_EQ(
                records[1].message, std::string("on_message failed: not a std::exception"));
            KMIP_CHECK_EQ(records[2].message, records[0].message);
            auto decoded = Item::decode(Encoding::Ttlv, fail_res.response);
            const Item* rmsg = decoded.find(Tag::ResultMessage);
            KMIP_CHECK(rmsg != nullptr);
            auto txt = rmsg->as_text().value_or(std::string_view{});
            KMIP_CHECK(txt.find("TOP-SECRET") == std::string_view::npos);
            KMIP_CHECK(txt.find("failed to handle") != std::string_view::npos);

            // 3. Explicit Refusal message is preserved
            Handler refuse_handler{};
            refuse_handler.on_notify = [](const NotifyRequest&) {
                throw Refusal(spec::ResultReason::PermissionDenied, "explicit refusal");
            };
            auto ref_res = respond(refuse_handler, raw_req);
            auto ref_decoded = Item::decode(Encoding::Ttlv, ref_res.response);
            const Item* ref_msg = ref_decoded.find(Tag::ResultMessage);
            KMIP_CHECK(ref_msg != nullptr);
            KMIP_CHECK_EQ(
                std::string(ref_msg->as_text().value_or(std::string_view{})),
                std::string("explicit refusal"));
            // Without a reason it is a refusal all the same.
            refuse_handler.on_notify = [](const NotifyRequest&) {
                throw Refusal(spec::ResultReason{}, "no reason");
            };
            const auto unsaid = Item::decode(
                Encoding::Ttlv, respond(refuse_handler, raw_req).response);
            KMIP_CHECK(
                unsaid.find(Tag::ResultReason)->as_enumeration() ==
                spec::to_raw(spec::ResultReason::GeneralFailure));
        }},
    });
}
