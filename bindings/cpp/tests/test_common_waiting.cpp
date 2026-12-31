// The common tests (test_common_cases.cpp) of the calls of several requests: waiting for a deferred
// answer, and what is left when one stops half way.
#include "cases.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

/// The options for a new server that fails as `script` says.
ClientOptions to(const std::string& script) {
    const std::string line = server().ask_server("script " + script);
    ClientOptions options =
        server().tls_options(static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1))));
    options.version = Version::V2_1;
    return options;
}

constexpr std::chrono::milliseconds kOften{5};

/// The value of a key asked for that the server answers later.
std::vector<std::uint8_t> asked(Client& client) {
    auto call = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).asynchronous(spec::AsynchronousIndicator::Optional);
    return error_of<Error>([&] { (void)call.send(); }, ErrorKind::Pending).correlation_value();
}

/// What a wait ended in: its answer or its error, and how many *Poll*s the server was sent.
struct Ended {
    std::optional<PollResponse> polled;
    std::optional<ErrorKind> kind;
    std::vector<std::uint8_t> value;
    std::optional<ErrorValues> values;
    std::string polls;
};

std::string polls_of(const ClientOptions& options) {
    const std::string line = server().ask_server("sent " + std::to_string(options.port.value()) + " Poll");
    return line.substr(line.find(' ') + 1);
}

/// What waiting ends in with a client, a pool and an asynchronous pool, each with a server of its own.
std::vector<Ended> waited(const std::string& script, std::optional<std::chrono::milliseconds> up_to) {
    std::vector<Ended> ends;
    for (int way = 0; way < 3; ++way) {
        ClientOptions options = to(script);
        options.retry = RetryPolicy{.attempts = 2, .delay = std::chrono::milliseconds(0)};
        options.retry->also = {spec::Operation::Poll};
        auto client = Client::connect(options);
        const auto pool = Pool::open(options, 1);
        const auto later = AsyncPool::open(options, 1);
        const auto value = asked(client);
        const WaitOptions how{.every = kOften};
        Ended end{};
        try {
            end.polled = way == 0   ? client.wait_for(value, up_to, how)
                         : way == 1 ? pool.wait_for(value, up_to, how)
                                    : later.wait_for(value, up_to, how).get();
        } catch (const Error& error) {
            end.kind = error.kind();
            end.value = error.correlation_value();
            end.values = error.values();
        }
        end.polls = polls_of(options);
        ends.push_back(std::move(end));
    }
    return ends;
}

} // namespace

int main() {
    return run_suite("common_waiting", {
        {"common_wait_gives_the_answer", [] {
            for (const auto& row : rows("wait_gives_the_answer")) {
                for (const Ended& end : waited(row[0], std::chrono::seconds(5))) {
                    const auto created = CreateResponse::from_poll(end.polled.value(), Version::V2_1);
                    KMIP_CHECK(!created.unique_identifier.text.empty());
                    KMIP_CHECK_EQ(end.polls, row[1]);
                }
            }
        }},
        {"common_wait_ends_with_the_value", [] {
            for (const auto& row : rows("wait_ends_with_the_value")) {
                auto ends = waited(row[0], std::chrono::milliseconds(500));
                // A machine that stops while the last Poll is under way makes it one whose answer may
                // be lost: tried again, five times at most.
                const auto pending = [](const Ended& end) { return end.kind == ErrorKind::Pending; };
                for (int tries = 0; tries < 4 && !std::all_of(ends.begin(), ends.end(), pending); ++tries) {
                    ends = waited(row[0], std::chrono::milliseconds(500));
                }
                for (const Ended& end : ends) {
                    KMIP_CHECK(end.kind == ErrorKind::Pending && end.value == unhex_bytes(row[1]));
                }
            }
        }},
        {"common_wait_says_a_lost_answer", [] {
            for (const auto& row : rows("wait_says_a_lost_answer")) {
                for (const Ended& end : waited(row[0], std::chrono::seconds(5))) {
                    KMIP_CHECK(end.value == unhex_bytes(row[1]));
                    KMIP_CHECK_EQ(end.polls, row[2]);
                    const ErrorValues& values = end.values.value();
                    KMIP_CHECK(values.interrupted && values.during == spec::Operation::Poll);
                    KMIP_CHECK(!values.may_repeat && values.left.empty() && values.done.size() == 1);
                    const Done& done = values.done.at(0);
                    KMIP_CHECK(done.operation == spec::Operation::Poll && !done.object && !done.sure);
                }
            }
        }},
        {"common_wait_of_zero", [] {
            for (const auto& row : rows("wait_of_zero")) {
                for (const Ended& end : waited(row[0], std::chrono::milliseconds(0))) {
                    KMIP_CHECK(end.polled.has_value() == (row[1] == "answer"));
                    KMIP_CHECK(end.polled || end.kind == ErrorKind::Pending);
                    KMIP_CHECK_EQ(end.polls, std::string("1"));
                }
            }
            const ClientOptions options = to("Create:Defers:0");
            auto client = Client::connect(options);
            const std::vector<std::uint8_t> value{1};
            using std::chrono::milliseconds;
            const std::vector<WaitOptions> refused{
                WaitOptions{.every = milliseconds(0)}, WaitOptions{.silence = milliseconds(0)}};
            for (const WaitOptions& how : refused) {
                (void)error_of<InvalidArgumentError>(
                    [&] { (void)client.wait_for(value, milliseconds(1), how); });
            }
            const auto ended = error_of<Error>(
                [&] { (void)client.wait_for(value, milliseconds(-5)); }, ErrorKind::Pending);
            KMIP_CHECK(ended.correlation_value() == value);
            KMIP_CHECK_EQ(polls_of(options), std::string("0"));
        }},
        {"common_wait_stopped_keeps_the_value", [] {
            for (const auto& row : rows("wait_stopped_keeps_the_value")) {
                const ClientOptions options = to(row[0]);
                auto client = Client::connect(options);
                const auto pool = Pool::open(options, 1);
                const auto later = AsyncPool::open(options, 1);
                const auto value = asked(client);
                const WaitOptions how{.every = kOften, .silence = std::nullopt};
                const auto stopped = [&](const auto& wait) {
                    std::stop_source stop;
                    const std::jthread other([&] {
                        std::this_thread::sleep_for(std::chrono::milliseconds(30));
                        stop.request_stop();
                    });
                    const auto began = std::chrono::steady_clock::now();
                    const auto error = error_of<Error>([&] { (void)wait(stop.get_token()); }, ErrorKind::Cancelled);
                    KMIP_CHECK(std::chrono::steady_clock::now() - began < std::chrono::seconds(5));
                    KMIP_CHECK(error.correlation_value() == unhex_bytes(row[1]));
                    KMIP_CHECK(error.values() && error.values()->interrupted);
                };
                stopped([&](std::stop_token stop) { return client.wait_for(value, std::nullopt, how, stop); });
                stopped([&](std::stop_token stop) { return pool.wait_for(value, std::nullopt, how, stop); });
                stopped([&](std::stop_token stop) { return later.wait_for(value, std::nullopt, how, stop).get(); });
                (void)error_of<Error>(
                    [&] { (void)pool.wait_for(value, std::chrono::milliseconds(0)); }, ErrorKind::Pending);
            }
        }},
        {"common_interrupted_says_what_is_left", [] {
            for (const auto& row : rows("interrupted_says_what_is_left")) {
                auto client = Client::connect(to(row[0]));
                std::ifstream file(server().dir / "wrapping-key.pem", std::ios::binary);
                const std::vector<std::uint8_t> wrapping{std::istreambuf_iterator<char>(file), {}};
                const Id key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier;
                std::optional<ErrorValues> values;
                try {
                    (void)Byok::wrap(client, key, Cloud::Aws, wrapping);
                } catch (const Error& error) {
                    values = error.values();
                }
                KMIP_CHECK(values && values->interrupted && !values->may_repeat);
                KMIP_CHECK(values->during == static_cast<spec::Operation>(std::stoul(row[1])));
                KMIP_CHECK(values->done.empty() && values->left.size() == 1);
                const Left& left = values->left.at(0);
                const bool sure = row[2] == "yes";
                KMIP_CHECK(left.sure == sure && left.object.has_value() == sure);
                KMIP_CHECK(left.object_type == spec::ObjectType::PublicKey);
                KMIP_CHECK(left.name.value().starts_with("kmipkit-byok-") && !left.why.empty());
            }
        }},
        {"what_is_marked_as_once_is_not_sent_again", [] {
            ClientOptions options = to("Locate:LostAfter,Locate:LostAfter,Locate:LostAfter");
            options.retry = RetryPolicy{.attempts = 2, .delay = std::chrono::milliseconds(0)};
            const auto sent = [&] { return server().ask_server("sent " + std::to_string(options.port.value()) + " Locate"); };
            auto pool = AsyncPool::open(options, 1);
            CallOptions once{};
            once.internal_send_once = true;
            (void)error_of<Error>([&] { (void)pool.send(LocateRequest{}, once).get(); }, ErrorKind::Connection);
            Batch batch = pool.batch();
            (void)batch.add(LocateRequest{});
            batch.call_options(once);
            (void)error_of<Error>([&] { (void)batch.send_async().get(); }, ErrorKind::Connection);
            KMIP_CHECK_EQ(sent(), std::string("sent 2"));
            (void)pool.send(LocateRequest{}).get();
            KMIP_CHECK_EQ(sent(), std::string("sent 4"));
        }},
    });
}
