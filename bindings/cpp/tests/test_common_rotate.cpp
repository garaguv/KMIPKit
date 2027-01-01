// The common tests (test_common_cases.cpp) of rotating a key or a pair in one call.
#include "cases.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <optional>
#include <set>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

/// A server of its own, and what rotates its keys: the client, or a pool.
struct Way {
    Client& client;
    std::optional<AsyncPool>& pool;
    std::string port;

    [[nodiscard]] RotatedKey rotate(const Id& key) const {
        return pool ? pool->rotate_key(key).get() : client.rotate_key(key);
    }
    [[nodiscard]] Id key(bool active = true) const {
        auto call = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt);
        call.name("rotated");
        if (active) {
            call.active();
        }
        return call.send().unique_identifier;
    }
    [[nodiscard]] CreateKeyPairResponse pair() const {
        return client.create_ec_key_pair(spec::RecommendedCurve::P256, kmipkit::KeyPurpose::Sign)
            .name("rotated", "rotated-public")
            .active()
            .send();
    }
    /// How many requests of `operation` the server was sent.
    [[nodiscard]] std::string sent(const std::string& operation) const {
        return server().ask_server("sent " + port + " " + operation).substr(std::string("sent ").size());
    }
    /// The key that a line rotates, or the private one of its pair, as `operation` says.
    [[nodiscard]] Id old_of(const std::string& operation) const {
        return operation == "ReKey" ? key() : pair().private_key_unique_identifier;
    }
};

void ways(const std::string& script, const std::function<void(const Way&)>& test) {
    for (const bool asynchronous : {false, true}) {
        const std::string line = server().ask_server("script " + script);
        const std::string port = line.substr(line.find(' ') + 1);
        ClientOptions options = server().tls_options(static_cast<std::uint16_t>(std::stoi(port)));
        options.version = script.starts_with("rotates-3.0") ? Version::V3_0 : Version::V2_1;
        auto client = Client::connect(options);
        std::optional<AsyncPool> pool;
        if (asynchronous) {
            pool.emplace(AsyncPool::open(options, 1));
        }
        test(Way{client, pool, port});
    }
}

std::string sure(bool is) { return is ? "yes" : "no"; }

std::string said(const ErrorValues& values) {
    std::string done;
    for (const Done& one : values.done) {
        done += (done.empty() ? "" : ",") + std::to_string(spec::to_raw(one.operation)) + ":" + sure(one.sure);
    }
    return done;
}

bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

std::string how(const std::string& script) { return contains(script, "ReKeyKeyPair") ? "ReKeyKeyPair" : "ReKey"; }

/// What is left is the new key, or both of a pair, with the names of the old ones.
void are_left(const std::vector<Left>& left, const std::string& operation) {
    const auto is = [&](std::size_t at, spec::ObjectType type, const char* name) {
        return left.at(at).object_type == type && left.at(at).name == name;
    };
    if (operation == "ReKey") {
        KMIP_CHECK(left.size() == 1 && is(0, spec::ObjectType::SymmetricKey, "rotated"));
    } else {
        KMIP_CHECK(left.size() == 2 && is(0, spec::ObjectType::PrivateKey, "rotated"));
        KMIP_CHECK(is(1, spec::ObjectType::PublicKey, "rotated-public"));
    }
}

constexpr auto active = spec::State::Active;

} // namespace

int main() {
    return run_suite("common_rotate", {
        {"common_rotate_key_takes_the_place_of_the_old", [] {
            for (const auto& row : rows("rotate_key_takes_the_place_of_the_old")) {
                ways(row[0], [&](const Way& way) {
                    const Id old = way.key();
                    const RotatedKey first = way.rotate(old);
                    KMIP_CHECK(first.replaced.text == old.text && first.unique_identifier.text != old.text);
                    const RotatedKey second = way.rotate(Id::by_name("rotated"));
                    KMIP_CHECK_EQ(second.replaced.text, first.unique_identifier.text);
                    for (const RotatedKey& rotated : {first, second}) {
                        KMIP_CHECK(rotated.problems.empty());
                        KMIP_CHECK(rotated.state == active && rotated.replaced_state == active);
                        KMIP_CHECK(!rotated.public_key && !rotated.replaced_public_key);
                    }
                });
            }
        }},
        {"common_rotate_key_of_a_pair", [] {
            for (const auto& row : rows("rotate_key_of_a_pair")) {
                ways(row[0], [&](const Way& way) {
                    const auto pair = way.pair();
                    const RotatedKey rotated = way.rotate(pair.private_key_unique_identifier);
                    KMIP_CHECK(rotated.problems.empty());
                    KMIP_CHECK_EQ(rotated.replaced.text, pair.private_key_unique_identifier.text);
                    KMIP_CHECK_EQ(rotated.replaced_public_key.value().text, pair.public_key_unique_identifier.text);
                    const std::set<std::string> all{rotated.replaced.text, rotated.replaced_public_key.value().text,
                        rotated.unique_identifier.text, rotated.public_key.value().text};
                    KMIP_CHECK(all.size() == 4);
                    KMIP_CHECK(rotated.state == active && rotated.public_state == active);
                    KMIP_CHECK(rotated.replaced_state == active && rotated.replaced_public_state == active);
                });
            }
        }},
        {"common_rotate_key_says_the_problems", [] {
            for (const auto& row : rows("rotate_key_says_the_problems")) {
                ways(row[0], [&](const Way& way) {
                    const Id old = way.key();
                    const RotatedKey rotated = way.rotate(old);
                    std::string kinds;
                    for (const KeyProblem& problem : rotated.problems) {
                        kinds += (kinds.empty() ? "" : ",") + std::to_string(static_cast<unsigned>(problem.kind));
                        KMIP_CHECK(contains(problem.message, old.text) ||
                                   contains(problem.message, rotated.unique_identifier.text));
                    }
                    KMIP_CHECK_EQ(kinds.empty() ? "-" : kinds, row[1]);
                    KMIP_CHECK_EQ(rotated.state ? std::to_string(spec::to_raw(*rotated.state)) : "-", row[2]);
                });
            }
        }},
        {"common_rotate_key_refused_before", [] {
            for (const auto& row : rows("rotate_key_refused_before")) {
                ways("rotates", [&](const Way& way) {
                    Id key = Id::by_name("nothing");
                    if (row[0] == "pre-active") {
                        key = way.key(false);
                    } else if (row[0] == "stopped") {
                        key = way.key();
                        (void)way.client.add_attribute(key, Item::date_time(spec::Tag::ProtectStopDate, 1)).send();
                    } else if (row[0] == "public") {
                        key = way.pair().public_key_unique_identifier;
                    } else if (row[0] == "several") {
                        (void)way.key();
                        (void)way.key();
                        key = Id::by_name("rotated");
                    }
                    std::string words = row[1];
                    std::replace(words.begin(), words.end(), '_', ' ');
                    std::string before = "0";
                    if (row[0] == "replaced") {
                        key = way.key();
                        words += " " + way.rotate(key).unique_identifier.text;
                        before = "1";
                    }
                    const auto error = error_of<Error>([&] { (void)way.rotate(key); }, ErrorKind::Refused);
                    KMIP_CHECK(contains(error.what(), words));
                    KMIP_CHECK(!error.values() || !error.values()->interrupted);
                    KMIP_CHECK_EQ(way.sent("ReKey"), before);
                });
            }
        }},
        {"common_rotate_key_without_an_answer", [] {
            for (const auto& row : rows("rotate_key_without_an_answer")) {
                ways(row[0], [&](const Way& way) {
                    const std::string operation = how(row[0]);
                    const Id old = way.old_of(operation);
                    std::optional<ErrorValues> values;
                    try {
                        (void)way.rotate(old);
                    } catch (const Error& error) {
                        values = error.values();
                    }
                    KMIP_CHECK(values && values->interrupted && !values->may_repeat);
                    KMIP_CHECK(values->during == static_cast<spec::Operation>(std::stoul(row[1])));
                    KMIP_CHECK_EQ(said(*values), row[2]);
                    KMIP_CHECK_EQ(values->done.at(0).object.value().text, old.text);
                    are_left(values->left, operation);
                    for (const Left& left : values->left) {
                        KMIP_CHECK_EQ(sure(left.sure), row[3]);
                        KMIP_CHECK_EQ(sure(left.object.has_value()), row[4]);
                    }
                    KMIP_CHECK_EQ(way.sent(operation), std::string("1"));
                });
            }
        }},
        {"common_rotate_key_cancelled_says_what_was_done", [] {
            for (const auto& row : rows("rotate_key_cancelled_says_what_was_done")) {
                ways(row[0], [&](const Way& way) {
                    if (!way.pool) {
                        return;
                    }
                    const std::string operation = how(row[0]);
                    const Id old = way.old_of(operation);
                    std::stop_source stop;
                    auto rotated = way.pool->rotate_key(old, {}, stop.get_token());
                    for (int left = 1000; way.sent(operation) != "1" && left > 0; left--) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    }
                    stop.request_stop();
                    const auto error = error_of<Error>([&] { (void)rotated.get(); }, ErrorKind::Cancelled);
                    KMIP_CHECK(!contains(error.what(), "before it was sent"));
                    KMIP_CHECK(error.values().has_value());
                    KMIP_CHECK_EQ(said(*error.values()), row[1]);
                    are_left(error.values()->left, operation);
                    for (const Left& left : error.values()->left) {
                        KMIP_CHECK(!left.sure);
                    }
                });
            }
        }},
    });
}
