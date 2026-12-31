// The common tests (test_common_cases.cpp) of destroying an object and all trace of it: a plan, and a
// purge that does what it says.
#include "cases.hpp"
#include "test_harness.hpp"

#include <chrono>
#include <functional>
#include <optional>
#include <sstream>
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

/// A key named `purged`, *Active*, on a server of its own, and what purges it: the client, or a pool.
struct Way {
    Client& client;
    std::optional<AsyncPool>& pool;
    Id key;

    [[nodiscard]] PurgePlan plan() const { return pool ? pool->plan_purge(key).get() : client.plan_purge(key); }
    [[nodiscard]] Purged purge(const PurgePlan& plan) const {
        return pool ? pool->purge(plan).get() : client.purge(plan);
    }
    /// Looked at with a plan, which changes nothing.
    [[nodiscard]] spec::State state() const { return client.plan_purge(key).state; }
};

void ways(const std::string& script, const std::function<void(const Way&)>& test) {
    for (const bool asynchronous : {false, true}) {
        const std::string line = server().ask_server("script " + script);
        ClientOptions options =
            server().tls_options(static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1))));
        options.version = Version::V3_0;
        auto client = Client::connect(options);
        std::optional<AsyncPool> pool;
        if (asynchronous) {
            pool.emplace(AsyncPool::open(options, 1));
        }
        const Id key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).name("purged").send().unique_identifier;
        (void)client.activate(key).send();
        test(Way{client, pool, key});
    }
}

std::string numbers(const std::vector<spec::Operation>& steps) {
    std::string all;
    for (const auto step : steps) {
        all += (all.empty() ? "" : ",") + std::to_string(spec::to_raw(step));
    }
    return all;
}

std::string said(const std::vector<Done>& steps) {
    std::string done;
    for (const Done& one : steps) {
        done += (done.empty() ? "" : ",") + numbers({one.operation}) + (one.sure ? ":yes" : ":no");
    }
    return done;
}

void changed(const Way& way, const PurgePlan& plan, const std::string& said) {
    const auto error = error_of<PlanChangedError>([&] { (void)way.purge(plan); }, ErrorKind::PlanChanged);
    KMIP_CHECK(std::string(error.what()).find(said) != std::string::npos);
}

} // namespace

int main() {
    return run_suite("common_purge", {
        {"common_purge_does_what_the_plan_says", [] {
            for (const auto& row : rows("purge_does_what_the_plan_says")) {
                ways(row[0], [&](const Way& way) {
                    const PurgePlan plan = way.plan();
                    KMIP_CHECK(plan.kmip_version == "3.0" && plan.state == spec::State::Active);
                    KMIP_CHECK(plan.names == std::vector<std::string>{"purged"});
                    std::ostringstream text;
                    text << plan;
                    KMIP_CHECK(text.str().find(way.key.text) != std::string::npos);
                    KMIP_CHECK_EQ(numbers(plan.steps), row[1]);
                    KMIP_CHECK(way.state() == spec::State::Active);
                    const Purged purged = way.purge(plan);
                    KMIP_CHECK(purged.confirmed && purged.unique_identifier.text == way.key.text);
                    std::vector<spec::Operation> done;
                    for (const Done& one : purged.done) {
                        done.push_back(one.operation);
                        KMIP_CHECK(one.sure && one.object.value().text == way.key.text);
                    }
                    KMIP_CHECK_EQ(numbers(done), row[1]);
                    (void)error_of<Error>([&] { (void)way.state(); }, ErrorKind::Server);
                });
            }
        }},
        {"common_purge_refuses_a_changed_object", [] {
            for (const auto& row : rows("purge_refuses_a_changed_object")) {
                ways(row[0], [&](const Way& way) {
                    const PurgePlan old = way.plan();
                    (void)way.client.deactivate(way.key).send();
                    changed(way, old, "Deactivated");
                    KMIP_CHECK(way.state() == spec::State::Deactivated);
                    const PurgePlan plan = way.plan();
                    KMIP_CHECK_EQ(numbers(plan.steps), row[1]);
                    KMIP_CHECK(way.purge(plan).confirmed);
                    changed(way, plan, "not found");
                });
            }
        }},
        {"common_purge_of_a_key_with_a_new_name_refused", [] {
            for (const auto& row : rows("purge_of_a_key_with_a_new_name_refused")) {
                ways(row[0], [&](const Way& way) {
                    const PurgePlan plan = way.plan();
                    (void)way.client.add_attribute(way.key, Structures::name("in-use-again")).send();
                    changed(way, plan, "in-use-again");
                    KMIP_CHECK(way.state() == spec::State::Active);
                });
            }
        }},
        {"common_purge_says_what_was_done", [] {
            for (const auto& row : rows("purge_says_what_was_done")) {
                ways(row[0], [&](const Way& way) {
                    const PurgePlan plan = way.plan();
                    std::optional<ErrorValues> values;
                    try {
                        (void)way.purge(plan);
                    } catch (const Error& error) {
                        values = error.values();
                    }
                    KMIP_CHECK(values && values->interrupted && !values->may_repeat && values->left.empty());
                    KMIP_CHECK(values->during == static_cast<spec::Operation>(std::stoul(row[1])));
                    const std::string done = said(values->done);
                    KMIP_CHECK_EQ(done.empty() ? "-" : done, row[2]);
                    KMIP_CHECK_EQ(values->step.starts_with("the object is destroyed; its record stays"),
                        row[0].find("Obliterate:Refuses") != std::string::npos);
                });
            }
        }},
        {"common_purge_refused_by_an_older_version", [] {
            ClientOptions options = server().tls_options(server().port);
            options.version = Version::V2_1;
            auto client = Client::connect(options);
            const auto pool = AsyncPool::open(options, 1);
            const auto refused = [](const std::function<void()>& plan) {
                const auto error = error_of<InvalidRequestError>(plan, ErrorKind::InvalidRequest);
                KMIP_CHECK(error.nothing_was_sent());
                KMIP_CHECK(std::string(error.what()).find("Obliterate") != std::string::npos);
                KMIP_CHECK(error.hint().find("`Client::retire`") != std::string::npos);
            };
            refused([&] { (void)client.plan_purge("none"); });
            refused([&] { (void)pool.plan_purge("none").get(); });
        }},
        {"common_purge_cancelled_says_what_was_done", [] {
            for (const auto& row : rows("purge_cancelled_says_what_was_done")) {
                ways(row[0], [&](const Way& way) {
                    if (!way.pool) {
                        return;
                    }
                    const PurgePlan plan = way.plan();
                    std::stop_source stop;
                    auto purged = way.pool->purge(plan, {}, stop.get_token());
                    for (int left = 1000; way.state() != spec::State::Destroyed && left > 0; left--) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    }
                    stop.request_stop();
                    const auto error = error_of<Error>([&] { (void)purged.get(); }, ErrorKind::Cancelled);
                    KMIP_CHECK(std::string(error.what()).find("before it was sent") == std::string::npos);
                    KMIP_CHECK(error.values().has_value());
                    KMIP_CHECK_EQ(said(error.values()->done), row[1]);
                    const PurgePlan left = way.plan();
                    KMIP_CHECK(left.state == spec::State::Destroyed);
                    KMIP_CHECK_EQ(numbers(left.steps), row[2]);
                });
            }
        }},
        {"a_reason_that_is_a_compromise_is_revoked", [] {
            ways("3.0", [](const Way& way) {
                const Item reason = Structures::revocation_reason(spec::RevocationReasonCode::KeyCompromise);
                const PurgePlan plan = way.client.plan_purge(way.key, reason);
                KMIP_CHECK(plan.steps.at(0) == spec::Operation::Revoke);
                KMIP_CHECK(plan.reason_code == spec::RevocationReasonCode::KeyCompromise);
                KMIP_CHECK(way.purge(plan).confirmed);
            });
        }},
    });
}
