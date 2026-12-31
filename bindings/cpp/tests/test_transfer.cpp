// The objects of a server moved to another (docs/transfer.md), between two of the test server.
#include "kmipkit/kmipkit.hpp"
#include "test_harness.hpp"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

TransferredObject of(const TransferReport& report, const std::string& id) {
    for (const auto& object : report.objects) {
        if (object.source_id == id) {
            return object;
        }
    }
    throw std::runtime_error(id + " is not in the report");
}

bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

} // namespace

int main(int argc, char** argv) {
    const std::string program = argc > 1 ? argv[1] : "";
    auto server = TestServer::start();
    /// The ports of a source and a target that have `how` (docs/testing.md).
    const auto servers = [&](const std::string& how) {
        const std::string answer = server.ask_server("transfer " + how).substr(9);
        const auto space = answer.find(' ');
        return std::pair(answer.substr(0, space), answer.substr(space + 1));
    };
    const auto connected = [&](const std::string& port) {
        return Client::connect(server.tls_options(static_cast<std::uint16_t>(std::stoul(port))));
    };
    const auto holds = [&](const std::string& port) { return server.ask_server("holds " + port); };

    return run_suite("transfer", {
        {"the_objects_are_moved_both_ways", [&] {
            const std::pair<std::string, TransferWay> ways[] = {
                {"import", TransferWay::Import}, {"register", TransferWay::Register}};
            for (const auto& [how, way] : ways) {
                const auto [from, to] = servers(how);
                auto source = connected(from);
                auto target = connected(to);
                const auto journal = server.dir / (how + ".journal");
                const auto run = [&](const TransferOptions& options) {
                    return Transfer::run(source, target, "old", journal.string(), options);
                };
                TransferOptions options;
                options.everything = true;
                options.wrapping_key_in_source = "kek-source";
                options.wrapping_key_in_target = "kek-target";
                options.dry_run = true;
                const auto rehearsal = run(options);
                KMIP_CHECK(rehearsal.dry_run);
                KMIP_CHECK(of(rehearsal, "aes").outcome == TransferOutcome::WouldMove);
                KMIP_CHECK_EQ(holds(to), std::string("holds 1"));
                KMIP_CHECK(!std::filesystem::exists(journal));

                options.dry_run = false;
                const auto report = run(options);
                KMIP_CHECK_EQ(report.source, std::string("old"));
                KMIP_CHECK(report.stopped.empty() && !report.complete);
                const auto aes = of(report, "aes");
                KMIP_CHECK(aes.outcome == TransferOutcome::Moved && aes.way == way);
                KMIP_CHECK(aes.material == TransferMaterial::Wrapped);
                KMIP_CHECK_EQ(aes.object_type, std::string("Symmetric Key"));
                KMIP_CHECK(aes.compared.size() > 3);
                KMIP_CHECK(of(report, "rsa-public").material == TransferMaterial::Public);
                const auto hsm = of(report, "hsm-only");
                KMIP_CHECK(hsm.outcome == TransferOutcome::NotMoved && hsm.target_id.empty());
                KMIP_CHECK(!hsm.reason.empty() && has(report.text, hsm.reason));
                KMIP_CHECK(has(report.csv, "\r\naes," + aes.target_id + ",Symmetric Key,"));
                KMIP_CHECK(has(report.json, "\"outcome\": \"moved\""));

                const std::string held = holds(to);
                options.everything = false;
                options.only = {"aes"};
                const auto again = run(options);
                KMIP_CHECK(again.complete);
                KMIP_CHECK(of(again, "aes").outcome == TransferOutcome::AlreadyThere);
                KMIP_CHECK_EQ(holds(to), held);
                options.only = std::vector<std::string>{};
                KMIP_CHECK(run(options).objects.empty());
            }
        }},
        {"what_no_object_can_go_without_is_an_error", [&] {
            const auto [from, to] = servers("import");
            auto source = connected(from);
            auto target = connected(to);
            const std::string journal = (server.dir / "errors.journal").string();
            refused(ErrorKind::Configuration, [&] { (void)Transfer::run(source, target, "a b", journal, {.everything = true}); });
            refused(ErrorKind::InvalidArgument, [&] { (void)Transfer::run(source, source, "old", journal, {.everything = true}); });
            TransferOptions options;
            options.everything = true;
            options.wrapping_key_in_source = "aes";
            refused(ErrorKind::InvalidArgument,
                [&] { (void)Transfer::run(source, target, "old", journal, options); });
            options.wrapping_key_in_target = "kek-target";
            refused(ErrorKind::Configuration,
                [&] { (void)Transfer::run(source, target, "old", journal, options); });
        }},
        {"transfers_in_opposite_directions_do_not_wait_for_each_other", [&] {
            const auto [from, to] = servers("import");
            auto a = connected(from);
            auto b = connected(to);
            const std::string journal = (server.dir / "opposite.journal").string();
            const auto often = [&](Client& source, Client& target) {
                for (int time = 0; time < 5000; time++) {
                    // A name that is refused, before anything is asked.
                    refused(ErrorKind::Configuration,
                        [&] { (void)Transfer::run(source, target, "a b", journal, {.everything = true}); });
                }
            };
            std::future<void> both[] = {
                std::async(std::launch::async, [&] { often(a, b); }),
                std::async(std::launch::async, [&] { often(b, a); }),
            };
            for (auto& one : both) {
                if (one.wait_for(std::chrono::minutes(1)) != std::future_status::ready) {
                    std::cerr << "the transfers wait for each other\n";
                    std::_Exit(1); // Whatever waits for them waits for ever.
                }
                one.get();
            }
        }},
        {"a_transfer_in_a_callback_of_a_client_does_not_wait_for_the_other", [&] {
            struct Calling : CustomTransport {
                explicit Calling(std::function<void()>& what) : call(what) {}
                std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
                    call();
                    return respond(Handler{}, request).response;
                }
                std::function<void()>& call;
            };
            std::function<void()> calls[2];
            auto a = Client::over(std::make_unique<Calling>(calls[0]), Version::V2_1);
            auto b = Client::over(std::make_unique<Calling>(calls[1]), Version::V2_1);
            Client* clients[] = {&a, &b};
            const std::string journal = (server.dir / "inside.journal").string();
            // Whichever of them is the first to be taken.
            for (const std::size_t in : {0u, 1u}) {
                std::promise<void> held, done;
                bool waited = true;
                calls[1 - in] = [&] {
                    held.set_value();
                    waited = done.get_future().wait_for(std::chrono::seconds(10))
                        != std::future_status::ready;
                };
                calls[in] = [&] {
                    refused(ErrorKind::InvalidArgument,
                        [&] { (void)Transfer::run(a, b, "old", journal, {.everything = true}); });
                    refused(ErrorKind::InvalidArgument,
                        [&] { (void)Transfer::run(b, a, "old", journal, {.everything = true}); });
                    done.set_value();
                };
                auto other = std::async(std::launch::async,
                    [&] { (void)clients[1 - in]->query(QueryRequest{}); });
                held.get_future().get();
                (void)clients[in]->query(QueryRequest{});
                other.get();
                KMIP_CHECK(!waited);
            }
        }},
        {"the_example_moves_a_key", [&] {
            const auto [from, to] = servers("import");
            name_server(server, from);
            set_variable("KMIP_TARGET_PORT", to);
            set_variable("KMIP_WRAPPING_KEY", "kek-source");
            set_variable("KMIP_TARGET_WRAPPING_KEY", "kek-target");
            const std::string printed = output_of(program);
            KMIP_CHECK(has(printed, "1 would move") && has(printed, "1 moved"));
            KMIP_CHECK_EQ(holds(to), std::string("holds 1"));
        }},
    });
}
