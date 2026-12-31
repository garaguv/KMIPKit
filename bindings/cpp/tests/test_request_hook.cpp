#include "test_harness.hpp"

#include <atomic>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

/// The operation of every batch item of a request message.
std::vector<spec::Operation> operations_of(const Item& message) {
    std::vector<spec::Operation> found;
    for (const Item* item : message.children_with(Tag::BatchItem)) {
        const Item* operation = item->child(Tag::Operation);
        KMIP_CHECK(operation != nullptr);
        found.push_back(static_cast<spec::Operation>(operation->as_enumeration().value()));
    }
    return found;
}

Verdict no_destroy(const Item& message) {
    for (const spec::Operation operation : operations_of(message)) {
        if (operation == spec::Operation::Destroy) {
            return Verdict::refuse("this program never destroys keys");
        }
    }
    return Verdict::send();
}

Verdict grouped(Item message) {
    if (Item* attributes = message.find(Tag::Attributes)) {
        attributes->add(Item::text(Tag::ObjectGroup, "by-policy"));
    }
    return Verdict::fill(std::move(message));
}

RefusedError refused_by(Client& client, RequestHook hook) {
    client.set_request_hook(std::move(hook));
    return error_of<RefusedError>(
        [&] { (void)client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send(); }, ErrorKind::Refused);
}

bool says(const Error& error, std::string_view text) {
    return error.message().find(text) != std::string::npos;
}

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("RequestHook", {
        {"it_sees_each_request_without_credentials", [&] {
            std::vector<Item> seen;
            auto options = server.tls_options();
            options.username = "ana";
            options.password = Secret("secret");
            options.request_hook = [&](const Item& message) {
                seen.push_back(message);
                return Verdict::send();
            };
            auto client = Client::connect(options);
            const Id key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier;
            (void)client.destroy(key).send();
            KMIP_CHECK_EQ(seen.size(), std::size_t{2});
            KMIP_CHECK(operations_of(seen[0]) == std::vector{spec::Operation::Create});
            KMIP_CHECK(operations_of(seen[1]) == std::vector{spec::Operation::Destroy});
            for (const Item& message : seen) {
                const Item* header = message.child(Tag::RequestHeader);
                KMIP_CHECK(header != nullptr && header->find(Tag::Credential) == nullptr);
            }
        }},
        {"a_refused_request_throws_and_is_not_sent", [&] {
            auto options = server.tls_options();
            options.request_hook = no_destroy;
            auto client = Client::connect(options);
            const Id key = client.create_aes_key(128, kmipkit::KeyPurpose::Encrypt).send().unique_identifier;
            const auto error = error_of<RefusedError>(
                [&] { (void)client.destroy(key).send(); }, ErrorKind::Refused);
            KMIP_CHECK(error.from_library());
            KMIP_CHECK(error.nothing_was_sent());
            KMIP_CHECK(says(error, "never destroys keys"));
            KMIP_CHECK_EQ(error.message().rfind("KMIPKit: ", 0), std::size_t{0});
            // Not sent: the key is still there.
            (void)client.get(key).send();
            client.set_request_hook({});
            (void)client.destroy(key).send();
        }},
        {"a_filled_request_is_sent_and_previewed_with_what_was_added", [&] {
            auto options = server.tls_options();
            options.request_hook = grouped;
            std::string sent;
            options.trace = [&](const TraceEvent& event) {
                if (event.kind == EventKind::Request) {
                    sent = event.text;
                }
            };
            auto client = Client::connect(options);
            auto create = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt);
            KMIP_CHECK(create.preview().find("by-policy") != std::string::npos);
            const Id key = create.send().unique_identifier;
            client.set_request_hook({});
            KMIP_CHECK(create.preview().find("by-policy") == std::string::npos);
            KMIP_CHECK(sent.find("by-policy") != std::string::npos);
            (void)client.destroy(key).send();
        }},
        {"a_hook_that_changes_what_was_written_or_fails_refuses", [&] {
            auto client = Client::connect(server.tls_options());
            KMIP_CHECK(says(
                refused_by(client, [](Item message) {
                    *message.find(Tag::CryptographicLength) =
                        Item::integer(Tag::CryptographicLength, 128);
                    return Verdict::fill(std::move(message));
                }),
                "changes what the program wrote"));
            KMIP_CHECK(says(
                refused_by(client, [](const Item&) -> Verdict {
                    throw std::runtime_error("the policy is not loaded");
                }),
                "the request hook failed: the policy is not loaded"));
            KMIP_CHECK(says(
                refused_by(client, [](const Item&) -> Verdict { throw 7; }),
                "the request hook failed"));
            // What is no message: nothing, and what is not a request.
            KMIP_CHECK(says(
                refused_by(client, [](const Item&) { return Verdict::fill({}); }),
                "the request hook failed"));
            KMIP_CHECK(says(
                refused_by(
                    client,
                    [](const Item&) {
                        return Verdict::fill(Item::structure(Tag::ResponseMessage));
                    }),
                "not a KMIP request"));
            // All of a reason, past a NUL; and one that is no text refuses too.
            KMIP_CHECK(says(
                refused_by(
                    client,
                    [](const Item&) { return Verdict::refuse(std::string("one\0two", 7)); }),
                "one two"));
            (void)refused_by(client, [](const Item&) { return Verdict::refuse("\xff\xfe"); });
        }},
        {"it_cannot_use_or_close_its_client", [&] {
            auto client = Client::connect(server.tls_options());
            for (const bool close : {true, false}) {
                KMIP_CHECK(says(
                    refused_by(client, [&](const Item&) {
                        if (close) {
                            client.close();
                        } else {
                            client.set_request_hook({});
                        }
                        return Verdict::send();
                    }),
                    "is in a call on this thread"));
            }
            KMIP_CHECK(client.is_open());
        }},
        {"one_replaced_or_never_used_is_let_go", [&] {
            auto kept = std::make_shared<int>(0);
            const RequestHook hook = [kept](const Item&) { return Verdict::send(); };
            const long ours = kept.use_count();
            {
                auto client = Client::connect(server.tls_options());
                client.set_request_hook(hook);
                (void)client.query(query_operations());
                KMIP_CHECK_EQ(kept.use_count(), ours + 1);
                client.set_request_hook(no_destroy);
                KMIP_CHECK_EQ(kept.use_count(), ours);
                client.set_request_hook(hook);
                client.set_request_hook({});
                KMIP_CHECK_EQ(kept.use_count(), ours);
            }
            auto options = server.tls_options();
            options.request_hook = hook;
            const long given = kept.use_count();
            {
                auto client = Client::connect(options);
                auto pool = Pool::open(options, 1);
                auto lent = pool.acquire();
                auto later = AsyncPool::open(options, 1);
                KMIP_CHECK(!later.query(query_operations()).get().operations.empty());
                client.close();
                pool.close();
                later.close();
                KMIP_CHECK_EQ(kept.use_count(), given);
            }
            // What cannot be made keeps nothing either.
            options.groups = "NO-SUCH-GROUP";
            const auto fails = [](auto&& open) {
                (void)error_of<ConfigurationError>(open, ErrorKind::Configuration);
            };
            fails([&] { (void)Client::connect(options); });
            fails([&] { (void)Pool::open(options, 1).acquire(); });
            fails([&] { (void)AsyncPool::open(options, 1).query(query_operations()).get(); });
            KMIP_CHECK_EQ(kept.use_count(), given);
        }},
        {"every_client_of_a_pool_asks_it", [&] {
            auto options = server.tls_options();
            options.request_hook = no_destroy;
            auto pool = Pool::open(options, 2);
            std::atomic<int> refused{0};
            std::vector<std::thread> threads;
            for (int i = 0; i < 4; ++i) {
                threads.emplace_back([&] {
                    try {
                        auto client = pool.acquire();
                        const Id key = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier;
                        (void)error_of<RefusedError>(
                            [&] { (void)client.destroy(key).send(); }, ErrorKind::Refused);
                        // Until the client is given back to the pool.
                        client.set_request_hook({});
                        (void)client.destroy(key).send();
                        ++refused;
                    } catch (const std::exception& error) {
                        std::cerr << error.what() << '\n';
                    }
                });
            }
            for (auto& thread : threads) {
                thread.join();
            }
            KMIP_CHECK_EQ(refused.load(), 4);
        }},
        {"the_asynchronous_pool_asks_it_too", [&] {
            auto options = server.tls_options();
            options.request_hook = no_destroy;
            auto pool = AsyncPool::open(options, 1);
            const Id key = pool.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().get().unique_identifier;
            (void)error_of<RefusedError>(
                [&] { (void)pool.destroy(key).send().get(); }, ErrorKind::Refused);
            auto batch = pool.batch();
            (void)batch.add_destroy({.unique_identifier = key});
            (void)error_of<RefusedError>(
                [&] { (void)batch.send_async().get(); }, ErrorKind::Refused);
            (void)Client::connect(server.tls_options()).destroy(key).send();

            // On the pool's own thread: closing would wait for this very request.
            AsyncPool* self = nullptr;
            options.request_hook = [&](const Item&) {
                self->close();
                return Verdict::send();
            };
            auto closing = AsyncPool::open(options, 1);
            self = &closing;
            KMIP_CHECK(says(
                error_of<RefusedError>(
                    [&] { (void)closing.query(query_operations()).get(); }, ErrorKind::Refused),
                "is in a call on this thread"));
            KMIP_CHECK(closing.is_open());
        }},
        {"a_message_of_any_size_can_be_judged", [&] {
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            std::size_t seen = 0;
            client.set_request_hook([&](const Item& message) {
                seen = message.find(Tag::Data)->as_bytes()->size();
                return Verdict::fill(message);
            });
            const std::vector<std::uint8_t> large((std::size_t{16} << 20) + 1);
            (void)client.encrypt("k", large).preview();
            KMIP_CHECK_EQ(seen, large.size());
        }},
    });
}
