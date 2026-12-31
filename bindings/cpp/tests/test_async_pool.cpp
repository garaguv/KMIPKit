#include "test_harness.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

/// Whether the pool has all its connections: each can be had again.
void all_back(const AsyncPool& pool) {
    for (int i = 0; i < 3000 && pool.in_use() != 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    KMIP_CHECK_EQ(pool.in_use(), std::size_t{0});
    std::vector<AsyncClient> all;
    for (std::size_t i = 0; i < pool.size(); ++i) {
        all.push_back(pool.acquire().get());
    }
    KMIP_CHECK_EQ(pool.in_use(), pool.size());
}

template <typename Call>
ErrorKind kind_of(Call&& call) {
    try {
        call();
    } catch (const Error& failure) {
        return failure.kind();
    }
    return ErrorKind{};
}

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("AsyncPool", {
        {"the_version_is_told_after_closing_too", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            pool.close();
            KMIP_CHECK_EQ(pool.version(), Version::V2_1);
        }},
        {"concurrent_operations_and_shortcuts", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 4);
            KMIP_CHECK(pool.is_open());
            KMIP_CHECK_EQ(pool.version(), Version::V2_1);
            KMIP_CHECK_EQ(pool.size(), std::size_t{4});

            std::vector<std::future<CreateResponse>> futures;
            for (int i = 0; i < 6; ++i) {
                futures.push_back(
                    pool.create_aes_key(256)
                        .name("async-key-" + std::to_string(i))
                        .usage(spec::CryptographicUsageMask::Encrypt |
                               spec::CryptographicUsageMask::Decrypt)
                        .send());
            }

            std::vector<std::string> ids;
            for (auto& f : futures) {
                auto res = f.get();
                KMIP_CHECK(!res.unique_identifier.empty());
                ids.push_back(res.unique_identifier.text);
            }

            std::vector<std::future<DestroyResponse>> retires;
            for (const auto& id : ids) {
                retires.push_back(pool.retire(id, no_longer_used()));
            }
            for (auto& f : retires) {
                auto d = f.get();
                KMIP_CHECK(!d.unique_identifier.empty());
            }
        }},
        {"an_operation_of_a_vendor", [&] {
            // The one the server of the tests has: it answers its payload.
            constexpr std::uint32_t echo = 0x80000001u;
            constexpr std::uint32_t unknown = 0x80000002u;
            const std::vector<Item> hello{Item::text(Tag::Comment, "hello")};
            const auto says_hello = [](const Item& answer) {
                return answer.tag() == Tag::ResponsePayload &&
                       answer.child(Tag::Comment)->as_text() == "hello";
            };
            const auto reason = [](auto&& call) {
                try {
                    call();
                } catch (const ServerError& refused) {
                    return refused.result_reason().value_or(spec::ResultReason{});
                }
                return spec::ResultReason{};
            };
            CallOptions tiny{}; // `small` is a macro of windows.h.
            tiny.header_fields.emplace().maximum_response_size = 64;
            auto client = Client::connect(server.tls_options());
            KMIP_CHECK(says_hello(client.send_operation(echo, hello)));
            (void)error_of<InvalidRequestError>([&] { (void)client.send_operation(0x7FFFFFFFu, {}); },
                ErrorKind::InvalidRequest);
            KMIP_CHECK(
                reason([&] { (void)client.send_operation(unknown, {}); }) ==
                spec::ResultReason::OperationNotSupported);
            KMIP_CHECK(
                reason([&] { (void)client.send_operation(echo, hello, tiny); }) ==
                spec::ResultReason::ResponseTooLarge);

            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            auto batch = client.batch();
            batch.error_continuation(spec::BatchErrorContinuationOption::Continue);
            const auto first = batch.add_operation(echo, hello);
            const auto refused = batch.add_operation(unknown, {});
            const auto query = batch.add(q);
            const auto results = batch.send();
            KMIP_CHECK(says_hello(results.get(first)));
            KMIP_CHECK(
                reason([&] { (void)results.get(refused); }) ==
                spec::ResultReason::OperationNotSupported);
            KMIP_CHECK(!results.get(query).operations.empty());
            KMIP_CHECK(says_hello(results.payload(first)));
            (void)error_of<InvalidArgumentError>([&] { (void)results.payload(query); });
            KMIP_CHECK(
                reason([&] { (void)results.payload(refused); }) ==
                spec::ResultReason::OperationNotSupported);
            auto another = client.batch();
            const auto foreign = another.add_operation(echo, hello);
            (void)error_of<InvalidArgumentError>([&] { (void)results.payload(foreign); });

            // What the connection says, a call says over it.
            auto careful_options = server.tls_options();
            careful_options.header_fields = tiny.header_fields;
            auto careful = Client::connect(careful_options);
            KMIP_CHECK(
                reason([&] { (void)careful.send_operation(echo, hello); }) ==
                spec::ResultReason::ResponseTooLarge);
            CallOptions large{};
            large.header_fields.emplace().maximum_response_size = 100'000;
            KMIP_CHECK(says_hello(careful.send_operation(echo, hello, large)));

            auto pool = AsyncPool::open(server.tls_options(), 2);
            KMIP_CHECK(says_hello(pool.send_operation(echo, hello).get()));
            KMIP_CHECK(
                reason([&] { (void)pool.send_operation(unknown, {}).get(); }) ==
                spec::ResultReason::OperationNotSupported);
        }},
        {"a_payload_of_the_program_for_an_operation_of_kmip", [&] {
            constexpr auto discover = spec::to_raw(spec::Operation::DiscoverVersions);
            const auto versions = [](const Item& answer) {
                return answer.child(Tag::ProtocolVersion) != nullptr;
            };
            auto client = Client::connect(server.tls_options());
            auto pool = AsyncPool::open(server.tls_options(), 1);
            KMIP_CHECK(versions(client.send_operation(discover, {})));
            KMIP_CHECK(versions(pool.send_operation(discover, {}).get()));
            auto batch = client.batch();
            const auto asked = batch.add_operation(discover, {});
            // One the version of the connection does not have.
            const auto refused = error_of<InvalidRequestError>([&] { (void)batch.add_operation(spec::to_raw(spec::Operation::Deactivate), {}); },
                ErrorKind::InvalidRequest);
            KMIP_CHECK(refused.is_not_in_version());
            KMIP_CHECK(versions(batch.send().get(asked)));
        }},
        {"the_payload_of_every_answer_when_asked", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            auto batch = pool.batch();
            batch.keep_payloads(true);
            const auto asked = batch.add(DiscoverVersionsRequest{});
            const auto results = batch.send_async().get();
            // Sent, it does not change.
            (void)error_of<InvalidRequestError>(
                [&] { batch.keep_payloads(false); }, ErrorKind::InvalidRequest);
            KMIP_CHECK(!results.get(asked).protocol_versions.empty());
            KMIP_CHECK(results.payload(asked).child(Tag::ProtocolVersion) != nullptr);
        }},
        {"a_message_already_encoded", [&] {
            const auto query = Item::structure(Tag::RequestMessage, {
                Item::structure(Tag::RequestHeader, {
                    Item::structure(Tag::ProtocolVersion, {
                        Item::integer(Tag::ProtocolVersionMajor, 2),
                        Item::integer(Tag::ProtocolVersionMinor, 1)}),
                    Item::integer(Tag::BatchCount, 1)}),
                Item::structure(Tag::BatchItem, {
                    Item::enumeration(Tag::Operation, spec::to_raw(spec::Operation::Query)),
                    Item::structure(Tag::RequestPayload, {})})}).encode(Encoding::Ttlv);
            const auto answered = [](const Secret& answer) {
                return Item::decode(Encoding::Ttlv, answer.span()).tag() == Tag::ResponseMessage;
            };
            auto client = Client::connect(server.tls_options());
            auto pool = AsyncPool::open(server.tls_options(), 1);
            CallOptions limited{};
            limited.exchange_timeout = std::chrono::seconds(30);
            KMIP_CHECK(answered(client.exchange(query)));
            KMIP_CHECK(answered(client.exchange(query, limited)));
            KMIP_CHECK(answered(pool.exchange(query).get()));
            CallOptions named{};
            named.client_correlation_value = "order-1";
            (void)error_of<InvalidRequestError>(
                [&] { (void)client.exchange(query, named); }, ErrorKind::InvalidRequest);
            client.set_request_hook([](const Item&) { return Verdict::refuse("nothing leaves"); });
            KMIP_CHECK_EQ(kind_of([&] { (void)client.exchange(query); }), ErrorKind::Refused);
        }},
        {"one_connection_kept_for_several_requests", [&] {
            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            auto options = server.tls_options();
            options.pool_wait = std::chrono::milliseconds(50);
            auto pool = AsyncPool::open(options, 1);
            auto kept = pool.acquire().get();
            KMIP_CHECK_EQ(pool.in_use(), std::size_t{1});
            KMIP_CHECK_EQ(kept.size(), std::size_t{1});
            KMIP_CHECK_EQ(kept.version(), pool.version());
            // What is changed on it is its own.
            std::atomic<int> traced{0};
            kept.set_trace([&](const TraceEvent&) { ++traced; });
            types::CredentialUsernameAndPassword eva{};
            eva.username = "eva";
            eva.password = Secret("hunter2");
            kept.add_credential(eva.to_item());
            auto first = kept.query(q);
            auto second = kept.query(q);
            KMIP_CHECK(!first.get().operations.empty());
            KMIP_CHECK(!second.get().operations.empty());
            auto batch = kept.batch();
            const auto asked = batch.add(q);
            KMIP_CHECK(!batch.send_async().get().get(asked).operations.empty());
            KMIP_CHECK(kept.preview_request(q).find("Credential") != std::string::npos);
            KMIP_CHECK(pool.preview_request(q).find("Credential") == std::string::npos);
            KMIP_CHECK(traced > 0);

            // The only connection is taken, for the pool and for the client.
            KMIP_CHECK_EQ(kind_of([&] { (void)pool.acquire().get(); }), ErrorKind::PoolTimeout);
            KMIP_CHECK_EQ(kind_of([&] { (void)kept.acquire().get(); }), ErrorKind::InvalidArgument);

            kept.close();
            kept.close();
            KMIP_CHECK(!kept.is_open());
            (void)error_of<ClosedError>([&] { (void)kept.query(q).get(); });
            const int before = traced;
            KMIP_CHECK(!pool.query(q).get().operations.empty());
            KMIP_CHECK_EQ(traced.load(), before);
            all_back(pool);

            // From a function the library calls; and closing the pool closes those it lent.
            auto ended = std::make_shared<std::promise<void>>();
            auto wait = ended->get_future();
            pool.acquire_then(
                {},
                [ended](AsyncClient client) {
                    client.close();
                    ended->set_value();
                },
                [ended](std::exception_ptr why) { ended->set_exception(why); });
            wait.get();
            all_back(pool);
            auto last = pool.acquire().get();
            auto under_way = last.query(q);
            pool.close();
            KMIP_CHECK(!last.is_open());
            KMIP_CHECK(!under_way.get().operations.empty());
            (void)error_of<ClosedError>([&] { (void)pool.acquire().get(); });
        }},
        {"a_client_nobody_waits_for_goes_back", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 2);
            for (int turn = 0; turn < 200; ++turn) {
                std::stop_source stop;
                auto asked = pool.acquire(stop.get_token());
                if (turn % 2 == 0) {
                    std::this_thread::sleep_for(std::chrono::microseconds(turn));
                }
                stop.request_stop();
                if (turn % 3 == 0) {
                    continue; // The future is dropped, with what it is given.
                }
                try {
                    KMIP_CHECK(asked.get().is_open());
                } catch (const CancelledError&) { // It was still waiting.
                }
            }
            all_back(pool);
        }},
        {"send_raw_validate_preview_detect_profile_and_async_batch", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 2);

            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            pool.validate_request(q);
            KMIP_CHECK(!pool.preview_request(q).empty());

            auto raw_item = pool.send_raw(q).get();
            KMIP_CHECK(!raw_item.empty());

            auto detected = pool.detect_profile().get();
            KMIP_CHECK(!detected.text.empty());

            auto batch = pool.batch();
            auto r1 = batch.add(pool.create_aes_key(128).name("async-batch-key").into_request());
            auto r2 = batch.add_activate({.unique_identifier = Batch::id_placeholder()});
            auto results = batch.send_async().get();
            KMIP_CHECK_EQ(results.count(), std::size_t{2});
            auto created = results.get(r1);
            auto activated = results.get(r2);
            KMIP_CHECK_EQ(created.unique_identifier.text, activated.unique_identifier.text);
            pool.retire(created.unique_identifier.text, no_longer_used()).get();
        }},
        {"answers_given_to_a_function", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            const auto raw = [&](const auto& request, std::stop_token stop) {
                std::promise<Item> answer;
                pool.send_raw_then(
                    request, {}, stop,
                    [&](Item payload) { answer.set_value(std::move(payload)); },
                    [&](std::exception_ptr why) { answer.set_exception(std::move(why)); });
                return answer.get_future().get();
            };
            KMIP_CHECK(raw(query_operations(), {}).find(Tag::Operation) != nullptr);
            const auto batched = [&](std::stop_token stop) {
                auto batch = pool.batch();
                const auto receipt = batch.add(query_operations());
                std::promise<std::size_t> operations;
                batch.send_async_then(
                    stop,
                    [&](BatchResults results) {
                        operations.set_value(results.get(receipt).operations.size());
                    },
                    [&](std::exception_ptr why) { operations.set_exception(std::move(why)); });
                return operations.get_future().get();
            };
            KMIP_CHECK(batched({}) != 0);

            // A batch that its own function destroys, and a function that throws: the thread of
            // the library goes on, and answers the next.
            auto owned = std::make_unique<Batch>(pool.batch());
            (void)owned->add(query_operations());
            std::promise<void> destroyed;
            owned->send_async_then(
                {},
                [&](BatchResults) {
                    owned.reset();
                    destroyed.set_value();
                    throw std::runtime_error("thrown by a function given for an answer");
                },
                [&](std::exception_ptr why) { destroyed.set_exception(std::move(why)); });
            destroyed.get_future().get();
            KMIP_CHECK(batched({}) != 0);
            // Without one of the two functions nothing is sent.
            (void)error_of<LibraryError>(
                [&] { pool.send_raw_then(query_operations(), {}, {}, {}, [](std::exception_ptr) {}); },
                ErrorKind::InvalidArgument);
            auto unsent = pool.batch();
            (void)unsent.add(query_operations());
            (void)error_of<LibraryError>(
                [&] { unsent.send_async_then({}, [](BatchResults) {}, {}); },
                ErrorKind::InvalidArgument);
            KMIP_CHECK_EQ(unsent.send_async().get().count(), std::size_t{1});

            std::stop_source stopped;
            stopped.request_stop();
            const auto stop = stopped.get_token();
            (void)error_of<CancelledError>(
                [&] { (void)raw(query_operations(), stop); }, ErrorKind::Cancelled);
            (void)error_of<CancelledError>([&] { (void)batched(stop); }, ErrorKind::Cancelled);
            // What cannot be written, and a refusal of the server.
            const DestroyRequest unwritable{.unique_identifier = Id::of(std::string("a\0b", 3))};
            (void)error_of<Error>([&] { (void)raw(unwritable, {}); });
            const DestroyRequest missing{.unique_identifier = Id::of("no-such-key")};
            (void)error_of<ServerError>([&] { (void)raw(missing, {}); }, ErrorKind::Server);
        }},
        {"cancelled_stop_token_and_closed_pool", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 2);

            std::stop_source src;
            src.request_stop();
            auto cancelled_future = pool.discover_versions({}, {}, src.get_token());
            bool threw_cancel = false;
            try {
                (void)cancelled_future.get();
            } catch (const Error& err) {
                threw_cancel = (err.kind() == ErrorKind::Cancelled);
            }
            KMIP_CHECK(threw_cancel);
            // The token comes first, also when the request could not be written.
            const DestroyRequest unwritable{.unique_identifier = Id::of(std::string("a\0b", 3))};
            auto cancelled = pool.destroy(unwritable, {}, src.get_token());
            KMIP_CHECK(error_of<CancelledError>(
                           [&] { (void)cancelled.get(); }, ErrorKind::Cancelled)
                           .nothing_was_sent());

            pool.close();
            KMIP_CHECK(!pool.is_open());
            auto closed_future = pool.discover_versions({});
            bool threw_closed = false;
            try {
                (void)closed_future.get();
            } catch (const Error& err) {
                threw_closed = (err.kind() == ErrorKind::InvalidArgument);
            }
            KMIP_CHECK(threw_closed);
        }},
        {"a_batch_follows_its_moved_pool_and_keeps_what_was_not_sent", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            auto batch = pool.batch();
            auto receipt = batch.add(query_operations());
            auto moved = std::move(pool);

            std::stop_source stopped;
            stopped.request_stop();
            (void)error_of<CancelledError>(
                [&] { (void)batch.send_async(stopped.get_token()).get(); }, ErrorKind::Cancelled);
            KMIP_CHECK(!batch.send_async().get().get(receipt).operations.empty());
            (void)error_of<InvalidRequestError>([&] { (void)batch.send_async().get(); }, ErrorKind::InvalidRequest);

            auto late = moved.batch();
            (void)late.add(query_operations());
            moved.close();
            (void)error_of([&] { (void)late.send_async().get(); });
            (void)error_of([&] { (void)late.send_async().get(); });
        }},
        {"what_cannot_be_sent_is_an_error_of_the_future", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            CallOptions call{};
            call.extensions = {Item{}};
            auto answer = pool.send(query_operations(), call);
            (void)error_of<InvalidArgumentError>(
                [&] { (void)answer.get(); }, ErrorKind::InvalidArgument);
            const DestroyRequest unwritable{.unique_identifier = Id::of(std::string("a\0b", 3))};
            auto typed = pool.destroy(unwritable);
            auto raw = pool.send_raw(unwritable);
            (void)error_of<Error>([&] { (void)typed.get(); });
            (void)error_of<Error>([&] { (void)raw.get(); });
        }},
        {"closing_waits_for_answers_and_not_for_itself", [&] {
            AsyncPool* self = nullptr;
            std::atomic<int> refused{0};
            auto options = server.tls_options();
            options.trace = [&](const TraceEvent&) {
                if (self != nullptr) {
                    (void)error_of([&] { self->close(); });
                    refused.fetch_add(1);
                }
            };
            auto pool = AsyncPool::open(options, 2);
            self = &pool;
            KMIP_CHECK(!pool.query(query_operations()).get().operations.empty());
            KMIP_CHECK(refused.load() >= 1);

            // Every request is answered or refused, whatever closes meanwhile.
            std::vector<std::thread> senders;
            for (int i = 0; i < 4; ++i) {
                senders.emplace_back([&] {
                    for (int n = 0; n < 25; ++n) {
                        try {
                            (void)pool.query(query_operations()).get();
                        } catch (const LibraryError&) {
                        }
                        (void)pool.in_flight();
                    }
                });
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            pool.close();
            pool.close();
            for (auto& sender : senders) {
                sender.join();
            }
            KMIP_CHECK_EQ(pool.idle(), std::size_t{0});
        }},
    });
}
