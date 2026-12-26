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

int main() {
    auto server = TestServer::start();

    return run_suite("AsyncPool", {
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
                retires.push_back(pool.retire(id));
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
            (void)error_of<InvalidRequestError>(
                [&] { (void)client.send_operation(spec::to_raw(spec::Operation::Get), {}); },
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
            pool.retire(created.unique_identifier.text).get();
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
            (void)error_of<TimeoutError>(
                [&] { (void)raw(query_operations(), stop); }, ErrorKind::Cancelled);
            (void)error_of<TimeoutError>([&] { (void)batched(stop); }, ErrorKind::Cancelled);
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
            KMIP_CHECK(error_of<TimeoutError>([&] { (void)cancelled.get(); }, ErrorKind::Cancelled)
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
            (void)error_of<TimeoutError>(
                [&] { (void)batch.send_async(stopped.get_token()).get(); }, ErrorKind::Cancelled);
            KMIP_CHECK(!batch.send_async().get().get(receipt).operations.empty());
            (void)error_of([&] { (void)batch.send_async(); });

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
            KMIP_CHECK_EQ(pool.size(), std::size_t{0});
        }},
    });
}
