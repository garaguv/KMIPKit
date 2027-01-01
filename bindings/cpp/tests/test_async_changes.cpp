#include "test_harness.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <kmipkit/vendors/cosmian.hpp>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

Item user(std::string_view name) {
    return Structures::username_password_credential(name, "secret");
}

/// What the echo server was sent: it answers every request with its text.
std::string written(AsyncPool& pool, const CallOptions& call = {}) {
    auto request =
        pool.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).usage(spec::CryptographicUsageMask::Encrypt).into_request();
    auto answer = pool.send(request, call);
    try {
        (void)answer.get();
    } catch (const ServerError& error) {
        return std::string(error.result_message());
    }
    throw AssertionFailed("the echo server did not answer with the request");
}

bool has(std::string_view text, std::string_view part) {
    return text.find(part) != std::string_view::npos;
}

template <typename Condition>
void wait_for(const char* what, Condition&& condition) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > end) {
            throw AssertionFailed(std::string("waited too long: ") + what);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

/// Says to stop however its block ends: the futures of `std::async`, made before it, wait
/// for their functions.
struct Stops {
    std::atomic<bool>& stop;
    ~Stops() { stop = true; }
};

/// A count that says whether the function that holds it is still kept.
using Count = std::shared_ptr<std::atomic<int>>;

Count count() { return std::make_shared<std::atomic<int>>(0); }

TraceCallback counting(Count events) {
    return [events = std::move(events)](const TraceEvent&) { events->fetch_add(1); };
}

/// A hook that counts in `asked`, and keeps `held`.
RequestHook judge(std::atomic<int>& asked, Verdict verdict, Count held = nullptr) {
    return [&asked, verdict = std::move(verdict), held = std::move(held)](const Item&) {
        asked.fetch_add(1);
        return verdict;
    };
}

bool all_gone(const std::vector<std::weak_ptr<std::atomic<int>>>& given) {
    return std::all_of(
        given.begin(), given.end(), [](const auto& one) { return one.expired(); });
}

/// What a `Carried` saw, which outlives it.
struct Seen {
    std::mutex mutex;
    std::vector<std::string> requests;
    std::atomic<int> closed{0};
    std::atomic<int> destroyed{0};

    std::size_t size() {
        const std::lock_guard<std::mutex> lock(mutex);
        return requests.size();
    }
    std::string at(std::size_t index) {
        const std::lock_guard<std::mutex> lock(mutex);
        return requests.at(index);
    }
    std::string last() { return at(size() - 1); }
};

using Answer = std::function<void(std::vector<std::uint8_t>, AsyncReply)>;

void answer_now(const std::vector<std::uint8_t>& request, const AsyncReply& reply) {
    reply.set(respond(Handler{}, request).response);
}

/// Answers each request as `answer` does, and notes what it is asked.
class Carried : public AsyncTransport {
public:
    explicit Carried(std::shared_ptr<Seen> seen, Answer answer = answer_now)
        : seen_(std::move(seen)), answer_(std::move(answer)) {}
    ~Carried() override { seen_->destroyed.fetch_add(1); }

    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        {
            const std::lock_guard<std::mutex> lock(seen_->mutex);
            seen_->requests.emplace_back(request.begin(), request.end());
        }
        answer_({request.begin(), request.end()}, std::move(reply));
    }
    void close() noexcept override { seen_->closed.fetch_add(1); }

private:
    std::shared_ptr<Seen> seen_;
    Answer answer_;
};

/// Closes the client that goes over it, in what it is asked.
class ClosesItsClient : public Carried {
public:
    using Carried::Carried;
    std::function<void()> in_tls, in_close;

    [[nodiscard]] std::optional<TlsDetails> tls_details() const override {
        if (in_tls) {
            in_tls();
        }
        return TlsDetails{.version = "TLSv1.3"};
    }
    void close() noexcept override {
        Carried::close();
        if (in_close) {
            in_close();
        }
    }
};

/// Keeps a request until it is told to answer it.
struct Held {
    std::promise<std::pair<std::vector<std::uint8_t>, AsyncReply>> asked;
    Answer answer = [this](std::vector<std::uint8_t> request, AsyncReply reply) {
        asked.set_value({std::move(request), std::move(reply)});
    };
};

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("AsyncChanges", {
        {"what_is_changed_reaches_the_server_in_the_next_request", [&] {
            auto options = server.tls_options(server.echo_port);
            options.version = Version::V2_1;
            options.encoding = Encoding::Json;
            auto pool = AsyncPool::open(options, 2);
            KMIP_CHECK(!has(written(pool), "anastasia"));
            pool.add_credential(user("anastasia"));
            KMIP_CHECK(has(written(pool), "anastasia"));
            KMIP_CHECK(pool.remove_credential(user("anastasia")));
            KMIP_CHECK(!pool.remove_credential(user("anastasia")));
            KMIP_CHECK(!has(written(pool), "anastasia"));
            (void)error_of<InvalidArgumentError>([&] { pool.add_credential(Item{}); });

            KMIP_CHECK(has(written(pool), "\"value\":\"Encrypt\""));
            Settings numbers{};
            numbers.mask_names = MaskNames::Number;
            pool.set_settings(numbers);
            KMIP_CHECK(!has(written(pool), "\"value\":\"Encrypt\""));
            pool.set_settings({.unreadable_attributes = UnreadableAttributes::Keep});
            // What is not said stays as it was.
            KMIP_CHECK(pool.settings().mask_names == MaskNames::Number);
            KMIP_CHECK(pool.settings().unreadable_attributes == UnreadableAttributes::Keep);

            // The names of a vendor are written once it is told.
            CallOptions call{};
            call.extension_names = ExtensionNames::ByName;
            call.extensions = {Item::structure(vendors::cosmian::Tag::CertificateAttributes)};
            KMIP_CHECK(!has(written(pool, call), "CertificateAttributes"));
            pool.add_vendor(Vendor::of("cosmian"));
            KMIP_CHECK(has(written(pool, call), "CertificateAttributes"));
            (void)error_of<InvalidArgumentError>(
                [&] { pool.add_vendor(Vendor::of("nobody we know")); });

            pool.close();
            (void)error_of([&] { pool.add_credential(user("ana")); });
            (void)error_of([&] { (void)pool.settings(); });
            (void)error_of([&] { pool.set_trace({}); });
            (void)error_of([&] { pool.set_request_hook({}); });
        }},
        {"attributes_that_cannot_be_read_are_kept_once_told", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            const Id id = pool.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().get().unique_identifier;
            GetAttributesRequest request{};
            request.unique_identifier = id;
            bool failed = false;
            try {
                (void)pool.get_attributes(request).get();
            } catch (const Error&) {
                failed = true;
            }
            KMIP_CHECK(failed);
            pool.set_settings({.unreadable_attributes = UnreadableAttributes::Keep});
            KMIP_CHECK_EQ(
                pool.get_attributes(request).get().info.unread_attributes.size(),
                std::size_t{1});
            DestroyRequest destroy{};
            destroy.unique_identifier = id;
            (void)pool.destroy(destroy).get();
        }},
        {"the_trace_changes_while_requests_run", [&] {
            const Count first = count();
            auto options = server.tls_options();
            options.trace = counting(first);
            auto pool = AsyncPool::open(options, 2);
            (void)pool.discover_versions({}).get();
            KMIP_CHECK(first->load() > 0);

            std::atomic<bool> stop{false};
            std::vector<std::future<void>> asking;
            for (int i = 0; i < 3; ++i) {
                asking.push_back(std::async(std::launch::async, [&] {
                    // The next is sent before this one is answered: there is always one.
                    auto before = pool.discover_versions({});
                    while (!stop) {
                        auto next = pool.discover_versions({});
                        (void)before.get();
                        before = std::move(next);
                    }
                    (void)before.get();
                }));
            }
            const Stops stops{stop};
            std::vector<std::weak_ptr<std::atomic<int>>> replaced;
            for (int i = 0; i < 40; ++i) {
                Count events = count();
                replaced.push_back(events);
                pool.set_trace(counting(std::move(events)));
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            const Count last = count();
            pool.set_trace(counting(last));
            wait_for("the replaced traces are let go", [&] { return all_gone(replaced); });
            wait_for("the last trace is called", [&] { return last->load() > 0; });
            stop = true;
            for (auto& one : asking) {
                one.get();
            }
            pool.set_trace({});
            wait_for("nothing in flight", [&] { return pool.in_flight() == 0; });
            const int seen = last->load();
            const int before = first->load();
            (void)pool.discover_versions({}).get();
            KMIP_CHECK_EQ(last->load(), seen);
            KMIP_CHECK_EQ(first->load(), before);
            KMIP_CHECK_EQ(last.use_count(), 1L);
        }},
        {"a_client_has_the_trace_of_when_it_was_lent", [&] {
            auto pool = AsyncPool::open(server.tls_options(), 1);
            auto one = pool.acquire().get();
            auto waiting = pool.acquire();
            const Count second = count();
            pool.set_trace(counting(second));
            one.close();
            auto client = waiting.get();
            // What the pool is given later is not kept by the client.
            std::vector<std::weak_ptr<std::atomic<int>>> replaced;
            for (int i = 0; i < 20; ++i) {
                Count events = count();
                replaced.push_back(events);
                pool.set_trace(counting(std::move(events)));
            }
            pool.set_trace({});
            wait_for("the replaced traces are let go", [&] { return all_gone(replaced); });
            const int before = second->load();
            (void)client.query(query_operations()).get();
            KMIP_CHECK(second->load() > before);
            client.close();
            wait_for("its own is let go", [&] { return second.use_count() == 1; });
        }},
        {"the_program_may_move_the_pool_while_its_request_is_made", [&] {
            Held held;
            auto pool = AsyncPool::over(
                std::make_unique<Carried>(std::make_shared<Seen>(), held.answer), Version::V2_1);
            auto other = AsyncPool::open(server.tls_options(), 1);
            pool.set_trace([](const TraceEvent&) {});
            set_trace_context(
                {[&]() -> std::shared_ptr<void> {
                     std::swap(pool, other);
                     return nullptr;
                 },
                 {}});
            std::stop_source stop;
            auto query = pool.query(query_operations(), {}, stop.get_token());
            set_trace_context({});
            auto [request, reply] = held.asked.get_future().get();
            stop.request_stop();
            KMIP_CHECK(query.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
            (void)error_of<CancelledError>([&] { (void)query.get(); }, ErrorKind::Cancelled);
            answer_now(request, reply);
        }},
        {"the_hook_changes_while_requests_run", [&] {
            std::atomic<int> asked{0};
            std::atomic<int> refusals{0};
            auto options = server.tls_options();
            options.request_hook = judge(asked, Verdict::send());
            auto pool = AsyncPool::open(options, 2);

            std::atomic<bool> stop{false};
            // It asks the hook on its own thread, while this one replaces it.
            auto checking = std::async(std::launch::async, [&] {
                int checks = 0;
                while (!stop) {
                    pool.validate_request(DiscoverVersionsRequest{});
                    (void)pool.preview_request(DiscoverVersionsRequest{});
                    checks += 2;
                }
                return checks;
            });
            const Stops stops{stop};
            std::vector<std::weak_ptr<std::atomic<int>>> replaced;
            std::vector<std::future<DiscoverVersionsResponse>> sent;
            for (int i = 0; i < 40; ++i) {
                for (int j = 0; j < 4; ++j) {
                    sent.push_back(pool.discover_versions({}));
                }
                Count held = count();
                replaced.push_back(held);
                pool.set_request_hook(judge(asked, Verdict::send(), std::move(held)));
            }
            for (auto& one : sent) {
                (void)one.get();
            }
            stop = true;
            const int checks = checking.get();
            // Each was judged once, whichever hook the pool had.
            KMIP_CHECK_EQ(asked.load(), static_cast<int>(sent.size()) + checks);

            pool.set_request_hook(judge(refusals, Verdict::refuse("not now")));
            wait_for("the replaced hooks are let go", [&] { return all_gone(replaced); });
            const auto refused = error_of<RefusedError>(
                [&] { (void)pool.discover_versions({}).get(); }, ErrorKind::Refused);
            KMIP_CHECK(has(refused.message(), "not now"));
            pool.set_request_hook({});
            (void)pool.discover_versions({}).get();
            KMIP_CHECK_EQ(refusals.load(), 1);
        }},
        {"many_replaced_while_one_request_waits", [&] {
            Held held;
            auto pool = AsyncPool::over(
                std::make_unique<Carried>(std::make_shared<Seen>(), held.answer), Version::V2_1);
            auto query = pool.query(query_operations());
            auto [request, reply] = held.asked.get_future().get();
            std::vector<std::weak_ptr<std::atomic<int>>> replaced;
            for (int i = 0; i < 200000; ++i) {
                Count events = count();
                if (i % 1000 == 0) {
                    replaced.push_back(events);
                }
                pool.set_trace(counting(std::move(events)));
            }
            pool.set_trace({});
            answer_now(request, reply);
            (void)query.get();
            wait_for("the replaced traces are let go", [&] { return all_gone(replaced); });
        }},
        {"only_what_could_wait_for_itself_cannot_close_a_pool", [&] {
            auto unrelated = AsyncPool::open(server.tls_options(), 1);
            auto client = Client::connect(server.tls_options());
            client.set_trace([&](const TraceEvent&) { unrelated.close(); });
            (void)client.query(query_operations());
            KMIP_CHECK(!unrelated.is_open());

            std::atomic<int> refused{0};
            std::atomic<AsyncPool*> open{nullptr};
            auto options = server.tls_options();
            const RequestHook hook = [&](const Item&) {
                if (AsyncPool* own = open.load()) {
                    (void)error_of([&] { own->close(); });
                    refused.fetch_add(1);
                }
                return Verdict::send();
            };
            options.request_hook = hook;
            auto pool = AsyncPool::open(options, 1);
            open = &pool;
            // On this thread, then on the library's.
            for (int given = 0; given < 2; ++given) {
                pool.validate_request(query_operations());
                (void)pool.preview_request(query_operations());
                (void)pool.query(query_operations()).get();
                pool.set_request_hook(hook);
            }
            KMIP_CHECK_EQ(refused.load(), 6);
            pool.close();
        }},
        {"a_logger_does_not_close_a_pool", [&] {
            auto pool = AsyncPool::over(std::make_unique<Carried>(std::make_shared<Seen>()), Version::V2_1);
            std::atomic<int> refused{0};
            std::atomic<int> closed{0};
            set_logger(LogLevel::Trace, [&](const LogRecord&) {
                try {
                    pool.close();
                    closed.fetch_add(1);
                } catch (const LibraryError&) {
                    refused.fetch_add(1);
                }
            });
            auto query = pool.query(query_operations());
            if (query.wait_for(std::chrono::seconds(20)) != std::future_status::ready) {
                // Not a failed check: what this destroys would wait for that line.
                std::fputs("a logger that closes the pool waits for itself\n", stderr);
                std::abort();
            }
            (void)query.get();
            set_logger(LogLevel::Off);
            KMIP_CHECK(refused.load() > 0);
            KMIP_CHECK_EQ(closed.load(), 0);
            pool.close();
        }},
        {"the_hook_of_a_pool_over_a_transport", [&] {
            const auto seen = std::make_shared<Seen>();
            auto pool = AsyncPool::over(std::make_unique<Carried>(seen), Version::V2_1);
            std::atomic<int> kept_open{0};
            pool.set_request_hook([&](const Item&) -> Verdict {
                (void)error_of([&] { pool.close(); });
                kept_open.fetch_add(1);
                throw std::runtime_error("read only");
            });
            // It cannot close its pool, and a hook that throws refuses.
            const auto refused = error_of<RefusedError>(
                [&] { (void)pool.query(query_operations()).get(); }, ErrorKind::Refused);
            KMIP_CHECK(has(refused.message(), "read only"));
            KMIP_CHECK_EQ(kept_open.load(), 1);
            KMIP_CHECK_EQ(seen->size(), std::size_t{0});

            pool.set_request_hook([](const Item& message) {
                Item filled = message;
                Item* attributes = filled.find(Tag::Attributes);
                KMIP_CHECK(attributes != nullptr);
                attributes->add(Item::text(Tag::ObjectGroup, "by-policy"));
                return Verdict::fill(std::move(filled));
            });
            // The handler makes no keys: what it was sent is what counts.
            const auto create = [&] { (void)pool.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().get(); };
            (void)error_of<ServerError>(create, ErrorKind::Server);
            KMIP_CHECK(has(seen->at(0), "by-policy"));
            pool.set_request_hook({});
            (void)error_of<ServerError>(create, ErrorKind::Server);
            KMIP_CHECK(!has(seen->at(1), "by-policy"));
        }},
        {"the_functions_of_a_pool_that_fails_are_let_go", [&] {
            std::atomic<int> asked{0};
            const Count trace = count();
            const Count hook = count();
            ClientOptions options{};
            options.host = "localhost";
            options.port = std::uint16_t{1};
            options.trace = counting(trace);
            options.request_hook = judge(asked, Verdict::send(), hook);
            bool failed = false;
            try {
                (void)AsyncPool::open(options, 1);
            } catch (const Error&) {
                failed = true;
            }
            KMIP_CHECK(failed);
            options = {};
            KMIP_CHECK_EQ(trace.use_count(), 1L);
            KMIP_CHECK_EQ(hook.use_count(), 1L);
        }},
        {"a_request_in_flight_keeps_the_trace_it_had", [&] {
            const Count old = count();
            const Count changed = count();
            Held held;
            auto pool = AsyncPool::over(
                std::make_unique<Carried>(std::make_shared<Seen>(), held.answer), Version::V2_1);
            pool.set_trace(counting(old));
            auto query = pool.query(query_operations());
            auto [request, reply] = held.asked.get_future().get();
            const int before = old->load();
            pool.set_trace(counting(changed));
            KMIP_CHECK(old.use_count() > 1L);
            answer_now(request, reply);
            (void)query.get();
            KMIP_CHECK(old->load() > before);
            KMIP_CHECK_EQ(changed->load(), 0);
            KMIP_CHECK_EQ(old.use_count(), 1L);
        }},
        {"what_takes_the_context_may_put_another_batch_in_place_of_the_one_being_sent", [&] {
            auto pool = AsyncPool::over(std::make_unique<Carried>(std::make_shared<Seen>()), Version::V2_1);
            pool.set_trace([](const TraceEvent&) {});
            auto batch = pool.batch();
            const auto first = batch.add(query_operations());
            set_trace_context(
                {[&]() -> std::shared_ptr<void> {
                     batch = pool.batch();
                     return nullptr;
                 },
                 [](const std::shared_ptr<void>&) -> std::shared_ptr<void> { return nullptr; }});
            auto results = batch.send_async();
            set_trace_context({});
            (void)results.get().get(first);
            // The one it put there is of the program.
            const auto receipt = batch.add(query_operations());
            (void)batch.send_async().get().get(receipt);
        }},
        {"the_trace_of_a_request_runs_as_where_it_was_made", [&] {
            // What a tracing library keeps as current: here, a number of the thread.
            static thread_local int current = 0;
            const auto taken = std::make_shared<std::atomic<int>>(0);
            set_trace_context(
                {[taken]() -> std::shared_ptr<void> {
                     taken->fetch_add(1);
                     return std::make_shared<int>(current);
                 },
                 [](const std::shared_ptr<void>& made) -> std::shared_ptr<void> {
                     const int before =
                         std::exchange(current, *std::static_pointer_cast<int>(made));
                     return {nullptr, [before](void*) { current = before; }};
                 }});
            auto pool = AsyncPool::over(std::make_unique<Carried>(std::make_shared<Seen>()), Version::V2_1);
            // Without a trace nothing is taken.
            current = 7;
            (void)pool.query(query_operations()).get();
            KMIP_CHECK_EQ(taken->load(), 0);

            std::mutex mutex;
            std::vector<int> calls;
            std::vector<int> cancelled;
            int wrong = 0;
            int in_the_answer = 0;
            int chained = 0;
            pool.set_trace([&](const TraceEvent& event) {
                const std::lock_guard<std::mutex> lock(mutex);
                // Every event of a request, not only its end.
                wrong += current == 0 ? 1 : 0;
                if (event.kind == EventKind::Call) {
                    (event.error_kind == ErrorKind::Ok ? calls : cancelled).push_back(current);
                }
            });
            // Two requests in flight, made under different numbers: each has its own.
            current = 11;
            auto first = pool.query(query_operations());
            current = 22;
            auto second = pool.query(query_operations());
            // What the program is given with the answer runs as where the request was made, and so
            // does the request it makes there.
            current = 33;
            std::promise<void> ended;
            const auto request = query_operations();
            pool.send_raw_then(
                request, {}, {},
                [&](const Item&) {
                    in_the_answer = current;
                    pool.send_raw_then(
                        request, {}, {},
                        [&](const Item&) {
                            chained = current;
                            ended.set_value();
                        },
                        [&](const std::exception_ptr&) { ended.set_value(); });
                },
                [&](const std::exception_ptr&) { ended.set_value(); });
            current = 0;
            (void)first.get();
            (void)second.get();
            ended.get_future().get();
            KMIP_CHECK_EQ(in_the_answer, 33);
            KMIP_CHECK_EQ(chained, 33);
            // The thread of the program is as it was.
            KMIP_CHECK_EQ(current, 0);
            KMIP_CHECK_EQ(taken->load(), 4);
            {
                const std::lock_guard<std::mutex> lock(mutex);
                KMIP_CHECK_EQ(wrong, 0);
                KMIP_CHECK(calls == (std::vector<int>{11, 22, 33, 33}));
            }

            // A request stopped under way ends as a call that was cancelled, where it was made.
            Held held;
            auto slow = AsyncPool::over(
                std::make_unique<Carried>(std::make_shared<Seen>(), held.answer), Version::V2_1);
            slow.set_trace([&](const TraceEvent& event) {
                const std::lock_guard<std::mutex> lock(mutex);
                if (event.kind == EventKind::Call) {
                    KMIP_CHECK(to_string(event.error_kind) == "CANCELLED");
                    cancelled.push_back(current);
                }
            });
            std::stop_source stop;
            current = 44;
            auto sent = slow.query(query_operations(), {}, stop.get_token());
            current = 0;
            auto [asked, reply] = held.asked.get_future().get();
            stop.request_stop();
            (void)error_of<CancelledError>([&] { (void)sent.get(); }, ErrorKind::Cancelled);
            {
                const std::lock_guard<std::mutex> lock(mutex);
                KMIP_CHECK(cancelled == (std::vector<int>{44}));
            }
            slow.close();
            answer_now(asked, reply);

            // Taken away, nothing is taken any more.
            set_trace_context({});
            current = 55;
            (void)pool.query(query_operations()).get();
            current = 0;
            KMIP_CHECK_EQ(taken->load(), 5);
            const std::lock_guard<std::mutex> lock(mutex);
            KMIP_CHECK_EQ(calls.back(), 0);
        }},
        {"a_trace_context_may_destroy_the_pool_and_not_close_it", [&] {
            Held held;
            std::unique_ptr<AsyncPool> pool;
            bool refused = false;
            std::atomic<bool> destroy{false};
            std::atomic<int> destroyed{0};
            set_trace_context(
                {[&]() -> std::shared_ptr<void> {
                     (void)error_of<InvalidArgumentError>([&] { pool->close(); });
                     refused = true;
                     return nullptr;
                 },
                 [&](const std::shared_ptr<void>&) -> std::shared_ptr<void> {
                     if (destroy.exchange(false)) {
                         pool.reset();
                         destroyed.fetch_add(1);
                     }
                     return nullptr;
                 }});
            const auto seen = std::make_shared<Seen>();
            pool = std::make_unique<AsyncPool>(
                AsyncPool::over(std::make_unique<Carried>(seen, held.answer), Version::V2_1));
            pool->set_trace([](const TraceEvent&) {});
            auto query = pool->query(query_operations());
            set_trace_context({});
            KMIP_CHECK(refused);
            KMIP_CHECK(pool->is_open());
            auto [request, reply] = held.asked.get_future().get();
            // The next event is told on the thread of the library.
            destroy = true;
            answer_now(request, reply);
            KMIP_CHECK(query.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
            (void)query.get();
            KMIP_CHECK_EQ(destroyed.load(), 1);
            for (int n = 0; n < 2000 && seen->destroyed == 0; ++n) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            KMIP_CHECK_EQ(seen->destroyed.load(), 1);
        }},
        {"a_trace_context_may_destroy_the_batch_it_is_asked_for", [&] {
            const auto seen = std::make_shared<Seen>();
            auto pool = AsyncPool::over(std::make_unique<Carried>(seen), Version::V2_1);
            pool.set_trace([](const TraceEvent&) {});
            auto batch = std::make_unique<Batch>(pool.batch());
            (void)batch->add(query_operations());
            set_trace_context(
                {[&]() -> std::shared_ptr<void> {
                     batch.reset();
                     return nullptr;
                 },
                 [](const std::shared_ptr<void>&) -> std::shared_ptr<void> { return nullptr; }});
            auto sent = batch->send_async();
            set_trace_context({});
            KMIP_CHECK_EQ(sent.get().count(), std::size_t{1});
            KMIP_CHECK_EQ(seen->size(), std::size_t{1});
        }},
        {"what_answers_a_function_is_the_typed_response", [&] {
            auto pool = AsyncPool::over(std::make_unique<Carried>(std::make_shared<Seen>()), Version::V2_1);
            std::promise<QueryResponse> answered;
            pool.send_then(
                query_operations(), {}, {},
                [&](QueryResponse response) { answered.set_value(std::move(response)); },
                [&](const std::exception_ptr& why) { answered.set_exception(why); });
            KMIP_CHECK(!answered.get_future().get().operations.empty());
            (void)error_of<InvalidArgumentError>(
                [&] { pool.send_then(query_operations(), {}, {}, {}, {}); });
        }},
        {"a_stop_token_abandons_a_request_in_flight", [&] {
            Held held;
            const auto seen = std::make_shared<Seen>();
            auto pool = AsyncPool::over(std::make_unique<Carried>(seen, held.answer), Version::V2_1);
            std::stop_source under_way;
            std::stop_source waiting;
            auto sent = pool.query(query_operations(), {}, under_way.get_token());
            auto [request, reply] = held.asked.get_future().get();
            auto queued = pool.locate().send(waiting.get_token());
            waiting.request_stop();
            const auto unsent =
                error_of<CancelledError>([&] { (void)queued.get(); }, ErrorKind::Cancelled);
            KMIP_CHECK(unsent.nothing_was_sent());
            KMIP_CHECK_EQ(sent.wait_for(std::chrono::seconds(0)), std::future_status::timeout);
            under_way.request_stop();
            const auto abandoned =
                error_of<CancelledError>([&] { (void)sent.get(); }, ErrorKind::Cancelled);
            KMIP_CHECK(!abandoned.nothing_was_sent());
            // Nobody answered, and closing does not wait for it.
            pool.close();
            KMIP_CHECK_EQ(seen->size(), std::size_t{1});
            answer_now(request, reply);
        }},
        {"the_trace_may_change_the_pool_and_not_close_it", [&] {
            std::atomic<int> changed{0};
            const auto seen = std::make_shared<Seen>();
            auto pool = AsyncPool::over(std::make_unique<Carried>(seen), Version::V2_1);
            pool.set_trace([&](const TraceEvent&) {
                (void)error_of([&] { pool.close(); });
                pool.add_credential(user("anastasia"));
                pool.set_trace({});
                changed.fetch_add(1);
            });
            (void)pool.query(query_operations()).get();
            KMIP_CHECK(changed.load() > 0);
            (void)pool.query(query_operations()).get();
            KMIP_CHECK(has(seen->last(), "anastasia"));

            // While the pool closes it changes nothing more, and holds up nothing.
            Held held;
            auto closing = AsyncPool::over(
                std::make_unique<Carried>(std::make_shared<Seen>(), held.answer), Version::V2_1);
            std::atomic<bool> is_closing{false};
            std::atomic<int> refused{0};
            closing.set_trace([&](const TraceEvent&) {
                if (is_closing) {
                    (void)error_of([&] { closing.set_trace({}); });
                    refused.fetch_add(1);
                }
            });
            auto query = closing.query(query_operations());
            auto [request, reply] = held.asked.get_future().get();
            auto closed = std::async(std::launch::async, [&] { closing.close(); });
            wait_for("the pool is closing", [&] { return !closing.is_open(); });
            is_closing = true;
            answer_now(request, reply);
            (void)query.get();
            closed.get();
            KMIP_CHECK(refused.load() > 0);
        }},
        {"a_pool_over_a_transport", [&] {
            const Answer later = [](std::vector<std::uint8_t> request, AsyncReply reply) {
                std::thread([request = std::move(request), reply = std::move(reply)] {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    answer_now(request, reply);
                    reply.fail("the first answer is the one that counts");
                }).detach();
            };
            for (const Answer& answer : {Answer(answer_now), later}) {
                for (const auto version :
                     {std::optional<Version>{}, std::optional<Version>{Version::V2_1}}) {
                    const auto seen = std::make_shared<Seen>();
                    auto pool =
                        AsyncPool::over(std::make_unique<Carried>(seen, answer), version);
                    KMIP_CHECK_EQ(seen->size(), std::size_t{version ? 0u : 1u});
                    KMIP_CHECK_EQ(pool.size(), std::size_t{1});
                    KMIP_CHECK_EQ(pool.idle(), std::size_t{1});
                    KMIP_CHECK(!version || pool.version() == *version);
                    std::vector<std::future<QueryResponse>> queries;
                    for (int i = 0; i < 5; ++i) {
                        queries.push_back(pool.query(query_operations()));
                    }
                    for (auto& query : queries) {
                        (void)query.get();
                    }
                    pool.add_credential(user("anastasia"));
                    (void)pool.query(query_operations()).get();
                    KMIP_CHECK(has(seen->last(), "anastasia"));
                    KMIP_CHECK_EQ(seen->closed.load(), 0);
                    pool.close();
                    KMIP_CHECK_EQ(seen->closed.load(), 1);
                    KMIP_CHECK_EQ(seen->destroyed.load(), 1);
                }
            }
            (void)error_of([] { (void)AsyncPool::over(nullptr); });
        }},
        {"an_empty_answer_is_an_answer", [&] {
            const auto seen = std::make_shared<Seen>();
            auto pool = AsyncPool::over(std::make_unique<Carried>(
                seen, [](auto, AsyncReply reply) { reply.set({}); }), Version::V2_1);
            (void)error_of<Error>(
                [&] { (void)pool.query(query_operations()).get(); }, ErrorKind::InvalidResponse);
            KMIP_CHECK_EQ(seen->closed.load(), 0);
        }},
        {"a_failed_exchange_closes_the_transport", [&] {
            const std::vector<std::pair<std::string, Answer>> broken = {
                {"the wire broke",
                 [](auto, auto) { throw std::runtime_error("the wire broke"); }},
                {"unknown exception", [](auto, auto) { throw 1; }},
                {"no wire later",
                 [](auto, AsyncReply reply) {
                     std::thread([reply = std::move(reply)] {
                         reply.fail("no wire later");
                     }).detach();
                 }},
                {"never answered", [](auto, auto) {}},
            };
            for (const auto& one : broken) {
                // Not a structured binding: some compilers cannot capture one.
                const std::string& says = one.first;
                const Answer& answer = one.second;
                const auto seen = std::make_shared<Seen>();
                auto pool = AsyncPool::over(std::make_unique<Carried>(seen, answer), Version::V2_1);
                const auto ask = [&] { (void)pool.query(query_operations()).get(); };
                const auto failed = error_of<ConnectionError>(ask, ErrorKind::Connection);
                // Before the future is ready.
                KMIP_CHECK_EQ(seen->closed.load(), 1);
                KMIP_CHECK(has(failed.message(), says));
                (void)error_of<ConnectionError>(ask, ErrorKind::Connection);
                KMIP_CHECK_EQ(seen->size(), std::size_t{1});
                pool.close();
                KMIP_CHECK_EQ(seen->closed.load(), 1);

                // While the version is asked.
                const auto refused = std::make_shared<Seen>();
                const auto unopened = error_of<ConnectionError>(
                    [&] {
                        (void)AsyncPool::over(
                            std::make_unique<Carried>(refused, answer), std::nullopt);
                    },
                    ErrorKind::Connection);
                KMIP_CHECK(has(unopened.message(), says));
                KMIP_CHECK_EQ(refused->closed.load(), 1);
                KMIP_CHECK_EQ(refused->destroyed.load(), 1);
            }
        }},
        {"an_answer_that_comes_too_late_is_dropped", [&] {
            const auto seen = std::make_shared<Seen>();
            Held held;
            auto pool = AsyncPool::over(std::make_unique<Carried>(seen, held.answer), Version::V2_1);
            CallOptions call{};
            call.exchange_timeout = std::chrono::milliseconds(50);
            (void)error_of<TimeoutError>(
                [&] { (void)pool.send(query_operations(), call).get(); }, ErrorKind::Timeout);
            KMIP_CHECK_EQ(seen->closed.load(), 1);
            pool.close();
            KMIP_CHECK_EQ(seen->closed.load(), 1);
            auto [request, reply] = held.asked.get_future().get();
            answer_now(request, reply);
        }},
        {"a_client_is_closed_by_its_own_transport", [&] {
            const auto seen = std::make_shared<Seen>();
            auto made = std::make_unique<ClosesItsClient>(seen);
            auto& transport = *made;
            auto pool = AsyncPool::over(std::move(made), Version::V2_1);
            auto client = pool.acquire().get();
            int refused = 0;
            transport.in_tls = [&] {
                try {
                    client.close();
                } catch (const Error&) {
                    refused++;
                }
            };
            KMIP_CHECK(client.tls_details().has_value());
            KMIP_CHECK(refused == 1 && client.is_open());
            transport.in_tls = nullptr;
            // The pool is closed first, so that giving the client back closes the connection.
            transport.in_close = [&] { client.close(); };
            pool.close_now();
            client.close();
            pool.close();
            KMIP_CHECK_EQ(seen->closed.load(), 1);
        }},
        {"a_transport_is_closed_with_its_pool_whatever_is_kept", [&] {
            HashRequest hash{};
            hash.cryptographic_parameters = Structures::cryptographic_parameters(
                CryptographicParameters{.hashing_algorithm = spec::HashingAlgorithm::SHA256});
            for (const bool parts_first : {true, false}) {
                for (const bool destroyed : {true, false}) {
                    const auto seen = std::make_shared<Seen>();
                    std::optional<AsyncPool> pool(
                        AsyncPool::over(std::make_unique<Carried>(seen), Version::V2_1));
                    std::optional<AsyncClient> client(pool->acquire().get());
                    std::optional parts(client->hash_parts(hash));
                    parts->add(std::vector<std::uint8_t>{1}).get();
                    if (destroyed) {
                        pool.reset();
                    } else {
                        pool->close();
                    }
                    KMIP_CHECK_EQ(seen->closed.load(), 1);
                    // The transport is the program's no more, and goes with the pool.
                    KMIP_CHECK_EQ(seen->destroyed.load(), 1);
                    bool refused = false;
                    try {
                        (void)parts->finish().get();
                    } catch (const Error&) {
                        refused = true;
                    }
                    KMIP_CHECK(refused);
                    if (parts_first) {
                        parts.reset();
                        client.reset();
                    } else {
                        client.reset();
                        parts.reset();
                    }
                    KMIP_CHECK_EQ(seen->closed.load(), 1);
                    KMIP_CHECK_EQ(seen->size(), 0u);
                }
            }
        }},
    });
}
