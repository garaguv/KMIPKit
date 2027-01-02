/*
 * What the library does between the program and the server, against a real
 * one: pools, cancelling, batches, what is sent again, hooks, the log and the
 * errors (docs/decisions/0082, suite `client`). Nothing here is of KMIP: a
 * failure is of the library, or says what a program meets with this server.
 *
 * The counterpart of ../rust/src/checks/client.rs: the same checks, in the
 * same order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <future>
#include <memory>
#include <mutex>
#include <set>
#include <thread>

#include <kmipkit/envelope.hpp>
#include <kmipkit/logs.hpp>
#include <kmipkit/server_requests.hpp>

#include "../c/relay.h"

namespace kmipkit::verify {

namespace {

using namespace std::chrono_literals;

/// What making a key, reading it and destroying it needs.
constexpr const char* KEYS[] = {"Create", "Get", "Destroy", nullptr};

/// An object no server has.
constexpr const char* NO_SUCH = "kmipkit-no-such-object";

/// How many threads, or calls at once.
std::size_t concurrency() {
    return static_cast<std::size_t>(option_number("concurrency", 8));
}

/// A call that is not of the session's client: `name` says it if it fails.
template <std::invocable Call>
auto step(const std::string& name, const Call& call) {
    try {
        return call();
    } catch (const Error& error) {
        throw Fail(name, error);
    }
}

/// The error of `call`, which must not work.
template <std::invocable Call>
Error error_of(const std::string& works, const Call& call) {
    try {
        (void)call();
    } catch (const Error& error) {
        return error;
    }
    throw Fail::wrong(works);
}

// ---- Pools

void closed(const std::string& what, const std::function<void()>& use) {
    try {
        use();
    } catch (const ClosedError&) {
        return;
    } catch (const Error& error) {
        throw Fail::wrong(
            std::format("{} says \"{}\", and not that it is closed", what, error.what()));
    }
    throw Fail::wrong(std::format("{} works with what is closed", what));
}

void all_other(const std::vector<std::string>& ids, std::size_t expected) {
    const std::set<std::string> other(ids.begin(), ids.end());
    ensure(other.size() == expected,
           [&] { return std::format("{} other keys, not {}", other.size(), expected); });
}

void pool_shared(Session& s) {
    const Pool pool = Pool::open(s.options(), 2);
    // Destroyed by its thread, and by the check if that failed.
    std::mutex lock;
    std::vector<std::string> made;
    const auto work = [&] {
        for (int i = 0; i < 3; i++) {
            Client client = pool.acquire();
            const std::string id = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text;
            {
                const std::lock_guard<std::mutex> held(lock);
                made.push_back(id);
            }
            // The client compares: an answer of another thread is an error.
            (void)client.get(id).send();
            (void)client.destroy(id).send();
        }
    };
    std::vector<std::future<void>> threads;
    std::exception_ptr failed;
    const auto keep = [&] { failed = failed ? failed : std::current_exception(); };
    for (std::size_t i = 0; i < concurrency(); i++) {
        try {
            threads.push_back(std::async(std::launch::async, work));
        } catch (...) {
            keep();
        }
    }
    for (std::future<void>& thread : threads) {
        try {
            thread.get();
        } catch (...) {
            keep();
        }
    }
    for (const std::string& id : made) {
        s.track(id);
    }
    if (failed) {
        step("a thread of the pool", [&] { std::rethrow_exception(failed); });
    }
    all_other(made, concurrency() * 3);
    ensure(pool.in_use() == 0 && pool.idle() <= 2, [&] {
        return std::format("{} connections in use and {} idle", pool.in_use(), pool.idle());
    });
}

void pool_closed(Session& s) {
    Pool pool = Pool::open(s.options(), 2);
    Client client = step("connect", [&] { return pool.acquire(); });
    pool.close();
    closed("a request of the client that was lent",
           [&] { (void)client.discover_versions(DiscoverVersionsRequest{}); });
    closed("asking the pool for another", [&] { (void)pool.acquire(); });
}

// ---- The asynchronous pool

/// Waits for the pool to have nothing in use: a connection that was abandoned is closed later.
void at_rest(const AsyncPool& pool) {
    for (int i = 0; i < 3000 && pool.in_use() != 0; i++) {
        std::this_thread::sleep_for(10ms);
    }
    ensure(pool.in_use() == 0, [&] {
        return std::format("{} connections in use, 30 seconds later", pool.in_use());
    });
}

/// Waits for every answer, and then fails with what was wrong with the first that failed.
template <typename Response>
std::vector<Response> all(
    const std::string& name, std::vector<std::future<Response>> calls,
    const std::function<void(const Response&)>& each = {}) {
    std::vector<Response> answers;
    std::exception_ptr failed;
    for (std::future<Response>& call : calls) {
        try {
            answers.push_back(call.get());
            if (each) {
                each(answers.back());
            }
        } catch (...) {
            failed = failed ? failed : std::current_exception();
        }
    }
    if (failed) {
        step(name, [&] { std::rethrow_exception(failed); });
    }
    return answers;
}

void async_many_at_once(Session& s) {
    AsyncPool pool = AsyncPool::open(s.options(), 2);
    std::vector<std::string> made;
    std::vector<std::future<CreateResponse>> creates;
    for (std::size_t i = 0; i < concurrency(); i++) {
        creates.push_back(pool.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send());
    }
    // Every one that was made, before the first failure ends it.
    all<CreateResponse>("Create", std::move(creates), [&](const CreateResponse& created) {
        made.push_back(created.unique_identifier.text);
        s.track(made.back());
    });
    std::vector<std::future<GetResponse>> gets;
    for (const std::string& id : made) {
        gets.push_back(pool.get(id).send());
    }
    const auto found = all<GetResponse>("Get", std::move(gets));
    ensure(std::ranges::equal(found, made, {},
                              [](const GetResponse& got) { return got.unique_identifier.text; }),
           "a Get has the key that another asked for");
    std::vector<std::future<DestroyResponse>> destroys;
    for (const std::string& id : made) {
        destroys.push_back(pool.destroy(id).send());
    }
    all<DestroyResponse>("Destroy", std::move(destroys));
    at_rest(pool);
    ensure(pool.idle() <= 2, [&] { return std::format("{} idle connections", pool.idle()); });
    all_other(made, concurrency());
}

void async_one_client(Session& s) {
    const AsyncPool pool = AsyncPool::open(s.options(), 2);
    AsyncClient client = step("connect", [&] { return pool.acquire().get(); });
    const std::string id = step("Create", [&] {
        return client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().get().unique_identifier.text;
    });
    s.track(id);
    step("Get", [&] { (void)client.get(id).send().get(); });
    ensure(pool.in_use() == 1 && pool.idle() == 0, [&] {
        return std::format("{} connections in use and {} idle", pool.in_use(), pool.idle());
    });
    step("Destroy", [&] { (void)client.destroy(id).send().get(); });
    client.close();
    at_rest(pool);
}

/// It only reads: what is cancelled may have been done.
void async_after_a_cancel(Session& s) {
    AsyncPool pool = AsyncPool::open(s.options(), 1);
    std::vector<std::stop_source> stops(6);
    std::vector<std::future<DiscoverVersionsResponse>> asked;
    for (const std::stop_source& stop : stops) {
        asked.push_back(pool.send(DiscoverVersionsRequest{}, {}, stop.get_token()));
    }
    for (std::size_t i = 0; i < stops.size(); i += 2) {
        stops[i].request_stop();
    }
    for (std::size_t i = 0; i < asked.size(); i++) {
        try {
            // One that was cancelled may have ended before.
            (void)asked[i].get();
        } catch (const CancelledError& error) {
            ensure(i % 2 == 0, [&] {
                return std::format("a request that nobody cancelled ended so: {}", error.what());
            });
        } catch (const Error& error) {
            throw Fail("Discover Versions", error);
        }
    }
    step("Discover Versions after the cancelled ones",
         [&] { (void)pool.send(DiscoverVersionsRequest{}).get(); });
    at_rest(pool);
}

// ---- Batches

void batch_answers(Session& s) {
    Client& client = s.client();
    Batch batch = client.batch();
    batch.error_continuation(BatchErrorContinuationOption::Continue);
    const auto add = [&](const auto& request) {
        return step("write the batch", [&] { return batch.add(request); });
    };
    const auto first = add(client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).into_request());
    const auto none = add(GetRequest{.unique_identifier = Id::of(NO_SUCH)});
    const auto last = add(client.create_aes_key(128, kmipkit::KeyPurpose::Encrypt).into_request());
    const BatchResults results = s.settle("send the batch", [&] { return batch.send(); });
    std::vector<std::string> made;
    std::exception_ptr failed;
    for (const auto& receipt : {first, last}) {
        try {
            made.push_back(results.get(receipt).unique_identifier.text);
            s.track(made.back());
        } catch (const Error&) {
            failed = failed ? failed : std::current_exception();
        }
    }
    const Error missing = error_of("a Get of what is not there has an object",
                                   [&] { return results.get(none); });
    if (missing.kind() != ErrorKind::Server) {
        throw Fail("the Get between them", missing);
    }
    if (failed) {
        step("Create in the batch", [&] { std::rethrow_exception(failed); });
    }
    for (const auto& [id, bits] : {std::pair{made.at(0), 256u}, std::pair{made.at(1), 128u}}) {
        const std::size_t has = kit::get_bytes(s, id).size() * 8;
        ensure(has == bits, [&] { return std::format("the key of {} bits has {}", bits, has); });
    }
}

// ---- Connections that are lost

/// A client through a relay, and a key made with it.
struct Through {
    std::unique_ptr<relay, decltype(&relay_free)> between{nullptr, &relay_free};
    std::string id;

    void connections(unsigned expected) const {
        const unsigned had = relay_connections(between.get());
        ensure(had == expected, [&] {
            return std::format("the client opened {} connections, not {}", had, expected);
        });
    }
};

Through through(Session& s) {
    // A connection for each request has none to lose between two.
    if (connection_option() == KMIP_CONNECTION_PER_REQUEST) {
        throw Fail::not_run("needs --connection persistent");
    }
    Through made;
    made.between.reset(relay_new(option("host"), transport_port(s.raw()->config.transport)));
    ensure(made.between != nullptr, "the relay of this program does not start");
    struct reach how{};
    how.address = "127.0.0.1";
    how.port = relay_port(made.between.get());
    s.reach(how);
    made.id = kit::create_aes(s, 256, kit::cipher_usage);
    (void)kit::get(s, made.id);
    if (relay_connections(made.between.get()) != 1) {
        throw Fail::not_run("the server closes the connection after each answer");
    }
    return made;
}

void opened_again(Session& s) {
    const Through on = through(s);
    relay_tell(on.between.get(), RELAY_CLOSE_ALL);
    (void)kit::get(s, on.id);
    on.connections(2);
}

void sent_again(Session& s) {
    const Through on = through(s);
    relay_tell(on.between.get(), RELAY_CUT_ANSWER);
    (void)kit::get(s, on.id);
    on.connections(2);
}

void not_sent_again(Session& s) {
    const Through on = through(s);
    Client& client = s.client();
    relay_tell(on.between.get(), RELAY_CUT_REQUEST);
    // Not through the session, which would open another connection.
    const Error error = error_of("the Create was sent again", [&] {
        const CreateResponse made = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send();
        s.track(made.unique_identifier);
    });
    ensure(error.is_connection_failure(), [&] {
        return std::format("it is not told as a connection that was lost: {}", error.what());
    });
    ensure(!error.nothing_was_sent(), "the error says that nothing was sent");
    on.connections(1);
    // The client is as good as before.
    (void)kit::get(s, on.id);
    on.connections(2);
}

// ---- Hooks, events and the log

/// Asks `hook` about every request until it is destroyed.
class Hooked {
public:
    Hooked(Client& client, RequestHook hook) : client_(client) {
        client_.set_request_hook(std::move(hook));
    }
    Hooked(const Hooked&) = delete;
    Hooked& operator=(const Hooked&) = delete;
    ~Hooked() { client_.set_request_hook({}); }

private:
    Client& client_;
};

void hook_refuses(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    Client& client = s.client();
    const Error error = [&] {
        const Hooked hooked(client, [](const Item& message) {
            for (const Item* item : message.children_with(Tag::BatchItem)) {
                if (kit::child_enumeration<Operation>(*item, Tag::Operation) ==
                    Operation::Destroy) {
                    return Verdict::refuse("not on a friday");
                }
            }
            return Verdict::send();
        });
        return error_of("the Destroy was sent", [&] { return client.destroy(id).send(); });
    }();
    ensure(error.kind() == ErrorKind::Refused &&
               std::string_view(error.what()).find("not on a friday") != std::string_view::npos,
           [&] { return std::format("the error is not of the hook: {}", error.what()); });
    ensure(error.nothing_was_sent(), "the error does not say that nothing was sent");
    s.go("Destroy", client.destroy(id));
}

/// The message with an attribute more in each Create.
Verdict fill(Item message, const Item& given) {
    for (Item& item : message.children()) {
        if (item.tag() != Tag::BatchItem ||
            kit::child_enumeration<Operation>(item, Tag::Operation) != Operation::Create) {
            continue;
        }
        Item* attributes = item.find(Tag::Attributes);
        if (attributes == nullptr) {
            return Verdict::refuse("a Create that cannot be read");
        }
        attributes->add(given);
    }
    return Verdict::fill(std::move(message));
}

void hook_fills(Session& s) {
    const std::string name = s.name();
    const Item given = s.version() >= Version::V3_0
        ? Item::text(Tag::Name, name)
        : Item::structure(Tag::Name,
                          {Item::text(Tag::NameValue, name),
                           Item::enumeration(Tag::NameType, NameType::UninterpretedTextString)});
    Client& client = s.client();
    const std::string id = [&] {
        const Hooked hooked(client, [&](Item message) { return fill(std::move(message), given); });
        return s.go("Create", client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt))
            .unique_identifier.text;
    }();
    s.track(id);
    const Item has = kit::attribute(s, id, Tag::Name);
    ensure(kit::item_equal(has, given), [&] {
        return std::format(
            "the key has the name {}, and not the one of the hook", kit::item_line(has));
    });
}

/// What the trace of a connection was told, from any thread.
template <typename Kept>
struct Seen {
    std::mutex lock;
    std::vector<Kept> all;

    void add(Kept one) {
        const std::lock_guard<std::mutex> held(lock);
        all.push_back(std::move(one));
    }
    std::vector<Kept> take() {
        const std::lock_guard<std::mutex> held(lock);
        return std::exchange(all, {});
    }
};

void an_event_for_each_call(Session& s) {
    const auto seen = std::make_shared<Seen<std::string>>();
    ClientOptions options = s.options();
    options.trace = [seen](const TraceEvent& event) {
        if (event.kind == EventKind::Call) {
            seen->add(std::format(
                "(\"{}\", {})", event.operation, event.error_kind == ErrorKind::Ok));
        }
    };
    Client client = step("connect", [&] { return Client::connect(options); });
    // Those of the connection itself are not of the program.
    (void)seen->take();
    const std::string id = step(
        "Create", [&] { return client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text; });
    s.track(id);
    step("Get", [&] { (void)client.get(id).send(); });
    step("Destroy", [&] { (void)client.destroy(id).send(); });
    (void)error_of("a Get of what is not there works",
                   [&] { return client.get(NO_SUCH).send(); });
    const std::string events = kit::join(seen->take());
    ensure(events == "(\"Create\", true), (\"Get\", true), (\"Destroy\", true), (\"Get\", false)",
           [&] { return std::format("the events are [{}]", events); });
}

constexpr std::string_view PASSWORD = "kmipkit-hunter2-hunter2";

void no_secret_in_the_log(Session& s) {
    if (const char* set = std::getenv("KMIPKIT_LOG"); set != nullptr && *set != '\0') {
        throw Fail::not_run("the log of this run goes where KMIPKIT_LOG says");
    }
    const auto seen = std::make_shared<Seen<std::string>>();
    {
        const ScopedLogger logger(
            LogLevel::Trace, [seen](const LogRecord& record) { seen->add(record.message); });
        const Bytes password = kit::text_bytes(PASSWORD);
        const std::string id =
            kit::register_object(s, kit::password_object(KeyFormatType::Raw, password),
                                 Attributes{}.usage(CryptographicUsageMask::DeriveKey));
        ensure(kit::get_bytes_of(s, id, ObjectType::SecretData) == password,
               "the password read is not the one registered");
        s.go("Destroy", s.client().destroy(id));
    }
    const std::vector<std::string> lines = seen->take();
    ensure(!lines.empty(), "the library logged nothing");
    const std::string hexadecimal = kit::hex(kit::text_bytes(PASSWORD));
    for (std::string line : lines) {
        const bool plain = line.find(PASSWORD) != std::string::npos;
        std::ranges::transform(line, line.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        // Not which: the report must not show it either.
        ensure(!plain && line.find(hexadecimal) == std::string::npos,
               "a line of the log has the password");
    }
}

// ---- Errors

void refused_by_the_server(Session& s) {
    Client& client = s.client();
    const Error error =
        error_of("a Get of what is not there works", [&] { return client.get(NO_SUCH).send(); });
    ensure(!error.nothing_was_sent(), "the error says that nothing was sent");
    if (error.kind() != ErrorKind::Server) {
        throw s.failed("Get", error);
    }
    ensure(error.result_status() == ResultStatus::OperationFailed, [&] {
        return std::format("the Result Status is {}", maybe_enum(error.result_status()));
    });
    ensure(error.result_reason().has_value(), "the error has no Result Reason");
    // KMIP lets a server leave it out.
    if (error.result_message().empty()) {
        s.note("the server gives no Result Message");
    }
}

/// An envelope has no close(): what ends it is to be moved, and using it then is said too.
void what_was_closed(Session& s) {
    Client client = s.another_client(s.raw()->way);
    client.close();
    client.close();
    closed("a request of a client", [&] { (void)client.discover_versions({}); });
    Pool pool = Pool::open(s.options(), 1);
    pool.close();
    pool.close();
    closed("a pool", [&] { (void)pool.acquire(); });
    AsyncPool asynchronous = AsyncPool::open(s.options(), 1);
    asynchronous.close();
    asynchronous.close();
    closed("an asynchronous pool",
           [&] { (void)asynchronous.discover_versions(DiscoverVersionsRequest{}).get(); });
    Envelope envelope("a-key");
    const Envelope moved(std::move(envelope));
    const Error error =
        // NOLINTNEXTLINE(bugprone-use-after-move): it is what is tried.
        error_of("an envelope works after it was moved", [&] { return envelope.key(); });
    ensure(error.kind() == ErrorKind::InvalidArgument, [&] {
        return std::format("an envelope that was moved says \"{}\"", error.what());
    });
}

// ---- Calls written by the program

void shown_is_sent(Session& s) {
    const auto seen = std::make_shared<Seen<std::string>>();
    ClientOptions options = s.options();
    options.trace = [seen](const TraceEvent& event) {
        if (event.kind == EventKind::Request) {
            seen->add(event.message);
        }
    };
    Client client = step("connect", [&] { return Client::connect(options); });
    (void)seen->take();
    auto call = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt);
    step("validate the request", [&] { call.validate(); });
    const std::string shown = step("show the request", [&] { return call.preview(); });
    ensure(seen->take().empty(), "showing it sent it");
    const CreateResponse created = step("Create", [&] { return call.send(); });
    s.track(created.unique_identifier);
    const std::vector<std::string> sent = seen->take();
    ensure(sent == std::vector{shown}, [&] {
        return std::format(
            "what was shown is not what was sent: {} / {}", shown, kit::quoted(sent));
    });
}

void already_encoded(Session& s) {
    const std::uint32_t version = session_version(s.raw());
    Item header = Item::structure(
        Tag::RequestHeader,
        {Item::structure(
            Tag::ProtocolVersion,
            {Item::integer(Tag::ProtocolVersionMajor, static_cast<std::int32_t>(version >> 8)),
             Item::integer(
                 Tag::ProtocolVersionMinor, static_cast<std::int32_t>(version & 0xff))})});
    if (s.version() < Version::V3_0) {
        header.add(Item::integer(Tag::BatchCount, 1));
    }
    const Item message = Item::structure(
        Tag::RequestMessage,
        {std::move(header),
         Item::structure(
             Tag::BatchItem, {Item::enumeration(Tag::Operation, Operation::DiscoverVersions),
                              Item::structure(Tag::RequestPayload)})});
    Client& client = s.client();
    const Secret sent = s.settle(
        "send the message", [&] { return client.exchange(message.encode(Encoding::Ttlv)); });
    const Item answer = Item::decode(Encoding::Ttlv, sent.span());
    const auto items = answer.children_with(Tag::BatchItem);
    ensure(items.size() == 1 && kit::child(*items[0], Tag::ResultStatus).as_enumeration() ==
                                    to_raw(ResultStatus::Success),
           [&] { return "the answer is not one Success: " + kit::item_line(answer); });
}

void as_the_server_wrote_it(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const Item payload =
        s.go_raw("Get Attributes", s.client().get_attributes(id).attribute(Tag::State).into_request());
    ensure(payload.child(Tag::UniqueIdentifier) != nullptr,
           "the payload has no Unique Identifier");
    const auto attributes = payload.child(Tag::Attributes);
    ensure(attributes != nullptr && attributes->child(Tag::State) != nullptr,
           "the payload has no State");
}

void retired(Session& s) {
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    Client& client = s.client();
    s.settle("retire the key", [&] {
        (void)client.retire(id, Structures::revocation_reason(
                                    RevocationReasonCode::CessationOfOperation));
    });
    State state{};
    try {
        state = kit::state(s, id);
    } catch (const Fail& fail) {
        // Gone, or known only as destroyed.
        if (kit::is_gone(fail)) {
            return;
        }
        throw;
    }
    ensure(state == State::Destroyed || state == State::DestroyedCompromised, [&] {
        return std::format("the key that was retired is {}", to_string(state));
    });
}

// ---- What the server sends

/// How long the server has to send something.
constexpr std::chrono::seconds WAIT{30};

void told_by_the_server(Session& s) {
    ListenerOptions options;
    options.address = option("listen");
    options.certificate_file = option("cert");
    options.key_file = option("key");
    options.ca_file = option("ca");
    options.accept_timeout = 1s;
    // A server may keep its connection open after what it said.
    options.timeout = 5s;
    const Listener listener = [&] {
        try {
            return Listener::bind(options);
        } catch (const Error& error) {
            throw Fail::wrong(std::format("the listener of this program: {}", error.what()));
        }
    }();
    const std::string id = kit::active_aes(s, 256, kit::cipher_usage);
    try {
        kit::revoke(s, id, RevocationReasonCode::CessationOfOperation);
    } catch (const Fail&) {
        // The Destroy is told of too.
    }
    s.go("Destroy", s.client().destroy(id));
    std::vector<std::string> told;
    Handler handler;
    handler.on_put = [&](const PutRequest& put) {
        told.push_back("Put of " + put.unique_identifier.text);
    };
    handler.on_notify = [&](const NotifyRequest& notification) {
        told.push_back("Notify of " + notification.unique_identifier.text);
    };
    const auto until = std::chrono::steady_clock::now() + WAIT;
    std::string last;
    while (told.empty() && std::chrono::steady_clock::now() < until) {
        std::optional<Incoming> incoming;
        try {
            incoming = listener.incoming();
        } catch (const TimeoutError&) {
            continue;
        } catch (const Error& error) {
            last = std::format("; the last connection failed: {}", error.what());
            continue;
        }
        std::optional<Connection> connection;
        try {
            connection = incoming->handshake();
        } catch (const Error& error) {
            last = std::format("; the last connection failed: {}", error.what());
            continue;
        }
        try {
            (void)connection->serve(handler);
        } catch (const Error& error) {
            last = std::format("; the last connection ended so: {}", error.what());
        }
    }
    for (const std::string& each : told) {
        s.note(each);
    }
    if (!told.empty()) {
        return;
    }
    const std::string nothing =
        std::format("the server sent nothing in {} seconds", WAIT.count());
    // KMIP does not say when a server tells: one that was silent did nothing wrong. One that came
    // and could not be served did.
    throw last.empty() ? Fail::not_run(nothing) : Fail::wrong(nothing + last);
}

// ---- The profile of the server

/// The profile there is for this server, or why the check is not run.
Profile profile_of(Session& s) {
    Client& client = s.client();
    const DetectedProfile detected = s.settle("Query", [&] { return client.detect_profile(); });
    s.note(detected.text);
    if (detected.profiles.empty()) {
        throw Fail::not_run(
            detected.product.empty()
                ? "KMIPKit has no profile of its own for this server"
                : "KMIPKit has no profile for that version of this server");
    }
    return detected.profiles.front();
}

void key_with_the_profile(Session& s) {
    ClientOptions options = s.options();
    options.with_profile(profile_of(s));
    Client client = step("connect with the profile", [&] { return Client::connect(options); });
    const std::string id = step(
        "Create", [&] { return client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text; });
    s.track(id);
    step("Get", [&] { (void)client.get(id).send(); });
    step("Destroy", [&] { (void)client.destroy(id).send(); });
}

} // namespace

} // namespace kmipkit::verify

void checks_client(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    // The common case pool_shared_by_threads.
    // [client-pool/shared-by-threads]
    // More threads than connections take turns: each makes, reads and destroys its keys, and at the
    // end no connection is in use.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_POOL, "Pool: shared by threads",
               "--concurrency threads over 2 connections, 3 keys each",
               "Create; Get; Destroy (each thread, 3 times)", KEYS, pool_shared);
    // The common case pool_closed_with_a_client_lent.
    // [client-pool/closed-with-a-client-lent]
    // A pool that is closed while a client of it is lent refuses to lend another, and that client
    // cannot send either.
    // No message here: nothing may be sent.
    s.check(AREA_POOL, "Pool: closed with a client lent", "a pool of 2 connections",
            "Discover Versions, which must not be sent", pool_closed);

    // The common case async_pool_with_many_at_once.
    // [client-async/many-calls-at-once]
    // Many calls at once over two connections: each has the answer to its own request.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_ASYNC, "Asynchronous pool: many calls at once",
               "--concurrency calls over 2 connections",
               "Create (all at once); Get (all at once); Destroy (all at once)", KEYS,
               async_many_at_once);
    // [client-async/one-client-kept-for-several-calls]
    // A client that is kept makes several calls in order, and its connection goes back to the pool.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_ASYNC, "Asynchronous pool: one client kept for several calls",
               "a key made, read and destroyed", "Create; Get; Destroy", KEYS, async_one_client);
    // The common case async_pool_after_a_cancel.
    // [client-cancel/the-pool-goes-on-after-it]
    // Of six requests at once, three are cancelled: the others have their answers, and the pool
    // still works.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload/>
    s.check(AREA_CANCEL, "Cancel: the pool goes on after it", "3 of 6 requests over 1 connection",
            "Discover Versions (6 at once, 3 of them cancelled); Discover Versions",
            async_after_a_cancel);

    // The common case batch_each_request_has_its_answer.
    // [client-batches/each-request-has-its-answer]
    // Three requests in one message: the second one fails, and its error is that of the server,
    // while the first and the third have their keys.
    // KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation Option
    // (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="128"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check_if(AREA_BATCHES, "Batch: each request has its answer",
               "two keys of other lengths and, between them, an object that is not there",
               "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation "
               "Option: Continue); Get (each key)",
               KEYS, batch_answers);

    // [client-retry/a-connection-that-was-closed-is-opened]
    // The other end closes the connection between two requests. The library opens another by
    // itself, and the second is answered.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(AREA_RETRY, "Retry: a connection that was closed is opened again",
               "closed by the other end between two requests",
               "Create; Get, over a new connection", KEYS, opened_again);
    // [client-retry/a-get-whose-answer-was-lost-is-sent]
    // The answer to a Get is lost. The library sends it again, because reading twice changes
    // nothing.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(AREA_RETRY, "Retry: a Get whose answer was lost is sent again",
               "closed once the server has answered",
               "Create; Get (twice: the first answer is lost)", KEYS, sent_again);
    // [client-retry/a-create-that-may-have-arrived-is-not]
    // The connection is lost when a Create is sent. The library does not send it again, because
    // there could be two keys: the error says that it may have arrived.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_RETRY, "Retry: a Create that may have arrived is not sent again",
               "closed when it is sent, before the server has it",
               "Create; Create, which is lost; Get (the first key)", KEYS, not_sent_again);

    // The common case hook_refuses.
    // [client-hooks/refuses-a-request]
    // A function of the program refuses a Destroy: it is never sent, and the error has the reason
    // that the program gave.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_HOOKS, "Hook: refuses a request", "every Destroy",
               "Create; Destroy, which is refused here; Destroy", KEYS, hook_refuses);
    static constexpr const char* attributes[] = {"Create", "Get Attributes", "Destroy", nullptr};
    // [client-hooks/fills-a-field]
    // A function of the program writes a Name in every Create that has none, and the key has it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(AREA_HOOKS, "Hook: fills a field", "a Name in every Create",
               "Create, without a Name; Get Attributes (Name)", attributes, hook_fills);
    // [client-hooks/an-event-for-each-call]
    // The program is told of each of four calls, with its operation, and which one failed.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(AREA_HOOKS, "Telemetry: an event for each call", "4 calls, one of them refused",
               "Create; Get; Destroy; Get, which fails", KEYS, an_event_for_each_call);
    static constexpr const char* secret[] = {"Register", "Get", "Destroy", nullptr};
    // [client-hooks/no-secret-in-it]
    // With everything logged, a password that is registered and read is in no line.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SecretData"/>
    //     <Attributes>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SecretData>
    //       <SecretDataType type="Enumeration" value="Password"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(23 bytes)"/>
    //         </KeyValue>
    //       </KeyBlock>
    //     </SecretData>
    //   </RequestPayload>
    s.check_if(AREA_HOOKS, "Log: no secret in it",
               "a password registered and read, with everything logged",
               "Register (Secret Data); Get; Destroy", secret, no_secret_in_the_log);

    // The common case error_of_the_server.
    static constexpr const char* get[] = {"Get", nullptr};
    // [client-errors/what-the-server-refuses]
    // The error of a Get of an object that is not there says that the server refused it, with its
    // status and its reason.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1, 9.16 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
    //   </RequestPayload>
    s.check_if(AREA_ERRORS, "Error: what the server refuses", "an object that is not there", "Get",
               get, refused_by_the_server);
    // The common case closed_says_so.
    // [client-errors/what-was-closed]
    // A client, a pool or an envelope that the program closed refuses to do more, with an error
    // that says so, and closing it again is no error. Rust has none of this: what is closed there
    // cannot be named.
    // No message here: nothing may be sent.
    s.check(AREA_ERRORS, "Error: what was closed",
            "a client, a pool, an asynchronous pool and an envelope, closed twice", "nothing",
            what_was_closed);

    // [client-calls/what-is-shown-is-what-is-sent]
    // The library shows a Create as text without sending it, and the message that is sent then is
    // that one.
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check_if(AREA_CALLS, "Call: what is shown is what is sent", "a Create", "Create; Destroy",
               KEYS, shown_is_sent);
    // [client-calls/a-message-already-encoded]
    // The library sends the bytes of a message that the program wrote, and reads the answer.
    // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="DiscoverVersions"/>
    //       <RequestPayload/>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(AREA_CALLS, "Call: a message already encoded", "written by the program in TTLV",
            "Discover Versions", already_encoded);
    // [client-calls/the-answer-as-the-server-wrote-it]
    // The library gives the payload of an answer as the items that the server wrote, without
    // reading them.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //   </RequestPayload>
    s.check_if(AREA_CALLS, "Call: the answer as the server wrote it",
               "the payload of a Get Attributes", "Create; Get Attributes (State), which the answer has to have", attributes,
               as_the_server_wrote_it);
    static constexpr const char* life[] = {"Create", "Activate", "Get Attributes", "Destroy",
                                           nullptr};
    // [client-calls/an-object-retired]
    // One call takes an Active key out of use and destroys it, with the operations that the version
    // of KMIP has for it.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
    // Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(AREA_CALLS, "Call: an object retired", "an Active key",
               "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; "
               "Destroy",
               life, retired);

    static constexpr const char* listening[] = {"--listen", "--cert", "--key", "--ca", nullptr};
    // [client-listener/a-notify-or-a-put-of-the-server]
    // A server that is set to do it tells the program, at --listen, that a key changed. Without
    // that option the check is not run.
    // KMIP: Notify (6.2.2); Put (6.2.3).
    // No message here: the message of this check is the one of the server.
    s.check_if(AREA_LISTENER, "Listener: a Notify or a Put of the server",
               "at --listen, 30 seconds after a key changes",
               "Create; Activate; Revoke; Destroy, and the server sends Notify or Put", listening,
               told_by_the_server);

    // [client-profile/the-one-that-fits]
    // The library says which of its profiles is of this server, by the name and the version that
    // the server gives. One it has no profile for is not run.
    // No message here: the message is a Query of the Server Information.
    s.check(AREA_PROFILE, "Profile: the one that fits", "by what the server says it is",
            "Query (Query Server Information)", [](Session& each) { (void)profile_of(each); });
    // [client-profile/a-key-with-it]
    // With that profile, a key is made, read and destroyed.
    // No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
    // Create, a Get and a Destroy.
    s.check_if(AREA_PROFILE, "Profile: a key with it", "a key made, read and destroyed",
               "Query (Query Server Information); Create; Get; Destroy", KEYS,
               key_with_the_profile);
}
