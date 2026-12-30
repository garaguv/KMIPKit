// What a KMS can do of a policy: asked by the program, by a central server and through its state
// folder.

#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <tuple>
#include <vector>

#include "agility_harness.hpp"
#include "detail/read.hpp"

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using namespace std::chrono_literals;

namespace {

// The core has names like these.
namespace detail = kmipkit::agility::detail;
using detail::Json;
using Connection = kmipkit::agility::Connection;

constexpr const char* kAsked = R"(format: 1
name: asked
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
)";

/// The fake server does not say what it is: AES is not known, and KMIP 2.1 does not have
/// ML-DSA-65.
void check(const KmsReport& report) {
    KMIP_CHECK(report.version == Version::V2_1);
    KMIP_CHECK(!report.measured);
    KMIP_CHECK_EQ(report.recipes.size(), 2u);
    KMIP_CHECK_EQ(report.recipes[0].recipe, "dek");
    KMIP_CHECK_EQ(report.recipes[1].recipe, "signing");
    KMIP_CHECK(report.recipes[0].can == Capability::Unknown);
    KMIP_CHECK(report.recipes[1].can == Capability::No);
    KMIP_CHECK(!report.recipes[0].why.empty() && !report.recipes[1].why.empty());
}

void whether_a_kms_can_make_the_keys() {
    const Connection kms = connection(server().port);
    const Connection gone = connection(1); // nothing listens there
    const auto policy = Policy::from_yaml(kAsked);
    auto client = Client::connect(options(server().port, {}));
    check(policy.check(client));
    {
        // What the request calls may let go of both.
        std::optional<Policy> asked = policy;
        std::optional<Client> asking;
        std::optional<Client> elsewhere;
        asking = Client::connect(options(server().port, [&](const Item&) {
            if (asking) {
                asked.reset();
                elsewhere = std::move(asking);
                asking.reset();
            }
            return Verdict::send();
        }));
        check(asked->check(*asking));
        KMIP_CHECK(!asked && !asking);
    }
    // The request passes the hook of the client, and its error is the client's.
    client.set_request_hook([](const Item&) { return Verdict::refuse("not now"); });
    (void)kmipkit::test::error_of<RefusedError>(
        [&] { (void)policy.check(client); }, ErrorKind::Refused);

    const Folder folder;
    const auto central = agility::test::central(folder.string());
    const Store store(Source::central(connection(central.port())));
    const Guard guard = store.guard(Mode::Enforce);
    // The program listens a moment after its first guard is made.
    auto answers = central.check(kAsked, "client", 10s);
    for (int tries = 0;
         tries < 100 && answers.at(0).outcome.state == CheckOutcome::State::NotConnected; ++tries) {
        std::this_thread::sleep_for(100ms);
        answers = central.check(kAsked, "client", 10s);
    }
    KMIP_CHECK(answers.at(0).outcome.state == CheckOutcome::State::NoConnections);
    KMIP_CHECK(!answers.at(0).has_trouble);

    store.check_with("main", kms);
    store.check_with("gone", gone);
    const std::string state = folder.in(".state");
    for (const auto& asked :
         {central.check(kAsked, "cli*", 10s), check_with_server(state, kAsked, "*", 10s)}) {
        KMIP_CHECK_EQ(asked.size(), 1u);
        const CheckAnswer& answer = asked[0];
        KMIP_CHECK_EQ(answer.cn, "client");
        KMIP_CHECK(answer.connection.value() > 0 && answer.has_trouble);
        KMIP_CHECK(answer.outcome.state == CheckOutcome::State::Checked);
        const auto& connections = answer.outcome.connections;
        KMIP_CHECK_EQ(connections.size(), 2u);
        KMIP_CHECK_EQ(connections[0].name, "main");
        check(connections[0].report.value());
        KMIP_CHECK(!connections[0].error);
        KMIP_CHECK_EQ(connections[1].name, "gone");
        KMIP_CHECK(!connections[1].report);
        KMIP_CHECK_EQ(
            connections[1].error.value(), "could not connect, or the connection was lost");
    }
    // A function gives the connection of each check: the host, and whether there is one.
    const std::string secret = "hunter2";
    std::atomic<int> calls{0};
    std::atomic<int> ended{0};
    store.check_with("gone", [&] {
        switch (++calls) {
        case 1: return gone;
        case 2: return kms;
        case 3: throw std::runtime_error(secret);
        default: break;
        }
        std::this_thread::sleep_for(500ms);
        ++ended;
        return kms;
    });
    // Not what the program says of it: that is its own.
    for (const char* error : {"could not connect, or the connection was lost", "",
                              "the connection's settings are not valid"}) {
        const auto asked = central.check(kAsked, "client", 10s);
        KMIP_CHECK_EQ(asked.at(0).outcome.connections.at(1).error.value_or(""), error);
    }
    // Replaced while it runs: that waits, and it is called no more.
    (void)central.check(kAsked, "client", 100ms);
    for (int tries = 0; tries < 1000 && calls < 4; ++tries) {
        std::this_thread::sleep_for(10ms);
    }
    KMIP_CHECK_EQ(calls.load(), 4);
    KMIP_CHECK_EQ(ended.load(), 0);
    store.check_with("gone", gone);
    KMIP_CHECK_EQ(ended.load(), 1);

    KMIP_CHECK(central.check(kAsked, "nobody", 0ms).empty());
    const auto invalid =
        fails(Status::InvalidPolicy, [&] { (void)central.check("format: 2\n", "*", 10s); });
    KMIP_CHECK_EQ(invalid.line(), 1u);
    fails(Status::Failed, [&] { (void)check_with_server(state, "format: 2\n", "*", 2s); });

    // What cannot cross is refused before C is called.
    fails(Status::InvalidArgument, [&] { (void)central.check(kAsked, "*", -1s); });
    fails(Status::InvalidArgument, [&] { (void)check_with_server(state, kAsked, "*", -1s); });
    fails(Status::InvalidArgument,
          [&] { (void)central.check(kAsked, std::string_view("*\0", 2), 10s); });
    fails(Status::InvalidArgument,
          [&] { store.check_with(std::string_view("main\0", 5), kms); });
}

/// The answer of a Query the program sent itself says the same.
void an_answer_the_program_has() {
    const auto policy = Policy::from_yaml(kAsked);
    auto client = Client::connect(options(server().port, {}));
    auto pool = AsyncPool::open(options(server().port, {}), 1);
    QueryRequest query{};
    query.query_functions.assign(Policy::kCheckAsks.begin(), Policy::kCheckAsks.end());
    const Item answer = pool.send_raw(query).get();
    const KmsReport report = policy.check_answer(answer, pool.version());
    check(report);
    KMIP_CHECK(report == policy.check(client));
    KMIP_CHECK(report == policy.check_async(pool).get());
    // The version is that of the call.
    KMIP_CHECK(policy.check_answer(answer, Version::V3_0).version == Version::V3_0);
    bool refused = false;
    try {
        (void)policy.check_answer(Item::text(Tag::NameValue, "x"), Version::V2_1);
    } catch (const AgilityError&) {
        refused = true;
    }
    KMIP_CHECK(refused);
}

/// The Query names no key: it is not waited for.
void common_agility_cancelled_check_ends_its_request() {
    std::promise<void> asked;
    std::promise<void> release;
    auto pool = AsyncPool::open(
        options(server().port, [&, held = release.get_future().share()](const Item&) {
            asked.set_value();
            held.wait_for(std::chrono::seconds(20));
            return Verdict::send();
        }), 1);
    std::stop_source stop;
    auto report = Policy::from_yaml(kAsked).check_async(pool, stop.get_token());
    asked.get_future().wait();
    stop.request_stop();
    release.set_value();
    bool cancelled = false;
    try {
        (void)report.get();
    } catch (const CancelledError&) {
        cancelled = true;
    }
    KMIP_CHECK(cancelled);
}

/// Nothing is sent for a policy that was moved from.
void a_moved_policy_asks_nothing() {
    int sent = 0;
    const RequestHook counts = [&](const Item&) {
        ++sent;
        return Verdict::send();
    };
    auto client = Client::connect(options(server().port, counts));
    auto pool = AsyncPool::open(options(server().port, counts), 1);
    sent = 0;
    auto policy = Policy::from_yaml(kAsked);
    const Policy taken = std::move(policy);
    fails(Status::InvalidArgument, [&] { (void)policy.check(client); });
    fails(Status::InvalidArgument, [&] { (void)policy.check_async(pool).get(); });
    KMIP_CHECK_EQ(sent, 0);
    (void)taken.check(client);
    KMIP_CHECK_EQ(sent, 1);
}

/// Two recipes whose names C would cut into one.
void common_agility_name_with_a_zero() {
    const auto refused = fails(Status::InvalidPolicy, [] {
        (void)Policy::from_yaml("format: 1\nname: \"a\\0b\"\n");
    });
    KMIP_CHECK(contains(refused.what(), "zero character"));
}

/// The links of a server of KMIP 3.0 may say the name of the object they lead to.
void common_agility_link_by_name() {
    ClientOptions links = options(another_port("links-by-name"), {});
    links.version = Version::V3_0;
    auto client = Client::connect(links);
    const auto found = certificates(client, std::chrono::seconds(0)).certificates;
    const auto web = std::find_if(found.begin(), found.end(), [](const auto& one) {
        return one.names == std::vector<std::string>{"web"};
    });
    KMIP_CHECK(web != found.end());
    const Id made = renew_certificate(client, web->unique_identifier).created.unique_identifier;
    const Renewed again = renew_certificate(client, web->unique_identifier);
    KMIP_CHECK(again.problems.empty());
    KMIP_CHECK(again.created.unique_identifier == made);
    KMIP_CHECK(again.replaced.replaced_by == made);
    KMIP_CHECK(again.created.public_key == again.replaced.public_key);
}

/// A server of KMIP 3.0 that names what it finds by reference wants it back so.
void common_agility_reference_stays_one() {
    ClientOptions references = options(another_port("references"), {});
    references.version = Version::V3_0;
    auto client = Client::connect(references);
    const Guard guard(
        Policy::from_yaml(
            "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
            "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
            "  signing:\n    object_type: Key Pair\n"
            "    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}\n"),
        Mode::Enforce);
    const Id key = guard.create_key(client, "dek", "orders").unique_identifier;
    KMIP_CHECK(key.kind == IdKind::Reference);
    client.activate(key).send();
    KMIP_CHECK(guard.key(client, "orders") == key);
    EncryptRequest encrypt{};
    encrypt.unique_identifier = key;
    encrypt.data = OperationData::of("data");
    CryptographicParameters gcm{};
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;
    gcm.tag_length = 16;
    gcm.random_iv = true;
    encrypt.cryptographic_parameters = gcm.to_item();
    KMIP_CHECK(Encrypted::of(client.send(encrypt)).id() == key);
    const Rotated rotated = guard.rotate(client, "dek", "orders");
    KMIP_CHECK(rotated.replaced.unique_identifier == key);
    KMIP_CHECK(rotated.created.unique_identifier == guard.key(client, "orders"));
    // The public key of a pair is found by a link, and named as the pair is.
    const Created pair = guard.create_key(client, "signing", "contracts");
    client.activate(pair.unique_identifier).send();
    client.activate(pair.public_key.value()).send();
    const Rotated both = guard.rotate(client, "signing", "contracts");
    KMIP_CHECK(both.replaced.public_key == pair.public_key);
    KMIP_CHECK(both.created.public_key.value().kind == IdKind::Reference);
    KMIP_CHECK(both.problems.empty());
    for (const InventoryKey& one : guard.inventory(client).keys) {
        KMIP_CHECK(one.unique_identifier.kind == IdKind::Reference);
    }
    const auto found = certificates(client, std::chrono::seconds(0)).certificates;
    const auto web = std::find_if(found.begin(), found.end(), [](const auto& one) {
        return one.names == std::vector<std::string>{"web"};
    });
    KMIP_CHECK(web != found.end());
    const Renewed renewed = renew_certificate(client, web->unique_identifier);
    KMIP_CHECK(renewed.replaced.unique_identifier == web->unique_identifier);
    KMIP_CHECK(renewed.created.unique_identifier.kind == IdKind::Reference);
    // A key the program names so arrives so: the server wants no other.
    const std::string made = key.text;
    const std::string other = guard.create_key(client, "dek", "others").unique_identifier.text;
    const auto refused = [&](bool reference) {
        const std::array<KeySignature, 2> both{
            KeySignature{.public_key = made, .signature = {1}, .reference = reference},
            KeySignature{.public_key = other, .signature = {2}, .reference = reference}};
        return std::string(fails(Status::NotVerified, [&] {
            (void)guard.verify_dual(client, std::vector<std::uint8_t>{1}, both);
        }).what());
    };
    KMIP_CHECK(contains(refused(false), "given as a reference"));
    KMIP_CHECK(contains(refused(true), "of one kind"));
    KMIP_CHECK((KeySignature{.public_key = made, .reference = true}.id() == Id::reference(made)));
    // Asked for so, the server answers, and it is not a certificate.
    const auto renewal = [&](const Id& id) {
        try {
            (void)renew_certificate(client, id, {.public_key = other, .public_key_reference = true});
        } catch (const std::exception& error) {
            return std::string(error.what());
        }
        return std::string();
    };
    KMIP_CHECK(contains(renewal(Id::of(made)), "given as a reference"));
    const std::string answered = renewal(Id::reference(made));
    KMIP_CHECK(!answered.empty() && !contains(answered, "given as a reference"));
    fails(Status::InvalidArgument, [&] { (void)renew_certificate(client, Id::by_name("web")); });
}

void what_a_newer_library_answers_is_not_lost() {

    const auto answers = detail::answers_of(Json::read(R"(
        [{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "asleep", "since": [-3, {}, []]}},
         {"cn": "b", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
           {"name": "main", "vendor": "\u00e1\n\"\\/\ud83d\udd11", "server": null, "product": null, "server_version": null,
            "kmip": "4.1", "measured": {"product": "P", "version": "1"},
            "recipes": [{"recipe": "dek", "can": "maybe", "why": "who knows"}]}]}}]
        )"));
    KMIP_CHECK_EQ(
        answers.at(0),
        (CheckAnswer{"a", std::nullopt, {CheckOutcome::State::Other, {}, std::nullopt}, true}));
    KMIP_CHECK(answers.at(1).connection == 7u);
    KmsReport expected{};
    expected.vendor_identification = "\xc3\xa1\n\"\\/\xf0\x9f\x94\x91";
    expected.measured = MeasuredOn{"P", "1"};
    expected.recipes = {{"dek", Capability::Unknown, "who knows"}};
    KMIP_CHECK(answers.at(1).outcome.connections.at(0).report == expected);

    KMIP_CHECK(Json::read(" {} ")["nothing"].is_null());
    for (const char* broken :
         {"", "{", "[1,", "\"a", "{\"a\" 1}", "[] []", "\"\\u12", "\"\\ud83d\"", "nothing", "-"}) {
        fails(Status::Internal, [&] { (void)Json::read(broken); });
    }
    // Nor what has another shape.
    fails(Status::Internal, [] { (void)detail::answers_of(Json::read("{\"cn\":1}")); });
    fails(Status::Internal, [] { (void)detail::answers_of(Json::read("[{\"cn\":1}]")); });
}

void each_report_has_its_json() {
    const std::string answer =
        R"({"cn":"a","connection":7,"trouble":false,"outcome":{"state":"checked","connections":[)"
        R"({"kmip":"2.1","measured":null,"name":"main","recipes":[{"recipe":"a\u0001\"","can":"no","why":"w"}]}]}})";
    const auto answers = detail::answers_of(Json::read('[' + answer + ']'));
    KMIP_CHECK_EQ(answers.at(0).json, answer);
    KMIP_CHECK_EQ(
        answers.at(0).outcome.connections.at(0).report->json,
        R"({"kmip":"2.1","measured":null,"recipes":[{"recipe":"a\u0001\"","can":"no","why":"w"}]})");
    CheckAnswer made = answers.at(0);
    made.json.clear();
    KMIP_CHECK(made == answers.at(0));
    made.cn = "b";
    KMIP_CHECK(!(made == answers.at(0)));
    const std::string client =
        R"({"number":1,"identity":"CN=a","address":null,"connected":true,"listening":false,"policies":["p","q"],"deliveries":[]})";
    KMIP_CHECK_EQ(detail::clients_of(Json::read('[' + client + ']')).at(0).json, client);
}

/// The words are those of `crates/kmipkit-agility/src/check.rs`.
void every_word_of_the_library_is_known() {
    using State = CheckOutcome::State;
    for (const auto& [word, state, name] :
         {std::tuple{"checked", State::Checked, "CHECKED"},
          std::tuple{"no connections", State::NoConnections, "NO_CONNECTIONS"},
          std::tuple{"invalid", State::Invalid, "INVALID"},
          std::tuple{"unsupported", State::Unsupported, "UNSUPPORTED"},
          std::tuple{"not connected", State::NotConnected, "NOT_CONNECTED"},
          std::tuple{"no answer", State::NoAnswer, "NO_ANSWER"},
          std::tuple{"failed", State::Failed, "FAILED"}, std::tuple{"new", State::Other, "OTHER"}}) {
        const auto answers = detail::answers_of(Json::read(
            std::string(R"([{"cn":"a","connection":null,"trouble":true,"outcome":{"state":")") +
            word + R"(","why":"w"}}])"));
        KMIP_CHECK(answers.at(0).outcome == (CheckOutcome{state, {}, "w"}));
        KMIP_CHECK_EQ(to_string(state), name);
    }
    const KmsReport report = detail::report_of(Json::read(R"(
        {"vendor": "v", "server": "s", "product": "p", "server_version": "1", "kmip": "3.0",
         "measured": {"product": "m", "version": "2"}, "recipes": [
           {"recipe": "a", "can": "yes", "why": "w"}, {"recipe": "b", "can": "no", "why": "w"},
           {"recipe": "c", "can": "unknown", "why": "w"}]})"));
    KMIP_CHECK(
        report ==
        (KmsReport{
            "v", "s", "p", "1", Version::V3_0, MeasuredOn{"m", "2"},
            {{"a", Capability::Yes, "w"},
             {"b", Capability::No, "w"},
             {"c", Capability::Unknown, "w"}}}));
    KMIP_CHECK_EQ(to_string(Capability::Yes), "YES");
    KMIP_CHECK_EQ(to_string(Capability::No), "NO");
    KMIP_CHECK_EQ(to_string(Capability::Unknown), "UNKNOWN");
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "check",
        {{"whether_a_kms_can_make_the_keys", whether_a_kms_can_make_the_keys},
         {"an_answer_the_program_has", an_answer_the_program_has},
         {"common_agility_cancelled_check_ends_its_request", common_agility_cancelled_check_ends_its_request},
         {"what_a_newer_library_answers_is_not_lost", what_a_newer_library_answers_is_not_lost},
         {"each_report_has_its_json", each_report_has_its_json},
         {"every_word_of_the_library_is_known", every_word_of_the_library_is_known},
         {"a_moved_policy_asks_nothing", a_moved_policy_asks_nothing},
         {"common_agility_name_with_a_zero", common_agility_name_with_a_zero},
         {"common_agility_reference_stays_one", common_agility_reference_stays_one},
         {"common_agility_link_by_name", common_agility_link_by_name}});
}
