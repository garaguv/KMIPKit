// Keys by name, their rotation and the inventory, with the client of the core's binding: what is
// asked, what fails, and that no failure after the Re-key loses the new key.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <new>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <utility>

#include "agility_harness.hpp"
#include "detail/access.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"
#include "detail/steps.hpp"

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using namespace std::chrono_literals;

using spec::Operation;

namespace {

// The core has names like these.
namespace detail = kmipkit::agility::detail;
using detail::Json;

constexpr const char* kPolicy = R"(format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  short:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
)";

struct Orders : Connected {
    explicit Orders(std::uint16_t port = server().port)
        : Connected(port, Policy::from_yaml(kPolicy)) {}

    void date(const Id& id, Tag tag, std::chrono::hours ago) {
        client.set_attribute(id, Item::date_time(tag, std::chrono::system_clock::now() - ago))
            .send();
    }
};

const InventoryKey& one(const Inventory& inventory, const Id& id) {
    const auto found = std::find_if(
        inventory.keys.begin(), inventory.keys.end(),
        [&](const auto& key) { return key.unique_identifier == id; });
    KMIP_CHECK(found != inventory.keys.end());
    return *found;
}

void a_key_is_rotated_and_found_by_its_name() {
    Orders on;
    const Id old = on.make("dek", "cpp-orders");
    KMIP_CHECK_EQ(on.guard.key(on.client, "cpp-orders"), old);
    KMIP_CHECK(!on.guard.rotate_if_due(on.client, "dek", "cpp-orders"));
    on.sent.clear();
    const Rotated rotated = on.guard.rotate(on.client, "dek", "cpp-orders");
    const Id id = rotated.created.unique_identifier;
    KMIP_CHECK(id != old);
    KMIP_CHECK_EQ(rotated.replaced.unique_identifier, old);
    KMIP_CHECK(rotated.state == spec::State::Active);
    KMIP_CHECK(rotated.replaced_state == spec::State::Active);
    KMIP_CHECK(!rotated.public_state && !rotated.created.public_key);
    KMIP_CHECK(rotated.problems.empty());
    KMIP_CHECK_EQ(on.count(Operation::ReKey), 1);
    KMIP_CHECK_EQ(on.guard.key(on.client, "cpp-orders"), id);
    // Old enough, it is due.
    on.date(id, Tag::InitialDate, 2400h);
    const auto due = on.guard.rotate_if_due(on.client, "dek", "cpp-orders");
    KMIP_CHECK_EQ(due.value().replaced.unique_identifier, id);
    // With an Offset the name leads to no Active key until it passes.
    const Rotated later = on.guard.rotate(on.client, "dek", "cpp-orders", 1h);
    KMIP_CHECK(later.state == spec::State::PreActive);
    KMIP_CHECK(later.problems.empty());
    const auto waits =
        fails(Status::NotFound, [&] { (void)on.guard.key(on.client, "cpp-orders"); });
    KMIP_CHECK(contains(waits.what(), later.created.unique_identifier.text));
    for (const auto wrong : {std::chrono::seconds(-1), std::chrono::seconds(1LL << 32)}) {
        fails(Status::InvalidArgument,
              [&] { on.guard.rotate(on.client, "dek", "cpp-orders", wrong); });
    }
}

void a_pair_is_rotated_whole_and_marked_again() {
    Orders on(pairs());
    on.make("signing", "cpp-signer");
    // Another version in force: the mark of both new keys is modified.
    on.guard.set_policy(Policy::from_yaml(replaced(kPolicy, "serial: 1", "serial: 2")));
    const Rotated rotated = on.guard.rotate(on.client, "signing", "cpp-signer");
    KMIP_CHECK(rotated.problems.empty());
    KMIP_CHECK_EQ(on.count(Operation::ReKeyKeyPair), 1);
    KMIP_CHECK_EQ(on.count(Operation::ModifyAttribute), 2);
    for (const auto& state : {rotated.state, rotated.public_state, rotated.replaced_state,
                              rotated.replaced_public_state}) {
        KMIP_CHECK(state == spec::State::Active);
    }
    const Id public_key = rotated.created.public_key.value();
    KMIP_CHECK(rotated.replaced.public_key.value() != public_key);
    KMIP_CHECK_EQ(
        on.guard.key(on.client, "cpp-signer" + std::string(Guard::kPublicSuffix)), public_key);
    const Inventory inventory = on.guard.inventory(on.client);
    KMIP_CHECK(one(inventory, public_key).made_under == InventoryKey::MadeUnder::InForce);
    KMIP_CHECK(
        one(inventory, rotated.replaced.unique_identifier).made_under ==
        InventoryKey::MadeUnder::Other);
}

void each_kind_of_error() {
    Orders on(server().forgets_output_port); // which takes a name twice
    const auto key = [&](std::string_view name) {
        return [&on, name] { (void)on.guard.key(on.client, name); };
    };
    const auto rotate = [&](std::string_view recipe, std::string_view name) {
        return [&on, recipe, name] { on.guard.rotate(on.client, recipe, name); };
    };
    fails(Status::NotFound, key("cpp-nobody"));
    on.make("dek", "cpp-twice");
    on.make("dek", "cpp-twice");
    fails(Status::Several, key("cpp-twice"));
    const Id id = on.make("short", "cpp-errors");
    fails(Status::NotAsRecipe, rotate("dek", "cpp-errors"));
    fails(Status::Refused, rotate("nothing", "cpp-errors"));
    on.date(id, Tag::ProtectStopDate, 1h);
    fails(Status::Expired, rotate("short", "cpp-errors"));
    KMIP_CHECK_EQ(on.count(Operation::ReKey), 0);
    // In the future by more than a clock may be wrong.
    on.date(on.make("dek", "cpp-early"), Tag::InitialDate, -24h);
    fails(Status::NotKnown, [&] { on.guard.rotate_if_due(on.client, "dek", "cpp-early"); });
    fails(Status::InvalidArgument, key(std::string_view("a\0b", 3)));
}

void no_failure_after_the_re_key_loses_the_new_key() {
    Orders on;
    int before = 0;
    int after = 0;
    bool whole = false;
    // More requests than a rotation has: the bound only ends a loop that would not.
    for (std::size_t from = 0; from < 100 && !whole; ++from) {
        const std::string name = "cpp-stopped-" + std::to_string(from);
        on.make("dek", name);
        on.before = [&](const Item&) {
            return on.sent.size() >= from ? std::optional(Verdict::refuse("the program stopped"))
                                          : std::nullopt;
        };
        try {
            const Rotated rotated = on.guard.rotate(on.client, "dek", name);
            KMIP_CHECK(!rotated.created.unique_identifier.empty());
            whole = rotated.problems.empty();
            if (!whole) {
                ++after;
                KMIP_CHECK(rotated.problems[0].kind == RotationProblem::Kind::Unread);
                KMIP_CHECK(contains(rotated.problems[0].message, "the program stopped"));
            }
        } catch (const RefusedError&) {
            ++before;
            KMIP_CHECK_EQ(on.count(Operation::ReKey), 0);
        }
        on.before = {};
    }
    KMIP_CHECK(whole && before >= 2 && after >= 2);
}

/// A rotation in which `act` runs before each request that follows the Re-key.
Rotated during(Orders& on, const std::string& name, const std::function<void()>& act) {
    on.make("dek", name);
    on.before = [&](const Item&) -> std::optional<Verdict> {
        if (on.count(Operation::ReKey) > 0) {
            act();
        }
        return std::nullopt;
    };
    return on.guard.rotate(on.client, "dek", name);
}

void what_the_program_closes_or_throws_under_way() {
    {
        // Closed, the guard refuses the rest; the rotation goes on to its end.
        Orders on;
        const Rotated rotated = during(on, "cpp-guard", [&] { on.guard.close(); });
        KMIP_CHECK(!rotated.created.unique_identifier.empty());
        KMIP_CHECK(contains(rotated.problems.at(0).message, "closed"));
    }
    {
        Orders on;
        const Rotated rotated = during(on, "cpp-hook", [] { throw 1; });
        KMIP_CHECK(!rotated.created.unique_identifier.empty());
        KMIP_CHECK(!rotated.problems.empty());
    }
    {
        // Another thread closes the client, which waits for this request and may let another one
        // by: whichever it is, the new key is told.
        Orders on;
        std::thread closes;
        const Rotated rotated = during(on, "cpp-client", [&] {
            if (!closes.joinable()) {
                closes = std::thread([&] { on.client.close(); });
            }
        });
        closes.join();
        KMIP_CHECK(!rotated.created.unique_identifier.empty());
        KMIP_CHECK(!on.client.is_open());
    }
    {
        // Moved, and another in its place: the rotation goes on with the client it began with.
        Orders on;
        std::optional<Client> moved;
        const Rotated rotated = during(on, "cpp-moved", [&] {
            if (!moved) {
                moved = std::move(on.client);
                on.client = Client::connect(options(server().port, {}));
            }
        });
        KMIP_CHECK(moved.has_value());
        KMIP_CHECK(rotated.problems.empty());
    }
    {
        // Destroyed, the rest of the requests fail, and the new key is told.
        Orders on;
        bool gone = false;
        const Rotated rotated = during(on, "cpp-gone", [&] {
            if (!std::exchange(gone, true)) {
                on.client = Client::connect(options(server().port, {}));
            }
        });
        KMIP_CHECK(!rotated.created.unique_identifier.empty());
        KMIP_CHECK(contains(rotated.problems.at(0).message, "Client is closed"));
        KMIP_CHECK(on.client.is_open());
    }
    Orders on;
    on.client.close();
    // Before anything is sent, what is closed says so.
    kmipkit::test::error_of<LibraryError>([&] { (void)on.guard.key(on.client, "cpp-closed"); });
    on.guard.close();
    fails(Status::InvalidArgument, [&] { (void)on.guard.key(on.client, "cpp-closed"); });
}

/// What is not the failure of a request is not what the library makes of one: no key with the
/// name, or an inventory whose keys could not be read.
void a_serious_failure_is_not_taken_for_another() {
    Orders on;
    on.make("dek", "cpp-serious-one");
    const auto guard = detail::Access::state(on.guard)->handle.get();
    const detail::Sender through = detail::sender_of(on.client);
    const auto run = [&](std::uint32_t kind, const char* name, const detail::Sender& sender) {
        kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
        task.kind = kind;
        task.recipe = kind == KMIP_AGILITY_TASK_ROTATE ? "dek" : nullptr;
        task.name = name;
        return detail::run(guard.get(), sender, task);
    };
    for (const std::uint32_t kind :
         {KMIP_AGILITY_TASK_KEY, KMIP_AGILITY_TASK_ROTATE, KMIP_AGILITY_TASK_INVENTORY}) {
        const bool inventory = kind == KMIP_AGILITY_TASK_INVENTORY;
        // The second request of an operation finds no memory.
        int asked = 0;
        detail::Sender second = through;
        second.send = [&](const AnyRequest& request, const CallOptions& call) {
            const bool counts = inventory ? std::holds_alternative<GetAttributesRequest>(request)
                                          : std::holds_alternative<LocateRequest>(request);
            if (counts && ++asked == 2) {
                throw std::bad_alloc();
            }
            return through.send(request, call);
        };
        on.make("dek", "cpp-serious-" + std::to_string(kind));
        bool thrown = false;
        try {
            (void)run(kind, inventory ? nullptr : "cpp-serious-nobody", second);
        } catch (const std::bad_alloc&) {
            thrown = true;
        }
        KMIP_CHECK(thrown);
        KMIP_CHECK_EQ(asked, 2);
    }
    // After the Re-key, the new key is told.
    detail::Sender after = through;
    bool made = false;
    after.send = [&](const AnyRequest& request, const CallOptions& call) {
        if (made) {
            throw 1;
        }
        made = std::holds_alternative<ReKeyRequest>(request);
        return through.send(request, call);
    };
    const Rotated rotated = detail::rotated_of(
        Json::read(run(KMIP_AGILITY_TASK_ROTATE, "cpp-serious-one", after).json));
    KMIP_CHECK(!rotated.created.unique_identifier.empty());
    KMIP_CHECK(contains(rotated.problems.at(0).message, "not a std::exception"));
}

void the_inventory() {
    Orders on;
    const Id mine = on.make("dek", "cpp-inventory");
    const Inventory whole = on.guard.inventory(on.client);
    KMIP_CHECK(whole.complete);
    const InventoryKey key = one(whole, mine);
    KMIP_CHECK(key.object_type == spec::ObjectType::SymmetricKey);
    KMIP_CHECK(key.state == spec::State::Active);
    KMIP_CHECK(key.algorithm == spec::CryptographicAlgorithm::AES);
    KMIP_CHECK(key.length == 256);
    KMIP_CHECK_EQ(key.names, std::vector<std::string>{"cpp-inventory"});
    KMIP_CHECK(key.recipe == "dek");
    KMIP_CHECK(key.due == false);
    KMIP_CHECK(!key.error);
    KMIP_CHECK(key.made_under == InventoryKey::MadeUnder::InForce);
    KMIP_CHECK(key.quantum_safe == true);
    KMIP_CHECK(whole.csv().starts_with("unique_identifier,object_type,names,"));
    KMIP_CHECK(whole.csv().find(",cpp-inventory,Active,AES,256,yes,") != std::string::npos);
    KMIP_CHECK(whole.cbom().find("\"specVersion\": \"1.6\"") != std::string::npos);
    KMIP_CHECK(whole.cbom().find("\"bom-ref\": \"key:" + mine.text + "\"") != std::string::npos);
    // What is written is the keys there are now: those of a server as it said them, and what a
    // program left out or changed.
    const auto exported = [&](std::uint32_t format) {
        char* written = nullptr;
        KMIP_CHECK_EQ(
            kmip_agility_inventory_export(whole.json.c_str(), format, &written, nullptr),
            KMIP_STATUS_OK);
        return detail::owned_text(written);
    };
    KMIP_CHECK_EQ(whole.csv(), exported(KMIP_AGILITY_EXPORT_CSV));
    KMIP_CHECK_EQ(whole.cbom(), exported(KMIP_AGILITY_EXPORT_CBOM));
    Inventory changed = whole;
    changed.keys = {key};
    changed.keys[0].names = {"an \"other\" \xc3\xa9"};
    changed.keys[0].state = spec::State::Compromised;
    const std::string lines = changed.csv();
    KMIP_CHECK_EQ(std::count(lines.begin(), lines.end(), '\n'), 2);
    KMIP_CHECK(
        lines.find(",\"an \"\"other\"\" \xc3\xa9\",Compromised,AES,256,yes,") != std::string::npos);
    KMIP_CHECK((Inventory{.keys = whole.keys, .complete = true} == whole));
    KMIP_CHECK(key.today == RulesToday{.answer = RulesToday::Answer::Allowed});
    KMIP_CHECK_EQ(key.policies.at(0).name, "orders");
    KMIP_CHECK_EQ(key.policies.at(0).serial, 1u);
    on.sent.clear();
    KMIP_CHECK(on.guard.inventory(on.client, 1) == whole);
    KMIP_CHECK(on.count(Operation::Locate) > static_cast<std::ptrdiff_t>(whole.keys.size()));

    on.guard.set_policy(Policy::from_yaml(
        "format: 1\nname: orders\nrules:\n  - rule: no-aes\n    operations: [Create]\n"
        "    field: Cryptographic Algorithm\n    deny: AES\n"));
    const InventoryKey now = one(on.guard.inventory(on.client), mine);
    KMIP_CHECK(now.made_under == InventoryKey::MadeUnder::Other);
    KMIP_CHECK(now.today.answer == RulesToday::Answer::Refused);
    KMIP_CHECK(now.today.policy == "orders" && now.today.rule == "no-aes" && now.today.why);
    // Without a list there is no inventory: the client's own error.
    on.before = [](const Item&) { return std::optional(Verdict::refuse("no more")); };
    const auto refused = kmipkit::test::error_of<RefusedError>(
        [&] { (void)on.guard.inventory(on.client); }, ErrorKind::Refused);
    KMIP_CHECK(contains(refused.what(), "no more"));
}

/// Words and numbers this package does not know, and a key added.
void a_newer_library_is_read() {
    const std::string half =
        R"({"unique_identifier":"a","public_key":null,"state":99,"public_state":null})";
    const Rotated rotated = detail::rotated_of(Json::read(
        "{\"created\":" + half + ",\"replaced\":" + half +
        R"(,"problems":[{"kind":"new","message":"m"}],"x":1})"));
    KMIP_CHECK(rotated.state == static_cast<spec::State>(99));
    KMIP_CHECK(rotated.problems.at(0).kind == RotationProblem::Kind::Other);
    const InventoryKey key = detail::inventory_of(Json::read(
        R"({"complete":false,"keys":[{"unique_identifier":"a","object_type":77,"names":[],"state":null,
        "algorithm":2147483649,"length":null,"made_under":"new",
        "policies":[{"name":"n","version":"v","serial":18446744073709551615}],
        "recipe":null,"today":{"rules":"new"},"due":null,"error":"why"}]})")).keys.at(0);
    KMIP_CHECK(key.algorithm == static_cast<spec::CryptographicAlgorithm>(0x80000001u));
    KMIP_CHECK(key.made_under == InventoryKey::MadeUnder::Unknown);
    KMIP_CHECK(key.today.answer == RulesToday::Answer::Unknown);
    KMIP_CHECK(!key.due && key.error == "why");
    KMIP_CHECK_EQ(key.policies.at(0).serial, 18446744073709551615u);
}

/// The words are those of `crates/kmipkit-agility/src/steps.rs`.
void every_word_of_the_library_is_known() {
    using Kind = RotationProblem::Kind;
    for (const auto& [word, kind, name] :
         {std::tuple{"name not moved", Kind::NameNotMoved, "NAME_NOT_MOVED"},
          std::tuple{"not active", Kind::NotActive, "NOT_ACTIVE"},
          std::tuple{"dates", Kind::Dates, "DATES"},
          std::tuple{"replaced not active", Kind::ReplacedNotActive, "REPLACED_NOT_ACTIVE"},
          std::tuple{"not marked", Kind::NotMarked, "NOT_MARKED"},
          std::tuple{"unread", Kind::Unread, "UNREAD"},
          std::tuple{"not as recipe", Kind::NotAsRecipe, "NOT_AS_RECIPE"},
          std::tuple{"not linked", Kind::NotLinked, "NOT_LINKED"},
          std::tuple{"other names", Kind::OtherNames, "OTHER_NAMES"},
          std::tuple{"not as replaced", Kind::NotAsReplaced, "NOT_AS_REPLACED"},
          std::tuple{"not tried", Kind::NotTried, "NOT_TRIED"},
          std::tuple{"wrong answer", Kind::WrongAnswer, "WRONG_ANSWER"},
          std::tuple{"new", Kind::Other, "OTHER"}}) {
        const std::string half =
            R"({"unique_identifier":"a","public_key":null,"state":null,"public_state":null})";
        const Rotated rotated = detail::rotated_of(Json::read(
            "{\"created\":" + half + ",\"replaced\":" + half + R"(,"problems":[{"kind":")" + word +
            R"(","message":"m"}]})"));
        KMIP_CHECK(rotated.problems.at(0) == (RotationProblem{kind, "m"}));
        KMIP_CHECK_EQ(to_string(kind), name);
    }
    using MadeUnder = InventoryKey::MadeUnder;
    using Answer = RulesToday::Answer;
    for (const auto& [mark, made_under, name] :
         {std::tuple{"in force", MadeUnder::InForce, "IN_FORCE"},
          std::tuple{"other", MadeUnder::Other, "OTHER"},
          std::tuple{"unmarked", MadeUnder::Unmarked, "UNMARKED"},
          std::tuple{"unknown", MadeUnder::Unknown, "UNKNOWN"}}) {
        for (const auto& [rules, answer] :
             {std::pair{"allowed", Answer::Allowed}, std::pair{"refused", Answer::Refused},
              std::pair{"unknown", Answer::Unknown}}) {
            const Inventory inventory = detail::inventory_of(Json::read(
                std::string(
                    R"({"complete":true,"keys":[{"unique_identifier":"a","object_type":2,"names":["n"],
                    "state":1,"algorithm":3,"length":256,"policies":[],"recipe":"r","due":true,
                    "error":null,"made_under":")") +
                mark + R"(","today":{"rules":")" + rules + R"(","why":"w"}}]})"));
            const InventoryKey& key = inventory.keys.at(0);
            KMIP_CHECK(inventory.complete && key.made_under == made_under);
            KMIP_CHECK(key.today.answer == answer && key.today.why == "w");
        }
        KMIP_CHECK_EQ(to_string(made_under), name);
    }
    using Check = SignatureCheck::State;
    KMIP_CHECK_EQ(to_string(Check::Valid), "VALID");
    KMIP_CHECK_EQ(to_string(Check::Invalid), "INVALID");
    KMIP_CHECK_EQ(to_string(Check::Denied), "DENIED");
    KMIP_CHECK_EQ(to_string(Check::Unknown), "UNKNOWN");
}

void a_request_this_package_does_not_know() {
    auto items = Item::structure(Tag::Attributes).encode(Encoding::Ttlv);
    auto fields = items;
    kmip_agility_step step = KMIP_AGILITY_STEP_INIT;
    step.items = items.data();
    step.items_len = items.size();
    const auto refused = [&](std::uint32_t operation) {
        step.operation = operation;
        step.fields = fields.data();
        step.fields_len = fields.size();
        fails(Status::Internal, [&] { (void)detail::request_of(step); });
    };
    refused(0x7f);
    // A request it knows, with a field it does not.
    fields = Item::structure(
        Tag::RequestPayload,
        {Item::bytes(Tag::Data, std::vector<std::uint8_t>{0}), Item::enumeration(Tag::ObjectType, 2u),
         Item::text(Tag::Comment, "new")}).encode(Encoding::Ttlv);
    for (const Operation operation :
         {Operation::Create, Operation::CreateKeyPair, Operation::Encrypt, Operation::Decrypt,
          Operation::Sign, Operation::SignatureVerify}) {
        refused(spec::to_raw(operation));
    }
    // One it knows, of a type it does not.
    for (const Tag tag : {Tag::Data, Tag::IVCounterNonce}) {
        fields = Item::structure(Tag::RequestPayload, {Item::integer(tag, 1)}).encode(Encoding::Ttlv);
        refused(spec::to_raw(Operation::Encrypt));
    }
    // No Maximum Items is not a limit of 0.
    fields = items;
    step.operation = spec::to_raw(Operation::Locate);
    step.fields = fields.data();
    step.fields_len = fields.size();
    KMIP_CHECK(!std::get<LocateRequest>(detail::request_of(step)).maximum_items);
}

void the_same_over_an_asynchronous_pool() {
    Orders on;
    auto pool = pool_of(on.guard, server().port);
    const Id old =
        on.guard.create_key_async(pool, "dek", "cpp-async").get().unique_identifier;
    on.client.activate(old).send();
    KMIP_CHECK_EQ(on.guard.key_async(pool, "cpp-async").get(), old);
    KMIP_CHECK(!on.guard.rotate_if_due_async(pool, "dek", "cpp-async").get());
    const Rotated rotated = on.guard.rotate_async(pool, "dek", "cpp-async").get();
    KMIP_CHECK(rotated.problems.empty());
    KMIP_CHECK_EQ(rotated.replaced.unique_identifier, old);
    KMIP_CHECK_EQ(rotated.created.unique_identifier, on.guard.key(on.client, "cpp-async"));
    const auto same = [](const Inventory& found, const Inventory& other) {
        KMIP_CHECK(found.complete);
        KMIP_CHECK_EQ(found.keys.size(), other.keys.size());
        KMIP_CHECK_EQ(
            found.keys.back().unique_identifier, other.keys.back().unique_identifier);
    };
    same(on.guard.inventory_async(pool, 1).get(), on.guard.inventory(on.client));
    same(inventory_async(pool).get(), inventory(on.client));

    // Two at once, and the errors are those of the others.
    auto nobody = on.guard.rotate_async(pool, "dek", "cpp-async-nobody");
    auto key = on.guard.key_async(pool, "cpp-async");
    fails(Status::NotFound, [&] { (void)nobody.get(); });
    // What fails before anything is sent is in the future too: the function throws nothing.
    auto unknown = on.guard.create_key_async(pool, "no-such-recipe", "cpp-async-none");
    bool refused = false;
    try {
        (void)unknown.get();
    } catch (const AgilityError&) {
        refused = true;
    }
    KMIP_CHECK(refused);
    KMIP_CHECK_EQ(key.get(), rotated.created.unique_identifier);
    pool.close();
    bool closed = false;
    try {
        (void)on.guard.key_async(pool, "cpp-async").get();
    } catch (const kmipkit::Error&) {
        closed = true;
    }
    KMIP_CHECK(closed);
}

/// The hook holds the first request: the call has returned all the same.
void the_caller_is_not_blocked() {
    Orders on;
    on.make("dek", "cpp-async-held");
    std::promise<void> release;
    auto pool = pool_of(
        on.guard, server().port, [held = release.get_future().share()](Operation) {
            held.wait_for(20s);
        });
    auto rotation = on.guard.rotate_async(pool, "dek", "cpp-async-held");
    KMIP_CHECK(rotation.wait_for(0s) == std::future_status::timeout);
    release.set_value();
    KMIP_CHECK(rotation.get().problems.empty());
}

void common_agility_cancelled_rotation_keeps_the_new_key() {
    Orders on;
    on.make("dek", "cpp-async-stop");
    std::stop_source stop;
    std::atomic<Operation> at{Operation::ReKey};
    std::atomic<Operation> last{Operation::Query};
    auto pool = pool_of(on.guard, server().port, [&](Operation operation) {
        last = operation;
        if (operation == at) {
            stop.request_stop();
        }
    });
    const Rotated rotated =
        on.guard.rotate_async(pool, "dek", "cpp-async-stop", {}, stop.get_token()).get();
    KMIP_CHECK(last == Operation::ReKey);
    KMIP_CHECK(!rotated.problems.empty());
    KMIP_CHECK_EQ(rotated.created.unique_identifier, on.guard.key(on.client, "cpp-async-stop"));

    stop = std::stop_source();
    at = Operation::Create;
    KMIP_CHECK(!on.guard.create_key_async(pool, "dek", "cpp-async-stopped", stop.get_token())
                    .get()
                    .unique_identifier.empty());
    // Before it is made, and in what makes none, the error is that of the stop.
    const auto cancelled = [](auto future) {
        try {
            (void)future.get();
        } catch (const CancelledError& why) {
            KMIP_CHECK(why.nothing_was_sent());
            return;
        }
        throw kmipkit::test::AssertionFailed("it was not stopped");
    };
    cancelled(on.guard.rotate_async(pool, "dek", "cpp-async-stop", {}, stop.get_token()));
    cancelled(on.guard.create_key_async(pool, "dek", "cpp-async-none", stop.get_token()));
}

/// The request under way is cut: held by the hook when the stop comes, its answer is not waited for.
void what_makes_no_key_is_not_waited_for() {
    Orders on;
    on.make("dek", "cpp-async-read");
    const auto cut = [&](const auto& read) {
        std::promise<void> asked;
        std::promise<void> release;
        std::atomic<bool> first{true};
        auto pool = pool_of(
            on.guard, server().port, [&, held = release.get_future().share()](Operation) {
                if (first.exchange(false)) {
                    asked.set_value();
                    held.wait_for(20s);
                }
            });
        std::stop_source stop;
        auto future = read(pool, stop.get_token());
        asked.get_future().wait();
        stop.request_stop();
        release.set_value();
        bool cancelled = false;
        try {
            (void)future.get();
        } catch (const CancelledError&) {
            cancelled = true;
        }
        KMIP_CHECK(cancelled);
    };
    cut([&](AsyncPool& pool, std::stop_token stop) {
        return on.guard.key_async(pool, "cpp-async-read", std::move(stop));
    });
    cut([&](AsyncPool& pool, std::stop_token stop) {
        return on.guard.inventory_async(pool, 0, std::move(stop));
    });
    cut([&](AsyncPool& pool, std::stop_token stop) {
        return certificates_async(pool, std::chrono::hours(24), 0, std::move(stop));
    });
}

/// Not as a key that is not there: the second Locate, which fails too, only says more of it.
void what_is_stopped_ends_as_stopped() {
    Orders on;
    std::stop_source stop;
    std::atomic<int> asked{0};
    auto pool = pool_of(on.guard, server().port, [&](Operation) {
        if (++asked == 2) {
            stop.request_stop();
            throw std::runtime_error("the hook failed");
        }
    });
    const auto stopped = [&](auto future) {
        bool cancelled = false;
        try {
            (void)future.get();
        } catch (const CancelledError&) {
            cancelled = true;
        }
        KMIP_CHECK(cancelled);
        KMIP_CHECK_EQ(asked.load(), 2);
    };
    stopped(on.guard.rotate_async(pool, "dek", "cpp-async-nobody", {}, stop.get_token()));
    stop = std::stop_source();
    asked = 0;
    stopped(on.guard.key_async(pool, "cpp-async-nobody", stop.get_token()));
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "rotation",
        {{"a_key_is_rotated_and_found_by_its_name", a_key_is_rotated_and_found_by_its_name},
         {"a_pair_is_rotated_whole_and_marked_again", a_pair_is_rotated_whole_and_marked_again},
         {"each_kind_of_error", each_kind_of_error},
         {"no_failure_after_the_re_key_loses_the_new_key",
          no_failure_after_the_re_key_loses_the_new_key},
         {"what_the_program_closes_or_throws_under_way",
          what_the_program_closes_or_throws_under_way},
         {"a_serious_failure_is_not_taken_for_another",
          a_serious_failure_is_not_taken_for_another},
         {"the_inventory", the_inventory},
         {"the_same_over_an_asynchronous_pool", the_same_over_an_asynchronous_pool},
         {"the_caller_is_not_blocked", the_caller_is_not_blocked},
         {"common_agility_cancelled_rotation_keeps_the_new_key",
          common_agility_cancelled_rotation_keeps_the_new_key},
         {"what_makes_no_key_is_not_waited_for", what_makes_no_key_is_not_waited_for},
         {"what_is_stopped_ends_as_stopped", what_is_stopped_ends_as_stopped},
         {"a_newer_library_is_read", a_newer_library_is_read},
         {"every_word_of_the_library_is_known", every_word_of_the_library_is_known},
         {"a_request_this_package_does_not_know", a_request_this_package_does_not_know}});
}
