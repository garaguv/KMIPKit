// Migration, re-encryption and two signatures (decision 0040), with the client of the core's
// binding.

#include <array>
#include <new>
#include <stdexcept>

#include <cases.hpp>

#include "agility_harness.hpp"
#include "detail/access.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"
#include "detail/steps.hpp"

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using spec::Operation;
using State = SignatureCheck::State;
using States = std::array<State, 2>;

namespace {

// The core has names like these.
namespace detail = kmipkit::agility::detail;

const std::string kOrder = "order 1: 3 pens, and more than sixteen bytes";
const std::vector<std::uint8_t> kShelf{'s', 'h', 'e', 'l', 'f', ' ', '7'};

Item gcm() {
    CryptographicParameters parameters{};
    parameters.block_cipher_mode = spec::BlockCipherMode::GCM;
    parameters.tag_length = 16;
    parameters.random_iv = true;
    return parameters.to_item();
}

Policy policy(const std::string& length, const std::string& signature) {
    const std::string text = R"(format: 1
name: payments
serial: LENGTH
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: LENGTH
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: SIGNATURE, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  classic:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
)";
    return Policy::from_yaml(replaced(replaced(text, "LENGTH", length), "SIGNATURE", signature));
}

struct Payments : Connected {
    explicit Payments(std::uint16_t port = pairs()) : Connected(port, policy("256", "Ed25519")) {}

    /// A key made before the policy changed, which it does then.
    Id old(std::string_view recipe, std::string_view name) {
        guard.set_policy(policy("128", "ECDSA"));
        Id id = make(recipe, name);
        guard.set_policy(policy("256", "Ed25519"));
        return id;
    }

    /// What the key of before encrypted, with the key migrated since.
    Encrypted encrypted(std::string_view name) {
        EncryptRequest encrypt{};
        encrypt.unique_identifier = old("dek", name);
        encrypt.cryptographic_parameters = gcm();
        encrypt.data = OperationData::of(kOrder);
        encrypt.authenticated_encryption_additional_data = kShelf;
        Encrypted kept = Encrypted::of(client.send(encrypt), kShelf, gcm());
        fails(Status::NotAsRecipe, [&] { (void)guard.reencrypt(client, "dek", name, kept); });
        KMIP_CHECK(guard.migrate(client, "dek", name).has_value());
        sent.clear();
        items.clear();
        return kept;
    }

    void reads(const Encrypted& data) {
        DecryptRequest decrypt{};
        decrypt.unique_identifier = Id::of(data.unique_identifier);
        decrypt.cryptographic_parameters = data.cryptographic_parameters;
        decrypt.data = OperationData::of(data.data);
        decrypt.iv_counter_nonce = data.iv_counter_nonce;
        decrypt.authenticated_encryption_tag = data.authenticated_encryption_tag;
        decrypt.authenticated_encryption_additional_data =
            data.authenticated_encryption_additional_data;
        KMIP_CHECK_EQ(client.send(decrypt).data.value().to_utf8(), kOrder);
    }
};

Item answer_of(Payments& on, const AnyRequest& request) {
    return std::visit([&](const auto& one) { return on.client.send_raw(one); }, request);
}

void common_agility_migration_plan_changes_nothing() {
    const std::string name = "cpp-common-plan";
    Payments on;
    const Id old = on.old("signing", name);
    int requests = 0;
    const auto by_hand = [&](int fails) {
        auto steps = on.guard.plan_migration_steps(on.client.version(), "signing", name);
        requests = 0;
        for (std::vector<Step> asked = steps.next(); !asked.empty(); asked = steps.next()) {
            const AnyRequest& request = asked.front().request;
            KMIP_CHECK(std::holds_alternative<LocateRequest>(request) ||
                       std::holds_alternative<GetAttributesRequest>(request));
            try {
                if (++requests == fails) {
                    GetAttributesRequest nobody{};
                    nobody.unique_identifier = Id("nobody");
                    (void)on.client.send(nobody);
                }
                steps.answer(answer_of(on, request));
            } catch (const kmipkit::Error&) {
                steps.fail();
            }
        }
        return steps.result().value();
    };
    const MigrationPlan plan = by_hand(0);
    const MigrationPlan without = by_hand(requests);
    KMIP_CHECK(!without.certificates && without.replaced == plan.replaced);
    KMIP_CHECK(without.trial == true);
    PlannedKey expected{};
    expected.unique_identifier = old;
    expected.algorithm = spec::CryptographicAlgorithm::ECDSA;
    expected.length = 256;
    expected.usage = spec::CryptographicUsageMask::Sign;
    expected.state = spec::State::Active;
    KMIP_CHECK(plan.replaced == expected);
    expected.unique_identifier.reset();
    expected.state.reset();
    expected.algorithm = spec::CryptographicAlgorithm::Ed25519;
    KMIP_CHECK(plan.replacement == expected);
    KMIP_CHECK(plan.replaced_public.has_value() && plan.replacement_public.has_value());
    KMIP_CHECK_EQ(plan.recipe, "signing");
    KMIP_CHECK_EQ(plan.name, name);
    KMIP_CHECK(!plan.goes_on && plan.certificates.value().empty() && plan.trial == true);
    KMIP_CHECK(plan.other_operation == spec::CryptographicUsageMask{});
    KMIP_CHECK(contains(plan.text, name));
    KMIP_CHECK_EQ(on.guard.key(on.client, name), old);
    KMIP_CHECK(on.guard.migrate(on.client, "signing", name).has_value());
    KMIP_CHECK(!on.guard.plan_migration(on.client, "signing", name));
    AsyncPool pool = pool_of(on.guard, pairs());
    KMIP_CHECK(!on.guard.plan_migration_async(pool, "signing", name).get());
}

void common_agility_migration_tries_the_new_pair() {
    for (const auto& row : kmipkit::test::rows("agility_migration_tries_the_new_pair")) {
        const std::string name = "cpp-common-trial-" + row[0];
        Payments on;
        const Id old = on.old("signing", name);
        auto steps = on.guard.migrate_steps(
            on.client.version(), "signing", name, {.trial = row[0] != "off"});
        int tried = 0;
        std::optional<AnyRequest> first;
        for (std::vector<Step> asked = steps.next(); !asked.empty(); asked = steps.next()) {
            const AnyRequest& request = asked.front().request;
            const bool signs = std::holds_alternative<SignRequest>(request);
            const bool verifies = std::holds_alternative<SignatureVerifyRequest>(request);
            tried += signs || verifies ? 1 : 0;
            if (signs && row[0] == "fails") {
                steps.fail(std::make_exception_ptr(std::runtime_error("not today")));
                continue;
            }
            const bool again = verifies && first && row[0] == "same";
            steps.answer(answer_of(on, again ? *first : request));
            if (verifies && !first) {
                first = request;
            }
        }
        using Kind = RotationProblem::Kind;
        std::vector<Kind> kinds;
        const Rotated migrated = steps.result().value();
        for (const RotationProblem& problem : migrated.problems) {
            kinds.push_back(problem.kind);
        }
        std::vector<Kind> expected;
        if (row[1] != "none") {
            expected = {row[1] == "not-tried" ? Kind::NotTried : Kind::WrongAnswer, Kind::NameNotMoved};
        }
        KMIP_CHECK(kinds == expected);
        KMIP_CHECK_EQ(std::to_string(tried), row[2]);
        KMIP_CHECK_EQ(on.guard.key(on.client, name) == old, row[1] != "none");
    }
}

void a_key_is_replaced_and_found_by_its_name() {
    for (const std::string recipe : {"dek", "signing"}) {
        Payments on;
        const std::string name = "cpp-migrated-" + recipe;
        const Id old = on.old(recipe, name);
        const Rotated migrated = on.guard.migrate(on.client, recipe, name).value();
        KMIP_CHECK(migrated.problems.empty());
        KMIP_CHECK_EQ(migrated.replaced.unique_identifier, old);
        KMIP_CHECK(migrated.state == spec::State::Active);
        KMIP_CHECK(migrated.replaced_state == spec::State::Active);
        KMIP_CHECK_EQ(migrated.created.public_key.has_value(), recipe == "signing");
        KMIP_CHECK_EQ(on.guard.key(on.client, name), migrated.created.unique_identifier);
        KMIP_CHECK(!on.guard.migrate(on.client, recipe, name));
        fails(Status::NotFound, [&] { on.guard.migrate(on.client, recipe, "cpp-nobody"); });
    }
}

/// `task` of `on`, sent as `sender` says.
detail::Done run(Payments& on, const detail::Sender& sender, const kmip_agility_task& task) {
    const auto guard = detail::Access::state(on.guard)->handle.get();
    return detail::run(guard.get(), sender, task);
}

Rotated migrate(
    Payments& on, const detail::Sender& sender, const std::string& recipe,
    const std::string& name) {
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_MIGRATE;
    task.recipe = recipe.c_str();
    task.name = name.c_str();
    return detail::rotated_of(detail::Json::read(run(on, sender, task).json));
}

/// Before the key is made the program's own failure comes back; after it, the new key. Then it
/// goes on with the same one, or says which there are.
void a_migration_stopped_at_each_request_goes_on() {
    for (const std::string recipe : {"dek", "signing"}) {
        const Operation makes = recipe == "dek" ? Operation::Create : Operation::CreateKeyPair;
        int before = 0;
        int unfinished = 0;
        int continued = 0;
        bool whole = false;
        Payments on;
        // More requests than a migration has: the bound only ends a loop that would not.
        for (std::size_t from = 0; from < 200 && !whole; ++from) {
            const std::string name = "cpp-" + recipe + "-" + std::to_string(from);
            const Id old = on.old(recipe, name);
            // Refused by the hook, or with what is not a std::exception.
            const bool serious = from % 2 == 1;
            const detail::Sender through = detail::sender_of(on.client);
            detail::Sender sender = through;
            sender.send = [&](const AnyRequest& request, const CallOptions& call) {
                if (serious && on.sent.size() >= from) {
                    throw std::string("the program stopped");
                }
                return through.send(request, call);
            };
            on.before = [&](const Item&) {
                return !serious && on.sent.size() >= from
                    ? std::optional(Verdict::refuse("the program stopped"))
                    : std::nullopt;
            };
            std::optional<Rotated> migrated;
            try {
                migrated = migrate(on, sender, recipe, name);
            } catch (const RefusedError&) {
                KMIP_CHECK(!serious);
            } catch (const std::string& own) {
                KMIP_CHECK(serious && own == "the program stopped");
            }
            on.before = {};
            if (!migrated) {
                KMIP_CHECK_EQ(on.count(makes), 0);
                ++before;
                continue;
            }
            KMIP_CHECK(on.count(makes) > 0);
            const Id& id = migrated->created.unique_identifier;
            if (migrated->problems.empty()) {
                whole = true;
                break;
            }
            KMIP_CHECK_EQ(on.sent.size(), from);
            if (std::none_of(
                    migrated->problems.begin(), migrated->problems.end(), [](const auto& problem) {
                        return problem.kind == RotationProblem::Kind::NameNotMoved;
                    })) {
                KMIP_CHECK_EQ(on.guard.key(on.client, name), id);
                continue;
            }
            try {
                const auto again = on.guard.migrate(on.client, recipe, name);
                KMIP_CHECK(!again || again->created.unique_identifier == id);
                KMIP_CHECK_EQ(on.guard.key(on.client, name), id);
                ++continued;
            } catch (const AgilityError& why) {
                KMIP_CHECK(why.status() == Status::Unfinished);
                KMIP_CHECK(why.unfinished() == (Unfinished{old, {old}, {id}}));
                KMIP_CHECK(contains(why.what(), old.text));
                KMIP_CHECK(!why.checks());
                ++unfinished;
            }
        }
        KMIP_CHECK(whole && before >= 3 && unfinished >= 1 && continued >= 2);
    }
}

void data_is_encrypted_again_inside_the_server() {
    Payments on;
    const Encrypted kept = on.encrypted("cpp-inside");
    const Encrypted moved =
        on.guard
            .reencrypt(
                on.client, "dek", "cpp-inside", kept, {.cryptographic_parameters = gcm()})
            .value();
    // Two requests, and four, in one message, which the hook saw once.
    std::vector<std::size_t> batches = on.items;
    std::erase(batches, 1u);
    std::sort(batches.begin(), batches.end());
    KMIP_CHECK_EQ(batches, (std::vector<std::size_t>{2, 2, 4}));
    KMIP_CHECK_EQ(Id::of(moved.unique_identifier), on.guard.key(on.client, "cpp-inside"));
    KMIP_CHECK(moved.authenticated_encryption_additional_data == kShelf);
    KMIP_CHECK(moved.cryptographic_parameters == gcm());
    KMIP_CHECK(!(moved == kept));
    on.reads(moved);
    // That key did it already.
    KMIP_CHECK(!on.guard.reencrypt(on.client, "dek", "cpp-inside", moved));
    // The server refuses data that is not whole: the client's own exception.
    Encrypted wrong = kept;
    wrong.authenticated_encryption_tag = std::vector<std::uint8_t>(16);
    for (const bool through : {false, true}) {
        bool thrown = false;
        try {
            (void)on.guard.reencrypt(
                on.client,
                "dek",
                "cpp-inside",
                wrong,
                {.through_the_client = through, .cryptographic_parameters = gcm()});
        } catch (const ServerError&) {
            thrown = true;
        }
        KMIP_CHECK(thrown);
    }
    // An answer that does not name the key is not kept.
    fails(Status::InvalidArgument, [] { (void)Encrypted::of(EncryptResponse{}); });
}

void the_plaintext_comes_only_if_the_program_says_so() {
    Payments on(server().forgets_output_port);
    const Encrypted kept = on.encrypted("cpp-through");
    fails(Status::PlaintextNeeded,
          [&] {
              (void)on.guard.reencrypt(
                  on.client, "dek", "cpp-through", kept, {.cryptographic_parameters = gcm()});
          });
    on.reads(
        on.guard
            .reencrypt(
                on.client,
                "dek",
                "cpp-through",
                kept,
                {.through_the_client = true, .cryptographic_parameters = gcm()})
            .value());
}

void data_without_a_tag_is_wrong() {
    // The first server authenticates nothing, so nor the additional data.
    for (const bool through : {false, true}) {
        Payments on(server().port);
        const std::string name = through ? "cpp-wrong-through" : "cpp-wrong";
        Encrypted kept = on.encrypted(name);
        kept.cryptographic_parameters.reset();
        ReencryptOptions again{.through_the_client = through};
        const auto reencrypt = [&] {
            (void)on.guard.reencrypt(on.client, "dek", name, kept, again);
        };
        fails(Status::Refused, reencrypt);
        // Also if the program says that this key encrypts without one.
        again.old_keys = {{.unique_identifier = kept.unique_identifier}};
        fails(Status::WrongData, reencrypt);
    }
}

States states(const std::array<SignatureCheck, 2>& checks) {
    return {checks[0].state, checks[1].state};
}

void two_signatures() {
    Payments on;
    const Id private_key = on.make("signing", "cpp-one");
    on.make("classic", "cpp-two");
    CryptographicParameters parameters{};
    parameters.hashing_algorithm = spec::HashingAlgorithm::SHA256;
    const Item sha256 = parameters.to_item();
    const SignWith one{.recipe = "signing", .name = "cpp-one"};
    const SignWith two{
        .recipe = "classic", .name = "cpp-two", .cryptographic_parameters = sha256};
    const std::vector<std::uint8_t> order(kOrder.begin(), kOrder.end());
    fails(Status::Refused, [&] { (void)on.guard.sign_dual(on.client, {one, one}, order); });
    const auto pair = on.guard.sign_dual(on.client, {one, two}, order);
    KMIP_CHECK_EQ(
        Id::of(pair[0].public_key),
        on.guard.key(on.client, "cpp-one" + std::string(Guard::kPublicSuffix)));
    KMIP_CHECK(!pair[0].cryptographic_parameters);
    KMIP_CHECK(pair[1].cryptographic_parameters == sha256);
    const States good{State::Valid, State::Valid};
    KMIP_CHECK(states(on.guard.verify_dual(on.client, order, pair)) == good);
    const Version version = on.client.version();
    const auto again = by_hand(on.guard.sign_dual_steps(version, {one, two}, order), on.client);
    KMIP_CHECK(
        states(by_hand(on.guard.verify_dual_steps(version, order, again), on.client)) == good);

    auto altered = pair;
    altered[1].signature = {0, 0};
    const auto why = fails(
        Status::NotVerified, [&] { on.guard.verify_dual(on.client, order, altered); });
    KMIP_CHECK(states(why.checks().value()) == (States{State::Valid, State::Invalid}));
    KMIP_CHECK(!why.unfinished());
    const VerifyOptions enough{.one_is_enough = true};
    KMIP_CHECK(
        states(on.guard.verify_dual(on.client, order, altered, enough)) ==
        (States{State::Valid, State::Invalid}));
    // The same one twice: none is looked at.
    KMIP_CHECK(!fails(Status::NotVerified, [&] {
                    on.guard.verify_dual(on.client, order, {pair[0], pair[0]}, enough);
                }).checks());

    on.guard.set_policy(Policy::from_yaml(
        "format: 1\nname: strict\nrules:\n"
        "  - {rule: no-rsa, field: Cryptographic Algorithm, deny: [RSA]}\n"));
    const auto strict =
        fails(Status::NotVerified, [&] { on.guard.verify_dual(on.client, order, pair); });
    const SignatureCheck denied = strict.checks().value()[1];
    KMIP_CHECK(denied.state == State::Denied && contains(denied.why, "no-rsa"));
    KMIP_CHECK(
        states(on.guard.verify_dual(on.client, order, pair, {.accept_denied = true})) == good);
    on.guard.set_policy(policy("256", "Ed25519"));

    // More than a TTLV message has by default, and nothing.
    for (const std::size_t size : {(std::size_t{16} << 20) + 1, std::size_t{0}}) {
        const std::vector<std::uint8_t> data(size);
        const auto both = on.guard.sign_dual(on.client, {one, two}, data);
        KMIP_CHECK(states(on.guard.verify_dual(on.client, data, both)) == good);
    }

    // The private key alone, whatever is accepted.
    RevokeRequest revoke{};
    revoke.unique_identifier = private_key;
    revoke.revocation_reason =
        Structures::revocation_reason(spec::RevocationReasonCode::KeyCompromise);
    (void)on.client.send(revoke);
    const auto compromised = fails(Status::NotVerified, [&] {
        on.guard.verify_dual(
            on.client, order, pair, {.accept_denied = true, .without_private_key = true});
    });
    const auto checks = compromised.checks().value();
    KMIP_CHECK(states(checks) == (States{State::Unknown, State::Valid}));
    KMIP_CHECK(contains(checks[0].why, "Compromised"));
}

void a_check_of_a_newer_library_is_not_valid() {
    const std::vector<std::pair<std::uint32_t, State>> expected{
        {0, State::Unknown}, {1, State::Valid},   {2, State::Invalid},
        {3, State::Denied},  {4, State::Unknown}, {99, State::Unknown}};
    for (const auto& [number, state] : expected) {
        KMIP_CHECK(detail::signature_check_of(number, nullptr).state == state);
    }
}

/// What makes no key ends at once, with the program's own.
void a_serious_failure_ends_the_others_and_a_guard_closed_does_not() {
    Payments on;
    const Encrypted kept = on.encrypted("cpp-serious");
    const detail::Sender through = detail::sender_of(on.client);
    detail::Sender sender = through;
    int asked = 0;
    sender.batch = [&]() -> Batch {
        ++asked;
        throw std::bad_alloc();
    };
    const detail::CEncrypted data(kept);
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_REENCRYPT;
    task.recipe = "dek";
    task.name = "cpp-serious";
    task.encrypted = &data.c;
    const auto parameters = detail::c_item(gcm());
    task.cryptographic_parameters = detail::c_bytes(parameters);
    bool thrown = false;
    try {
        (void)run(on, sender, task);
    } catch (const std::bad_alloc&) {
        thrown = true;
    }
    KMIP_CHECK(thrown && asked == 1);

    on.old("dek", "cpp-closed");
    sender = through;
    sender.send = [&](const AnyRequest& request, const CallOptions& call) {
        Item answer = through.send(request, call);
        if (std::holds_alternative<CreateRequest>(request)) {
            on.guard.close();
        }
        return answer;
    };
    const Rotated migrated = migrate(on, sender, "dek", "cpp-closed");
    KMIP_CHECK(!migrated.created.unique_identifier.empty());
    // Closed, the hook of the guard refuses the rest.
    KMIP_CHECK(std::any_of(
        migrated.problems.begin(), migrated.problems.end(),
        [](const auto& problem) { return contains(problem.message, "closed"); }));
}

void the_same_over_an_asynchronous_pool() {
    Payments on;
    const Encrypted kept = on.encrypted("cpp-async-data");
    const Id old = on.old("dek", "cpp-async-old");
    on.make("signing", "cpp-async-one");
    on.make("classic", "cpp-async-two");
    auto pool = pool_of(on.guard, pairs());
    KMIP_CHECK(
        on.guard.create_key_async(pool, "signing", "cpp-async-pair").get().public_key.has_value());
    const Rotated migrated = on.guard.migrate_async(pool, "dek", "cpp-async-old").get().value();
    KMIP_CHECK(migrated.problems.empty());
    KMIP_CHECK_EQ(migrated.replaced.unique_identifier, old);
    KMIP_CHECK(!on.guard.migrate_async(pool, "dek", "cpp-async-old").get());

    // Several requests in one message.
    const Encrypted moved =
        on.guard
            .reencrypt_async(
                pool, "dek", "cpp-async-data", kept, {.cryptographic_parameters = gcm()})
            .get()
            .value();
    KMIP_CHECK_EQ(Id::of(moved.unique_identifier), on.guard.key(on.client, "cpp-async-data"));
    on.reads(moved);

    // What is given is copied: it may go before the answer.
    std::vector<std::uint8_t> order(kOrder.begin(), kOrder.end());
    auto signing = on.guard.sign_dual_async(
        pool,
        {SignWith{.recipe = "signing", .name = "cpp-async-one"},
         SignWith{.recipe = "classic", .name = "cpp-async-two"}},
        order);
    order.assign(order.size(), 0);
    const auto pair = signing.get();
    order.assign(kOrder.begin(), kOrder.end());
    const States good{State::Valid, State::Valid};
    KMIP_CHECK(states(on.guard.verify_dual_async(pool, order, pair).get()) == good);
    order[0] ^= 1;
    fails(Status::NotVerified,
          [&] { (void)on.guard.verify_dual_async(pool, order, pair).get(); });
}

/// Each version of the policies has one of the two recipes, and none of them says to sign with both:
/// a change between the two keys does not mix them.
void common_agility_two_policies_do_not_sign_together() {
    const auto only = [](const std::string& recipe) {
        return Policy::from_yaml(
            "format: 1\nname: payments\nrecipes:\n  " + recipe + ":\n    object_type: Key Pair\n");
    };
    Payments on;
    on.make("signing", "cpp-versions-one");
    on.make("classic", "cpp-versions-two");
    on.guard.set_policy(only("signing"));
    on.before = [&](const Item&) {
        on.guard.set_policy(only("classic"));
        return std::optional<Verdict>();
    };
    const std::array keys{
        SignWith{.recipe = "signing", .name = "cpp-versions-one"},
        SignWith{.recipe = "classic", .name = "cpp-versions-two"}};
    const std::vector<std::uint8_t> data{1};
    fails(Status::Refused, [&] { (void)on.guard.sign_dual(on.client, keys, data); });
    KMIP_CHECK_EQ(on.count(Operation::Sign), 0);
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "migration",
        {{"a_key_is_replaced_and_found_by_its_name", a_key_is_replaced_and_found_by_its_name},
         {"common_agility_migration_plan_changes_nothing",
          common_agility_migration_plan_changes_nothing},
         {"common_agility_migration_tries_the_new_pair",
          common_agility_migration_tries_the_new_pair},
         {"a_migration_stopped_at_each_request_goes_on",
          a_migration_stopped_at_each_request_goes_on},
         {"data_is_encrypted_again_inside_the_server", data_is_encrypted_again_inside_the_server},
         {"the_plaintext_comes_only_if_the_program_says_so",
          the_plaintext_comes_only_if_the_program_says_so},
         {"data_without_a_tag_is_wrong", data_without_a_tag_is_wrong},
         {"two_signatures", two_signatures},
         {"common_agility_two_policies_do_not_sign_together",
          common_agility_two_policies_do_not_sign_together},
         {"the_same_over_an_asynchronous_pool", the_same_over_an_asynchronous_pool},
         {"a_check_of_a_newer_library_is_not_valid", a_check_of_a_newer_library_is_not_valid},
         {"a_serious_failure_ends_the_others_and_a_guard_closed_does_not",
          a_serious_failure_ends_the_others_and_a_guard_closed_does_not}});
}
