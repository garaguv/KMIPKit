// The package against the fake server, as the C tests of kmipkit-agility-ffi do.

#include <algorithm>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <utility>

#include "agility_harness.hpp"
#include "detail/state.hpp"

#ifndef _WIN32
#include "../../../crates/kmipkit-ffi/tests/c/relay.h"
#endif

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using namespace std::chrono_literals;

namespace {

// The core has names like these.
namespace detail = kmipkit::agility::detail;
using Connection = kmipkit::agility::Connection;

constexpr const char* kPolicy = R"(format: 1
name: payments
serial: 7
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
      Cryptographic Length: 3072
rules:
  - rule: no-short-aes
    field: Cryptographic Length
    deny: [128]
)";

// A key made for these tests alone: it protects nothing.
constexpr const char* kStranger = R"(-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEU3xgS6tTX3hdz9Nx+QJcLYaRAiEw
S/U6Le2r7cepXIr23MXVQMdm7zbR6LG/tTXRCGooXU+YPNQ8yRYtK7MwZw==
-----END PUBLIC KEY-----
)";

CreateRequest aes(std::int32_t length) {
    CreateRequest create{};
    create.object_type = spec::ObjectType::SymmetricKey;
    create.attributes.cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
        .cryptographic_length(length);
    return create;
}

/// What a listener was told, from any thread.
template <typename Event>
class Told {
public:
    std::function<void(const Event&)> listener() {
        return [this](const Event& event) {
            const std::lock_guard lock(mutex_);
            events_.push_back(event);
        };
    }
    std::vector<Event> all() const {
        const std::lock_guard lock(mutex_);
        return events_;
    }

private:
    mutable std::mutex mutex_;
    std::vector<Event> events_;
};

std::uint64_t serial(const Guard& guard) {
    const auto policies = guard.policies();
    return policies.empty() ? 0 : policies[0].serial();
}

/// Whether the object `id` has the mark of the policies.
bool marked(Client& client, const Id& id) {
    GetAttributesRequest get{};
    get.unique_identifier = id;
    get.attribute_references = {
        Item::enumeration(Tag::AttributeReference, Tag::ApplicationSpecificInformation)};
    // The fake server writes one attribute against KMIP: kept apart.
    CallOptions call{};
    call.unreadable_attributes = UnreadableAttributes::Keep;
    const auto answer = client.send(get, call);
    for (const Item* item : answer.attributes.all(Tag::ApplicationSpecificInformation)) {
        const Item* space = item->child(Tag::ApplicationNamespace);
        if (space != nullptr && space->as_text() == Guard::kTagNamespace) {
            return true;
        }
    }
    return false;
}

void policies() {
    const auto policy = Policy::from_yaml(kPolicy);
    KMIP_CHECK_EQ(policy.name(), "payments");
    KMIP_CHECK_EQ(policy.serial(), 7u);
    KMIP_CHECK_EQ(policy.version().size(), 16u);
    KMIP_CHECK(!policy.deprecated());
    KMIP_CHECK_EQ(
        policy.recipes(), (std::vector<std::string>{"payments-dek", "payments-signing"}));
    const auto invalid = fails(Status::InvalidPolicy, [] {
        (void)Policy::from_yaml(
            "format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n");
    });
    KMIP_CHECK(invalid.line() > 0 && invalid.column() > 0 && !invalid.key().empty());
    fails(Status::Io, [] { (void)Policy::from_file("/nonexistent/kmipkit.yaml"); });
    // A copy is the same policy, which outlives the one it was copied from.
    std::optional<Policy> copy;
    {
        const auto first = Policy::from_yaml(kPolicy);
        copy = first;
    }
    KMIP_CHECK(Guard(*copy, Mode::Enforce).mode() == Mode::Enforce);
}

/// What is inside a recipe.
void recipes() {
    const auto policy = Policy::from_yaml(R"(format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
    rotate_every: 90 days
  signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
)");
    const auto key = policy.recipe("dek");
    KMIP_CHECK(key && key->name == "dek");
    KMIP_CHECK(key->rotate_every == std::chrono::hours(90 * 24));
    const auto& create = std::get<CreateRequest>(key->makes);
    KMIP_CHECK(create.object_type == spec::ObjectType::SymmetricKey);
    KMIP_CHECK(create.attributes.get(Tag::CryptographicLength)->as_integer() == 256);

    const auto pair = policy.recipe("signing");
    KMIP_CHECK(pair && !pair->rotate_every);
    const auto& made = std::get<CreateKeyPairRequest>(pair->makes);
    KMIP_CHECK(
        made.private_key_attributes->get(Tag::CryptographicUsageMask)->as_integer() ==
        static_cast<std::int32_t>(spec::CryptographicUsageMask::Sign));
    KMIP_CHECK(
        made.public_key_attributes->get(Tag::CryptographicUsageMask)->as_integer() ==
        static_cast<std::int32_t>(spec::CryptographicUsageMask::Verify));
    KMIP_CHECK(!policy.recipe("other"));
}

/// A policy under another: its rules are applied to what is sent.
void under() {
    const auto floor = Policy::from_yaml(
        "format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n"
        "    field: Cryptographic Algorithm\n    allow: RSA\n");
    const Policy limited = Policy::from_yaml("format: 1\nname: open\n").under(floor);
    KMIP_CHECK_EQ(limited.name(), "open");
    Guard guard(limited, Mode::Enforce);
    std::vector<std::string> rules;
    guard.on_finding([&](const Finding& finding) { rules.push_back(finding.rule); });
    auto client = Client::connect(options(0, guard.hook()));
    kmipkit::test::error_of<RefusedError>([&] { (void)client.send(aes(256)); }, ErrorKind::Refused);
    KMIP_CHECK_EQ(rules, (std::vector<std::string>{"floor/rsa"}));
    fails(Status::InvalidPolicy, [&] { (void)Policy::from_yaml(kPolicy).under(floor); });
}

void signatures() {
    const auto signing = SigningKey::from_pem(kPrivate);
    const auto trusted = TrustedKey::from_pem(kPublic);
    const auto stranger = TrustedKey::from_pem(kStranger);
    const std::string written = signing.sign(kPolicy);
    KMIP_CHECK_EQ(Policy::from_signed_yaml(written, {stranger, trusted}).name(), "payments");
    fails(Status::InvalidPolicy, [&] { (void)Policy::from_signed_yaml(written, {stranger}); });
    fails(Status::InvalidPolicy, [&] { (void)Policy::from_signed_yaml(kPolicy, {trusted}); });
    const std::string other = signing.sign_with(kPolicy, "sha384");
    KMIP_CHECK(contains(other, "# kmipkit-signature: sha384:"));
    KMIP_CHECK_EQ(Policy::from_signed_yaml(other, {trusted}).name(), "payments");
    fails(Status::Signature, [&] { (void)signing.sign_with(kPolicy, "sha1"); });
    fails(Status::Signature, [] { (void)SigningKey::from_pem("not a key"); });
    fails(Status::Signature, [] { (void)TrustedKey::from_pem("not a key"); });
}

/// For the library, none is no floor and no signature: what was moved from is not none.
void what_was_moved_from_is_not_left_out() {
    const Folder folder;
    put(folder.string(), kPolicy);
    StoreOptions options{.floor = Policy::from_yaml(version(9, "DES"))};
    const Policy taken = std::move(*options.floor);
    fails(Status::InvalidArgument, [&] { Store store(Source::folder(folder.string()), options); });
    std::optional<SigningKey> key = SigningKey::from_pem(kPrivate);
    const SigningKey elsewhere = std::move(*key);
    fails(Status::InvalidArgument, [&] { deprecate(folder.string(), "payments", key); });
    fails(Status::InvalidArgument, [&] { restore(folder.string(), "payments", key); });
    fails(Status::InvalidArgument, [&] { (void)key->sign(kPolicy); });
    // Nor has it no recipes: it is no policy.
    fails(Status::InvalidArgument, [&] { (void)options.floor->recipe("dek"); });
}

void the_guard() {
    Told<Finding> told;
    Guard guard(Policy::from_yaml(kPolicy), Mode::Enforce);
    auto client = Client::connect(options(0, guard.hook()));
    guard.on_finding(told.listener());
    KMIP_CHECK(guard.mode() == Mode::Enforce);
    KMIP_CHECK(guard.tag() == PolicyTag::ApplicationSpecificInformation);

    // Allowed, and marked.
    KMIP_CHECK(marked(client, client.send(aes(256)).unique_identifier));
    // Refused by the rule: nothing is sent, and the error says which.
    const auto refused = kmipkit::test::error_of<RefusedError>(
        [&] { (void)client.send(aes(128)); }, ErrorKind::Refused);
    KMIP_CHECK(contains(refused.what(), "no-short-aes"));
    KMIP_CHECK_EQ(told.all().size(), 1u);
    const Finding finding = told.all().at(0);
    KMIP_CHECK(finding.kind == Finding::Kind::Refused);
    KMIP_CHECK_EQ(finding.policy, "payments");
    KMIP_CHECK_EQ(finding.rule, "no-short-aes");
    KMIP_CHECK(finding.operation == spec::Operation::Create);
    KMIP_CHECK(finding.enforced && !finding.message.empty());

    // Warn mode: sent as written, and reported.
    guard.set_mode(Mode::Warn);
    (void)client.send(aes(128));
    KMIP_CHECK_EQ(told.all().size(), 2u);
    KMIP_CHECK(!told.all().at(1).enforced);
    // Without a listener, nothing is told.
    guard.on_finding({});
    (void)client.send(aes(128));
    KMIP_CHECK_EQ(told.all().size(), 2u);
    guard.set_mode(Mode::Enforce);

    // A key by recipe, with the recipe in its mark.
    const auto created = guard.create_key(client, "payments-dek", "orders");
    KMIP_CHECK(!created.public_key);
    KMIP_CHECK(marked(client, created.unique_identifier));
    // A recipe no policy has: refused before anything is sent.
    fails(Status::Refused, [&] { guard.create_key(client, "nothing", "x"); });
    // A pair, to send another way.
    const auto pair = guard.key_request("payments-signing", "signer", Version::V2_1);
    KMIP_CHECK(std::get<CreateKeyPairRequest>(pair).common_attributes.has_value());

    // The policy in force, and another one.
    KMIP_CHECK_EQ(guard.policies().size(), 1u);
    KMIP_CHECK_EQ(guard.policies().at(0).name(), "payments");
    guard.set_policy(Policy::from_yaml(version(1, "DES")));
    (void)client.send(aes(128));

    // The mark elsewhere, or nowhere.
    guard.set_tag(PolicyTag::Off);
    KMIP_CHECK(!marked(client, client.send(aes(256)).unique_identifier));
    KMIP_CHECK(guard.tag() == PolicyTag::Off);
}

void the_store() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    Told<Change> told;
    {
        Store store(Source::folder(folder.string()));
        store.on_change(told.listener());
        const Guard guard = store.guard(Mode::Enforce);
        KMIP_CHECK_EQ(told.all().size(), 1u);
        KMIP_CHECK(told.all().at(0).kind == Change::Kind::Applied);
        const auto stored = store.policies();
        KMIP_CHECK_EQ(stored.at(0).policy.name(), "payments");
        KMIP_CHECK_EQ(stored.at(0).fingerprint.size(), 64u);
        KMIP_CHECK(store.refresh().empty());

        put(folder.string(), version(2, "DES, 3DES"));
        const auto changes = store.refresh();
        KMIP_CHECK_EQ(changes.size(), 1u);
        KMIP_CHECK(changes[0].kind == Change::Kind::Applied);
        KMIP_CHECK_EQ(changes[0].policy, "payments");
        KMIP_CHECK_EQ(serial(guard), 2u);

        put(folder.string(),
            "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n");
        KMIP_CHECK(store.refresh().at(0).kind == Change::Kind::Invalid);
        KMIP_CHECK_EQ(serial(guard), 2u);
        store.on_change({});
        put(folder.string(), version(4, "DES"));
        store.refresh();
        KMIP_CHECK_EQ(told.all().size(), 3u);
        KMIP_CHECK_EQ(serial(guard), 4u);

        // Closed, its guards keep the policies they have.
        store.close();
        store.close();
        fails(Status::InvalidArgument, [&] { store.refresh(); });
        KMIP_CHECK_EQ(serial(guard), 4u);
    }
    // A folder that does not exist: the first guard says so.
    const Store nothing(
        Source::folder(folder.in("nothing")),
        {.when_unavailable = StoreOptions::Unavailable::Refuse});
    fails(Status::Unavailable, [&] { (void)nothing.guard(Mode::Enforce); });
    // A source given to a store cannot be used again.
    Source source = Source::folder(folder.string());
    Store(std::move(source)).close();
    fails(Status::InvalidArgument, [&] { Store again(std::move(source)); });
    // A profile that does not exist.
    Connection unknown = connection(0);
    unknown.profile_product = "Nothing";
    unknown.profile_version = "1";
    fails(Status::Configuration, [&] { (void)Source::central(unknown); });
}

/// The connection `which` says, once there is one: a store listens on a thread of its own.
template <typename Which>
ClientReport client_of(const CentralServer& central, Which which) {
    for (int tries = 0; tries < 200; ++tries) {
        for (ClientReport& client : central.clients()) {
            if (which(client)) {
                return std::move(client);
            }
        }
        std::this_thread::sleep_for(50ms);
    }
    throw kmipkit::test::AssertionFailed("no such connection: " + central.status());
}

void the_central_server() {
    const Folder folder;
    const auto central = agility::test::central(folder.string());
    const Store store(Source::central(connection(central.port())));
    const Guard guard = store.guard(Mode::Enforce);
    KMIP_CHECK(validate(folder.string()).empty());
    KMIP_CHECK(!validate(folder.in("nothing")).empty());
    KMIP_CHECK_EQ(central.address(), "127.0.0.1:" + std::to_string(central.port()));
    KMIP_CHECK_EQ(serial(guard), 1u);
    const auto listening = client_of(central, [](const auto& client) { return client.listening; });
    KMIP_CHECK(contains(listening.identity, "client"));
    KMIP_CHECK(contains(listening.address.value_or(""), "127.0.0.1:"));
    KMIP_CHECK(listening.connected && listening.number > 0);
    KMIP_CHECK(listening.policies == std::vector<std::string>{"payments"});

    // Deprecated: no longer applied.
    const std::filesystem::path written = deprecate(folder.string(), "payments");
    KMIP_CHECK_EQ(written.filename().string(), "payments.yaml");
    KMIP_CHECK_EQ(central.refresh(), std::vector<std::string>{"payments"});
    store.refresh();
    KMIP_CHECK_EQ(serial(guard), 0u);
    // Restored: applied again, a later serial.
    restore(folder.string(), "payments");
    KMIP_CHECK_EQ(central.refresh(), std::vector<std::string>{"payments"});
    store.refresh();
    KMIP_CHECK_EQ(serial(guard), 3u);
    // The answer to the version in force, which may come after the store has it.
    const auto sent = client_of(central, [&](const auto& client) {
        return !client.deliveries.empty() &&
            contains(central.status(), client.deliveries.front().object);
    });
    const Delivery& delivery = sent.deliveries.front();
    KMIP_CHECK_EQ(delivery.policy, "payments");
    KMIP_CHECK(delivery.answer == Delivery::Answer::Applied && !delivery.why);
    const std::vector<PublishedPolicy> given = central.policies();
    KMIP_CHECK_EQ(given.size(), 1u);
    KMIP_CHECK_EQ(given[0].name, "payments");
    KMIP_CHECK_EQ(given[0].unique_identifier, delivery.object);
    fails(Status::Failed, [&] { deprecate(folder.string(), "nothing"); });
    const std::string status = central.status();
    KMIP_CHECK(contains(status, "\"payments\"") && contains(status, "client"));
}

/// A store of a KMS reads what is not there as not had; the connection itself works.
void a_store_of_a_kms() {
    const Store store(Source::kmip(connection(server().port), {"nothing"}));
    fails(Status::Unavailable, [&] { (void)store.guard(Mode::Enforce); });
}

void listeners_are_replaced_and_a_closed_guard_refuses() {
    Told<Finding> first;
    Told<Finding> second;
    std::optional<Guard> guard(std::in_place, Policy::from_yaml(kPolicy), Mode::Enforce);
    const RequestHook hook = guard->hook();
    auto client = Client::connect(options(0, hook));
    guard->on_finding(first.listener());
    guard->on_finding(second.listener());
    kmipkit::test::error_of<RefusedError>([&] { (void)client.send(aes(128)); }, ErrorKind::Refused);
    KMIP_CHECK(first.all().empty() && second.all().size() == 1);

    // Moved, it is the same guard.
    Guard moved(std::move(*guard));
    fails(Status::InvalidArgument, [&] { (void)guard->mode(); });
    (void)client.send(aes(256));

    // Closed, or gone, it refuses everything: the policies are always followed.
    moved.close();
    moved.close();
    fails(Status::InvalidArgument, [&] { (void)moved.mode(); });
    const auto refused = kmipkit::test::error_of<RefusedError>(
        [&] { (void)client.send(aes(256)); }, ErrorKind::Refused);
    KMIP_CHECK(contains(refused.what(), "closed"));
    client.set_request_hook(Guard(Policy::from_yaml(kPolicy), Mode::Enforce).hook());
    kmipkit::test::error_of<RefusedError>([&] { (void)client.send(aes(256)); }, ErrorKind::Refused);
}

void a_store_reads_on_its_own_and_its_guards_keep_it() {
    const Folder folder;
    const std::string policies = folder.in("policies");
    std::filesystem::create_directory(policies);
    const auto signing = SigningKey::from_pem(kPrivate);
    put(policies, signing.sign(version(1, "DES")));
    Told<Change> told;
    // Nothing but the guard holds the store: it still reads every 20 ms.
    const Guard guard = [&] {
        Store store(
            Source::folder(policies),
            {
                .every = 20ms,
                .floor = Policy::from_yaml(version(1, "DES")),
                .signed_by = {TrustedKey::from_pem(kPublic)},
                .reconnect_shortest = 1s,
                .reconnect_longest = 2s,
                .remember_serials = folder.in("serials.json"),
            });
        store.on_change(told.listener());
        return store.guard(Mode::Enforce);
    }();
    put(policies, signing.sign(version(2, "DES")));
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (serial(guard) != 2 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
    }
    KMIP_CHECK_EQ(serial(guard), 2u);
    KMIP_CHECK(contains(read(folder.in("serials.json")), "payments"));
    // The listener went with the store.
    KMIP_CHECK_EQ(told.all().size(), 1u);
}

void the_options_of_a_central_server_arrive() {
    const Folder folder;
    const std::string policies = folder.in("policies");
    std::filesystem::create_directory(policies);
    put(policies, version(1, "DES"));
    const std::string clients = folder.in("who.yaml");
    write(clients, "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    CentralOptions options{
        .folder = policies,
        .certificate_file = file("server.pem"),
        .key_file = file("server.key"),
        .ca_file = file("ca.pem"),
        .address = "127.0.0.1:0",
        .every = 30s,
        .ping_every = 30s,
        .clients_file = clients,
        .state_folder = folder.in("state"),
        .handshakes = 4,
        .handshakes_per_address = 2,
        .handshake_timeout = 2s,
        .max_connections = 8,
        .message_timeout = -1s,
        .timeout = -1s,
        .accept_timeout = -1s,
        .max_message_size = 1 << 20,
        .max_depth = 32,
    };
    auto central = CentralServer::start(options);
    const std::uint16_t port = central.port();
    (void)Client::connect(kmipkit::agility::test::options(port, {}));
    const auto status = CentralStatus::of(central.status());
    KMIP_CHECK(!status.has_trouble && status.problems.empty());
    KMIP_CHECK_EQ(status.policies.at(0).name, "payments");
    KMIP_CHECK_EQ(status.policies.at(0).serial, 1u);
    KMIP_CHECK(!status.policies.at(0).deprecated);
    central.close();
    central.close();
    // Of a server that is closed, those it had.
    KMIP_CHECK_EQ(central.port(), port);
    KMIP_CHECK_EQ(central.address(), "127.0.0.1:" + std::to_string(port));
    fails(Status::InvalidArgument, [&] { (void)central.status(); });
    KMIP_CHECK(std::filesystem::is_regular_file(folder.in("state") + "/status.json"));
    const auto refused = CentralStatus::of(R"(
        {"policies": [], "problems": [], "clients": [{"number": 1, "identity": "CN=a", "cn": "a", "line": 3,
         "connected": true, "since": 10, "policies": [{"policy": "p", "state": "refused", "why": "old"}]}]})");
    KMIP_CHECK(refused.has_trouble);
    KMIP_CHECK((refused.clients.at(0) ==
        ClientStatus{
            1, "CN=a", "a", 3, true, std::chrono::sys_seconds(10s),
            {{"p", PolicyStanding::State::Refused, "old"}}}));
    KMIP_CHECK_EQ(to_string(refused.clients.at(0).policies.at(0).state), "REFUSED");
    fails(Status::InvalidArgument, [] { (void)CentralStatus::of("{}"); });
    // A message too large for it: the limits are the listener's.
    options.max_message_size = 32;
    const auto little = CentralServer::start(options);
    bool answered = true;
    try {
        (void)Client::connect(kmipkit::agility::test::options(little.port(), {}));
    } catch (const kmipkit::Error&) {
        answered = false;
    }
    KMIP_CHECK(!answered);
    options.max_message_size = 0;
    // Signatures asked for, and a policy without one.
    options.signed_by = {TrustedKey::from_pem(kPublic)};
    KMIP_CHECK(!validate(policies, clients, options.signed_by).empty());
    options.state_folder = folder.in("another");
    const auto unsigned_policy =
        fails(Status::Configuration, [&] { (void)CentralServer::start(options); });
    KMIP_CHECK(contains(unsigned_policy.what(), "the policy is not signed"));
}

void a_central_server_takes_its_certificate_from_memory() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    const auto bytes = [](const char* name) {
        const std::string text = read(file(name));
        return std::vector<std::uint8_t>(text.begin(), text.end());
    };
    // A client whose certificate the server accepts agrees on a version of KMIP with it.
    const auto serves = [](const CentralOptions& listening) {
        const auto central = CentralServer::start(listening);
        (void)Client::connect(options(central.port(), {}));
    };
    const Secret passphrase("kmipkit test passphrase");
    const CentralOptions defaults{
        .folder = folder.string(),
        .address = "127.0.0.1:0",
        .ca_pem = bytes("ca.pem"),
    };
    CentralOptions archive = defaults;
    archive.pkcs12 = Secret(bytes("server.p12"));
    archive.pkcs12_password = passphrase;
    serves(archive);
    CentralOptions pem = defaults;
    pem.certificate_pem = bytes("server.pem");
    pem.key_pem = Secret(bytes("server-encrypted.key"));
    pem.key_passphrase = passphrase;
    serves(pem);
    serves({
        .folder = folder.string(),
        .certificate_file = file("server.pem"),
        .key_file = file("server-encrypted.key"),
        .ca_file = file("ca.pem"),
        .address = "127.0.0.1:0",
        .key_passphrase = passphrase,
    });

    const auto refused = [](const CentralOptions& listening) {
        try {
            (void)CentralServer::start(listening);
        } catch (const AgilityError&) {
            return true;
        }
        return false;
    };
    pem.key_passphrase.reset();
    KMIP_CHECK(refused(pem));
    // Half of a certificate; none; nobody to accept.
    pem.key_pem = {};
    KMIP_CHECK(refused(pem));
    KMIP_CHECK(refused(defaults));
    archive.ca_pem.reset();
    KMIP_CHECK(refused(archive));
    archive.ca_pem = defaults.ca_pem;
    archive.pkcs12_password = Secret("wrong");
    KMIP_CHECK(refused(archive));
}

void a_central_server_chooses_its_minimum_tls_version_and_its_ciphers() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    const CentralOptions defaults{
        .folder = folder.string(),
        .certificate_file = file("server.pem"),
        .key_file = file("server.key"),
        .ca_file = file("ca.pem"),
        .address = "127.0.0.1:0",
    };
    // Whether a client and a central server agree on TLS. The client agrees on a version of KMIP
    // too, which the server answers once it has accepted the connection.
    const auto agrees = [](const CentralOptions& listening, ClientOptions client) {
        const auto central = CentralServer::start(listening);
        client.port = central.port();
        try {
            (void)Client::connect(client);
            return true;
        } catch (const TlsError&) {
            return false;
        }
    };
    auto at_most_1_2 = options(0, {});
    at_most_1_2.maximum_tls_version = TlsVersion::Tls1_2;
    auto only_1_3 = options(0, {});
    only_1_3.minimum_tls_version = TlsVersion::Tls1_3;

    KMIP_CHECK(agrees(defaults, at_most_1_2));
    auto minimum = defaults;
    minimum.minimum_tls_version = TlsVersion::Tls1_3;
    KMIP_CHECK(!agrees(minimum, at_most_1_2));
    KMIP_CHECK(agrees(minimum, options(0, {})));

    // The certificates of the tests have elliptic curve keys.
    auto one_cipher = defaults;
    one_cipher.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES128-GCM-SHA256";
    KMIP_CHECK(!agrees(one_cipher, at_most_1_2));
    at_most_1_2.cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384";
    KMIP_CHECK(agrees(one_cipher, at_most_1_2));

    auto one_suite = defaults;
    one_suite.cipher_suites = "TLS_AES_256_GCM_SHA384";
    only_1_3.cipher_suites = "TLS_AES_128_GCM_SHA256";
    KMIP_CHECK(!agrees(one_suite, only_1_3));
    only_1_3.cipher_suites = "TLS_AES_256_GCM_SHA384";
    KMIP_CHECK(agrees(one_suite, only_1_3));

    // A list OpenSSL does not have is said when the server starts.
    one_cipher.cipher_list = "NO-SUCH-CIPHER";
    fails(Status::Configuration, [&] { (void)CentralServer::start(one_cipher); });
}

#ifndef _WIN32 // the relay
// A client whose bytes trickle is cut at the message timeout, however soon after each other they
// come; one that is only slow is answered.
void a_central_server_gives_a_whole_message_a_deadline() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    for (const bool honest : {false, true}) {
        const auto central = CentralServer::start({
            .folder = folder.string(),
            .certificate_file = file("server.pem"),
            .key_file = file("server.key"),
            .ca_file = file("ca.pem"),
            .address = "127.0.0.1:0",
            .message_timeout = honest ? 0ms : 1000ms,
        });
        relay between;
        KMIP_CHECK(relay_start(&between, central.port()));
        auto given = options(between.port, {});
        given.retry = RetryPolicy{.attempts = 0};
        {
            auto client = Client::connect(given);
            relay_trickle(&between, honest ? 1 : 200);
            const auto started = std::chrono::steady_clock::now();
            bool cut = false;
            try {
                (void)client.send(DiscoverVersionsRequest{});
            } catch (const ConnectionError&) {
                cut = true;
            }
            KMIP_CHECK_EQ(cut, !honest);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < 15s);
        }
        relay_end(&between);
    }
}
#endif

void what_cannot_cross_is_refused() {
    const Folder folder;
    const auto refused = [](auto&& body) { return fails(Status::InvalidArgument, body); };
    // A library of another ABI.
    const auto other = fails(Status::Internal, [] { detail::check_abi(99); });
    KMIP_CHECK(contains(other.what(), "has ABI 99, and this program was built for ABI 1"));
    // A zero byte, which C would cut the text short at.
    refused([] { (void)Policy::from_yaml(kPolicy + std::string("\0# more", 7)); });
    refused([&] { deprecate(folder.string(), std::string_view("payments\0-staging", 17)); });
    refused([&] { (void)Source::kmip(connection(0), {std::string("a\0b", 3)}); });
    // Every connection is mutual TLS.
    const auto alone = refused([] { (void)Source::central({.host = "localhost"}); });
    KMIP_CHECK(contains(alone.what(), "certificate_file"));
    Connection keyless = connection(0);
    keyless.key_file.clear();
    refused([&] { (void)Source::kmip(keyless, {"payments"}); });
    // A time is not negative.
    Connection back = connection(0);
    back.timeout = -1s;
    refused([&] { (void)Source::central(back); });
    refused([&] { Store store(Source::folder(folder.string()), {.every = -20ms}); });
    refused([&] {
        (void)CentralServer::start({
            .folder = folder.string(),
            .certificate_file = file("server.pem"),
            .key_file = file("server.key"),
            .ca_file = file("ca.pem"),
            .handshake_timeout = -5s,
        });
    });
}

/// The answer to a Create, with this payload.
std::vector<std::uint8_t> created_with(std::vector<Item> payload) {
    const auto answer = Item::structure(
        Tag::ResponseMessage,
        {Item::structure(
             Tag::ResponseHeader,
             {Item::structure(
                  Tag::ProtocolVersion,
                  {Item::integer(Tag::ProtocolVersionMajor, 2),
                   Item::integer(Tag::ProtocolVersionMinor, 1)}),
              Item::date_time(Tag::TimeStamp, std::int64_t{1'700'000'000}),
              Item::integer(Tag::BatchCount, 1)}),
         Item::structure(
             Tag::BatchItem,
             {Item::enumeration(Tag::Operation, spec::Operation::Create),
              Item::enumeration(Tag::ResultStatus, spec::ResultStatus::Success),
              Item::structure(Tag::ResponsePayload, std::move(payload))})});
    const auto bytes = answer.encode(Encoding::Ttlv);
    return {bytes.begin(), bytes.end()};
}

class Answering : public CustomTransport {
public:
    explicit Answering(std::vector<Item> payload) : answer(created_with(std::move(payload))) {}

private:
    std::vector<std::uint8_t> answer;
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t>) override { return answer; }
};

class AnsweringAsync : public AsyncTransport {
public:
    explicit AnsweringAsync(std::vector<Item> payload)
        : answer(created_with(std::move(payload))) {}

private:
    std::vector<std::uint8_t> answer;
    void exchange(std::span<const std::uint8_t>, AsyncReply reply) override { reply.set(answer); }
};

/// An answer to Create without its Object Type, which is required.
void an_answer_that_cannot_be_read_is_an_error() {
    const Guard guard(Policy::from_yaml(kPolicy), Mode::Enforce);
    const std::vector<Item> payload{Item::text(Tag::UniqueIdentifier, "K")};
    const auto unread = [](const auto& body) {
        try {
            body();
        } catch (const kmipkit::Error& why) {
            KMIP_CHECK(why.kind() == ErrorKind::InvalidResponse);
            return;
        }
        throw kmipkit::test::AssertionFailed("a key was made");
    };
    auto client = Client::over(std::make_unique<Answering>(payload), Version::V2_1);
    unread([&] { (void)guard.create_key(client, "payments-dek", "cpp-untyped"); });
    auto pool = AsyncPool::over(std::make_unique<AnsweringAsync>(payload), Version::V2_1);
    unread([&] { (void)guard.create_key_async(pool, "payments-dek", "cpp-untyped").get(); });
}

/// A server that names the key it made with no identifier.
void a_key_without_an_identifier_is_an_error() {
    const Guard guard(Policy::from_yaml(kPolicy), Mode::Enforce);
    for (const Item& id :
         {Item::enumeration(Tag::UniqueIdentifier, spec::UniqueIdentifier::IDPlaceholder),
          Item::text(Tag::UniqueIdentifier, "")}) {
        const std::vector<Item> payload{
            Item::enumeration(Tag::ObjectType, spec::ObjectType::SymmetricKey), id};
        auto client = Client::over(std::make_unique<Answering>(payload), Version::V2_1);
        (void)fails(Status::Internal, [&] {
            (void)guard.create_key(client, "payments-dek", "cpp-unnamed");
        });
        auto pool = AsyncPool::over(std::make_unique<AnsweringAsync>(payload), Version::V2_1);
        (void)fails(Status::Internal, [&] {
            (void)guard.create_key_async(pool, "payments-dek", "cpp-unnamed").get();
        });
    }
    EncryptResponse answer{};
    answer.data.emplace();
    for (const Id& id : {Id{}, Id::by_name("k"), Id::reference(""), Id::at_index(1)}) {
        answer.unique_identifier = id;
        fails(Status::InvalidArgument, [&] { (void)Encrypted::of(answer); });
    }
    for (const Id& id : {Id::of("k"), Id::reference("k")}) {
        answer.unique_identifier = id;
        KMIP_CHECK(Encrypted::of(answer).id() == id);
    }
}

void what_a_newer_library_says_is_not_lost() {
    // A verdict this package does not know refuses.
    const Verdict unknown = detail::verdict_of(3, nullptr, {});
    KMIP_CHECK(unknown.reason() != nullptr && contains(*unknown.reason(), "(3)"));
    const Verdict sent = detail::verdict_of(0, nullptr, {});
    KMIP_CHECK(sent.reason() == nullptr && sent.message() == nullptr);
    const Item message = Item::text(Tag::ApplicationData, "a secret");
    const Verdict filled = detail::verdict_of(2, nullptr, message.encode(Encoding::Ttlv));
    KMIP_CHECK(filled.message() != nullptr && *filled.message() == message);

    // Neither a key nor a pair is not made as a pair.
    KMIP_CHECK(detail::is_key(1) && !detail::is_key(2));
    fails(Status::Internal, [] { (void)detail::is_key(3); });

    // Only the fields within the size the library gave are read.
    kmip_agility_finding found{};
    found.size = offsetof(kmip_agility_finding, kind);
    found.policy = "payments";
    found.rule = "a rule";
    found.kind = 1;
    found.message = reinterpret_cast<const char*>(1); // Read, it would crash.
    const Finding older = detail::finding_of(found);
    KMIP_CHECK_EQ(older.policy + " " + older.rule, "payments a rule");
    KMIP_CHECK(older.kind == Finding::Kind{} && older.message.empty() && !older.enforced);
    kmip_agility_change changed{};
    changed.size = offsetof(kmip_agility_change, message);
    changed.policy = "payments";
    changed.kind = 99; // One it does not know is its number.
    changed.message = reinterpret_cast<const char*>(1);
    const Change change = detail::change_of(changed);
    KMIP_CHECK(static_cast<std::uint32_t>(change.kind) == 99 && change.message.empty());

    Guard guard(Policy::from_yaml(kPolicy), Mode::Enforce);
    fails(Status::InvalidArgument, [&] { guard.set_mode(static_cast<Mode>(99)); });
    fails(Status::InvalidArgument, [&] { guard.set_tag(static_cast<PolicyTag>(99)); });
}

void an_object_the_program_marked_itself_is_found_not_marked() {
    Told<Finding> told;
    Guard guard(Policy::from_yaml(kPolicy), Mode::Enforce);
    auto client = Client::connect(options(0, guard.hook()));
    guard.on_finding(told.listener());
    CreateRequest request = aes(256);
    request.attributes.add_item(Item::structure(
        Tag::ApplicationSpecificInformation,
        {Item::text(Tag::ApplicationNamespace, "billing"),
         Item::text(Tag::ApplicationData, "acct-42")}));
    (void)client.send(request);
    KMIP_CHECK_EQ(told.all().size(), 1u);
    KMIP_CHECK(told.all().at(0).kind == Finding::Kind::NotMarked);
}

/// A request of a key of 128 bits, which the rule finds.
Item short_key() {
    std::optional<Item> sent;
    auto client = Client::connect(options(0, [&](Item message) {
        sent = std::move(message);
        return Verdict::send();
    }));
    (void)client.send(aes(128));
    return sent.value();
}

void listeners_changed_at_once_leave_the_last_one_the_library_has() {
    constexpr int kThreads = 4;
    constexpr int kRounds = 3000;
    const Item message = short_key();
    Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
    std::atomic<int> called{0};
    int wrong = 0;
    // Once every thread has set its own, exactly one is told.
    std::barrier start(kThreads);
    std::barrier set(kThreads, [&]() noexcept {
        called = 0;
        (void)guard.decide(message);
        wrong += called == 1 ? 0 : 1;
    });
    std::vector<std::thread> threads;
    for (int index = 0; index < kThreads; ++index) {
        threads.emplace_back([&] {
            for (int round = 0; round < kRounds; ++round) {
                start.arrive_and_wait();
                guard.on_finding([&](const Finding&) { ++called; });
                set.arrive_and_wait();
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    KMIP_CHECK_EQ(wrong, 0);
}

void a_listener_uses_its_own_guard_or_store_but_does_not_change_itself() {
    std::vector<std::size_t> said;
    std::vector<std::string> lines;
    const ScopedLogger logger(
        LogLevel::Error, [&](const LogRecord& record) { lines.push_back(record.message); });
    Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
    auto client = Client::connect(options(0, guard.hook()));
    guard.on_finding([&](const Finding&) {
        said.push_back(guard.policies().size());
        fails(Status::InvalidArgument, [&] { guard.on_finding({}); });
        said.push_back(100);
        throw std::runtime_error("of the listener");
    });
    (void)client.send(aes(128));
    (void)client.send(aes(128));
    KMIP_CHECK_EQ(said, (std::vector<std::size_t>{1, 100, 1, 100}));
    KMIP_CHECK_EQ(lines.size(), std::size_t{2});
    KMIP_CHECK_EQ(
        lines[0], std::string("a listener of findings failed; the request goes on: of the listener"));

    said.clear();
    const Folder folder;
    put(folder.string(), kPolicy);
    Store store(Source::folder(folder.string()));
    store.on_change([&](const Change&) {
        said.push_back(store.refresh().size());
        fails(Status::InvalidArgument, [&] { store.on_change({}); });
        said.push_back(100);
        throw 1;
    });
    (void)store.guard(Mode::Enforce);
    KMIP_CHECK_EQ(said, (std::vector<std::size_t>{0, 100}));
    KMIP_CHECK_EQ(
        lines.back(),
        std::string("a listener of changes failed; the store goes on: not a std::exception"));
}

/// A change of the listener waits for the call in progress; one the listener asks for meanwhile is
/// refused, and neither waits for the other.
void a_listener_that_changes_itself_while_another_thread_does() {
    const Item message = short_key();
    Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
    std::atomic<bool> changing{false};
    std::atomic<int> refused{0};
    std::thread other;
    guard.on_finding([&](const Finding&) {
        other = std::thread([&] {
            changing = true;
            guard.on_finding({});
        });
        // However far the other thread is by then, the answer is the same.
        while (!changing) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(50ms);
        fails(Status::InvalidArgument, [&] { guard.on_finding({}); });
        ++refused;
    });
    (void)guard.decide(message);
    other.join();
    (void)guard.decide(message);
    KMIP_CHECK_EQ(refused.load(), 1);
}

/// Closed from its own listener, or while another thread uses it: the call in progress ends.
void closed_while_in_use() {
    const Item message = short_key();
    {
        Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
        int called = 0;
        guard.on_finding([&](const Finding&) {
            ++called;
            guard.close();
        });
        (void)guard.decide(message);
        fails(Status::InvalidArgument, [&] { (void)guard.decide(message); });
        KMIP_CHECK_EQ(called, 1);
    }
    {
        // With more findings of the same request to tell.
        Guard guard(
            Policy::from_yaml(
                std::string(kPolicy) +
                "  - rule: again\n    field: Cryptographic Length\n    deny: [128]\n"),
            Mode::Warn);
        int called = 0;
        guard.on_finding([&](const Finding&) { ++called; });
        (void)guard.decide(message);
        KMIP_CHECK_EQ(called, 2);
        guard.on_finding([&](const Finding&) {
            ++called;
            guard.close();
        });
        (void)guard.decide(message);
        KMIP_CHECK_EQ(called, 3);
    }
    {
        // A store destroyed by its listener, and kept running by its guard.
        const Folder kept;
        put(kept.string(), version(1, "DES"));
        std::optional<Store> store(
            std::in_place, Source::folder(kept.string()), StoreOptions{.every = 20ms});
        const Guard guard = store->guard(Mode::Enforce);
        std::atomic<int> called{0};
        store->on_change([&](const Change&) {
            ++called;
            store.reset();
        });
        // The changes of one version are told before the next is read.
        for (std::uint64_t next = 2; next <= 4; ++next) {
            put(kept.string(), version(static_cast<int>(next), "DES"));
            const auto deadline = std::chrono::steady_clock::now() + 10s;
            while (serial(guard) != next && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(5ms);
            }
            KMIP_CHECK_EQ(serial(guard), next);
        }
        KMIP_CHECK_EQ(called, 1);
    }
    const Folder folder;
    put(folder.string(), kPolicy);
    {
        Store store(Source::folder(folder.string()));
        Store& itself = store;
        store = std::move(itself);
        store.on_change([&](const Change&) { store.close(); });
        const Guard guard = store.guard(Mode::Enforce);
        KMIP_CHECK_EQ(serial(guard), 7u);
        fails(Status::InvalidArgument, [&] { store.refresh(); });
    }
    for (int round = 0; round < 50; ++round) {
        std::atomic<int> told{0};
        Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
        guard.on_finding([&](const Finding&) { ++told; });
        std::barrier start(3);
        std::vector<std::thread> threads;
        for (int index = 0; index < 2; ++index) {
            threads.emplace_back([&] {
                start.arrive_and_wait();
                for (int call = 0; call < 20; ++call) {
                    try {
                        (void)guard.decide(message);
                    } catch (const AgilityError& closed) {
                        if (closed.status() != Status::InvalidArgument) {
                            told = -1000;
                        }
                    }
                }
            });
        }
        start.arrive_and_wait();
        guard.close();
        const int then = told;
        for (auto& thread : threads) {
            thread.join();
        }
        // Closed, the listener is called no more.
        KMIP_CHECK(then >= 0 && told == then);
    }
}

/// A listener that closes what another thread's listener is of, and the other way round: neither
/// waits for the other.
void listeners_that_close_each_other() {
    const Item message = short_key();
    Guard one(Policy::from_yaml(kPolicy), Mode::Warn);
    Guard other(Policy::from_yaml(kPolicy), Mode::Warn);
    const Folder folder;
    put(folder.string(), kPolicy);
    Store first(Source::folder(folder.string()));
    Store second(Source::folder(folder.string()));
    std::barrier both(2);
    one.on_finding([&](const Finding&) { both.arrive_and_wait(); other.close(); });
    other.on_finding([&](const Finding&) { both.arrive_and_wait(); one.close(); });
    first.on_change([&](const Change&) { both.arrive_and_wait(); second.close(); });
    second.on_change([&](const Change&) { both.arrive_and_wait(); first.close(); });
    std::thread thread([&] {
        (void)one.decide(message);
        (void)first.guard(Mode::Enforce);
    });
    (void)other.decide(message);
    (void)second.guard(Mode::Enforce);
    thread.join();
    fails(Status::InvalidArgument, [&] { (void)one.decide(message); });
    fails(Status::InvalidArgument, [&] { first.refresh(); });
}

/// Whoever closes waits for the listener, also when another closes already; after that, none can
/// be put.
void every_close_waits_for_the_listener() {
    const Item message = short_key();
    Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
    std::atomic<bool> in{false};
    std::atomic<bool> out{false};
    guard.on_finding([&](const Finding&) {
        in = true;
        std::this_thread::sleep_for(100ms);
        out = true;
    });
    std::thread deciding([&] { (void)guard.decide(message); });
    while (!in) {
        std::this_thread::yield();
    }
    std::thread closing([&] { guard.close(); });
    std::this_thread::sleep_for(20ms);
    guard.close();
    KMIP_CHECK(out);
    closing.join();
    deciding.join();
    const auto closed = fails(Status::InvalidArgument, [&] { guard.on_finding({}); });
    KMIP_CHECK(contains(closed.what(), "the guard is closed"));
}

void an_old_listener_that_goes_may_close_its_guard() {
    Guard guard(Policy::from_yaml(kPolicy), Mode::Warn);
    guard.on_finding(
        [kept = std::shared_ptr<void>(nullptr, [&](void*) { guard.close(); })](const Finding&) {});
    guard.on_finding([](const Finding&) {});
    fails(Status::InvalidArgument, [&] { (void)guard.mode(); });
}

/// The first change is told before the first guard is given.
void a_store_moved_by_its_first_change_gives_its_guard() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    std::optional<Store> store(
        std::in_place, Source::folder(folder.string()), StoreOptions{.every = 20ms});
    store->on_change([&](const Change&) { store.reset(); });
    const Guard guard = store->guard(Mode::Enforce);
    KMIP_CHECK(!store.has_value());
    // It is of the store all the same.
    put(folder.string(), version(2, "DES"));
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (serial(guard) != 2 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(5ms);
    }
    KMIP_CHECK_EQ(serial(guard), 2u);
}

void a_profile_is_loaded_into_the_agility_library() {
    const std::string path = "crates/kmipkit/tests/profile-files/example-kms.yaml";
    Connection example = connection(0);
    example.profile_product = "Example KMS";
    example.profile_version = "1.2.0";
    fails(Status::Configuration, [&] { (void)Source::central(example); });
    load_profile(path);
    (void)Source::central(example);
    load_profile_text(read(path));
    fails(Status::InvalidArgument, [] { load_profile_text("format: 1\nnothing: here\n"); });
}

void a_mistake_says_its_whole_place() {
    const auto invalid = fails(Status::InvalidPolicy, [] {
        (void)Policy::from_yaml(
            "format: 1\nname: x\nserial: 1\nrules:\n  - rule: y\n    field: Nothing\n    deny: [1]\n");
    });
    KMIP_CHECK_EQ(invalid.line(), 6u);
    KMIP_CHECK_EQ(invalid.column(), 12u);
    KMIP_CHECK_EQ(invalid.key(), "rules[0].field");
    KMIP_CHECK(contains(invalid.what(), "Nothing"));
    const auto missing =
        fails(Status::Io, [] { (void)Policy::from_file("/nonexistent/kmipkit.yaml"); });
    KMIP_CHECK(missing.line() == 0 && missing.column() == 0 && missing.key().empty());
}

constexpr const char* kEach = R"(format: 1
name: each
rules:
  - {rule: warns, field: Cryptographic Length, warn: 256}
  - {rule: fills, field: Object Group, fill: payments}
)";

/// Every text in `item`, at any depth.
void texts(const Item& item, std::vector<std::string>& found) {
    if (const auto text = item.as_text()) {
        found.emplace_back(*text);
    } else if (item.type() == ItemType::Structure) {
        for (const Item& child : item.children()) {
            texts(child, found);
        }
    }
}

void each_place_of_the_mark_and_each_finding() {
    Guard guard(Policy::from_yaml(kEach), Mode::Enforce);
    std::vector<std::string> written;
    auto client = Client::connect(options(0, [&](Item message) {
        const Verdict verdict = guard.decide(message);
        written.clear();
        if (verdict.message() != nullptr) {
            texts(*verdict.message(), written);
        }
        return verdict;
    }));
    Told<Finding> told;
    guard.on_finding(told.listener());
    using Places = std::vector<std::string_view>;
    for (const auto& [tag, others] : {
             std::pair{PolicyTag::ApplicationSpecificInformation, Places{Guard::kTagNamespace}},
             std::pair{PolicyTag::VendorAttribute, Places{Guard::kTagVendor, Guard::kTagAttribute}},
             std::pair{PolicyTag::Description, Places{}},
         }) {
        guard.set_tag(tag);
        KMIP_CHECK(guard.tag() == tag);
        (void)client.send(aes(256));
        // The field filled in, the mark, and where it is.
        KMIP_CHECK_EQ(written.size(), 2 + others.size());
        KMIP_CHECK_EQ(std::count(written.begin(), written.end(), "payments"), 1);
        KMIP_CHECK_EQ(
            std::count_if(written.begin(), written.end(), [](const auto& text) {
                return contains(text, "\"name\":\"each\"");
            }),
            1);
        for (const std::string_view other : others) {
            KMIP_CHECK_EQ(std::count(written.begin(), written.end(), other), 1);
        }
    }
    const auto findings = told.all();
    KMIP_CHECK_EQ(findings.size(), 6u);
    KMIP_CHECK(findings[0].kind == Finding::Kind::Filled && findings[0].rule == "fills");
    KMIP_CHECK(findings[1].kind == Finding::Kind::Warned && findings[1].rule == "warns");
    KMIP_CHECK_EQ(findings[1].message, "Cryptographic Length 256 is discouraged");

    // Off: sent as written, and nothing is told.
    guard.set_mode(Mode::Off);
    KMIP_CHECK(guard.mode() == Mode::Off);
    (void)client.send(aes(256));
    KMIP_CHECK(written.empty() && told.all().size() == 6);
    KMIP_CHECK_EQ(to_string(Mode::Off), "OFF");
    KMIP_CHECK_EQ(to_string(Mode::Warn), "WARN");
    KMIP_CHECK_EQ(to_string(Mode::Enforce), "ENFORCE");
    KMIP_CHECK_EQ(to_string(static_cast<Mode>(99)), "OTHER");
}

void the_request_of_each_kind_of_key() {
    const Guard guard(
        Policy::from_yaml(R"(format: 1
name: kinds
recipes:
  pair:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
  secret:
    object_type: Secret Data
    attributes: {Cryptographic Length: 256}
  rotates:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
)"),
        Mode::Enforce);
    const auto asked = guard.key_request("pair", "signer", Version::V2_1);
    const auto& pair = std::get<CreateKeyPairRequest>(asked);
    const auto& own = pair.private_key_attributes.value();
    const auto& shared = pair.public_key_attributes.value();
    KMIP_CHECK_EQ(own.name().value(), "signer");
    KMIP_CHECK_EQ(shared.name().value(), "signer" + std::string(Guard::kPublicSuffix));
    KMIP_CHECK(own.get(Tag::CryptographicUsageMask)->as_integer() == 1);
    KMIP_CHECK(shared.get(Tag::CryptographicUsageMask)->as_integer() == 2);
    const auto secret = guard.key_request("secret", "token", Version::V2_1);
    KMIP_CHECK(std::get<CreateRequest>(secret).object_type == spec::ObjectType::SecretData);
    // Rotate Automatic is not in KMIP 2.0.
    const auto not_there = fails(Status::InvalidRequest, [&] {
        (void)guard.key_request("rotates", "k", Version::V2_0);
    });
    KMIP_CHECK(contains(not_there.what(), "Rotate Automatic"));
}

void kept_in(const ClientOptions& admin, const Connection& kms) {
    const std::string name = "kept-in-the-kms";
    const std::string text = replaced(version(5, "DES"), "payments", name);
    {
        auto client = Client::connect(admin);
        RegisterRequest keep{};
        keep.object_type = spec::ObjectType::OpaqueObject;
        keep.attributes.name(name);
        keep.object = Item::structure(
            Tag::OpaqueObject,
            {Item::enumeration(Tag::OpaqueDataType, 0x80000001u),
             Item::bytes(
                 Tag::OpaqueDataValue, std::vector<std::uint8_t>(text.begin(), text.end()))});
        (void)client.send(keep);
    }
    const Store store(Source::kmip(kms, {name}));
    const Guard guard = store.guard(Mode::Enforce);
    KMIP_CHECK_EQ(guard.policies().at(0).name(), name);
    KMIP_CHECK_EQ(serial(guard), 5u);
}

void a_policy_kept_in_a_kms() {
    Connection kms = connection(server().port);
    kms.version = Version::V2_1;
    kms.timeout = 10s;
    kept_in(options(0, {}), kms);

    // Any other connection: here JSON over HTTPS, with the certificate from memory.
    const auto pem = [](const char* name) {
        const std::string held = read(file(name));
        return std::vector<std::uint8_t>(held.begin(), held.end());
    };
    ClientOptions https = server().https_options(Encoding::Json);
    https.certificate_file.reset();
    https.key_file.reset();
    https.certificate_pem = pem("client.pem");
    https.key_pem = Secret(pem("client.key"));
    https.username = "alice";
    https.password = Secret("secret");
    https.version = Version::V2_1;
    https.credentials = {Item::structure(
        Tag::Credential,
        {Item::enumeration(
             Tag::CredentialType, static_cast<std::uint32_t>(spec::CredentialType::Device)),
         Item::structure(
             Tag::CredentialValue, {Item::text(Tag::DeviceSerialNumber, "SN-0042")})})};
    Connection whole{};
    whole.options = https;
    kept_in(https, whole);
    whole.port = 1;
    fails(Status::InvalidArgument, [&] { (void)Source::central(whole); });
    whole.port = 0;
    whole.options->credentials = {Item::text(Tag::Username, "not a credential")};
    const auto why = fails(Status::InvalidArgument, [&] { (void)Source::central(whole); });
    KMIP_CHECK(std::string(why.what()).find("connection.credentials") != std::string::npos);
}

void a_function_gives_each_connection() {
    const std::string name = "asked-each-time";
    const std::string text = replaced(version(5, "DES"), "payments", name);
    {
        auto client = Client::connect(options(0, {}));
        RegisterRequest keep{};
        keep.object_type = spec::ObjectType::OpaqueObject;
        keep.attributes.name(name);
        keep.object = Item::structure(
            Tag::OpaqueObject,
            {Item::enumeration(Tag::OpaqueDataType, 0x80000001u),
             Item::bytes(
                 Tag::OpaqueDataValue, std::vector<std::uint8_t>(text.begin(), text.end()))});
        (void)client.send(keep);
    }
    const auto of = [](const char* passphrase) {
        const auto pem = [](const char* held) {
            const std::string whole = read(file(held));
            return std::vector<std::uint8_t>(whole.begin(), whole.end());
        };
        ClientOptions memory = options(0, {});
        memory.certificate_file.reset();
        memory.key_file.reset();
        memory.certificate_pem = pem("client.pem");
        memory.key_pem = Secret(pem("client-encrypted.key"));
        memory.key_passphrase = Secret(passphrase);
        Connection whole{};
        whole.options = memory;
        return whole;
    };
    std::optional<Store> store;
    // What the program has each time: the password, the host and the certificate change.
    const std::vector<std::pair<ConnectionFunction, std::string>> turns{
        {[]() -> Connection { throw std::runtime_error("the vault is closed"); },
         "the function that gives the connection failed: the vault is closed"},
        {[]() -> Connection { throw 1; }, "it threw what is not a std::exception"},
        {[]() -> Connection { throw std::runtime_error("\xff"); }, "could not be read"},
        {[&] { return of("of yesterday"); }, "cannot connect"},
        {[&] {
             auto listed = of("kmipkit test passphrase");
             listed.options->crl_file = "no-such.crl";
             return listed;
         },
         "no-such.crl"},
        {[] { return connection(1); }, "cannot connect"},
        {[] { return Connection{.host = "localhost"}; }, "certificate_file"},
        {[&] {
             // It would wait for itself.
             fails(Status::InvalidArgument, [&] { (void)store->refresh(); });
             fails(Status::InvalidArgument, [&] { (void)store->guard(Mode::Enforce); });
             fails(Status::InvalidArgument, [&] { store->check_with("x", connection(1)); });
             store->on_change({});
             return of("kmipkit test passphrase");
         },
         ""},
    };
    std::size_t calls = 0;
    const ConnectionFunction of_now = [&] { return turns.at(calls++).first(); };
    store.emplace(Source::kmip(of_now, {name}));
    KMIP_CHECK_EQ(calls, 0u);
    for (std::size_t turn = 0; turn < turns.size(); ++turn) {
        const std::string& why = turns[turn].second;
        if (why.empty()) {
            KMIP_CHECK_EQ(serial(store->guard(Mode::Enforce)), 5u);
        } else {
            const auto failed =
                fails(Status::Unavailable, [&] { (void)store->guard(Mode::Enforce); });
            KMIP_CHECK(contains(failed.what(), why));
        }
        KMIP_CHECK_EQ(calls, turn + 1);
    }
    // A source no store took asks nothing.
    { const Source unused = Source::central(of_now); }
    KMIP_CHECK_EQ(calls, turns.size());
    fails(Status::InvalidArgument, [] { (void)Source::central(ConnectionFunction{}); });
}

void a_store_closed_while_it_asks_for_a_connection() {
    const Folder folder;
    const auto central = agility::test::central(folder.string());
    // The second call is that of the connection on which it listens, on a thread of the library.
    for (const bool itself : {false, true}) {
        std::atomic<int> began{0};
        std::atomic<int> ended{0};
        std::optional<Store> store;
        store.emplace(Source::central([&, port = central.port()] {
            if (++began == 2) {
                std::this_thread::sleep_for(300ms);
                if (itself) {
                    store->close(); // Without waiting for itself.
                }
            }
            ++ended;
            return connection(port);
        }));
        (void)store->guard(Mode::Enforce);
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        while (began != 2 && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
        }
        KMIP_CHECK_EQ(began.load(), 2);
        if (!itself) {
            store->close();
            KMIP_CHECK_EQ(ended.load(), 2);
        } else {
            while (ended != 2 && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(1ms);
            }
        }
        std::this_thread::sleep_for(100ms);
        KMIP_CHECK_EQ(began.load(), 2);
    }
}

void each_change_of_a_folder_and_what_a_floor_refuses() {
    const Folder folder;
    put(folder.string(), version(1, "DES"));
    const Store store(
        Source::folder(folder.string()),
        {
            .floor = Policy::from_yaml(
                "format: 1\nname: floor\nrules:\n"
                "  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n"),
            .when_unavailable = StoreOptions::Unavailable::Refuse,
        });
    Guard guard = store.guard(Mode::Enforce);
    Told<Finding> told;
    guard.on_finding(told.listener());
    auto client = Client::connect(options(0, guard.hook()));
    const auto refreshed = [&](Change::Kind kind, std::string_view says) {
        const auto changes = store.refresh();
        KMIP_CHECK_EQ(changes.size(), 1u);
        KMIP_CHECK(changes[0].kind == kind);
        KMIP_CHECK(contains(changes[0].message, says));
    };

    put(folder.string(),
        "format: 1\nname: payments\nserial: 2\nrecipes:\n  old:\n    object_type: Symmetric Key\n"
        "    attributes: {Cryptographic Algorithm: RC4}\n");
    refreshed(Change::Kind::Invalid, "floor/no-rc4");
    put(folder.string(), "format: 1\nname: payments\nserial: 3\ndeprecated: true\n");
    refreshed(Change::Kind::Deprecated, "");
    KMIP_CHECK(store.policies().at(0).policy.deprecated());
    put(folder.string(), version(4, "DES"));
    refreshed(Change::Kind::Applied, "");

    // Without its policy, the guard refuses every request.
    std::filesystem::remove(folder.in("payments.yaml"));
    refreshed(Change::Kind::Unavailable, "refuse every request");
    const auto refused = kmipkit::test::error_of<RefusedError>(
        [&] { (void)client.send(aes(256)); }, ErrorKind::Refused);
    KMIP_CHECK(contains(refused.what(), "the policies cannot be had"));
    KMIP_CHECK_EQ(told.all().size(), 1u);
    KMIP_CHECK(told.all().at(0).kind == Finding::Kind::Unavailable);
    put(folder.string(), version(4, "DES"));
    refreshed(Change::Kind::Available, "");
    (void)client.send(aes(256));
}

void signed_policies_of_a_central_server() {
    const Folder folder;
    const std::string policies = folder.in("policies");
    std::filesystem::create_directory(policies);
    const std::optional<SigningKey> signing = SigningKey::from_pem(kPrivate);
    const std::vector<TrustedKey> trusted{TrustedKey::from_pem(kPublic)};
    const std::string clients = folder.in("who.yaml");
    const auto give = [&](const std::string& names) {
        write(clients, "format: 1\nclients:\n  - cn: client\n    policies: [" + names + "]\n");
    };
    put(policies, signing->sign(version(1, "DES")));
    write(policies + "/other.yaml", signing->sign("format: 1\nname: other\n"));
    write(policies + "/unsigned.yaml", "format: 1\nname: unsigned\n");
    give("other, payments");
    const auto mistakes = validate(policies, clients, trusted);
    KMIP_CHECK_EQ(mistakes.size(), 1u);
    KMIP_CHECK(contains(mistakes[0], "unsigned.yaml"));

    auto central = CentralServer::start({
        .folder = policies,
        .certificate_file = file("server.pem"),
        .key_file = file("server.key"),
        .ca_file = file("ca.pem"),
        .address = "127.0.0.1:0",
        .every = 1h,
        .signed_by = trusted,
        .clients_file = clients,
        .state_folder = folder.in("state"),
    });
    KMIP_CHECK(contains(central.status(), "unsigned.yaml"));
    for (const auto& [signed_by, kind, left] :
         {std::tuple{std::vector<TrustedKey>{}, Change::Kind::Withdrawn, 1u},
          std::tuple{trusted, Change::Kind::Kept, 2u}}) {
        give("other, payments");
        (void)central.refresh();
        Told<Change> told;
        Store store(Source::central(connection(central.port())), {.signed_by = signed_by});
        const Guard guard = store.guard(Mode::Enforce);
        KMIP_CHECK_EQ(guard.policies().size(), 2u);
        store.on_change(told.listener());
        give("payments");
        (void)central.refresh();
        (void)store.refresh(); // Told by the server, or read now: once either way.
        KMIP_CHECK_EQ(told.all().at(0).policy, "other");
        KMIP_CHECK(told.all().at(0).kind == kind);
        KMIP_CHECK_EQ(guard.policies().size(), std::size_t{left});
    }

    // A signed file is written again with its key, not without.
    fails(Status::Failed, [&] { deprecate(policies, "payments"); });
    deprecate(policies, "payments", signing);
    KMIP_CHECK_EQ(central.refresh(), std::vector<std::string>{"payments"});
    restore(policies, "payments", signing);
    KMIP_CHECK_EQ(central.refresh(), std::vector<std::string>{"payments"});

    // The state knows a later serial than the file.
    central.close();
    std::filesystem::remove(policies + "/unsigned.yaml");
    put(policies, signing->sign(version(1, "DES")));
    const auto older = validate(policies, clients, trusted, folder.in("state"));
    KMIP_CHECK_EQ(older.size(), 1u);
    KMIP_CHECK(contains(older[0], "serial 1 is not above 3"));
}

} // namespace

int main() {
    return kmipkit::test::run_suite(
        "agility",
        {{"policies", policies},
         {"recipes", recipes},
         {"under", under},
         {"signatures", signatures},
         {"what_was_moved_from_is_not_left_out", what_was_moved_from_is_not_left_out},
         {"the_guard", the_guard},
         {"the_store", the_store},
         {"the_central_server", the_central_server},
         {"a_store_of_a_kms", a_store_of_a_kms},
         {"listeners_are_replaced_and_a_closed_guard_refuses",
          listeners_are_replaced_and_a_closed_guard_refuses},
         {"a_store_reads_on_its_own_and_its_guards_keep_it",
          a_store_reads_on_its_own_and_its_guards_keep_it},
         {"the_options_of_a_central_server_arrive", the_options_of_a_central_server_arrive},
         {"a_central_server_takes_its_certificate_from_memory",
          a_central_server_takes_its_certificate_from_memory},
         {"a_central_server_chooses_its_minimum_tls_version_and_its_ciphers",
          a_central_server_chooses_its_minimum_tls_version_and_its_ciphers},
#ifndef _WIN32
         {"a_central_server_gives_a_whole_message_a_deadline",
          a_central_server_gives_a_whole_message_a_deadline},
#endif
         {"what_cannot_cross_is_refused", what_cannot_cross_is_refused},
         {"an_answer_that_cannot_be_read_is_an_error", an_answer_that_cannot_be_read_is_an_error},
         {"a_key_without_an_identifier_is_an_error", a_key_without_an_identifier_is_an_error},
         {"what_a_newer_library_says_is_not_lost", what_a_newer_library_says_is_not_lost},
         {"an_object_the_program_marked_itself_is_found_not_marked",
          an_object_the_program_marked_itself_is_found_not_marked},
         {"listeners_changed_at_once_leave_the_last_one_the_library_has",
          listeners_changed_at_once_leave_the_last_one_the_library_has},
         {"a_listener_uses_its_own_guard_or_store_but_does_not_change_itself",
          a_listener_uses_its_own_guard_or_store_but_does_not_change_itself},
         {"a_listener_that_changes_itself_while_another_thread_does",
          a_listener_that_changes_itself_while_another_thread_does},
         {"closed_while_in_use", closed_while_in_use},
         {"listeners_that_close_each_other", listeners_that_close_each_other},
         {"every_close_waits_for_the_listener", every_close_waits_for_the_listener},
         {"an_old_listener_that_goes_may_close_its_guard",
          an_old_listener_that_goes_may_close_its_guard},
         {"a_store_moved_by_its_first_change_gives_its_guard",
          a_store_moved_by_its_first_change_gives_its_guard},
         {"a_profile_is_loaded_into_the_agility_library",
          a_profile_is_loaded_into_the_agility_library},
         {"a_mistake_says_its_whole_place", a_mistake_says_its_whole_place},
         {"each_place_of_the_mark_and_each_finding",
          each_place_of_the_mark_and_each_finding},
         {"the_request_of_each_kind_of_key", the_request_of_each_kind_of_key},
         {"a_policy_kept_in_a_kms", a_policy_kept_in_a_kms},
         {"a_function_gives_each_connection", a_function_gives_each_connection},
         {"a_store_closed_while_it_asks_for_a_connection",
          a_store_closed_while_it_asks_for_a_connection},
         {"each_change_of_a_folder_and_what_a_floor_refuses",
          each_change_of_a_folder_and_what_a_floor_refuses},
         {"signed_policies_of_a_central_server", signed_policies_of_a_central_server}});
}
