// The common tests of crypto-agility: one for each case of tests/common/cases.txt, under the same
// name in every language (docs/testing.md#the-common-tests). Those that were here before are in the
// other files.
#include "agility_harness.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cases.hpp>

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using kmipkit::test::rows;
using kmipkit::test::unhex;

namespace {

/// The characters of a JSON, which are the same whatever the order of its keys.
std::string sorted(std::string json) {
    std::sort(json.begin(), json.end());
    return json;
}

Policy orders(const std::string& days) {
    return Policy::from_yaml(
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    rotate_every: " + days + " days\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n");
}

/// Whether a new store that trusts `both` keys, or `two`, takes the policy that `signer` signed.
bool taken(
    const Folder& folder, const std::string& trusted, const std::string& signer,
    const std::string& serial) {
    const auto signing = SigningKey::from_pem(signer == "one" ? kPrivate : kOtherPrivate);
    write(folder.in("orders.yaml"),
          signing.sign("format: 1\nname: orders\nserial: " + serial + "\n"));
    std::vector<TrustedKey> signed_by{TrustedKey::from_pem(kOtherPublic)};
    if (trusted == "both") {
        signed_by.push_back(TrustedKey::from_pem(kPublic));
    }
    Store store(
        Source::folder(folder.string()),
        {.signed_by = signed_by, .remember_serials = folder.in("serials.json")});
    try {
        (void)store.guard(Mode::Enforce);
        return true;
    } catch (const AgilityError& refused) {
        KMIP_CHECK(contains(refused.what(), "older than the version"));
        return false;
    }
}

Item parameters(spec::BlockCipherMode mode) {
    CryptographicParameters made{};
    made.block_cipher_mode = mode;
    if (mode == spec::BlockCipherMode::GCM) {
        made.tag_length = 16;
    }
    made.random_iv = true;
    return made.to_item();
}

/// The options of a central server that gives the policy payments, of `folder`, to the program
/// "client".
CentralOptions central_of(const Folder& folder) {
    put(folder.string(), version(1, "DES"));
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    CentralOptions options{};
    options.folder = folder.string();
    options.certificate_file = file("server.pem");
    options.key_file = file("server.key");
    options.ca_file = file("ca.pem");
    options.address = "127.0.0.1:0";
    return options;
}

template <typename Happened>
void until(const Happened& happened) {
    for (int times = 0; times < 1000; ++times) {
        if (happened()) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    KMIP_CHECK(false);
}

/// Why a new store of `source` gives no guard; empty if it does, whose policy has then `serial`.
std::string refused(Source source, std::uint64_t serial, Status status = Status::Unavailable) {
    Store store(std::move(source));
    try {
        KMIP_CHECK_EQ(store.guard(Mode::Enforce).policies().at(0).serial(), serial);
        return {};
    } catch (const AgilityError& error) {
        KMIP_CHECK(error.status() == status);
        return error.what();
    }
}

void common_agility_central_that_looks_at_who_comes() {
    const std::string elsewhere = "kms.example.com";
    const std::string none = file("ca.crl"), with_client = file("revoked.crl");
    const auto bytes = [](const std::string& path) {
        const std::string text = read(path);
        return std::vector<std::uint8_t>(text.begin(), text.end());
    };
    const std::vector<std::pair<std::function<void(CentralOptions&)>, bool>> cases{
        {[&](auto& o) { o.crl_file = none, o.server_names = {elsewhere, "client"}, o.allow_common_name = true; }, true},
        {[&](auto& o) { o.server_names = {"client"}; }, false},
        {[&](auto& o) { o.server_names = {elsewhere}; }, false},
        {[&](auto& o) { o.crl_file = with_client; }, false},
        {[&](auto& o) { o.crl_pem = bytes(none); }, true},
        {[&](auto& o) { o.crl_pem = bytes(with_client); }, false},
        {[&](auto& o) { o.ca_file.clear(), o.ca_files = {file("ca.pem")}, o.crl_files = {none}; }, true},
        {[&](auto& o) { o.ca_file.clear(), o.ca_files = {file("ca.pem")}, o.crl_files = {with_client}; }, false},
        {[&](auto& o) { o.max_message_items = 2; }, false},
    };
    for (const auto& [say, let_in] : cases) {
        const Folder folder;
        CentralOptions options = central_of(folder);
        say(options);
        const auto central = CentralServer::start(options);
        KMIP_CHECK_EQ(refused(Source::central(connection(central.port())), 1).empty(), let_in);
    }
}

void common_agility_vendor_of_the_program() {
    agility::Connection vendor{};
    vendor.options = ClientOptions{};
    vendor.options->host = "kms.example.com";
    vendor.options->vendors = {Vendor{"Acme KMS"}};
    agility::Connection profile = connection(0);
    profile.profile_product = "Common KMS";
    profile.profile_version = "1.0.0";
    const auto refused_for = [](const agility::Connection& given, const char* product) {
        try {
            (void)Source::central(given);
        } catch (const AgilityError& error) {
            return contains(error.what(), product);
        }
        return false;
    };
    KMIP_CHECK(refused_for(vendor, "Acme KMS"));
    KMIP_CHECK(refused_for(profile, "Common KMS"));
    load_vendor((std::filesystem::path("vendors") / "example.yaml").string());
    Profile::load_text("format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n");
    (void)Source::central(vendor);
    (void)Source::central(profile);

    Profile::load_text("format: 1\nproduct: Cosmian KMS\nidentifies:\n  vendor_identification: acme\n  version_from: server_version\n"
                       "versions: [9.9.9]\nsource: by hand\nsettings: []\n");
    const KmsReport report = Policy::from_yaml("format: 1\nname: orders\n").check_answer(
        Item::structure(Tag::ResponsePayload, {Item::text(Tag::VendorIdentification, "acme")}), Version::V2_1);
    KMIP_CHECK(report.measured.has_value() && report.measured->product == "Cosmian KMS");
}

void common_agility_log_of_the_program() {
    const Folder folder;
    const CentralOptions options = central_of(folder);
    write(folder.in("broken.yaml"), "format: 1\nname: broken\nrules: 7\n");
    std::mutex mutex;
    std::vector<LogRecord> told;
    {
        const ScopedLogger logger(LogLevel::Warn, [&](const LogRecord& record) {
            const std::lock_guard lock(mutex);
            told.push_back(record);
        });
        (void)CentralServer::start(options);
    }
    KMIP_CHECK(std::ranges::any_of(told, [](const LogRecord& record) {
        return record.level == LogLevel::Warn && record.target == "kmipkit::agility" &&
               contains(record.message, "broken.yaml");
    }));
    told.clear();
    (void)CentralServer::start(options);
    KMIP_CHECK(told.empty());
}

/// A transport of the program: another client carries its messages.
class Through final : public CustomTransport {
public:
    explicit Through(Client client) : client_(std::move(client)) {}

    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        return client_.exchange(request).bytes();
    }

private:
    Client client_;
};

void common_agility_store_with_a_client_of_the_program() {
    const Folder folder;
    CentralOptions options_of = central_of(folder);
    options_of.every = std::chrono::milliseconds(50);
    const auto central = CentralServer::start(options_of);
    std::atomic<int> gets = 0, asked = 0;
    const ClientOptions plain = options(central.port(), {});
    ClientOptions both = plain;
    both.trace = [&](const TraceEvent& event) { gets += event.operation == "Get" ? 1 : 0; };
    both.request_hook = [&](const Item&) {
        ++asked;
        return Verdict::send();
    };
    const auto of_a_client = [](Client client) {
        agility::Connection made{};
        made.client = std::make_shared<Client>(std::move(client));
        return made;
    };
    agility::Connection with_options{};
    with_options.options = both;
    // A function that gives a client, and the options themselves.
    std::vector<Source> sources;
    sources.push_back(Source::central([&] { return of_a_client(Client::connect(both)); }));
    sources.push_back(Source::central(with_options));
    std::uint64_t serial = 1;
    for (Source& source : sources) {
        gets = asked = 0;
        Store store(std::move(source));
        const Guard guard = store.guard(Mode::Enforce);
        const auto now = [&] { return guard.policies().at(0).serial(); };
        KMIP_CHECK_EQ(now(), serial);
        KMIP_CHECK_EQ(gets.load(), 1);
        KMIP_CHECK(asked.load() > 1);
        until([&] {
            return std::ranges::any_of(
                central.clients(), [](const ClientReport& client) { return client.listening; });
        });
        put(folder.string(), version(static_cast<int>(++serial), "DES"));
        until([&] { return now() == serial; });
    }

    for (const bool refuses : {false, true}) {
        const auto over = [&] {
            Client under = Client::connect(plain);
            const Version of = under.version();
            Client client = Client::over(std::make_unique<Through>(std::move(under)), of);
            client.set_request_hook([refuses](const Item& message) {
                return refuses && operation_of(message) == spec::Operation::Get
                    ? Verdict::refuse("no Get today")
                    : Verdict::send();
            });
            return of_a_client(std::move(client));
        };
        const std::string why = refused(Source::kmip(over, {"payments"}), 3);
        KMIP_CHECK(refuses ? contains(why, "no Get today") : why.empty());
    }

    // To the program it is closed; and one that is closed is not taken.
    const agility::Connection kept = of_a_client(Client::connect(plain));
    KMIP_CHECK(refused(Source::kmip([&] { return kept; }, {"payments"}), 3).empty());
    KMIP_CHECK(!kept.client->is_open());
    KMIP_CHECK(contains(refused(Source::kmip([&] { return kept; }, {"payments"}), 3), "closed"));
    try {
        (void)Source::central(kept);
        KMIP_CHECK(false);
    } catch (const AgilityError& error) {
        KMIP_CHECK(error.status() == Status::InvalidArgument);
    }
}

void common_agility_defaults_by_name() {
    const auto ms = [](std::chrono::milliseconds time) { return std::to_string(time.count()); };
    const std::vector<std::vector<std::string>> values{
        {"every", ms(kDefaultEvery)},
        {"ping", ms(kDefaultPing)},
        {"handshakes", std::to_string(kDefaultHandshakes)},
        {"handshakes_per_address", std::to_string(kDefaultHandshakesPerAddress)},
        {"handshake_timeout", ms(kDefaultHandshakeTimeout)},
        {"max_connections", std::to_string(kDefaultMaxConnections)},
        {"max_connections_per_client", std::to_string(kDefaultMaxConnectionsPerClient)},
        {"max_message_size", std::to_string(kDefaultMaxMessageSize)},
        {"reconnect_shortest", ms(kDefaultReconnectShortest)},
        {"reconnect_longest", ms(kDefaultReconnectLongest)},
        {"shortest_interval", ms(kShortestInterval)},
        {"clients_file", std::string(kClientsFile)},
        {"state_folder", std::string(kStateFolder)},
        {"status_file", std::string(kStatusFile)},
    };
    KMIP_CHECK(rows("agility_defaults_by_name") == values);
}

void common_agility_task_a_request_at_a_time() {
    const std::string name = "cpp-common-steps";
    Connected on(pairs(), orders("90"));
    const Version version = on.client.version();
    const Item gcm = parameters(spec::BlockCipherMode::GCM);
    EncryptRequest encrypt{};
    encrypt.unique_identifier = on.make("dek", name);
    encrypt.cryptographic_parameters = gcm;
    encrypt.data = OperationData::of("a text");
    const Encrypted kept = Encrypted::of(on.client.send(encrypt), std::nullopt, gcm);

    Steps<Rotated> steps = on.guard.rotate_steps(version, "dek", name);
    fails(Status::InvalidArgument, [&] { steps.answer(gcm); });
    const std::vector<Step> first = steps.next();
    fails(Status::InvalidArgument, [&] { (void)steps.next(); });
    fails(Status::InvalidArgument, [&] { (void)steps.result(); });
    steps.answer(std::visit(
        [&](const auto& request) { return on.client.send_raw(request); }, first.at(0).request));
    const Rotated rotated = by_hand(std::move(steps), on.client);
    const Id newer = on.guard.key(on.client, name);
    KMIP_CHECK(rotated.problems.empty() && rotated.created.unique_identifier == newer);
    KMIP_CHECK(newer.text != kept.unique_identifier);

    ReencryptOptions options{};
    options.cryptographic_parameters = gcm;
    const auto again =
        by_hand(on.guard.reencrypt_steps(version, "dek", name, kept, options), on.client);
    KMIP_CHECK_EQ(again.value().unique_identifier, newer.text);
    KMIP_CHECK_EQ(again.value().data.size(), kept.data.size());

    Steps<Inventory> listing = inventory_steps(version);
    std::vector<Step> asked = listing.next();
    while (!std::holds_alternative<GetAttributesRequest>(asked.at(0).request)) {
        listing.answer(std::visit(
            [&](const auto& request) { return on.client.send_raw(request); }, asked[0].request));
        asked = listing.next();
    }
    listing.fail(std::make_exception_ptr(std::domain_error("not today")));
    const Inventory listed = by_hand(std::move(listing), on.client);
    KMIP_CHECK(listed.complete);
    int without = 0;
    for (const InventoryKey& key : listed.keys) {
        if (key.error) {
            ++without;
            KMIP_CHECK_EQ(*key.error, "not today");
        }
    }
    KMIP_CHECK_EQ(without, 1);

    Steps<Rotated> failed = on.guard.rotate_steps(version, "dek", name);
    KMIP_CHECK_EQ(failed.next().size(), 1u);
    failed.fail(std::make_exception_ptr(std::domain_error("not today")));
    KMIP_CHECK(failed.next().empty());
    try {
        (void)failed.result();
        KMIP_CHECK(false);
    } catch (const std::domain_error& why) {
        KMIP_CHECK_EQ(std::string(why.what()), "not today");
    }

    Steps<Rotated> closed = on.guard.rotate_steps(version, "dek", name);
    (void)closed.next();
    closed.close();
    KMIP_CHECK(closed.next().empty());
    try {
        (void)closed.result();
        KMIP_CHECK(false);
    } catch (const CancelledError&) {
    }
    KMIP_CHECK(on.guard.key(on.client, name) == newer);

    // What needs no guard, and what a task gives when there is nothing to do.
    KMIP_CHECK(by_hand(inventory_steps(version), on.client).complete);
    KMIP_CHECK(by_hand(certificates_steps(version, std::chrono::seconds(0)), on.client).complete);
    KMIP_CHECK(!by_hand(on.guard.migrate_steps(version, "dek", name), on.client).has_value());
    KMIP_CHECK(!by_hand(on.guard.rotate_if_due_steps(version, "dek", name), on.client).has_value());
    const Inventory judged = by_hand(on.guard.inventory_steps(version), on.client);
    KMIP_CHECK_EQ(std::ranges::count_if(judged.keys, [&](const InventoryKey& key) {
        return key.unique_identifier == newer && key.recipe == "dek";
    }), 1);

    auto begun = [&] {
        const Guard guard(orders("90"), Mode::Enforce);
        return guard.key_steps(version, name);
    }();
    KMIP_CHECK(by_hand(std::move(begun), on.client) == newer);
}

void is_key(const KeyInUse& found, const Id& key, bool created) {
    KMIP_CHECK(found.key == key && found.created == created && found.left.empty());
}

/// What asking for the key fails with.
AgilityError not_given(const Connected& on, const std::string& name, Client& client) {
    try {
        (void)on.guard.key_or_create(client, "dek", name);
    } catch (const AgilityError& why) {
        return why;
    }
    throw std::runtime_error("it was given");
}

void common_agility_key_or_create_finds() {
    const std::string name = "cpp-common-finds";
    Connected on(server().port, orders("90"));
    const Id key = on.make("dek", name);
    is_key(on.guard.key_or_create(on.client, "dek", name), key, false);
    auto pool = pool_of(on.guard, server().port);
    is_key(on.guard.key_or_create_async(pool, "dek", name).get(), key, false);
    is_key(by_hand(on.guard.key_or_create_steps(on.client.version(), "dek", name), on.client), key,
           false);
}

void common_agility_key_or_create_makes() {
    const std::string name = "cpp-common-makes";
    Connected on(server().port, orders("90"));
    const KeyInUse made = on.guard.key_or_create(on.client, "dek", name);
    is_key(made, made.key, true);
    // By its name an Active one is found.
    KMIP_CHECK(on.guard.key(on.client, name) == made.key);
    is_key(on.guard.key_or_create(on.client, "dek", name), made.key, false);
}

void common_agility_key_or_create_several() {
    const std::string name = "cpp-common-several";
    Connected on(server().forgets_output_port, orders("90"));
    const Id one = on.make("dek", name);
    const Id two = on.make("dek", name);
    const AgilityError why = not_given(on, name, on.client);
    KMIP_CHECK(why.status() == Status::Several && why.left().empty());
    const std::vector<Id>& both = why.several();
    KMIP_CHECK(both.size() == 2 && std::count(both.begin(), both.end(), one) == 1 &&
               std::count(both.begin(), both.end(), two) == 1);
}

void common_agility_key_or_create_during_a_migration() {
    const std::string name = "cpp-common-half";
    Connected on(server().port, orders("90"));
    const Id waits = on.make("dek", name + std::string(Guard::kMigratingSuffix));
    const AgilityError why = not_given(on, name, on.client);
    KMIP_CHECK(why.status() == Status::Unfinished && !why.unfinished()->named);
    KMIP_CHECK(why.unfinished()->waiting == std::vector<Id>{waits});
    fails(Status::NotFound, [&] { (void)on.guard.key(on.client, name); });
}

void common_agility_key_or_create_stopped() {
    const std::string name = "cpp-common-stopped";
    Connected on(server().port, orders("90"));
    Steps<KeyInUse> steps = on.guard.key_or_create_steps(on.client.version(), "dek", name);
    for (bool made = false; !made;) {
        const std::vector<Step> asked = steps.next();
        const AnyRequest& request = asked.at(0).request;
        made = std::holds_alternative<CreateRequest>(request);
        KMIP_CHECK_EQ(asked.at(0).send_once, made);
        steps.answer(
            std::visit([&](const auto& one) { return on.client.send_raw(one); }, request));
    }
    KMIP_CHECK_EQ(steps.next().size(), std::size_t{1});
    steps.close();
    try {
        (void)steps.result();
        KMIP_CHECK(false);
    } catch (const AgilityError& why) {
        KMIP_CHECK(why.status() == Status::Interrupted && why.may_repeat());
        KMIP_CHECK(why.left().size() == 1 && why.left()[0].sure && why.left()[0].name == name);
        is_key(on.guard.key_or_create(on.client, "dek", name), why.left()[0].object.value(), false);
    }
}

void common_agility_key_or_create_at_once() {
    const std::string name = "cpp-common-at-once";
    for (const auto& row : rows("agility_key_or_create_at_once")) {
        const bool once = row[0] == "once";
        Connected on(once ? server().port : server().forgets_output_port, orders("90"));
        std::vector<Steps<KeyInUse>> both;
        both.push_back(on.guard.key_or_create_steps(on.client.version(), "dek", name));
        both.push_back(on.guard.key_or_create_steps(on.client.version(), "dek", name));
        // Does one request, if there is one left.
        const auto asks = [&](Steps<KeyInUse>& steps) {
            const std::vector<Step> asked = steps.next();
            if (asked.empty()) {
                return false;
            }
            try {
                steps.answer(std::visit(
                    [&](const auto& one) { return on.client.send_raw(one); }, asked[0].request));
            } catch (const Error&) {
                steps.fail(); // The name that the other gave first.
            }
            return true;
        };
        for (bool first = true, second = true; first || second;) {
            first = first && asks(both[0]);
            second = second && asks(both[1]);
        }
        if (once) {
            const KeyInUse one = both[0].result();
            is_key(both[1].result(), one.key, !one.created);
            KMIP_CHECK(one.left.empty());
            continue;
        }
        std::vector<Id> made;
        std::vector<std::vector<Id>> several;
        for (auto& steps : both) {
            try {
                (void)steps.result();
                KMIP_CHECK(false);
            } catch (const AgilityError& why) {
                KMIP_CHECK(why.status() == Status::Several && why.several().size() == 2);
                KMIP_CHECK(why.left().size() == 1 && why.left()[0].sure);
                made.push_back(why.left()[0].object.value());
                several.push_back(why.several());
            }
        }
        KMIP_CHECK(made.at(0) != made.at(1));
        for (const auto& each : several) {
            KMIP_CHECK(std::is_permutation(each.begin(), each.end(), made.begin(), made.end()));
        }
    }
}

void common_agility_key_or_create_after_a_lost_answer() {
    const std::string name = "cpp-common-lost";
    for (const auto& row : rows("agility_key_or_create_after_a_lost_answer")) {
        const std::uint16_t port = another_port("script " + row[0]);
        Connected on(port, orders("90"));
        ClientOptions given = server().tls_options(port);
        given.retry = RetryPolicy{};
        given.retry->attempts = 2;
        given.retry->also = {spec::Operation::Create};
        auto pool = AsyncPool::open(given, 1);
        auto task = on.guard.key_or_create_async(pool, "dek", name);
        std::string said = "found";
        std::vector<Left> all;
        try {
            const KeyInUse found = task.get();
            KMIP_CHECK(!found.created);
            all = found.left;
        } catch (const kmipkit::Error& why) {
            said = "refused";
            KMIP_CHECK(why.result_reason() == spec::ResultReason::PermissionDenied);
        } catch (const AgilityError& why) {
            said = "interrupted";
            KMIP_CHECK(why.status() == Status::Interrupted);
            KMIP_CHECK_EQ(std::to_string(spec::to_raw(why.during().value())), row.at(2));
            KMIP_CHECK_EQ(why.may_repeat(), row.at(4) == "yes");
            all = why.left();
            try {
                std::rethrow_exception(why.cause());
            } catch (const kmipkit::Error& lost) {
                KMIP_CHECK(lost.is_connection_failure());
            }
        }
        KMIP_CHECK_EQ(said, row[1]);
        if (said != "refused") {
            const bool sure = said == "interrupted" && row.at(3) == "yes";
            KMIP_CHECK_EQ(all.size(), std::size_t{1});
            KMIP_CHECK(all.at(0).sure == sure && all.at(0).object.has_value() == sure);
            KMIP_CHECK(all.at(0).name == name);
            KMIP_CHECK(all.at(0).object_type == spec::ObjectType::SymmetricKey);
        }
        KMIP_CHECK_EQ(another_port("sent " + std::to_string(port) + " Create"), 1);
    }
}

void common_agility_new_key_is_asked_for_once() {
    const std::string name = "cpp-common-once";
    const Item ctr = parameters(spec::BlockCipherMode::CTR);
    for (const auto& row : rows("agility_new_key_is_asked_for_once")) {
        const std::uint16_t port = another_port("script " + row[0]);
        Connected on(port, orders("90"));
        const std::string old = on.make("dek", name).text;
        ClientOptions given = server().tls_options(port);
        given.retry = RetryPolicy{};
        given.retry->attempts = 2;
        given.retry->also = {
            spec::Operation::ReKey, spec::Operation::Decrypt, spec::Operation::Encrypt};
        auto pool = AsyncPool::open(given, 1);
        auto rotated = on.guard.rotate_async(pool, "dek", name);
        bool failed = false;
        try {
            (void)rotated.get();
            KMIP_CHECK(row[1] == "Decrypt");
            Encrypted kept{};
            kept.unique_identifier = old;
            kept.data.assign(6, std::uint8_t{1});
            kept.iv_counter_nonce.emplace(16, std::uint8_t{0});
            kept.cryptographic_parameters = ctr;
            ReencryptOptions again{};
            again.cryptographic_parameters = ctr;
            again.old_keys = {{.unique_identifier = old, .cryptographic_parameters = ctr}};
            (void)on.guard.reencrypt_async(pool, "dek", name, kept, again).get();
        } catch (const kmipkit::Error&) {
            failed = true;
        }
        KMIP_CHECK(failed);
        KMIP_CHECK_EQ(another_port("sent " + std::to_string(port) + " " + row[1]), 1);
    }
}

void common_agility_step_that_is_sent_once() {
    const std::string name = "cpp-common-sent-once";
    Connected on(server().port, orders("90"));
    (void)on.make("dek", name);
    Steps<Rotated> steps = on.guard.rotate_steps(on.client.version(), "dek", name);
    int rekeys = 0;
    for (std::vector<Step> asked = steps.next(); !asked.empty(); asked = steps.next()) {
        const AnyRequest& request = asked.front().request;
        const bool reads = std::holds_alternative<LocateRequest>(request) ||
            std::holds_alternative<GetAttributesRequest>(request);
        KMIP_CHECK_EQ(asked.front().send_once, !reads);
        rekeys += std::holds_alternative<ReKeyRequest>(request) ? 1 : 0;
        steps.answer(
            std::visit([&](const auto& one) { return on.client.send_raw(one); }, request));
    }
    KMIP_CHECK_EQ(rekeys, 1);
}

void common_agility_old_keys_of_a_reencryption() {
    const std::string name = "cpp-common-old-keys";
    Connected on(pairs(), orders("90"));
    const Item gcm = parameters(spec::BlockCipherMode::GCM);
    EncryptRequest encrypt{};
    encrypt.unique_identifier = on.make("dek", name);
    encrypt.cryptographic_parameters = gcm;
    encrypt.data = OperationData::of("a text");
    const Encrypted kept = Encrypted::of(on.client.send(encrypt), std::nullopt, gcm);
    const std::string other = on.make("dek", "cpp-common-another").text;
    on.guard.set_policy(Policy::from_yaml(
        "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
        "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 192}\n"));
    KMIP_CHECK(on.guard.migrate(on.client, "dek", name).has_value());
    for (const auto& row : rows("agility_old_keys_of_a_reencryption")) {
        Encrypted data = kept;
        if (row[0] == "other") {
            data.unique_identifier = other;
        }
        if (row[1] == "ctr") {
            data.cryptographic_parameters = parameters(spec::BlockCipherMode::CTR);
            data.authenticated_encryption_tag.reset();
        } else if (row[1] == "cut") {
            data.authenticated_encryption_tag.value().resize(12);
        }
        ReencryptOptions again{.cryptographic_parameters = gcm};
        if (row[2] != "none") {
            const std::string key = row[2] == "its" ? kept.unique_identifier : other;
            again.old_keys = {{.unique_identifier = key, .cryptographic_parameters = gcm}};
        }
        if (row[3] == "done") {
            KMIP_CHECK(on.guard.reencrypt(on.client, "dek", name, data, again).has_value());
        } else {
            fails(Status::Refused,
                  [&] { (void)on.guard.reencrypt(on.client, "dek", name, data, again); });
        }
    }
}

} // namespace

int main() {
    return kmipkit::test::run_suite("common_cases", {
        {"common_agility_inventory_as_it_is_now", [] {
            Connected on(server().port, orders("90"));
            (void)on.make("dek", "cpp-common-inventory");
            Inventory inventory = on.guard.inventory(on.client);
            inventory.keys.resize(1);
            for (const auto& row : rows("agility_inventory_as_it_is_now")) {
                inventory.keys[0].names = {unhex(row[0])};
                const std::string csv = inventory.csv();
                KMIP_CHECK_EQ(std::count(csv.begin(), csv.end(), '\n'), 2);
                KMIP_CHECK(csv.find(unhex(row[1])) > csv.find('\n'));
                KMIP_CHECK(contains(csv, unhex(row[1])));
            }
        }},
        {"common_agility_reports_as_json", [] {
            for (const auto& row : rows("agility_reports_as_json")) {
                const std::string payload = unhex(row[2]);
                const Item answer = Item::decode(
                    Encoding::Ttlv,
                    {reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()});
                const KmsReport report = Policy::from_yaml(unhex(row[1])).check_answer(
                    answer, row[0] == "2.1" ? Version::V2_1 : Version::V3_0);
                KMIP_CHECK_EQ(sorted(report.json), sorted(unhex(row[3])));
            }
        }},
        {"common_agility_status_that_needs_a_person", [] {
            for (const auto& row : rows("agility_status_that_needs_a_person")) {
                const std::string status = unhex(row[1]);
                if (row[0] == "refused") {
                    fails(Status::InvalidArgument, [&] { (void)CentralStatus::of(status); });
                } else {
                    KMIP_CHECK_EQ(CentralStatus::of(status).has_trouble, row[0] == "true");
                }
            }
        }},
        {"common_agility_values_of_a_rule", [] {
            for (const auto& row : rows("agility_values_of_a_rule")) {
                const std::string yaml = unhex(row[1]);
                if (row[0] == "taken") {
                    (void)Policy::from_yaml(yaml);
                } else {
                    fails(Status::InvalidPolicy, [&] { (void)Policy::from_yaml(yaml); });
                }
            }
        }},
        {"common_agility_interval_of_a_recipe", [] {
            for (const auto& row : rows("agility_interval_of_a_recipe")) {
                const auto recipe = orders(row[0]).recipe("dek");
                KMIP_CHECK(recipe.value().rotate_every == std::chrono::seconds(std::stoll(row[1])));
            }
        }},
        {"common_agility_policy_signed_by_an_older_version", [] {
            for (const auto& row : rows("agility_policy_signed_by_an_older_version")) {
                const auto trusted = TrustedKey::from_pem(unhex(row[0]));
                KMIP_CHECK_EQ(Policy::from_signed_yaml(unhex(row[1]), {trusted}).name(), "payments");
            }
        }},
        {"common_agility_serials_of_each_key", [] {
            const Folder folder;
            KMIP_CHECK(taken(folder, "both", "two", "2") && taken(folder, "both", "one", "9"));
            for (const auto& row : rows("agility_serials_of_each_key")) {
                KMIP_CHECK_EQ(taken(folder, row[0], row[1], row[2]), row[3] == "taken");
            }
        }},
        {"common_agility_task_a_request_at_a_time", common_agility_task_a_request_at_a_time},
        {"common_agility_key_or_create_finds", common_agility_key_or_create_finds},
        {"common_agility_key_or_create_makes", common_agility_key_or_create_makes},
        {"common_agility_key_or_create_several", common_agility_key_or_create_several},
        {"common_agility_key_or_create_during_a_migration", common_agility_key_or_create_during_a_migration},
        {"common_agility_key_or_create_stopped", common_agility_key_or_create_stopped},
        {"common_agility_key_or_create_at_once", common_agility_key_or_create_at_once},
        {"common_agility_key_or_create_after_a_lost_answer",
         common_agility_key_or_create_after_a_lost_answer},
        {"common_agility_new_key_is_asked_for_once", common_agility_new_key_is_asked_for_once},
        {"common_agility_step_that_is_sent_once", common_agility_step_that_is_sent_once},
        {"common_agility_old_keys_of_a_reencryption", common_agility_old_keys_of_a_reencryption},
        {"common_agility_page_of_size_zero", [] {
            Connected on(server().port, orders("90"));
            const Id made = on.make("dek", "cpp-common-page");
            const Inventory inventory = on.guard.inventory(on.client, 0);
            KMIP_CHECK(std::any_of(inventory.keys.begin(), inventory.keys.end(),
                [&](const auto& key) { return key.unique_identifier == made; }));
        }},
        {"common_agility_later_request_refused", [] {
            Connected on(server().port, orders("90"));
            const Id made = on.make("dek", "cpp-common-refused");
            for (const bool every : {false, true}) {
                on.before = [every](const Item& message) -> std::optional<Verdict> {
                    if (every || operation_of(message) == spec::Operation::ReKey) {
                        return Verdict::refuse("not now");
                    }
                    return std::nullopt;
                };
                try {
                    (void)on.guard.rotate(on.client, "dek", "cpp-common-refused");
                    KMIP_CHECK(false);
                } catch (const RefusedError& why) {
                    KMIP_CHECK(why.message().find("not now") != std::string::npos);
                    KMIP_CHECK(why.nothing_was_sent() == every);
                }
            }
            on.before = nullptr;
            KMIP_CHECK(on.guard.key(on.client, "cpp-common-refused") == made);
        }},
        {"common_agility_central_that_looks_at_who_comes",
         common_agility_central_that_looks_at_who_comes},
        {"common_agility_vendor_of_the_program", common_agility_vendor_of_the_program},
        {"common_agility_log_of_the_program", common_agility_log_of_the_program},
        {"common_agility_store_with_a_client_of_the_program",
         common_agility_store_with_a_client_of_the_program},
        {"common_agility_defaults_by_name", common_agility_defaults_by_name},
        {"common_agility_listener_with_times_of_zero", [] {
            const Folder folder;
            put(folder.string(), version(1, "DES"));
            write(std::filesystem::path(folder.string()) / "clients.yaml",
                "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
            CentralOptions options{};
            options.folder = folder.string();
            options.certificate_file = file("server.pem");
            options.key_file = file("server.key");
            options.ca_file = file("ca.pem");
            options.address = "127.0.0.1:0";
            options.timeout = options.message_timeout = options.accept_timeout = std::chrono::milliseconds(0);
            const auto central = CentralServer::start(options);
            Store store(Source::central(connection(central.port())));
            KMIP_CHECK_EQ(store.guard(Mode::Enforce).policies().at(0).serial(), 1u);
        }},
        {"common_agility_inventory_ends_in_time", [] {
            const auto limit = std::chrono::milliseconds(100);
            Connected endless(another_port("endless"), orders("90"));
            const auto over = [](const auto& read) {
                try {
                    (void)read();
                    KMIP_CHECK(false);
                } catch (const AgilityError& error) {
                    KMIP_CHECK_EQ(
                        static_cast<std::uint32_t>(error.status()),
                        static_cast<std::uint32_t>(ErrorKind::InvalidResponse));
                    KMIP_CHECK(std::string(error.what()).find("the time limit of 100ms") != std::string::npos);
                }
            };
            over([&] { return inventory(endless.client, 0, limit); });
            over([&] { return endless.guard.inventory(endless.client, 0, limit); });
            over([&] { return certificates(endless.client, std::chrono::seconds(0), 0, limit); });
            Connected on(server().port, orders("90"));
            for (const auto each : {std::chrono::milliseconds(0), std::chrono::milliseconds(-1)}) {
                KMIP_CHECK(inventory(on.client, 0, each).complete);
                KMIP_CHECK(on.guard.inventory(on.client, 0, each).complete);
            }
        }},
        {"common_agility_listener_that_throws", [] {
            Guard guard(
                Policy::from_yaml("format: 1\nname: orders\nrules:\n"
                                  "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n"),
                Mode::Warn);
            int told = 0;
            guard.on_finding([&](const Finding&) {
                ++told;
                throw std::runtime_error("the listener fails");
            });
            auto client = Client::connect(options(server().port, guard.hook()));
            KMIP_CHECK(!client.create_aes_key(128, kmipkit::KeyPurpose::Encrypt).send().unique_identifier.text.empty());
            KMIP_CHECK_EQ(told, 1);
        }},
    });
}
