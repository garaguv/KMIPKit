/*
 * Where the policies of kmipkit::agility are kept: in the KMS, in a folder and
 * signed, and in a central server that this program starts on its own machine,
 * with a certificate made here, and stops when the check ends. What is kept in
 * the KMS has the prefix of the run, and is destroyed.
 *
 * The counterpart of ../rust/src/checks/policy_places.rs: the same checks, in
 * the same order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>

namespace kmipkit::verify {

namespace {

using namespace std::chrono_literals;
using agility::Change;

/// How long a check waits for what goes through a connection of its own.
constexpr auto WAIT = 60s;

/// Opaque Data Type of a policy: of a vendor, since KMIP defines none.
constexpr std::uint32_t POLICY_DATA_TYPE = 0x80000001;

/// The policy of the checks, with a name and a number of version.
std::string version(const std::string& name, int serial, std::int32_t length) {
    const std::string old = "name: interop";
    std::string text = policy_text(length);
    return text.replace(
        text.find(old), old.size(), std::format("name: {}\nserial: {}", name, serial));
}

/// What the package says by itself is a wrong result.
template <std::invocable Call>
auto of_the_store(const std::string& step, const Call& call) {
    try {
        return call();
    } catch (const agility::AgilityError& error) {
        throw Fail::wrong(std::format("{}: {}", step, error.what()));
    }
}

/// A key of the recipe `dek`, which must have `length` bits.
void key_of(Session& s, const agility::Guard& guard, std::int32_t length) {
    expect_length(s, make(s, guard, "dek", s.name()).unique_identifier.text, length);
}

/// What the store did with the one policy that changed.
void expect_change(const std::vector<Change>& changes, Change::Kind expected) {
    static constexpr std::array KINDS{"nothing",    "Applied",   "Invalid", "Unavailable",
                                      "Available",  "Deprecated", "Withdrawn", "Kept"};
    ensure(changes.size() == 1 && changes[0].kind == expected, [&] {
        std::vector<std::string> said;
        for (const Change& change : changes) {
            said.push_back(std::format(
                "{} ({})", KINDS.at(static_cast<std::size_t>(change.kind)), change.message));
        }
        return std::format(
            "the store says [{}], not {}", kit::join(said),
            KINDS.at(static_cast<std::size_t>(expected)));
    });
}

/// The connection of the run, for the package to open others.
agility::Connection connection(Session& s) {
    // The package has its own list of profiles.
    if (const char* profile = option("profile"); profile != nullptr && s.flexible()) {
        of_the_store("--profile", [&] { agility::load_profile(profile); });
    }
    return {.options = s.options()};
}

// ---- In the KMS

/// Keeps a policy in the server under exactly this name.
std::string publish(Session& s, const std::string& name, const std::string& text) {
    const std::string id =
        s.go("Register a policy",
             RegisterRequest{
                 .object_type = ObjectType::OpaqueObject,
                 .attributes = Attributes{}.name(name),
                 .object = Item::structure(
                     Tag::OpaqueObject,
                     {Item::enumeration(Tag::OpaqueDataType, POLICY_DATA_TYPE),
                      Item::bytes(Tag::OpaqueDataValue, kit::text_bytes(text))})})
            .unique_identifier.text;
    s.track(id);
    return id;
}

void in_the_kms(Session& s) {
    const std::string name = s.name();
    const std::string first = publish(s, name, version(name, 1, 128));
    const agility::Connection how = connection(s);
    const agility::Store store = of_the_store(
        "the store", [&] { return agility::Store(agility::Source::kmip(how, {name})); });
    agility::Guard guard =
        of_the_store("the store", [&] { return store.guard(agility::Mode::Enforce); });
    guarded(s, guard, [](Session& x, agility::Guard& own) { key_of(x, own, 128); });
    // A name is of one object: the old one goes before.
    s.go("Destroy", DestroyRequest{.unique_identifier = Id::of(first)});
    publish(s, name, version(name, 2, 256));
    expect_change(store.refresh(), Change::Kind::Applied);
    guarded(s, guard, [](Session& x, agility::Guard& own) { key_of(x, own, 256); });
}

// ---- Signed

/// A text of the C harness.
std::string text_of(const kmip_bytes& bytes) {
    return {reinterpret_cast<const char*>(bytes.data), bytes.len};
}

void signed_only(Session& s) {
    const Folder folder(s);
    const std::string file = folder.file("interop.yaml");
    const auto write = [&](const std::string& text) { write_file(file, kit::text_bytes(text)); };
    kmip_bytes private_key{};
    kmip_bytes public_key{};
    if (!local_ok(s.raw(), local_ed25519_pem(s.raw(), &private_key, &public_key))) {
        throw Fail(s.raw());
    }
    const auto key = of_the_store("the key that signs", [&] {
        return agility::SigningKey::from_pem(text_of(private_key));
    });
    const auto trusted = of_the_store("the key trusted", [&] {
        return agility::TrustedKey::from_pem(text_of(public_key));
    });
    const auto sign = [&](int serial, std::int32_t length) {
        return of_the_store(
            "signing the policy", [&] { return key.sign(version("interop", serial, length)); });
    };
    const std::string first = sign(1, 128);
    write(first);
    // Without a time to read again, it is read when the check says.
    const agility::Store store = of_the_store("the store", [&] {
        return agility::Store(
            agility::Source::folder(folder.file("")), {.signed_by = {trusted}});
    });
    agility::Guard guard =
        of_the_store("the store", [&] { return store.guard(agility::Mode::Enforce); });
    guarded(s, guard, [&](Session& x, agility::Guard& own) {
        key_of(x, own, 128);
        // Changed by someone who has not the key.
        const std::string rule = "at_least: 128";
        std::string changed = first;
        write(changed.replace(changed.find(rule), rule.size(), "at_least: 64"));
        expect_change(store.refresh(), Change::Kind::Invalid);
        write(sign(2, 256));
        expect_change(store.refresh(), Change::Kind::Applied);
        key_of(x, own, 256);
        // The first one again: well signed, and older.
        write(first);
        expect_change(store.refresh(), Change::Kind::Invalid);
        key_of(x, own, 256);
    });
}

std::string text_of_file(const char* path) {
    std::size_t length = 0;
    const std::unique_ptr<std::uint8_t, void (*)(void*)> bytes(
        read_file(path, &length), std::free);
    ensure(bytes != nullptr, [&] {
        return std::format("a file of this program: {} cannot be read", path);
    });
    return text_of({bytes.get(), length});
}

void signed_by_the_user(Session& s) {
    const std::string begin = "-----BEGIN PUBLIC KEY-----";
    const char* path = option("policy");
    const std::string pem = text_of_file(option("policy-signers"));
    std::vector<agility::TrustedKey> signers;
    for (std::size_t at = pem.find(begin); at != std::string::npos;) {
        const std::size_t next = pem.find(begin, at + begin.size());
        signers.push_back(of_the_store("a key of --policy-signers", [&] {
            return agility::TrustedKey::from_pem(pem.substr(at, next - at));
        }));
        at = next;
    }
    if (!std::filesystem::is_directory(path)) {
        (void)of_the_store("the policy", [&] {
            return agility::Policy::from_signed_yaml(text_of_file(path), signers);
        });
        return;
    }
    // None signs nothing: a store that asks for no signature is not this check.
    ensure(!signers.empty(), "--policy-signers has no public key");
    of_the_store("the policies", [&] {
        const agility::Store store(agility::Source::folder(path), {.signed_by = signers});
        (void)store.guard(agility::Mode::Enforce);
        s.note(std::format("{} policies", store.policies().size()));
    });
}

// ---- Central

/// The changes a store tells of, for the check to wait for them.
struct Told {
    std::mutex lock;
    std::condition_variable more;
    std::vector<Change> changes;
};

/// A central server of this program, on its own machine, and a store that listens to it.
class Central {
public:
    Central(Session& s, const Folder& folder) : Central(s, folder, machine(s)) {}

    /// Waits for the server to say `done` of what it knows of its programs.
    void wait_for(
        const std::string& why,
        const std::function<bool(const agility::ClientReport&)>& done) const {
        const auto until = std::chrono::steady_clock::now() + WAIT;
        while (!std::ranges::any_of(server.clients(), done)) {
            ensure(std::chrono::steady_clock::now() < until, why);
            std::this_thread::sleep_for(50ms);
        }
    }

    /// The next change the store tells of.
    [[nodiscard]] Change next_change() const {
        std::unique_lock<std::mutex> held(told->lock);
        ensure(
            told->more.wait_for(held, WAIT, [&] { return !told->changes.empty(); }),
            "the new version did not arrive: nothing in 60 seconds");
        Change first = told->changes.front();
        told->changes.erase(told->changes.begin());
        return first;
    }

private:
    /// A certificate of this machine and its key, in PEM.
    struct Machine {
        Bytes certificate;
        Bytes key;
    };

    static Machine machine(Session& s) {
        kmip_bytes certificate{};
        kmip_bytes key{};
        if (!local_ok(s.raw(), local_of_this_machine(s.raw(), &certificate, &key))) {
            throw Fail(s.raw());
        }
        return {
            Bytes(certificate.data, certificate.data + certificate.len),
            Bytes(key.data, key.data + key.len)};
    }

    static agility::CentralServer start(const Folder& folder, const Machine& own) {
        write_file(
            folder.file("clients.yaml"),
            kit::text_bytes("format: 1\nclients:\n  - cn: \"*\"\n    policies: [interop]\n"));
        agility::CentralOptions options;
        options.folder = folder.file("");
        options.address = "127.0.0.1:0";
        options.every = 200ms;
        options.certificate_pem = own.certificate;
        options.key_pem = Secret(own.key);
        options.ca_pem = own.certificate;
        return of_the_store(
            "the central server", [&] { return agility::CentralServer::start(options); });
    }

    static agility::Store listening(std::uint16_t port, const Machine& own) {
        ClientOptions options;
        options.host = "127.0.0.1";
        options.port = port;
        options.ca_pem = own.certificate;
        options.certificate_pem = own.certificate;
        options.key_pem = Secret(own.key);
        return of_the_store("the store of the central server", [&] {
            return agility::Store(agility::Source::central({.options = options}));
        });
    }

    Central(Session&, const Folder& folder, const Machine& own)
        : server(start(folder, own)),
          store(listening(server.port(), own)),
          // Before the listener is set: the first version is no change.
          guard(of_the_store(
              "the store of the central server",
              [&] { return store.guard(agility::Mode::Enforce); })) {
        store.on_change([told = told](const Change& change) {
            const std::lock_guard<std::mutex> held(told->lock);
            told->changes.push_back(change);
            told->more.notify_all();
        });
        wait_for(
            "the program does not listen to the central server",
            [](const agility::ClientReport& client) { return client.listening; });
    }

public:
    agility::CentralServer server;
    agility::Store store;
    agility::Guard guard;

private:
    std::shared_ptr<Told> told = std::make_shared<Told>();
};

void reaches_the_program(Session& s) {
    const Folder folder(s);
    const std::string file = folder.file("interop.yaml");
    write_file(file, kit::text_bytes(version("interop", 1, 128)));
    Central central(s, folder);
    guarded(s, central.guard, [&](Session& x, agility::Guard& own) {
        key_of(x, own, 128);
        // Whole at once: the server reads the folder by itself.
        const std::string new_one = folder.file(".interop.yaml.new");
        write_file(new_one, kit::text_bytes(version("interop", 2, 256)));
        std::filesystem::rename(new_one, file);
        expect_change({central.next_change()}, Change::Kind::Applied);
        key_of(x, own, 256);
    });
    central.wait_for(
        "the central server has no answer of the program",
        [](const agility::ClientReport& client) {
            return std::ranges::any_of(client.deliveries, [](const agility::Delivery& delivery) {
                return delivery.answer == agility::Delivery::Answer::Applied;
            });
        });
}

void what_the_kms_can(Session& s) {
    const Folder folder(s);
    write_file(folder.file("interop.yaml"), kit::text_bytes(version("interop", 1, 256)));
    const Central central(s, folder);
    central.store.check_with("this server", connection(s));
    const std::vector<agility::CheckAnswer> answers = of_the_store("the question", [&] {
        return central.server.check(version("next", 1, 256), "*", WAIT);
    });
    ensure(answers.size() == 1, [&] {
        return std::format("{} programs answer", answers.size());
    });
    const agility::CheckOutcome& outcome = answers[0].outcome;
    ensure(outcome.state == agility::CheckOutcome::State::Checked, [&] {
        return std::format(
            "the program answers {}: {}", to_string(outcome.state),
            outcome.why.value_or("it does not say why"));
    });
    ensure(outcome.connections.size() == 1, [&] {
        return std::format("{} connections answer", outcome.connections.size());
    });
    const agility::KmsCheck& check = outcome.connections[0];
    ensure(check.report.has_value(), [&] {
        return std::format(
            "the Query of the program: {}", check.error.value_or("it does not say why"));
    });
    for (const agility::RecipeCheck& recipe : check.report->recipes) {
        s.note(std::format("{}: {} ({})", recipe.recipe, to_string(recipe.can), recipe.why));
    }
    // What it says of each is compared with the server in the row "Policy: whether the server can
    // make its keys".
    ensure(check.report->recipes.size() == 3, [&] {
        return std::format("it answers for {} recipes, not 3", check.report->recipes.size());
    });
}

} // namespace

} // namespace kmipkit::verify

void checks_policy_places(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    // [agility-store/a-policy-kept-in-the-kms-and-its-new]
    // A policy that is kept in the KMS is read from there by its name, and so is the one that takes
    // its place: each makes the keys it says.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="OpaqueObject"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <OpaqueObject>
    //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    //       <OpaqueDataValue type="ByteString" value="(bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
    ours(
        s, AREA_STORE, "Store: a policy kept in the KMS, and its new version",
        "an Opaque Object, found by its Name",
        "Register (Opaque Object, Name); Locate and Get; Create (as the recipe says: AES-128); "
        "Destroy; Register (the new version); Locate and Get; Create (AES-256)",
        in_the_kms);
    // [agility-store/signed-policies-only]
    // Only policies signed by who may are taken: one that was changed without the key is refused,
    // and so is one older than the last.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_STORE, "Store: signed policies only",
        "a folder; one changed without the key, and an older one, are refused",
        "Create (as the signed recipe says: AES-128); Create (as its new version says: AES-256)",
        signed_only);
    static constexpr const char* SIGNERS[] = {"--policy", "--policy-signers", nullptr};
    // [agility-store/the-policies-of-policy-are-signed]
    // The policies of --policy are signed with a key of --policy-signers.
    // No message here: nothing is sent.
    s.check_if(
        AREA_STORE, "Store: the policies of --policy are signed", "with a key of --policy-signers",
        "nothing", SIGNERS, signed_by_the_user);
    // [agility-central/a-policy-and-its-new-version-reach]
    // A program that takes its policies from a central server makes its keys as they say, and as
    // the new version says when the server sends it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_CENTRAL, "Central: a policy and its new version reach the program",
        "a central server on this machine, which pushes the version",
        "Create (as the recipe says: AES-128); Create (as the new version says: AES-256); the "
        "central server is not the KMS",
        reaches_the_program);
    // [agility-central/what-the-kms-of-a-program-can-make]
    // The central server asks the program what its KMS can make, and has the answer for each
    // recipe.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    ours(
        s, AREA_CENTRAL, "Central: what the KMS of a program can make",
        "asked by a central server on this machine",
        "Query, sent by the program when the central server asks it", what_the_kms_can);
}
