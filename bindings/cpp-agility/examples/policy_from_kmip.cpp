// Keep a policy on a KMIP server, as an Opaque Object found by its name, and replace it: the store
// reads it from there, and puts the new object in force at its next refresh. The program never
// reads the policy itself. The policy is docs/agility/samples/payments.yaml, with another name; the
// server keeps the keys too, and needs a client certificate (KMIP_CERT, KMIP_KEY).

#include <vector>

#include "common.hpp"

using namespace kmipkit;

/// The Opaque Data Type the policies are kept with: the specification defines none, so one of the
/// extension range.
static constexpr std::uint32_t kPolicyDataType = 0x80000001;

// [publish]
/// Keeps `text` on the server as an Opaque Object named `name`: its identifier.
static Id publish(Client& admin, const std::string& name, const std::string& text) {
    return admin
        .register_object(Item::structure(
            Tag::OpaqueObject,
            {Item::enumeration(Tag::OpaqueDataType, kPolicyDataType),
             Item::bytes(
                 Tag::OpaqueDataValue, std::vector<std::uint8_t>(text.begin(), text.end()))}))
        .name(name)
        .send()
        .unique_identifier;
}

/// Removes the object `id`, once its Get Attributes says it is named `name`: never an object of
/// someone else's.
static void retire_policy(Client& admin, const Id& id, const std::string& name) {
    if (admin.get_attributes(id).attribute(Tag::Name).send().attributes.name() == name) {
        examples::retire(admin, id);
    } else {
        std::cerr << examples::escaped(id.text) << " is not named \"" << name << "\": left as it is\n";
    }
}
// [/publish]

// [store]
/// A store that reads the policy `name` from the server, with a connection of its own. Without
/// `every`, the program says when to refresh.
static agility::Store open(const std::string& name) {
    const agility::Connection server{
        .host = examples::variable("KMIP_HOST").value_or("localhost"),
        .port = examples::port(5696),
        .ca_file = examples::variable("KMIP_CA"),
        .certificate_file = examples::required("KMIP_CERT"),
        .key_file = examples::required("KMIP_KEY"),
    };
    return agility::Store(agility::Source::kmip(server, {name}));
}
// [/store]

/// `kept` is the object of the policy on the server, which the caller removes; empty if none.
static int example(
    Client& admin, const std::string& name, const std::string& first, Id& kept) {
    kept = publish(admin, name, first);
    const auto store = open(name);
    const auto guard = store.guard(agility::Mode::Enforce);
    std::cout << "the store read the policy from the object " << examples::escaped(kept.text) << '\n';
    auto options = examples::options();
    options.request_hook = guard.hook();
    auto client = Client::connect(options);
    const auto key = guard.create_key(client, "payments-dek", examples::unique_name("dek"));
    std::cout << "made " << examples::escaped(key.unique_identifier.text)
              << " as the recipe payments-dek says\n";
    examples::retire(client, key.unique_identifier);

    // [replace]
    // The new version, which also refuses ChaCha20. Names are unique on a server, so the old
    // object is removed first, then the new one added. A refresh in between finds no policy, and
    // keeps the version in force (or refuses, with Unavailable::Refuse) until the next.
    const std::string second =
        examples::replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    retire_policy(admin, std::exchange(kept, {}), name);
    kept = publish(admin, name, second);
    for (const auto& change : store.refresh()) {
        std::cout << "the store says of the policy: " << examples::change_name(change.kind) << '\n';
    }
    try {
        const auto made =
            client.send(examples::symmetric_key(spec::CryptographicAlgorithm::ChaCha20, 256));
        std::cerr << "the new version did not refuse ChaCha20\n";
        examples::retire(client, made.unique_identifier);
        return 1;
    } catch (const RefusedError& refused) {
        std::cout << "refused, as the new version says: " << examples::escaped(refused.what())
                  << '\n';
        return 0;
    }
    // [/replace]
}

int main() {
    return examples::run([] {
        // The policy's name is the object's: unique to this run here.
        const std::string name = examples::unique_name("policy");
        const std::string first =
            examples::replaced(examples::sample(), "name: payments", "name: " + name);
        // The client that keeps the policies on the server: in a real deployment, whoever
        // administers them. An attribute it cannot read is kept as it came, so that the Name of an
        // object can be checked on any server before it is removed.
        auto options = examples::options();
        options.unreadable_attributes = UnreadableAttributes::Keep;
        auto admin = Client::connect(options);
        Id kept;
        const int outcome = examples::run([&] { return example(admin, name, first, kept); });
        if (!kept.empty()) {
            retire_policy(admin, kept, name);
        }
        return outcome;
    });
}
