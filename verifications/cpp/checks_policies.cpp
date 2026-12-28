/*
 * The package of crypto-agility, kmipkit::agility, against the server: the
 * keys its recipes make, the requests its rules refuse, fill in or report,
 * and what it does over time (rotation, migration, encrypting again, two
 * signatures). checks_agility.cpp measures what the server does by itself;
 * here the package does the work, and a check that does not pass says what a
 * program with policies cannot do on this server.
 * Where the policies are kept is in checks_policy_places.cpp.
 *
 * The counterpart of ../c/checks_policies.c: the same checks, in the same
 * order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <filesystem>

namespace kmipkit::verify {

namespace {

/// The plaintext the checks encrypt and sign.
Bytes plaintext() {
    return kit::text_bytes("kmipkit crypto-agility");
}

const std::string CONTACT = "kmipkit-interop@example.com";

/// The rows that --policy runs with its own recipes (theirs()).
struct TheirRow {
    const char* row;
    area table;
};
constexpr std::array<TheirRow, 5> OF_THEIR_RECIPES{{
    {"Policy: a key by recipe", AREA_POLICIES},
    {"Policy: a key pair by recipe", AREA_POLICIES},
    {"Policy: whether the server can make its keys", AREA_POLICIES},
    {"Policy: a key rotated by its name", AREA_ROTATE},
    {"Policy: a key pair rotated by its name", AREA_ROTATE},
}};

} // namespace

/// Its rules are of Create only, so that what a check cleans up is never refused.
std::string policy_text(std::int32_t length) {
    return std::format(
        R"(format: 1
name: interop
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {0}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  signing-long:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
rules:
  - rule: length
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {{at_least: {0}}}
  - rule: contact
    operations: [Create]
    field: Contact Information
    fill: {1}
)",
        length, CONTACT);
}

// ---- Under a guard

void guarded(Session& s, agility::Guard& guard, const Guarded& body) {
    s.client().set_request_hook(guard.hook());
    try {
        body(s, guard);
    } catch (...) {
        s.reconnect();
        throw;
    }
    s.reconnect();
}

void ours(
    Session& s,
    area table,
    const std::string& row,
    const std::string& variant,
    const std::string& sent,
    const Session::Body& body) {
    if (option("policy") == nullptr) {
        s.check(table, row, variant, sent, body);
    } else if (std::ranges::none_of(
                   OF_THEIR_RECIPES, [&](const TheirRow& one) { return one.row == row; })) {
        s.not_run(
            table, row, variant, sent,
            "needs the policy of this program, and --policy gives another");
    }
}

namespace {

/// A check that runs under a guard of its own with the policy.
Session::Body under_policy(
    Guarded body, std::int32_t length = 256, agility::Mode mode = agility::Mode::Enforce) {
    return [body = std::move(body), length, mode](Session& s) {
        try {
            agility::Guard guard(agility::Policy::from_yaml(policy_text(length)), mode);
            guarded(s, guard, body);
        } catch (const agility::AgilityError& error) {
            throw Fail::wrong(std::format("the policy: {}", error.what()));
        }
    };
}

/// What a step of the package gave. What it says by itself, and is no failure of a request, is a
/// wrong result.
template <std::invocable Call>
auto step(Session& s, const std::string& name, const Call& call) {
    return s.settle(name, [&] {
        try {
            return call();
        } catch (const agility::AgilityError& error) {
            throw Fail::wrong(std::format("{}: {}", name, error.what()));
        }
    });
}

/// The same, of a step with the client of the session.
template <std::invocable<Client&> Call>
auto step(Session& s, const std::string& name, const Call& call) {
    Client& client = s.client();
    return step(s, name, [&] { return call(client); });
}

void track(Session& s, const agility::Created& key) {
    s.track(key.unique_identifier);
    if (key.public_key) {
        s.track(*key.public_key);
    }
}

} // namespace

agility::Created make(
    Session& s, const agility::Guard& guard, const std::string& recipe, const std::string& name) {
    agility::Created made =
        step(s, "Create by recipe", [&](Client& c) { return guard.create_key(c, recipe, name); });
    track(s, made);
    return made;
}

void expect_length(Session& s, const std::string& key, std::int32_t length) {
    const Item read = kit::attribute(s, key, Tag::CryptographicLength);
    ensure(read.as_integer() == length, [&] {
        return std::format("the key has {}, not {}", kit::item_line(read), length);
    });
}

namespace {

/// The same, Active.
agility::Created make_active(
    Session& s, const agility::Guard& guard, const std::string& recipe, const std::string& name) {
    agility::Created made = make(s, guard, recipe, name);
    kit::activate(s, made.unique_identifier.text);
    if (made.public_key) {
        kit::activate(s, made.public_key->text);
    }
    return made;
}

void expect_name(
    Session& s, const agility::Guard& guard, const std::string& name, const std::string& key) {
    const std::string found =
        step(s, "the key by its name", [&](Client& c) { return guard.key(c, name); }).text;
    ensure(found == key, [&] { return std::format("{} leads to {}, not {}", name, found, key); });
}

/// What a rotation or a migration made, with nothing left to look at.
std::string replaced(
    Session& s,
    const agility::Guard& guard,
    const std::string& name,
    const agility::Rotated& done) {
    track(s, done.created);
    std::vector<std::string> kinds;
    for (const agility::RotationProblem& problem : done.problems) {
        kinds.emplace_back(to_string(problem.kind));
        s.note(std::format("{}: {}", kinds.back(), problem.message));
    }
    ensure(kinds.empty(), [&] {
        return std::format("the new key was made, with problems: {}", kit::join(kinds));
    });
    expect_name(s, guard, name, done.created.unique_identifier.text);
    return done.created.unique_identifier.text;
}

agility::Encrypted encrypt(Session& s, const std::string& key) {
    const EncryptResponse answer = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(key),
            .cryptographic_parameters = gcm_random_iv(),
            .data = OperationData::of(plaintext())});
    ensure(answer.data.has_value(), "Encrypt returned no data");
    return agility::Encrypted::of(answer, std::nullopt, gcm_random_iv());
}

void expect_decrypts(Session& s, const agility::Encrypted& encrypted) {
    const DecryptResponse answer = s.go(
        "Decrypt",
        DecryptRequest{
            .unique_identifier = Id::of(encrypted.unique_identifier),
            .cryptographic_parameters = gcm_random_iv(),
            .data = OperationData::of(encrypted.data),
            .iv_counter_nonce = encrypted.iv_counter_nonce,
            .authenticated_encryption_tag = encrypted.authenticated_encryption_tag});
    ensure(
        kit::same(answer.data, plaintext()), "Decrypt gave something else than what was encrypted");
}

std::vector<Id> locate_by_name(Session& s, const std::string& name) {
    return locate(s, Attributes{}.name(name)).unique_identifiers;
}

// ---- Recipes

void key_by_recipe(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    const std::string key = make(s, guard, "dek", name).unique_identifier.text;
    const std::vector<Item> read =
        kit::attributes(s, key, {Tag::CryptographicAlgorithm, Tag::CryptographicLength});
    for (const Item& expected :
         {Item::enumeration(Tag::CryptographicAlgorithm, CryptographicAlgorithm::AES),
          Item::integer(Tag::CryptographicLength, 256)}) {
        ensure(kit::items_contain(read, expected), [&] {
            return std::format("the key does not have {}", kit::item_line(expected));
        });
    }
    const std::vector<Id> found = locate_by_name(s, name);
    ensure(
        found.size() == 1 && found[0].text == key,
        "Locate by its Name does not give the key alone");
}

void pair_by_recipe(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    const agility::Created made = make_active(s, guard, "signing", name);
    ensure(made.public_key.has_value(), "no public key was given");
    expect_name(s, guard, name, made.unique_identifier.text);
    expect_name(s, guard, name + std::string(agility::Guard::kPublicSuffix), made.public_key->text);
}

/// Whether the server makes the keys of `policy` that its check says.
void foreseen(Session& s, const agility::Guard& guard, const agility::Policy& policy) {
    const agility::KmsReport report =
        step(s, "Query", [&](Client& client) { return policy.check(client); });
    for (const agility::RecipeCheck& recipe : report.recipes) {
        const std::string_view can = to_string(recipe.can);
        s.note(std::format("{}: {} ({})", recipe.recipe, can, recipe.why));
        bool made = true;
        try {
            (void)make(s, guard, recipe.recipe, s.name());
        } catch (const Fail& f) {
            if (!f.was_refused() && !f.was_not_in_version()) {
                throw;
            }
            made = false;
        }
        ensure(
            recipe.can == agility::Capability::Unknown ||
                (recipe.can == agility::Capability::Yes) == made,
            [&] {
                return std::format(
                    "the check says {} of {}, and the server {} it", can, recipe.recipe,
                    made ? "made" : "did not make");
            });
    }
}

void whether_it_can(Session& s, agility::Guard& guard) {
    foreseen(s, guard, guard.policies().at(0));
}

void recipes(Session& s) {
    // [agility-policies/a-key-by-recipe]
    // The program asks for the recipe and says no algorithm: the server has a key of the algorithm
    // and the length that the policy says, with the name of the program.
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: a key by recipe", "AES-256, named by the program",
        "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic "
        "Length); Locate (Name)",
        under_policy(key_by_recipe));
    // [agility-policies/a-key-pair-by-recipe]
    // Both keys of the pair are as the recipe says, and each is found by its name.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
    //       </ApplicationSpecificInformation>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: a key pair by recipe", "RSA-2048, each key with its Name",
        "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
        under_policy(pair_by_recipe));
    // [agility-policies/whether-the-server-can-make-its-keys]
    // What the library says that the server can make, before anything is made, is what the server
    // does.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: whether the server can make its keys",
        "what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)", under_policy(whether_it_can));
}

// ---- Rules

void refused_before_sent(Session& s, agility::Guard&) {
    const std::string name = s.name();
    const CreateRequest request{
        .object_type = ObjectType::SymmetricKey,
        .attributes = Attributes{}
                          .cryptographic_algorithm(CryptographicAlgorithm::AES)
                          .cryptographic_length(128)
                          .name(name)
                          .usage(kit::cipher_usage)};
    Client& client = s.client();
    try {
        s.track(client.send(request).unique_identifier);
        throw Fail::wrong("the AES-128 key was made");
    } catch (const Error& error) {
        if (error.kind() != ErrorKind::Refused) {
            throw s.failed("Create", error);
        }
        ensure(error.message().find("length") != std::string::npos, [&] {
            return std::format("the refusal does not name the rule: {}", error.message());
        });
    }
    ensure(locate_by_name(s, name).empty(), "the server has the refused key");
}

/// The Contact Information of a new AES-256 key.
Item contact(Session& s) {
    return kit::attribute(
        s, kit::create_aes(s, 256, kit::cipher_usage), Tag::ContactInformation);
}

void filled_in(Session& s, agility::Guard&) {
    const Item read = contact(s);
    ensure(read.as_text() == CONTACT, [&] {
        return std::format("the key has {}", kit::item_line(read));
    });
}

void warned(Session& s, agility::Guard& guard) {
    // Shared: the guard outlives this function.
    const auto reported = std::make_shared<bool>(false);
    guard.on_finding([reported](const agility::Finding& finding) {
        *reported |= finding.kind == agility::Finding::Kind::Filled && !finding.enforced;
    });
    const Item read = contact(s);
    ensure(read.empty(), [&] { return std::format("the key has {}", kit::item_line(read)); });
    ensure(*reported, "the rule was not reported");
}

void rules(Session& s) {
    // [agility-policies/what-a-rule-refuses-is-not-sent]
    // The library refuses a key shorter than the policy says, with the reason, and the server never
    // has it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: what a rule refuses is not sent",
        "an AES-128 key, where the policy asks for 256 bits",
        "Create (AES-128, refused before it is sent); Locate (Name)",
        under_policy(refused_before_sent));
    // [agility-policies/a-field-a-rule-fills]
    // The rule adds an attribute that the program did not write, and the key has it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: a field a rule fills in", "Contact Information",
        "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
        under_policy(filled_in));
    // [agility-policies/warn-mode-sends-and-reports]
    // In warn mode the request goes as the program wrote it, and the program is told what the rule
    // would have added.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: warn mode sends and reports", "a field it would fill in",
        "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
        under_policy(warned, 256, agility::Mode::Warn));
}

// ---- What the keys say

void mark(Session& s, agility::Guard& guard) {
    const std::string space(agility::Guard::kTagNamespace);
    const std::string key = make(s, guard, "dek", s.name()).unique_identifier.text;
    std::optional<std::string> written;
    for (const Item& item : kit::attributes(s, key, {Tag::ApplicationSpecificInformation})) {
        if (!written && kit::child_text(item, Tag::ApplicationNamespace) == space) {
            written = kit::child_text(item, Tag::ApplicationData);
        }
    }
    ensure(written.has_value(), "the key has no mark");
    ensure(written->find("\"recipe\":\"dek\"") != std::string::npos, [&] {
        return std::format("the mark does not name the recipe: {}", *written);
    });
    const std::vector<Id> found =
        locate(
            s, Attributes{}.add_item(Item::structure(
                   Tag::ApplicationSpecificInformation,
                   {Item::text(Tag::ApplicationNamespace, space),
                    Item::text(Tag::ApplicationData, *written)})))
            .unique_identifiers;
    ensure(
        std::ranges::any_of(found, [&](const Id& id) { return id.text == key; }),
        "Locate by the mark does not find the key");
}

const agility::InventoryKey& in(const agility::Inventory& inventory, const std::string& id) {
    const auto found =
        std::ranges::find(inventory.keys, Id::of(id), &agility::InventoryKey::unique_identifier);
    ensure(found != inventory.keys.end(), [&] { return id + " is not in the inventory"; });
    return *found;
}

void the_inventory(Session& s) {
    const std::string old = create_aes(s, 128, {});
    under_policy([&old](Session& session, agility::Guard& guard) {
        const std::string made = make(session, guard, "dek", session.name()).unique_identifier.text;
        const agility::Inventory inventory = step(
            session, "the inventory", [&](Client& c) { return guard.inventory(c); });
        ensure(inventory.complete, "the inventory is not complete");
        const auto told = [](std::string_view which, const agility::InventoryKey& key) {
            return std::format(
                "{}: {}, {}", which, to_string(key.made_under),
                key.today.why.value_or("the rules allow it"));
        };
        using Key = agility::InventoryKey;
        using Answer = agility::RulesToday::Answer;
        const Key& key = in(inventory, made);
        const Key& unmarked = in(inventory, old);
        ensure(
            key.made_under == Key::MadeUnder::InForce && key.today.answer == Answer::Allowed,
            [&] { return told("the new key", key); });
        ensure(
            unmarked.made_under == Key::MadeUnder::Unmarked &&
                unmarked.today.answer == Answer::Refused && unmarked.today.rule == "length",
            [&] { return told("the AES-128 key", unmarked); });
        ensure(
            key.quantum_safe == true && unmarked.quantum_safe == true,
            "quantum safe: AES-256 and AES-128 are");
        const std::string csv = inventory.csv();
        std::size_t rows = 0;
        for (std::size_t at = csv.find("\r\n"); at != std::string::npos;
             at = csv.find("\r\n", at + 2)) {
            ++rows;
        }
        ensure(
            rows == inventory.keys.size() + 1 &&
                csv.find(made + ",Symmetric Key,") != std::string::npos,
            "the CSV has not a row for each key");
        const std::string cbom = inventory.cbom();
        ensure(
            cbom.find("\"specVersion\": \"1.6\"") != std::string::npos &&
                cbom.find("\"bom-ref\": \"key:" + made + "\"") != std::string::npos,
            "the CBOM has not the key");
    })(s);
}

void marks(Session& s) {
    // [agility-policies/the-mark-of-the-policies-in-a-key]
    // A key made by a recipe says which one, and is found by it.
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_POLICIES, "Policy: the mark of the policies in a key", "Application Specific Information",
        "Create (as the recipe says, marked); Get Attributes (Application Specific Information); "
        "Locate (by it)",
        under_policy(mark));
    // [agility-inventory/the-inventory]
    // The inventory has every key, and says which was made under the policy in force, which the
    // policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM, have
    // them.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_INVENTORY, "Policy: the inventory",
        "a key made under the policy, and one the policy would refuse today; whether each "
        "resists a quantum computer; the inventory as CSV and as a CBOM",
        "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get "
        "Attributes of every key",
        the_inventory);
}

// ---- A new version

void from_folder(Session& s) {
    const Folder folder(s);
    const std::string file = folder.file("interop.yaml");
    write_file(file, kit::text_bytes(policy_text(128)));
    try {
        // Without a time to read again, it is read when the check says.
        const agility::Store store(agility::Source::folder(folder.file("")));
        agility::Guard guard = store.guard(agility::Mode::Enforce);
        guarded(s, guard, [&](Session&, agility::Guard&) {
            expect_length(s, make(s, guard, "dek", s.name()).unique_identifier.text, 128);
            write_file(file, kit::text_bytes(policy_text(256)));
            ensure(
                std::ranges::any_of(
                    store.refresh(),
                    [](const agility::Change& change) {
                        return change.kind == agility::Change::Kind::Applied;
                    }),
                "the new version was not applied");
            expect_length(s, make(s, guard, "dek", s.name()).unique_identifier.text, 256);
        });
    } catch (const agility::AgilityError& error) {
        throw Fail::wrong(std::format("the store: {}", error.what()));
    }
}

void new_versions(Session& s) {
    // [agility-store/a-new-version-while-the-program-runs]
    // When the file of the policy changes, the next key is made as the new version says, without
    // starting the program again.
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s, AREA_STORE, "Policy: a new version while the program runs", "from a folder",
        "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: "
        "AES-256); Get Attributes (Cryptographic Length)",
        from_folder);
}

// ---- Rotation and migration

void rotated(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    const std::string old = make_active(s, guard, "dek", name).unique_identifier.text;
    const agility::Encrypted before = encrypt(s, old);
    const agility::Rotated done =
        step(s, "Re-key by policy", [&](Client& c) { return guard.rotate(c, "dek", name); });
    const std::string key = replaced(s, guard, name, done);
    expect_decrypts(s, before);
    expect_decrypts(s, encrypt(s, key));
}

void pair_rotated(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    (void)make_active(s, guard, "signing", name);
    const agility::Rotated done = step(s, "Re-key Key Pair by policy", [&](Client& c) {
        return guard.rotate(c, "signing", name);
    });
    (void)replaced(s, guard, name, done);
}

void not_due(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    (void)make_active(s, guard, "dek", name);
    const std::optional<agility::Rotated> due = step(
        s, "Re-key if due", [&](Client& c) { return guard.rotate_if_due(c, "dek", name); });
    if (due) {
        track(s, due->created);
        throw Fail::wrong("a key just made was rotated");
    }
}

void rotation(Session& s) {
    // [agility-rotate/a-key-rotated-by-its-name]
    // The program goes on with the same name: it is now that of the new key. What the old one
    // encrypted can still be decrypted.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s, AREA_ROTATE, "Policy: a key rotated by its name", "AES-256, with what the old key encrypted",
        "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt "
        "with the old key; Encrypt and Decrypt with the new one",
        under_policy(rotated));
    // [agility-rotate/a-key-pair-rotated-by-its-name]
    // The name is now that of the new pair.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    //   <RequestPayload>
    //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s, AREA_ROTATE, "Policy: a key pair rotated by its name", "RSA-2048",
        "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its "
        "name",
        under_policy(pair_rotated));
    // [agility-rotate/a-key-that-is-not-due-is-not-rotated]
    // A key that was just made is not rotated when the policy says every 90 days.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Name"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //     <AttributeReference type="Enumeration" value="ObjectType"/>
    //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    //     <AttributeReference type="Enumeration" value="Sensitive"/>
    //     <AttributeReference type="Enumeration" value="Extractable"/>
    //     <AttributeReference type="Enumeration" value="InitialDate"/>
    //     <AttributeReference type="Enumeration" value="ActivationDate"/>
    //     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
    //     <AttributeReference type="Enumeration" value="DeactivationDate"/>
    //     <AttributeReference type="Enumeration" value="Link"/>
    //     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
    //     <AttributeReference>
    //       <VendorIdentification type="TextString" value="kmipkit"/>
    //       <AttributeName type="TextString" value="agility-policy"/>
    //     </AttributeReference>
    //     <AttributeReference type="Enumeration" value="Description"/>
    //   </RequestPayload>
    ours(
        s, AREA_ROTATE, "Policy: a key that is not due is not rotated",
        "just made, with rotate_every 90 days",
        "Create (as the recipe says); Activate; Get Attributes (its dates)",
        under_policy(not_due));
}

/// A key rotated by an asynchronous client of a pool.
void rotated_over_the_pool(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    (void)make_active(s, guard, "dek", name);
    ClientOptions options = s.options();
    options.request_hook = guard.hook();
    AsyncPool pool = AsyncPool::open(options, 2);
    const agility::Rotated done =
        step(s, "Re-key by policy", [&] { return guard.rotate_async(pool, "dek", name).get(); });
    (void)replaced(s, guard, name, done);
}

void rotation_over_the_pool(Session& s) {
    // [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
    // The same rotation, with a client of the asynchronous pool: the name is now that of the new
    // key.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s, AREA_ROTATE, "Policy: a key rotated over the asynchronous pool", "AES-256",
        "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the "
        "key by its name",
        under_policy(rotated_over_the_pool));
}

void migrated(Session& s, agility::Guard& guard) {
    const std::string name = s.name();
    const std::string old = make_active(s, guard, "dek", name).unique_identifier.text;
    const agility::Encrypted before = encrypt(s, old);
    guard.set_policy(agility::Policy::from_yaml(policy_text(256)));
    const auto migrate = [&](Client& c) { return guard.migrate(c, "dek", name); };
    const std::optional<agility::Rotated> done = step(s, "the migration", migrate);
    ensure(done.has_value(), "the AES-128 key was not migrated");
    const std::string key = replaced(s, guard, name, *done);
    expect_length(s, key, 256);
    expect_decrypts(s, before);
    const std::optional<agility::Rotated> again = step(s, "the migration, again", migrate);
    if (again) {
        track(s, again->created);
        throw Fail::wrong("it was migrated twice");
    }
}

void migration(Session& s) {
    // [agility-migrate/a-key-migrated-to-what-the-recipe-says]
    // When the recipe asks for another length, a new key takes the name and the links, the old one
    // still decrypts, and doing it again does nothing.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-migrating"/>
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
        s, AREA_MIGRATE, "Policy: a key migrated to what the recipe says now",
        "AES-128 to AES-256, with what the old key encrypted",
        "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create "
        "(AES-256); the links, the Name and Activate; the key by its name; Decrypt with the old "
        "key",
        under_policy(migrated, 128));
}

// ---- Encrypting again

void encrypted_again(Session& s, agility::Guard& guard, bool through_the_client) {
    const std::string name = s.name();
    const std::string old = make_active(s, guard, "dek", name).unique_identifier.text;
    const agility::Encrypted before = encrypt(s, old);
    const agility::Created key = step(s, "Re-key by policy", [&](Client& c) {
                                     return guard.rotate(c, "dek", name);
                                 }).created;
    track(s, key);
    const agility::ReencryptOptions options{
        .through_the_client = through_the_client, .cryptographic_parameters = gcm_random_iv()};
    const std::optional<agility::Encrypted> moved = step(s, "encrypting again", [&](Client& c) {
        return guard.reencrypt(c, "dek", name, before, options);
    });
    ensure(moved.has_value(), "the data was taken for encrypted already");
    ensure(moved->unique_identifier == key.unique_identifier.text, [&] {
        return std::format(
            "it is under {}, not {}", moved->unique_identifier, key.unique_identifier.text);
    });
    expect_decrypts(s, *moved);
}

void encrypting_again(Session& s) {
    const std::string sent =
        "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and "
        "Encrypt with the new one; Decrypt";
    // [agility-migrate/data-encrypted-again]
    // What the old key encrypted is encrypted with the new one, in one message that does not give
    // the plaintext or through the program, and is decrypted with it.
    // It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
    // giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
    // and goes back.
    // It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
    // without giving the plaintext (in the others change Data, Ephemeral):
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <Ephemeral type="Boolean" value="true"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    ours(
        s, AREA_MIGRATE, "Policy: data encrypted again inside the server",
        "in one batch, without giving the plaintext", sent,
        under_policy([](Session& session, agility::Guard& guard) {
            encrypted_again(session, guard, false);
        }));
    // [agility-migrate/data-encrypted-again]
    // What the old key encrypted is encrypted with the new one, in one message that does not give
    // the plaintext or through the program, and is decrypted with it.
    // It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
    // giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
    // and goes back.
    // It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
    // without giving the plaintext (in the others change Data, Ephemeral):
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <Ephemeral type="Boolean" value="true"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    ours(
        s, AREA_MIGRATE, "Policy: data encrypted again through the program",
        "the plaintext comes and goes back", sent,
        under_policy([](Session& session, agility::Guard& guard) {
            encrypted_again(session, guard, true);
        }));
}

// ---- Two signatures

void two_signatures(Session& s, agility::Guard& guard) {
    const Item parameters =
        kit::padded(CryptographicAlgorithm::RSA, PaddingMethod::PSS, HashingAlgorithm::SHA256);
    const std::array<agility::SignWith, 2> keys{
        agility::SignWith{"signing", s.name(), parameters},
        agility::SignWith{"signing-long", s.name(), parameters}};
    for (const agility::SignWith& key : keys) {
        (void)make_active(s, guard, key.recipe, key.name);
    }
    const Bytes document = plaintext();
    const auto signatures = step(
        s, "two signatures", [&](Client& c) { return guard.sign_dual(c, keys, document); });
    (void)step(s, "verifying the two", [&](Client& c) {
        return guard.verify_dual(c, document, signatures);
    });

    auto altered = signatures;
    altered[0].signature.at(0) ^= 1;
    const bool taken = step(s, "verifying one altered", [&](Client& c) {
        try {
            (void)guard.verify_dual(c, document, altered);
            return true;
        } catch (const agility::AgilityError& error) {
            if (error.status() != agility::Status::NotVerified) {
                throw;
            }
            return false;
        }
    });
    ensure(!taken, "an altered signature was taken for valid");
    const auto checks = step(s, "verifying one altered, if one is enough", [&](Client& c) {
        return guard.verify_dual(c, document, altered, {.one_is_enough = true});
    });
    using State = agility::SignatureCheck::State;
    ensure(checks[0].state != State::Valid && checks[1].state == State::Valid, [&] {
        return std::format(
            "the checks are {} and {}", to_string(checks[0].state), to_string(checks[1].state));
    });
}

void signatures(Session& s) {
    // [agility-migrate/two-signatures-of-a-document]
    // The document has two signatures, of two keys. If one is altered, the two are not taken for
    // valid, and one is enough only if the policy says so.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(22 bytes)"/>
    //   </RequestPayload>
    ours(
        s, AREA_MIGRATE, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of "
        "both; the same with one altered",
        under_policy(two_signatures));
}

/// The recipe of a pair that a quantum computer does not help to forge.
const std::string POST_QUANTUM = R"(  signing-pq:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
)";

void two_signatures_one_post_quantum(Session& s, agility::Guard& guard) {
    std::string text = policy_text(256);
    text.insert(text.find("rules:"), POST_QUANTUM);
    guard.set_policy(agility::Policy::from_yaml(text));
    const std::array<agility::SignWith, 2> keys{
        agility::SignWith{
            "signing", s.name(),
            kit::padded(
                CryptographicAlgorithm::RSA, PaddingMethod::PSS, HashingAlgorithm::SHA256)},
        agility::SignWith{
            "signing-pq", s.name(),
            Item::structure(
                Tag::CryptographicParameters,
                {Item::enumeration(
                    Tag::CryptographicAlgorithm, CryptographicAlgorithm::MLDSA65)})}};
    for (const agility::SignWith& key : keys) {
        (void)make_active(s, guard, key.recipe, key.name);
    }
    const Bytes document = plaintext();
    const auto signatures = step(
        s, "two signatures", [&](Client& c) { return guard.sign_dual(c, keys, document); });
    (void)step(s, "verifying the two", [&](Client& c) {
        return guard.verify_dual(c, document, signatures);
    });
}

void hybrid_signatures(Session& s) {
    // [agility-migrate/two-signatures-one-of-them-post-quantum]
    // The document has a signature of today and a post-quantum one, and the server verifies both.
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(22 bytes)"/>
    //   </RequestPayload>
    ours(
        s, AREA_MIGRATE, "Policy: two signatures, one of them post-quantum",
        "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
        [](Session& session) {
            since(session, Version::V3_0, "ML-DSA-65");
            under_policy(two_signatures_one_post_quantum)(session);
        });
}

// ---- Certificates (docs/certificates.md): they need no policy

void certificate_ends_soon(Session& s) {
    const auto der = local(s, local_certificate, local_rsa(), s.name().c_str());
    const std::string id = kit::register_object(s, certificate_object(der), {});
    const auto list = step(s, "the certificates", [](Client& c) {
        return agility::certificates(c, std::chrono::days{60});
    });
    ensure(list.complete, "the list is not complete");
    const auto one = std::ranges::find(
        list.certificates, Id::of(id), &agility::InventoryCertificate::unique_identifier);
    ensure(one != list.certificates.end(), [&] { return id + " is not in the list"; });
    ensure(one->expiring == true && one->not_after.has_value(), [&] {
        return std::format(
            "whether it ends soon: {}, its date: {}, {}",
            one->expiring ? (*one->expiring ? "true" : "false") : "not known",
            one->not_after ? one->not_after->time_since_epoch().count() : 0,
            one->error.value_or("no error"));
    });
}

/// The renewal, and if the server refuses it, again with a PKCS#10 request made here.
agility::Renewed renew(Session& s, const std::string& old, const std::string& common_name) {
    try {
        return step(
            s, "the renewal", [&](Client& c) { return agility::renew_certificate(c, old); });
    } catch (const Fail& refusal) {
        if (!refusal.was_refused()) {
            throw;
        }
        agility::RenewOptions options;
        options.certificate_request =
            local(s, local_certificate_request, local_rsa(), common_name.c_str());
        std::optional<agility::Renewed> renewed;
        try {
            renewed = step(s, "the renewal with a certificate request", [&](Client& c) {
                return agility::renew_certificate(c, old, options);
            });
        } catch (const Fail&) {
            // What counts is why it was refused the first time.
            throw Fail(refusal);
        }
        s.note("the server renews the certificate with its request sent again");
        return *std::move(renewed);
    }
}

void certificate_issued_again(Session& s) {
    const std::string common_name = s.name();
    const std::string old = issued(s, common_name);
    // Whether the server activates certificates or not does not matter.
    try {
        kit::activate(s, old);
    } catch (const Fail&) {
        // Forgiven.
    }
    const agility::Renewed renewed = renew(s, old, common_name);
    const std::string made = renewed.created.unique_identifier.text;
    s.track(made);
    std::vector<std::string> kinds;
    for (const agility::RotationProblem& problem : renewed.problems) {
        const std::string kind{to_string(problem.kind)};
        s.note(std::format("{}: {}", kind, problem.message));
        // Issued one after the other, the two can end at the same time.
        if (problem.kind != agility::RotationProblem::Kind::Dates) {
            kinds.push_back(kind);
        }
    }
    ensure(kinds.empty(), [&] {
        return std::format("the new certificate was made, with problems: {}", kit::join(kinds));
    });
    const std::string by = renewed.replaced.replaced_by.value_or(Id::of("none")).text;
    ensure(made != old && by == made, [&] {
        return std::format("{} is replaced by {}, and the new one is {}", old, by, made);
    });
}

void certificates(Session& s) {
    // [agility-certificates/the-one-that-ends-soon]
    // Of the certificates of the server, the list says that the one of 30 days ends within 60, and
    // when.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="Certificate"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_CERTIFICATES, "Certificates: the one that ends soon",
        "of 30 days, asked for those that end within 60",
        "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of "
        "every certificate",
        certificate_ends_soon);
    // [agility-certificates/one-issued-again]
    // The library asks for the certificate again: there is another one, and the two are linked.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReCertify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        AREA_CERTIFICATES, "Certificates: one issued again", "a certificate the server issued",
        "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the "
        "server refuses without one; Get and Get Attributes of both; their links",
        certificate_issued_again);
}

// ---- What is in the server, for a program without policies

void the_inventory_without_policies(Session& s) {
    const std::string key = kit::create_aes(s, 256, kit::cipher_usage);
    const auto der = local(s, local_certificate, local_rsa(), s.name().c_str());
    const std::string certificate = kit::register_object(s, certificate_object(der), {});
    const agility::Inventory keys =
        step(s, "the inventory", [](Client& c) { return agility::inventory(c); });
    const auto certificates = step(s, "the certificates", [](Client& c) {
        return agility::certificates(c, std::chrono::days{60});
    });
    ensure(keys.complete && certificates.complete, "the inventory is not complete");
    const agility::InventoryKey& one = in(keys, key);
    ensure(one.quantum_safe == true && one.length == 256, [&] {
        return std::format(
            "the key has {} bits, and whether it is quantum safe: {}", one.length.value_or(0),
            one.quantum_safe ? (*one.quantum_safe ? "true" : "false") : "not known");
    });
    const std::string cbom = keys.cbom(certificates);
    ensure(
        cbom.find("\"bom-ref\": \"key:" + key + "\"") != std::string::npos &&
            cbom.find("\"bom-ref\": \"certificate:" + certificate + "\"") != std::string::npos,
        "the CBOM has not the key and the certificate");
}

void inventory_without_policies(Session& s) {
    static constexpr const char* NEEDS[] = {
        "Create", "Register", "Locate", "Get Attributes", "Get", nullptr};
    // [agility-inventory/without-policies-with-the-certificates]
    // Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        AREA_INVENTORY, "Inventory: without policies, with the certificates",
        "a key and a certificate, in one CBOM",
        "Create (AES-256); Register (a self-signed certificate made here); Locate, Get Attributes "
        "and Get of every key and certificate",
        NEEDS, the_inventory_without_policies);
}

/// A certificate of the authority the user says. KMIP has no field to choose one: it is asked for
/// as the parent of the new certificate, a Certificate Link (KMIP 2.1, Link).
void certificate_of_the_issuer(Session& s) {
    const std::string issuer = option("issuer");
    const auto request =
        local(s, local_certificate_request, local_rsa(), s.name().c_str());
    const std::string id =
        s.go("Certify",
             CertifyRequest{
                 .certificate_request_type = CertificateRequestType::PKCS10,
                 .certificate_request_value = request,
                 .attributes = Attributes{}.add_item(
                     Structures::link(LinkType::CertificateLink, issuer, s.version()))})
            .unique_identifier.text;
    s.track(id);
    // Read, and nothing else: it is the user's.
    const StoredCertificate authority = get_certificate(s, issuer);
    ensure(
        local_issued_by(get_certificate(s, id).parsed, authority.parsed),
        "the certificate is not signed by the authority of --issuer");
}

void of_the_issuer(Session& s) {
    static constexpr const char* NEEDS[] = {"--issuer", "Certify", "Get", nullptr};
    // [agility-certificates/one-of-the-authority-of-issuer]
    // The authority of the server that --issuer names signs a certificate request made here.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="CertificateLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="authority"/>
    //       </Link>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        AREA_CERTIFICATES, "Certificates: one of the authority of --issuer",
        "of a PKCS#10 request made here",
        "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new "
        "certificate)",
        NEEDS, certificate_of_the_issuer);
}

// ---- The policies of --policy

/// The key has the algorithm and the length its recipe says.
void as_the_recipe_says(Session& s, const Attributes& says, const std::string& key) {
    for (const Item& item : says.items()) {
        if (item.tag() != Tag::CryptographicAlgorithm && item.tag() != Tag::CryptographicLength) {
            continue;
        }
        const Item has = kit::attribute(s, key, item.tag());
        ensure(has == item, [&] {
            return std::format(
                "the key has {}, and the recipe says {}", kit::item_line(has),
                kit::item_line(item));
        });
    }
}

void rotated_as_theirs(Session& s, const agility::Guard& guard, const std::string& recipe) {
    const std::string name = s.name();
    const agility::Created made = make(s, guard, recipe, name);
    // The recipe may activate it.
    for (const std::optional<Id>& id :
         {std::optional(made.unique_identifier), made.public_key}) {
        try {
            if (id) {
                kit::activate(s, id->text);
            }
        } catch (const Fail&) {
            // Forgiven.
        }
    }
    const agility::Rotated done =
        step(s, "Re-key by policy", [&](Client& c) { return guard.rotate(c, recipe, name); });
    (void)replaced(s, guard, name, done);
}

/// Keys as the recipes of the user say, under the user's rules.
void theirs(Session& s, const std::string& path) {
    const std::string can = "Policy: whether the server can make its keys";
    // The store of a folder lives as long as its guard.
    std::optional<agility::Store> store;
    std::optional<agility::Guard> guard;
    try {
        if (std::filesystem::is_directory(path)) {
            // Without a time to read again, it is read once.
            store.emplace(agility::Source::folder(path));
            guard.emplace(store->guard(agility::Mode::Enforce));
        } else {
            guard.emplace(agility::Policy::from_file(path), agility::Mode::Enforce);
        }
    } catch (const agility::AgilityError& error) {
        const Fail why =
            Fail::wrong(std::format("the policies of --policy: {}", error.what()));
        s.check(AREA_POLICIES, can, "of --policy", "nothing", [&](Session&) { throw Fail(why); });
        for (const TheirRow& one : OF_THEIR_RECIPES) {
            if (one.row != can) {
                s.not_run(
                    one.table, one.row, "of --policy", "nothing",
                    "the policies of --policy cannot be read");
            }
        }
        return;
    }
    const auto with = [&](const Guarded& body) {
        return [&guard, body](Session& session) { guarded(session, *guard, body); };
    };
    const std::vector<agility::Policy> policies = guard->policies();
    // [agility-policies/of-the-option/can-make]
    // With the policies of --policy, what the library says that the server can make is what the
    // server does.
    // No message here: it is what those policies say.
    s.check(
        AREA_POLICIES, can, "of --policy: what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        with([&](Session& session, agility::Guard& own) {
            for (const agility::Policy& policy : policies) {
                foreseen(session, own, policy);
            }
        }));
    for (const bool pairs : {false, true}) {
        const char* made = OF_THEIR_RECIPES[pairs ? 1 : 0].row;
        const char* rotated = OF_THEIR_RECIPES[pairs ? 4 : 3].row;
        bool any = false;
        for (const agility::Policy& policy : policies) {
            for (const std::string& name : policy.recipes()) {
                const agility::Recipe recipe = policy.recipe(name).value();
                const auto* pair = std::get_if<CreateKeyPairRequest>(&recipe.makes);
                if ((pair != nullptr) != pairs) {
                    continue;
                }
                any = true;
                const Attributes says = pair != nullptr
                                            ? pair->common_attributes.value_or(Attributes{})
                                            : std::get<CreateRequest>(recipe.makes).attributes;
                const std::string variant = std::format("the recipe {} of --policy", name);
                // [agility-policies/of-the-option/recipe]
                // Each recipe of --policy makes its key, as it says.
                // No message here: it is what those policies say.
                s.check(
                    AREA_POLICIES, made, variant,
                    "Create or Create Key Pair (as the recipe says); Get Attributes",
                    with([&](Session& session, agility::Guard& own) {
                        as_the_recipe_says(
                            session, says,
                            make(session, own, name, session.name()).unique_identifier.text);
                    }));
                // [agility-rotate/of-the-option]
                // A key of each recipe of --policy is rotated, and its name is that of the new one.
                // No message here: it is what those policies say.
                s.check(
                    AREA_ROTATE, rotated, variant,
                    "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key "
                    "Key Pair; the key by its name",
                    with([&](Session& session, agility::Guard& own) {
                        rotated_as_theirs(session, own, name);
                    }));
            }
        }
        if (!any) {
            const std::string why =
                std::format("no recipe of --policy makes {}", pairs ? "a key pair" : "a key");
            s.not_run(AREA_POLICIES, made, "of --policy", "nothing", why);
            s.not_run(AREA_ROTATE, rotated, "of --policy", "nothing", why);
        }
    }
}

} // namespace

} // namespace kmipkit::verify

void checks_policies(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    if (const char* path = option("policy"); path != nullptr) {
        theirs(s, path);
    }
    recipes(s);
    rules(s);
    marks(s);
    new_versions(s);
    rotation(s);
    rotation_over_the_pool(s);
    migration(s);
    encrypting_again(s);
    signatures(s);
    hybrid_signatures(s);
    certificates(s);
    inventory_without_policies(s);
    of_the_issuer(s);
}
