/*
 * What changing keys and algorithms over time needs of a server: where the
 * Name of a key goes when it is re-keyed, whether the old key still opens
 * what it encrypted, how the key in use is found again, whether a batch can
 * re-encrypt without the plaintext leaving the server, and the attributes
 * that say how safe a key must be. Each row measures something a later
 * choice of the library depends on
 * (docs/decisions/0036-crypto-agility-a-package-of-its-own.md).
 *
 * The counterpart of ../c/checks_agility.c: the same checks, in the same
 * order, with the same rows, variants and texts.
 */

#include "checks.hpp"

#include <algorithm>
#include <chrono>
#include <thread>

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_AGILITY;

/// The plaintext the checks encrypt.
Bytes plaintext() {
    return kit::text_bytes("kmipkit crypto-agility");
}

void wait(int milliseconds) {
    std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
}

/// The identifiers of a list as the Rust verifier prints them: [Id("a"), Id("b")].
std::string ids_line(const std::vector<std::string>& ids) {
    return ids.empty() ? "[]" : std::format("[Id(\"{}\")]", kit::join(ids, "\"), Id(\""));
}

/// Fails unless Locate found this object and no other; `what` is what it is.
void expect_only(const std::vector<Id>& found, const std::string& id, std::string_view what) {
    ensure(found.size() == 1 && found[0].text == id, [&] {
        std::vector<std::string> texts;
        for (const Id& each : found) {
            texts.push_back(each.text);
        }
        return std::format("Locate found {}; {} is {}", ids_line(texts), what, id);
    });
}

bool contains(const std::vector<std::string>& texts, const std::string& text) {
    return std::ranges::find(texts, text) != texts.end();
}

/// The attributes of an AES key of `bits` that Encrypts and Decrypts.
Attributes aes_attributes(std::int32_t bits) {
    return Attributes{}
        .cryptographic_algorithm(CryptographicAlgorithm::AES)
        .cryptographic_length(bits)
        .usage(kit::cipher_usage);
}

/// Create: a symmetric key with these attributes.
std::string create(Session& s, const std::string& step, const Attributes& attributes) {
    const Id id =
        s.go(step,
             CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes})
            .unique_identifier;
    s.track(id);
    return id.text;
}

void note_refusal(Session& s, const Fail& refused) {
    s.note(std::format("refused: {} \"{}\"", refused.refusal(), refused.refusal_message()));
}

// ---- What Encrypt returns

/// Fails unless Encrypt returned the ciphertext.
EncryptResponse with_data(EncryptResponse encrypted) {
    ensure(encrypted.data.has_value(), "Encrypt returned no data");
    return encrypted;
}

/// A Decrypt of what Encrypt returned: the ciphertext, and the IV and the tag the server chose
/// (the server's default mode may be GCM).
DecryptRequest decrypt_request(const EncryptResponse& ciphertext, const std::string& id) {
    return {
        .unique_identifier = Id::of(id),
        .cryptographic_parameters = gcm_random_iv(),
        .data = OperationData::of(ciphertext.data->span()),
        .iv_counter_nonce = ciphertext.iv_counter_nonce,
        .authenticated_encryption_tag = ciphertext.authenticated_encryption_tag};
}

EncryptRequest encrypt_request(const std::string& id) {
    return {
        .unique_identifier = Id::of(id),
        .cryptographic_parameters = gcm_random_iv(),
        .data = OperationData::of(plaintext())};
}

/// What an Active AES key encrypted.
EncryptResponse encrypted_with(Session& s, const std::string& id) {
    return with_data(s.go("Encrypt", encrypt_request(id)));
}

Secret decrypt(
    Session& s, const std::string& step, const std::string& id,
    const EncryptResponse& ciphertext) {
    const DecryptResponse decrypted = s.go(step, decrypt_request(ciphertext, id));
    ensure(decrypted.data.has_value(), [&] { return step + " returned no data"; });
    return *decrypted.data;
}

// ---- Re-key

/// The names of an object.
std::vector<std::string> names_of(Session& s, const std::string& id) {
    std::vector<std::string> names;
    for (const Item& name : kit::attributes(s, id, {Tag::Name})) {
        if (name.tag() != Tag::Name) {
            continue;
        }
        // A structure with a value and a type in KMIP 2.x; a Text String in 3.0.
        const auto value = name.type() == ItemType::TextString
            ? name.as_text()
            : kit::child(name, Tag::NameValue).as_text();
        if (value) {
            names.emplace_back(*value);
        }
    }
    return names;
}

void re_key_name_moves(Session& s) {
    const std::string old = kit::active_aes(s, 256, kit::cipher_usage);
    const std::vector<std::string> before = names_of(s, old);
    ensure(!before.empty(), "the key has no Name before Re-key");
    const std::string new_id = re_key(s, old);
    const std::vector<std::string> on_new = names_of(s, new_id);
    const std::vector<std::string> on_old = names_of(s, old);
    s.note(std::format(
        "Names of the new key: {}; of the old key: {}", kit::quoted(on_new),
        kit::quoted(on_old)));
    // 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of the
    // existing key; all name attributes are removed from the existing key".
    ensure(contains(on_new, before[0]), [&] {
        return "the new key does not have the Name " + before[0];
    });
    ensure(on_old.empty(), [&] { return "the old key still has the Name: " + kit::quoted(on_old); });
}

void re_key_old_decrypts(Session& s) {
    const std::string old = kit::active_aes(s, 256, kit::cipher_usage);
    const EncryptResponse ciphertext = encrypted_with(s, old);
    re_key(s, old);
    s.note("State of the old key after Re-key: " + to_string(kit::state(s, old)));
    ensure(
        kit::same(decrypt(s, "Decrypt with the old key", old, ciphertext), plaintext()),
        "the old key decrypted to something else");
}

void re_key_new_length(Session& s) {
    const std::string old = kit::active_aes(s, 128, kit::cipher_usage);
    const std::string new_id = re_key(s, old, {}, Attributes{}.cryptographic_length(256));
    const std::size_t length = kit::get_bytes(s, new_id).size();
    ensure(length == 32, [&] { return std::format("the new key has {} bits", length * 8); });
}

void re_keying(Session& s) {
    s.check(
        AREA, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
        "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both",
        re_key_name_moves);
    s.check(
        AREA, "Re-key: the old key still decrypts", "what it encrypted before",
        "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt "
        "with it",
        re_key_old_decrypts);
    s.check(
        AREA, "Re-key: a new Cryptographic Length", "AES-128 to AES-256",
        "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the "
        "new key",
        re_key_new_length);
}

// ---- Finding the key in use

void locate_name_and_state(Session& s) {
    const std::string name = s.name();
    const std::string old = create_aes(s, 256, name);
    kit::activate(s, old);
    const std::string new_id = re_key(s, old);
    const auto wanted =
        Attributes{}.name(name).add_item(Item::enumeration(Tag::State, State::Active));
    expect_only(locate(s, wanted).unique_identifiers, new_id, "the key in use");
}

/// The attribute Rotate Name: a structure with a value and a type in KMIP 2.x, like Name; KMIP
/// 3.0 made it a Text String.
Item rotate_name(Session& s, const std::string& value) {
    if (s.version() >= Version::V3_0) {
        return Item::text(Tag::RotateName, value);
    }
    return Item::structure(
        Tag::RotateName,
        {Item::text(Tag::RotateNameValue, value),
         Item::enumeration(Tag::RotateNameType, RotateNameType::UninterpretedTextString)});
}

void locate_rotate_latest(Session& s) {
    // As the test case TC-REKEY-4: Rotate Latest is the server's to keep for
    // a key that rotates (2.1 Table 134), and with no interval the server
    // rotates nothing itself.
    const Item name = rotate_name(s, s.name());
    const std::string old = create(
        s, "Create",
        aes_attributes(256).add_item(name).add_boolean(Tag::RotateAutomatic, true));
    kit::activate(s, old);
    const std::string new_id = re_key(s, old);
    const auto wanted = Attributes{}.add_item(name).add_boolean(Tag::RotateLatest, true);
    expect_only(locate(s, wanted).unique_identifiers, new_id, "the latest key");
}

void finding_the_key_in_use(Session& s) {
    s.check(
        AREA, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
        "Create (with a Name); Activate; Re-key; Locate (Name, State Active)",
        locate_name_and_state);
    s.check(
        AREA, "Locate by Rotate Name and Rotate Latest", "after Re-key",
        "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; "
        "Locate (Rotate Name, Rotate Latest true)",
        locate_rotate_latest);
}

// ---- Re-encrypting

void batch_re_encrypt(Session& s) {
    const std::string old = kit::active_aes(s, 256, kit::cipher_usage);
    const EncryptResponse ciphertext = encrypted_with(s, old);
    const std::string new_id = kit::active_aes(s, 256, kit::cipher_usage);

    Batch batch = s.client().batch();
    const auto decrypted =
        s.settle("Batch", [&] { return batch.add(decrypt_request(ciphertext, old)); });
    const auto encrypted = s.settle("Batch", [&] {
        return batch.add(EncryptRequest{
            .unique_identifier = Id::of(new_id),
            .cryptographic_parameters = gcm_random_iv(),
            .data = OperationData::output_of(Data::Decrypt)});
    });
    const BatchResults results = s.settle("Batch", [&] {
        batch.ephemeral(decrypted);
        return batch.send();
    });
    const DecryptResponse came_back =
        s.settle("Decrypt (Ephemeral)", [&] { return results.get(decrypted); });
    const EncryptResponse rewrapped = with_data(s.settle(
        "Encrypt (the output of the Decrypt)", [&] { return results.get(encrypted); }));
    ensure(!came_back.data, "the server returned the plaintext of the ephemeral Decrypt");
    const Secret opened = decrypt(s, "Decrypt with the new key", new_id, rewrapped);
    const Bytes expected = plaintext();
    ensure(kit::same(opened, expected), [&] {
        return std::format(
            "the new key decrypted to {} bytes, not the {} of the plaintext: {}", opened.size(),
            expected.size(),
            kit::hex(opened.span().first(std::min<std::size_t>(opened.size(), 32))));
    });
}

void re_encrypting(Session& s) {
    s.check(
        AREA, "Batch: Decrypt with Ephemeral, then Encrypt of its output",
        "from one AES key to another",
        "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the "
        "output of the Decrypt) with another; Decrypt with that one",
        batch_re_encrypt);
}

// ---- Replacing

void replacement_links(Session& s) {
    const std::string old = kit::create_aes(s, 256, kit::cipher_usage);
    const std::string new_id = kit::create_aes(s, 256, kit::cipher_usage);
    const auto link = [&](const std::string& from, LinkType type, const std::string& to) {
        s.go(
            "Add Attribute",
            AddAttributeRequest{
                .unique_identifier = Id::of(from),
                .new_attribute = Structures::link(type, to, s.version())});
    };
    link(old, LinkType::ReplacementObjectLink, new_id);
    link(new_id, LinkType::ReplacedObjectLink, old);
    expect_link(s, old, LinkType::ReplacementObjectLink, new_id);
    expect_link(s, new_id, LinkType::ReplacedObjectLink, old);
}

/// The objects `id` links to as its replacement.
std::vector<std::string> replacements_of(Session& s, const std::string& id) {
    std::vector<std::string> replacements;
    const Tag tag = kit::link_tag(s, LinkType::ReplacementObjectLink);
    for (const Item& link : kit::attributes(s, id, {tag})) {
        std::optional<std::string_view> linked;
        if (link.tag() == Tag::Link &&
            kit::child_enumeration<LinkType>(link, Tag::LinkType) ==
                LinkType::ReplacementObjectLink) {
            linked = kit::child(link, Tag::LinkedObjectIdentifier).as_text();
        } else if (link.tag() == Tag::ReplacementObjectLink) {
            linked = link.as_text();
        }
        if (linked) {
            replacements.emplace_back(*linked);
        }
    }
    return replacements;
}

/// Tracks every generation after `id`, whose replacements are `pending`: each replacement and,
/// in turn, what replaced it. The list of those seen keeps a loop of links from going on forever.
void track_generations(Session& s, const std::string& id, std::vector<std::string> pending) {
    std::vector<std::string> seen = {id};
    while (!pending.empty()) {
        const std::string next = pending.back();
        pending.pop_back();
        if (contains(seen, next)) {
            continue;
        }
        s.track(next);
        for (const std::string& more : replacements_of(s, next)) {
            pending.push_back(more);
        }
        seen.push_back(next);
    }
}

void rotate_automatic(Session& s) {
    const std::string id = create(
        s, "Create",
        aes_attributes(256)
            .add_boolean(Tag::RotateAutomatic, true)
            .add_interval(Tag::RotateInterval, 3));
    kit::activate(s, id);
    wait(4000);
    // A key the server rotated links to its replacement (2.1 §4.48: Rotate
    // Automatic). The replacement rotates in turn (Re-key copies Rotate
    // Automatic and Rotate Interval), so every generation is followed and
    // destroyed with the rest; with an interval of 3 seconds the next is not
    // due before the cleanup.
    const std::vector<std::string> replacements = replacements_of(s, id);
    track_generations(s, id, replacements);
    s.note(std::format(
        "Rotate Generation of the key: {}; its replacements: {}",
        maybe_line(kit::attribute(s, id, Tag::RotateGeneration)), ids_line(replacements)));
    // Another than the key itself, which it may link to.
    ensure(
        std::ranges::any_of(replacements, [&](const std::string& each) { return each != id; }),
        "the key has no replacement 4 seconds later");
}

void replacing(Session& s) {
    s.check(
        AREA, "Replacement links written by the client", "Replacement Object and Replaced Object",
        "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: "
        "Replaced Object) to the second; Get Attributes (Link)",
        replacement_links);
    s.check(
        AREA, "Rotate Automatic: a short interval rotates the key",
        "Rotate Interval of 3 seconds, 4 seconds later",
        "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get "
        "Attributes (Link: Replacement Object, Rotate Generation) of it and of each "
        "replacement",
        rotate_automatic);
}

// ---- Protection

void quantum_safe_refused(Session& s) {
    const auto attributes = aes_attributes(128)
                                .add_item(Item::enumeration(
                                    Tag::ProtectionLevel, ProtectionLevel::High))
                                .add_interval(Tag::ProtectionPeriod, 409968000);
    // The same request without Quantum Safe first: a refusal of the second
    // is then about Quantum Safe, not about how it was written.
    create(s, "Create without Quantum Safe", attributes);
    try {
        create(s, "Create", Attributes(attributes).add_boolean(Tag::QuantumSafe, true));
    } catch (const Fail& refused) {
        note_refusal(s, refused);
        return;
    }
    throw Fail::wrong(
        "the server created a 128-bit key that must stay safe for 13 years against a quantum "
        "computer");
}

void protection(Session& s) {
    s.check(
        AREA, "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
        "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
        "Create (AES-128, Protection Level High, Protection Period 13 years), which must "
        "work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
        quantum_safe_refused);
}

// ---- Policy objects

/// The Last Change Date of an object, if it has one.
std::optional<std::int64_t> last_change(Session& s, const std::string& id) {
    return kit::attribute(s, id, Tag::LastChangeDate).as_date_time();
}

void opaque_last_change(Session& s) {
    const Bytes value = kit::bytes(42, 64);
    // An extension value: the standard defines no Opaque Data Type.
    const std::string id =
        kit::register_object(s, Structures::opaque_object(0x80000001u, value));
    const Item got = kit::get(s, id);
    ensure(got.tag() == Tag::OpaqueObject, [&] { return "Get returned " + kit::describe(got); });
    ensure(
        kit::same(kit::child_bytes(got, Tag::OpaqueDataValue), value), "Get returned other bytes");
    const Item digest = kit::attribute(s, id, Tag::Digest);
    s.note(std::format("Digest: {}", digest.empty() ? "absent" : "present"));
    const auto before = last_change(s, id);
    // 2.1 Table 87: it "SHALL always have a value", set at Register.
    ensure(before.has_value(), "Register left no Last Change Date");
    wait(1100);
    s.go(
        "Add Attribute",
        AddAttributeRequest{
            .unique_identifier = Id::of(id), .new_attribute = Structures::name(s.name())});
    const auto after = last_change(s, id);
    s.note(std::format(
        "Last Change Date before: {}; after: {}", *before,
        after ? std::format("Some({})", *after) : "None"));
    ensure(after && *after > *before, "Last Change Date did not move after the change");
}

void policy_objects(Session& s) {
    s.check(
        AREA, "Opaque Object: Last Change Date follows a change", "a Name added",
        "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add "
        "Attribute (Name); Get Attributes (Last Change Date)",
        opaque_last_change);
}

// ---- Enforcing

void protect_stop_date(Session& s) {
    const auto stop = std::chrono::system_clock::now() + std::chrono::seconds(5);
    const std::string id = create_aes(s, 256, {}, Item::date_time(Tag::ProtectStopDate, stop));
    kit::activate(s, id);
    s.go("Encrypt before the date", encrypt_request(id));
    // The margins allow the clocks of the two sides to differ by a second or
    // two.
    wait(7000);
    // 2.1 §4.41: after it the key "SHALL NOT be used for applying
    // cryptographic protection (e.g., encryption or wrapping)".
    try {
        s.go("Encrypt after the date", encrypt_request(id));
    } catch (const Fail& refused) {
        note_refusal(s, refused);
        return;
    }
    throw Fail::wrong("the server encrypted after the Protect Stop Date");
}

/// Why a step failed; nothing if it did not.
template <typename Step>
std::optional<Fail> failure_of(const Step& step) {
    try {
        step();
        return std::nullopt;
    } catch (const Fail& failure) {
        return failure;
    }
}

void create_outside_constraints(Session& s) {
    // Without the constraints first: the refusal is then theirs.
    kit::create_aes(s, 128, kit::cipher_usage);
    const Item constraints = Item::structure(
        Tag::Constraints,
        {Item::structure(
            Tag::Constraint,
            {Item::structure(
                 Tag::ObjectTypes, {Item::enumeration(Tag::ObjectType, ObjectType::SymmetricKey)}),
             Item::structure(Tag::Attributes, {Item::integer(Tag::CryptographicLength, 256)})})});
    set_constraints(s, "Set Constraints", constraints);
    // 2.1 §6.1.52 says what the constraints are, not how a server applies
    // them: this row measures whether it refuses a Create that does not meet
    // them.
    const auto outside = failure_of([&] { create(s, "Create (AES-128)", aes_attributes(128)); });
    const auto inside = failure_of([&] { create(s, "Create (AES-256)", aes_attributes(256)); });
    // Whatever happened, the server must not keep the constraints. If that
    // goes wrong, it is the failure that counts, then that of the AES-256 key.
    clear_constraints(s);
    if (inside) {
        throw Fail(*inside);
    }
    ensure(
        outside.has_value(), "the server created an AES-128 key under a constraint of 256 bits");
    note_refusal(s, *outside);
}

void enforcing(Session& s) {
    s.check(
        AREA, "Protect Stop Date: past it, Encrypt is refused",
        "5 seconds after Create, 7 seconds later",
        "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
        protect_stop_date);
    s.check(
        AREA, "Set Constraints: a Create outside them is refused",
        "symmetric keys of 256 bits only",
        "Create (AES-128), which must work; Set Constraints (Object Types: Symmetric Key; "
        "Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set "
        "Constraints (none, or else empty)",
        create_outside_constraints);
}

// ---- Marks

/// The namespace of the marks the checks write: the one of the package kmipkit-agility, which
/// writes in each object the policies it was made under (docs/agility.md).
const std::string NAMESPACE = "kmipkit-agility";

Item information(const std::string& name_space, const std::string& data) {
    return Item::structure(
        Tag::ApplicationSpecificInformation,
        {Item::text(Tag::ApplicationNamespace, name_space),
         Item::text(Tag::ApplicationData, data)});
}

Item mark(const std::string& data) {
    return information(NAMESPACE, data);
}

/// Each Application Specific Information of the object, of any namespace, as Get Attributes
/// returns them: "namespace: data".
std::vector<std::string> marks_of(Session& s, const std::string& id) {
    std::vector<std::string> marks;
    for (const Item& found : kit::attributes(s, id, {Tag::ApplicationSpecificInformation})) {
        if (found.tag() == Tag::ApplicationSpecificInformation) {
            marks.push_back(std::format(
                "{}: {}", kit::child_text(found, Tag::ApplicationNamespace).value_or(""),
                kit::child_text(found, Tag::ApplicationData).value_or("")));
        }
    }
    return marks;
}

void expect_mark(
    Session& s, const std::string& id, const std::string& data, const std::string& which) {
    const std::vector<std::string> found = marks_of(s, id);
    s.note(std::format("{}: {}", which, kit::quoted(found)));
    ensure(contains(found, NAMESPACE + ": " + data), [&] {
        return which + " does not have the Application Specific Information written";
    });
}

void two_instances(Session& s) {
    const std::string id = create(
        s, "Create",
        aes_attributes(256)
            .add_item(mark("one"))
            .add_item(information("kmipkit-verify", "the program's")));
    const std::vector<std::string> found = marks_of(s, id);
    s.note(kit::quoted(found));
    ensure(
        contains(found, NAMESPACE + ": one") && contains(found, "kmipkit-verify: the program's"),
        "the key does not have both instances");
}

void long_data(Session& s) {
    const std::string written =
        "{\"policies\":[],\"pad\":\"" + std::string(1024 - 24, 'x') + "\"}";
    const std::vector<std::string> found = marks_of(s, create_aes(s, 256, {}, mark(written)));
    ensure(contains(found, NAMESPACE + ": " + written), [&] {
        std::vector<std::string> lengths;
        for (const std::string& each : found) {
            lengths.push_back(std::to_string(each.size()));
        }
        return std::format(
            "the Application Data read back is not the one written: [{}]", kit::join(lengths));
    });
}

void in_key_pair(Session& s) {
    const std::string name = s.name();
    const CreateKeyPairResponse pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest{
            .common_attributes = Attributes{}
                                     .cryptographic_algorithm(CryptographicAlgorithm::RSA)
                                     .cryptographic_length(2048)
                                     .add_item(mark("pair")),
            .private_key_attributes =
                Attributes{}.name(name + "-private").usage(CryptographicUsageMask::Sign),
            .public_key_attributes =
                Attributes{}.name(name + "-public").usage(CryptographicUsageMask::Verify)});
    s.track(pair.public_key_unique_identifier);
    s.track(pair.private_key_unique_identifier);
    expect_mark(s, pair.private_key_unique_identifier.text, "pair", "the private key");
    expect_mark(s, pair.public_key_unique_identifier.text, "pair", "the public key");
}

void kept_by_register(Session& s) {
    const std::string id = kit::register_object(
        s, kit::symmetric_key(kit::bytes(7, 32), CryptographicAlgorithm::AES, 256),
        kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage)
            .add_item(mark("registered")));
    expect_mark(s, id, "registered", "the key");
}

void re_key_keeps_mark(Session& s) {
    const std::string id = create_aes(s, 256, {}, mark("rotated"));
    kit::activate(s, id);
    // 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key Pair
    // and Re-certify.
    expect_mark(s, re_key(s, id), "rotated", "the new key");
}

/// Where the mark of the policies can go, past the one instance in a Create the table of
/// attributes measures: what the package kmipkit-agility writes, and where a server may lose it.
void marks(Session& s) {
    s.check(
        AREA, "Application Specific Information: two instances in one Create", "two namespaces",
        "Create (AES-256, two Application Specific Information); Get Attributes", two_instances);
    s.check(
        AREA, "Application Specific Information: 1024 characters of Application Data",
        "a JSON text of 1024 characters",
        "Create (AES-256, Application Specific Information); Get Attributes", long_data);
    s.check(
        AREA, "Application Specific Information: in the common attributes of Create Key Pair",
        "RSA-2048",
        "Create Key Pair (Application Specific Information in the common attributes); Get "
        "Attributes of both keys",
        in_key_pair);
    s.check(
        AREA, "Application Specific Information: kept by Register", "an AES-256 key",
        "Register (Symmetric Key, Application Specific Information); Get Attributes",
        kept_by_register);
    s.check(
        AREA, "Application Specific Information: Re-key gives it to the new key",
        "an Active AES key with one",
        "Create (Application Specific Information); Activate; Re-key; Get Attributes of the "
        "new key",
        re_key_keeps_mark);
}

} // namespace

} // namespace kmipkit::verify

void checks_agility(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    re_keying(s);
    finding_the_key_in_use(s);
    re_encrypting(s);
    replacing(s);
    protection(s);
    policy_objects(s);
    enforcing(s);
    marks(s);
    checks_policies(raw);
    checks_envelope(raw);
}
