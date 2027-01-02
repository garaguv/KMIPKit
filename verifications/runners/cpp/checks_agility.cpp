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

constexpr area AREA = AREA_ROTATION;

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
    // [rotation/re-key-the-name-moves-to-the-new-key]
    // After a Re-key the new key has the Name, and the old one has none.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        AREA, "Re-key: the Name moves to the new key", "an Active AES key with a Name",
        "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both",
        re_key_name_moves);
    // [rotation/re-key-the-old-key-still-decrypts]
    // What the old key encrypted before the Re-key can still be decrypted with it.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
    // 6.1.16 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(22 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA, "Re-key: the old key still decrypts", "what it encrypted before",
        "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt "
        "with it",
        re_key_old_decrypts);
    // [rotation/re-key-a-new-cryptographic-length]
    // A Re-key that asks for another length gives a key of that length: 32 bytes in place of 16.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in 2.0
    // and 2.1, 4.17 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CryptographicLength type="Integer" value="256"/>
    //     </Attributes>
    //   </RequestPayload>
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
    // [rotation/locate-by-name-and-state-the-key-in-use]
    // After a Re-key, the Name and the State Active find the new key and nothing else.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28 in
    // 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <State type="Enumeration" value="Active"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Locate by Name and State: the key in use after Re-key", "Name and State Active",
        "Create (with a Name); Activate; Re-key; Locate (Name, State Active)",
        locate_name_and_state);
    // [rotation/locate-by-rotate-name-and-rotate-latest]
    // After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
    // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0);
    // Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <RotateName>
    //         <RotateNameValue type="TextString" value="$NAME_0"/>
    //         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
    //       </RotateName>
    //       <RotateLatest type="Boolean" value="true"/>
    //     </Attributes>
    //   </RequestPayload>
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
    // [rotation/batch-decrypt-with-ephemeral-then]
    // Data go from one key to another without leaving the server: the Decrypt, which is Ephemeral,
    // does not give them, and the Encrypt of the same message takes them.
    // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23
    // in 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration (11.13).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="2"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Decrypt"/>
    //       <Ephemeral type="Boolean" value="true"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="GCM"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <RandomIV type="Boolean" value="true"/>
    //           <TagLength type="Integer" value="16"/>
    //         </CryptographicParameters>
    //         <Data type="ByteString" value="(22 bytes)"/>
    //         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    //         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Encrypt"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="GCM"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <RandomIV type="Boolean" value="true"/>
    //           <TagLength type="Integer" value="16"/>
    //         </CryptographicParameters>
    //         <Data type="Enumeration" value="Decrypt"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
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

/// The objects `id` links to as its replacement, or as the one it replaced.
std::vector<std::string> links_of(Session& s, const std::string& id, LinkType kind) {
    std::vector<std::string> objects;
    const Tag tag = kit::link_tag(s, kind);
    for (const Item& link : kit::attributes(s, id, {tag})) {
        std::optional<std::string_view> linked;
        if (link.tag() == Tag::Link &&
            kit::child_enumeration<LinkType>(link, Tag::LinkType) == kind) {
            linked = kit::child(link, Tag::LinkedObjectIdentifier).as_text();
        } else if (link.tag() == tag) {
            linked = link.as_text();
        }
        if (linked) {
            objects.emplace_back(*linked);
        }
    }
    return objects;
}

/// Tracks every generation after `id`, whose replacements are `first`: each replacement and, in
/// turn, what replaced it. A server that has rotated a key links both ways, and only then is it of
/// this check. The list of those seen keeps a loop of links from going on forever. Whether there is
/// any.
bool track_generations(
    Session& s, const std::string& id, const std::vector<std::string>& first) {
    std::vector<std::pair<std::string, std::string>> pending;
    for (const std::string& next : first) {
        pending.emplace_back(id, next);
    }
    std::vector<std::string> seen = {id};
    while (!pending.empty()) {
        const auto [before, next] = pending.back();
        pending.pop_back();
        if (contains(seen, next)) {
            continue;
        }
        if (!contains(links_of(s, next, LinkType::ReplacedObjectLink), before)) {
            s.note(std::format(
                "{} has no Link to {}, which it would replace: it is left as it was", next,
                before));
            continue;
        }
        s.track(next);
        for (const std::string& more : links_of(s, next, LinkType::ReplacementObjectLink)) {
            pending.emplace_back(next, more);
        }
        seen.push_back(next);
    }
    return seen.size() > 1;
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
    const std::vector<std::string> replacements = links_of(s, id, LinkType::ReplacementObjectLink);
    const bool replaced = track_generations(s, id, replacements);
    s.note(std::format(
        "Rotate Generation of the key: {}; its replacements: {}",
        maybe_line(kit::attribute(s, id, Tag::RotateGeneration)), ids_line(replacements)));
    // Another than the key itself, which it may link to.
    ensure(
        replaced,
        "the key has no replacement 4 seconds later");
}

void replacing(Session& s) {
    // [rotation/replacement-links-written-by-the-client]
    // The server keeps the links that a client writes between a key and the one that takes its
    // place.
    // KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Link>
    //         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //       </Link>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        AREA, "Replacement links written by the client", "Replacement Object and Replaced Object",
        "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: "
        "Replaced Object) to the second; Get Attributes (Link)",
        replacement_links);
    // [rotation/rotate-automatic-a-short-interval]
    // The server makes a new key by itself when the interval has passed, and links it to the old
    // one.
    // KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in
    // 3.0); Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <RotateAutomatic type="Boolean" value="true"/>
    //       <RotateInterval type="Interval" value="3"/>
    //     </Attributes>
    //   </RequestPayload>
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
    // [rotation/quantum-safe-aes-128-for-13-years]
    // Asked for a key that a quantum computer must not break in 13 years, the server refuses one of
    // 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it makes it.
    // KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and 2.1,
    // 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ProtectionLevel type="Enumeration" value="High"/>
    //       <ProtectionPeriod type="Interval" value="409968000"/>
    //       <QuantumSafe type="Boolean" value="true"/>
    //     </Attributes>
    //   </RequestPayload>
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
    // [rotation/opaque-object-last-change-date-follows]
    // An object has a later Last Change Date after a Name is added to it.
    // KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and 2.1,
    // 2.2.3 in 3.0).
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
    //       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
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
    std::optional<Fail> outside;
    std::optional<Fail> inside;
    keeping(s, SETTING_CONSTRAINTS, [&] {
        s.go("Set Constraints", SetConstraintsRequest{.constraints = constraints});
        // 2.1 §6.1.52 says what the constraints are, not how a server applies
        // them: this row measures whether it refuses a Create that does not meet
        // them.
        outside = failure_of([&] { create(s, "Create (AES-128)", aes_attributes(128)); });
        inside = failure_of([&] { create(s, "Create (AES-256)", aes_attributes(256)); });
    });
    if (inside) {
        throw Fail(*inside);
    }
    ensure(
        outside.has_value(), "the server created an AES-128 key under a constraint of 256 bits");
    note_refusal(s, *outside);
}

void enforcing(Session& s) {
    // [rotation/protect-stop-date-past-it-encrypt]
    // A key encrypts before its Protect Stop Date, and is refused after it.
    // KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
    // 6.1.23 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ProtectStopDate type="DateTime" value="$NOW+10"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Protect Stop Date: past it, Encrypt is refused",
        "5 seconds after Create, 7 seconds later",
        "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
        protect_stop_date);
    // [rotation/set-constraints-a-create-outside-them]
    // With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only with
    // --server-settings: it changes what every client gets.
    // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0);
    // Create (6.1.8).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetConstraints"/>
    //   <RequestPayload>
    //     <Constraints>
    //       <Constraint>
    //         <ObjectTypes>
    //           <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         </ObjectTypes>
    //         <Attributes>
    //           <CryptographicLength type="Integer" value="256"/>
    //         </Attributes>
    //       </Constraint>
    //     </Constraints>
    //   </RequestPayload>
    s.check_if(
        AREA, "Set Constraints: a Create outside them is refused",
        "symmetric keys of 256 bits only",
        "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: "
        "Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); "
        "Set Constraints (those of before, none or else empty); Get Constraints",
        OF_THE_SERVER,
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
    // [rotation/application-specific-information-two]
    // A key keeps two of them, of two namespaces, given in one Create.
    // KMIP: Application Specific Information (4.4); Create (6.1.8).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString" value="one"/>
    //       </ApplicationSpecificInformation>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
    //         <ApplicationData type="TextString" value="the program's"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Application Specific Information: two instances in one Create", "two namespaces",
        "Create (AES-256, two Application Specific Information); Get Attributes", two_instances);
    // [rotation/application-specific-information-1024]
    // The server keeps 1024 characters of Application Data, whole.
    // KMIP: Application Specific Information (4.4); Create (6.1.8).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA, "Application Specific Information: 1024 characters of Application Data",
        "a JSON text of 1024 characters",
        "Create (AES-256, Application Specific Information); Get Attributes", long_data);
    // [rotation/application-specific-information]
    // Given in the attributes that both keys share, both keys have it.
    // KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString" value="pair"/>
    //       </ApplicationSpecificInformation>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        AREA, "Application Specific Information: in the common attributes of Create Key Pair",
        "RSA-2048",
        "Create Key Pair (Application Specific Information in the common attributes); Get "
        "Attributes of both keys",
        in_key_pair);
    // [rotation/application-specific-information-kept]
    // A key that is registered with one keeps it.
    // KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString" value="registered"/>
    //       </ApplicationSpecificInformation>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        AREA, "Application Specific Information: kept by Register", "an AES-256 key",
        "Register (Symmetric Key, Application Specific Information); Get Attributes",
        kept_by_register);
    // [rotation/application-specific-information-re-key]
    // The key that takes the place of another has the one of the old key.
    // KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString" value="rotated"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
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
}
