/*
 * Small steps most checks share: see kit.hpp.
 */

#include "checks.hpp"

#include <algorithm>
#include <limits>

namespace kmipkit::verify::kit {

namespace {

const Item NOTHING;

} // namespace

// ---- Bytes and texts ----

Bytes bytes(int seed, std::size_t length) {
    Bytes made(length);
    for (std::size_t i = 0; i < length; i++) {
        made[i] = static_cast<std::uint8_t>((i & 0xFFu) * 31u + static_cast<unsigned>(seed));
    }
    return made;
}

Bytes text_bytes(std::string_view text) {
    return Bytes(text.begin(), text.end());
}

std::string hex(std::span<const std::uint8_t> bytes) {
    std::string all;
    for (const std::uint8_t byte : bytes) {
        all += std::format("{:02x}", byte);
    }
    if (all.size() > 48) {
        return std::format(
            "{}\xE2\x80\xA6{} ({} bytes)",
            all.substr(0, 16),
            all.substr(all.size() - 16),
            bytes.size());
    }
    return all;
}

bool same(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
    return std::ranges::equal(a, b);
}

std::string join(const std::vector<std::string>& texts, std::string_view separator) {
    std::string all;
    for (std::size_t i = 0; i < texts.size(); i++) {
        all += i > 0 ? separator : "";
        all += texts[i];
    }
    return all;
}

std::string quoted(const std::vector<std::string>& texts) {
    return texts.empty() ? "[]" : std::format("[\"{}\"]", join(texts, "\", \""));
}

// ---- Reading items ----

const Item& child(const Item& parent, Tag tag) {
    const Item* found = parent.child(tag);
    return found != nullptr ? *found : NOTHING;
}

const Item& items_get(const std::vector<Item>& items, Tag tag) {
    const auto found = std::ranges::find(items, tag, &Item::tag);
    return found != items.end() ? *found : NOTHING;
}

bool item_equal(const Item& a, const Item& b) {
    const auto name_text = [](const Item& item) -> std::optional<std::string_view> {
        if (item.empty() || item.tag() != Tag::Name) {
            return std::nullopt;
        }
        if (item.type() == ItemType::TextString) {
            return item.as_text();
        }
        if (child_enumeration<NameType>(item, Tag::NameType) !=
            NameType::UninterpretedTextString) {
            return std::nullopt;
        }
        return child(item, Tag::NameValue).as_text();
    };
    const auto name = name_text(a);
    return (name && name == name_text(b)) || a == b;
}

bool items_contain(const std::vector<Item>& items, const Item& item) {
    return std::ranges::any_of(items, [&](const Item& each) { return item_equal(each, item); });
}

std::optional<Bytes> child_bytes(const Item& parent, Tag tag) {
    const auto found = child(parent, tag).as_bytes();
    return found ? std::optional<Bytes>(std::in_place, found->begin(), found->end())
                 : std::nullopt;
}

std::optional<std::string> child_text(const Item& parent, Tag tag) {
    const auto found = child(parent, tag).as_text();
    return found ? std::optional<std::string>(*found) : std::nullopt;
}

std::string item_line(const Item& item) {
    if (item.empty()) {
        return "nothing";
    }
    // One item per line, indented, becomes the lines joined with commas.
    std::string line;
    bool start_of_line = true;
    for (const char c : item.describe()) {
        if (c == '\n') {
            start_of_line = true;
        } else if (!start_of_line || c != ' ') {
            if (start_of_line && !line.empty()) {
                line += ", ";
            }
            start_of_line = false;
            line += c;
        }
    }
    return line;
}

std::string items_line(const std::vector<Item>& items) {
    std::vector<std::string> lines;
    for (const Item& item : items) {
        lines.push_back(item_line(item));
    }
    return "[" + join(lines, "; ") + "]";
}

// ---- Building items ----

Tag link_tag(Session& s, LinkType type) {
    return kmipkit::link_tag(type, s.version()).value_or(Tag::Link);
}

Item make_link(Session& s, LinkType type, const std::string& linked) {
    return Item::structure(
        Tag::Link,
        {Item::enumeration(Tag::LinkType, type),
         s.client().unique_identifier(Tag::LinkedObjectIdentifier, linked)});
}

Item key_block(
    KeyFormatType format,
    std::span<const std::uint8_t> material,
    CryptographicAlgorithm algorithm,
    std::int32_t bits) {
    return Structures::key_block(format, material, given(algorithm), given(bits));
}

Item transparent_block(
    KeyFormatType format, Item material, CryptographicAlgorithm algorithm, std::int32_t bits) {
    Item block = Item::structure(
        Tag::KeyBlock,
        {Item::enumeration(Tag::KeyFormatType, format),
         Item::structure(Tag::KeyValue, {std::move(material)})});
    if (given(algorithm)) {
        block.add(Item::enumeration(Tag::CryptographicAlgorithm, algorithm));
    }
    if (given(bits)) {
        block.add(Item::integer(Tag::CryptographicLength, bits));
    }
    return block;
}

Item symmetric_key(
    std::span<const std::uint8_t> material, CryptographicAlgorithm algorithm, std::int32_t bits) {
    return Structures::symmetric_key(key_block(KeyFormatType::Raw, material, algorithm, bits));
}

Item password_object(KeyFormatType format, std::span<const std::uint8_t> secret) {
    return Item::structure(
        Tag::SecretData,
        {Item::enumeration(Tag::SecretDataType, SecretDataType::Password),
         key_block(format, secret, {}, 0)});
}

Item mode(CryptographicAlgorithm algorithm, BlockCipherMode mode, PaddingMethod padding) {
    return CryptographicParameters{
        .block_cipher_mode = given(mode),
        .padding_method = given(padding),
        .cryptographic_algorithm = given(algorithm),
        .tag_length = mode == BlockCipherMode::GCM ? std::optional<std::int32_t>(16)
                                                   : std::nullopt}
        .to_item();
}

CryptographicParameters padded_parameters(
    CryptographicAlgorithm algorithm, PaddingMethod padding, HashingAlgorithm hash) {
    CryptographicParameters parameters{
        .padding_method = given(padding),
        .hashing_algorithm = given(hash),
        .cryptographic_algorithm = given(algorithm)};
    if (given(hash) && (padding == PaddingMethod::OAEP || padding == PaddingMethod::PSS)) {
        parameters.mask_generator = MaskGenerator::MGF1;
        parameters.mask_generator_hashing_algorithm = hash;
    }
    // Its Salt Length, that of the digest: one left out is the block size.
    if (given(hash) && padding == PaddingMethod::PSS) {
        parameters.salt_length = hash == HashingAlgorithm::SHA512   ? 64
                                 : hash == HashingAlgorithm::SHA384 ? 48
                                                                    : 32;
    }
    return parameters;
}

Item padded(CryptographicAlgorithm algorithm, PaddingMethod padding, HashingAlgorithm hash) {
    return padded_parameters(algorithm, padding, hash).to_item();
}

Attributes key_attributes(
    CryptographicAlgorithm algorithm, std::int32_t bits, CryptographicUsageMask usage) {
    return Attributes{}.cryptographic_algorithm(algorithm).cryptographic_length(bits).usage(usage);
}

// ---- Steps ----

std::string create_aes(Session& s, std::int32_t bits, CryptographicUsageMask usage) {
    const std::string id =
        s.go("Create", s.client().create_aes_key(bits, kmipkit::KeyPurpose::Encrypt).name(s.name()).usage(usage))
            .unique_identifier.text;
    s.track(id);
    return id;
}

void activate(Session& s, const std::string& id) {
    s.go("Activate", s.client().activate(id));
}

std::string active_aes(Session& s, std::int32_t bits, CryptographicUsageMask usage) {
    const std::string id = create_aes(s, bits, usage);
    activate(s, id);
    return id;
}

std::string register_object(Session& s, const Item& object, Attributes attributes) {
    attributes.name(s.name());
    const std::string id =
        s.go("Register", s.client().register_object(object).attributes(std::move(attributes)))
            .unique_identifier.text;
    s.track(id);
    return id;
}

std::int32_t key_bits(CryptographicAlgorithm algorithm, std::size_t bytes) {
    return static_cast<std::int32_t>(
        bytes * (algorithm == CryptographicAlgorithm::TripleDES ? 7 : 8));
}

std::string register_symmetric(
    Session& s,
    CryptographicAlgorithm algorithm,
    std::span<const std::uint8_t> material,
    CryptographicUsageMask usage,
    const std::optional<CryptographicParameters>& parameters) {
    const std::int32_t bits = key_bits(algorithm, material.size());
    auto attributes = key_attributes(algorithm, bits, usage);
    if (parameters) {
        attributes.add_item(parameters->to_item());
    }
    const std::string id =
        register_object(s, symmetric_key(material, algorithm, bits), std::move(attributes));
    activate(s, id);
    return id;
}

Pair create_key_pair(Session& s, const PairRequest& asked) {
    const std::string name = s.name();
    Attributes common;
    if (asked.by_value) {
        common.add_raw(Item::enumeration(Tag::CryptographicAlgorithm, asked.algorithm));
    } else {
        common.cryptographic_algorithm(asked.algorithm);
    }
    if (given(asked.bits)) {
        common.cryptographic_length(asked.bits);
    }
    if (given(asked.curve)) {
        common.cryptographic_domain_parameters(asked.curve);
    }
    const CreateKeyPairResponse pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest{
            .common_attributes = std::move(common),
            .private_key_attributes =
                Attributes{}.name(name + "-private").usage(asked.private_usage),
            .public_key_attributes = Attributes{}.name(name + "-public").usage(asked.public_usage)});
    s.track(pair.public_key_unique_identifier);
    s.track(pair.private_key_unique_identifier);
    return {pair.private_key_unique_identifier.text, pair.public_key_unique_identifier.text};
}

Pair key_pair(Session& s, const PairRequest& asked) {
    Pair pair = create_key_pair(s, asked);
    activate(s, pair.private_id);
    activate(s, pair.public_id);
    return pair;
}

std::vector<Item> attributes(Session& s, const std::string& id, const std::vector<Tag>& tags) {
    auto call = s.client().get_attributes(id);
    for (const Tag tag : tags) {
        call.attribute(tag);
    }
    return s.go("Get Attributes", call).attributes.items();
}

Item attribute(Session& s, const std::string& id, Tag tag) {
    return items_get(attributes(s, id, {tag}), tag);
}

bool is_gone(const Fail& f) {
    return f.was_refused() &&
        (f.refusal() == "Item Not Found" || f.refusal() == "Object Not Found" ||
         f.refusal() == "Object Destroyed");
}

void is_sealed(std::span<const std::uint8_t> iv, std::span<const std::uint8_t> tag) {
    ensure(tag.size() == 16, [&] {
        return std::format("the tag has {} bytes, and 16 were asked for", tag.size());
    });
    ensure(!iv.empty(), "the IV/Counter/Nonce is empty");
}

std::vector<Id> track_named(
    Session& s, const std::vector<Id>& found, const std::string& name) {
    std::vector<Id> own;
    for (const Id& id : found) {
        bool its = false;
        try {
            for (const Item& each : attributes(s, id.text, {Tag::Name})) {
                its = its || item_equal(each, Item::text(Tag::Name, name));
            }
        } catch (const Fail&) {
            its = false;
        }
        if (its) {
            s.track(id);
            own.push_back(id);
        } else {
            s.note(std::format(
                "Locate gives {} too, which is not of this check: it is left as it was", id.text));
        }
    }
    return own;
}

State state(Session& s, const std::string& id) {
    const Item found = attribute(s, id, Tag::State);
    if (!found.as_enumeration()) {
        throw Fail::wrong("Get Attributes(State) returned " + item_line(found));
    }
    return static_cast<State>(*found.as_enumeration());
}

void expect_state(Session& s, const std::string& id, State expected) {
    const State found = state(s, id);
    ensure(found == expected, [&] {
        return std::format("the State is {}, expected {}", to_string(found), to_string(expected));
    });
}

void revoke(Session& s, const std::string& id, RevocationReasonCode reason) {
    s.go(
        "Revoke",
        s.client().revoke(
            id, Structures::revocation_reason(reason, "kmipkit interoperability test")));
}

Item get(Session& s, const std::string& id) {
    return s.go("Get", s.client().get(id)).object;
}

Bytes get_bytes(Session& s, const std::string& id) {
    return get_bytes_of(s, id, ObjectType::SymmetricKey);
}

Bytes get_bytes_of(Session& s, const std::string& id, ObjectType type) {
    const Item object = get(s, id);
    ensure(Structures::object_type_of(object) == type, [&] {
        return std::format("Get returned a {}, not a {}", describe(object), to_string(type));
    });
    const Item& block = key_block_of(object);
    ensure(!block.empty(), "Get returned no key block");
    return block_bytes(block);
}

Item get_block(Session& s, const std::string& id, KeyFormatType format) {
    const Item object =
        s.go(
             "Get",
             GetRequest{.unique_identifier = Id::of(id), .key_format_type = given(format)})
            .object;
    const Item& block = key_block_of(object);
    if (block.empty()) {
        throw Fail::wrong("Get returned no key block: " + describe(object));
    }
    return block;
}

Bytes public_key_info(Session& s, const std::string& id) {
    // The key block in a format, or nothing if the server refuses it.
    std::optional<Fail> refused;
    const auto asked = [&](KeyFormatType format) -> std::optional<Item> {
        try {
            return get_block(s, id, format);
        } catch (const Fail& fail) {
            if (!fail.was_refused()) {
                throw;
            }
            refused = refused ? refused : fail;
            return std::nullopt;
        }
    };
    if (const auto block = asked(KeyFormatType::X509)) {
        return block_bytes(*block);
    }
    if (const auto block = asked(KeyFormatType::PKCS8)) {
        const Bytes bytes = block_bytes(*block);
        s.note("the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP has "
               "for private keys only");
        return bytes;
    }
    Item block;
    try {
        block = get_block(s, id);
    } catch (const Fail&) {
        throw Fail(*refused);
    }
    const auto format = child_enumeration<KeyFormatType>(block, Tag::KeyFormatType);
    s.note(std::format(
        "the server refuses the public key in X.509: read as it gives it, {}", to_string(format)));
    if (format == KeyFormatType::Raw) {
        return raw_public_info(
            child_enumeration<CryptographicAlgorithm>(block, Tag::CryptographicAlgorithm),
            block_bytes(block));
    }
    return local(s, local_public_key_to_der, public_of(s, block));
}

std::optional<Bytes> key_bytes(Session& s, const Item& object) {
    if (object.empty()) {
        return std::nullopt;
    }
    try {
        return Structures::key_bytes(object, s.version()).bytes();
    } catch (const Error&) {
        return std::nullopt;
    }
}

const Item& key_block_of(const Item& object) {
    return child(object, Tag::KeyBlock);
}

const Item& key_material(const Item& block) {
    // The Key Value of a wrapped key is a Byte String, with nothing inside.
    return child(child(block, Tag::KeyValue), Tag::KeyMaterial);
}

Bytes block_bytes(const Item& block) {
    const Item& material = key_material(block);
    const auto format = child_enumeration<KeyFormatType>(block, Tag::KeyFormatType);
    if (!material.empty() && material.type() == ItemType::ByteString) {
        const auto found = *material.as_bytes();
        return Bytes(found.begin(), found.end());
    }
    if (format == KeyFormatType::TransparentSymmetricKey) {
        if (auto key = child_bytes(material, Tag::Key)) {
            return *std::move(key);
        }
    }
    throw Fail::wrong(std::format(
        "the key block ({}) has no byte-string key material: {}",
        to_string(format),
        material.empty() ? "nothing" : "another structure"));
}

std::string describe(const Item& object) {
    const std::string type =
        to_string(Structures::object_type_of(object).value_or(ObjectType{}));
    const Item& block = key_block_of(object);
    if (block.empty()) {
        return type;
    }
    return std::format(
        "{} with a {} key block{}",
        type,
        to_string(child_enumeration<KeyFormatType>(block, Tag::KeyFormatType)),
        child(block, Tag::KeyWrappingData).empty() ? "" : " (wrapped)");
}

// ---- Reading what the library rejects ----

/*
 * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
 * Change: a copy of an item of a response in which Short Unique Identifier
 *   sent as a Text String becomes a Byte String, and Protection Period,
 *   Rotate Interval and Rotate Offset sent as Long Integers become
 *   Intervals.
 * Reason: Cosmian KMS sends them so, the library rejects the whole response
 *   (rightly), and the checks of Export and Get Attributes could not look at
 *   the rest of it. The variants "as the library reads it" of those checks
 *   record the rejection itself.
 * Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte
 *   String), 4.38, 4.63 and 4.66 (Interval).
 *
 * The attributes of a later KMIP version than the message's are left out
 * too: the server has no business sending them, and the library rejects
 * them.
 */
Item tolerable(const Item& item, Version version) {
    const Tag tag = item.tag();
    if (item.type() == ItemType::Structure) {
        Item copy = Item::structure(tag);
        for (const Item& each : item.children()) {
            // A tag the standard does not define at all (a vendor's) stays.
            if (tag == Tag::Attributes && !tag_name(each.tag()).empty() &&
                !tag_in_version(each.tag(), version)) {
                continue;
            }
            copy.add(tolerable(each, version));
        }
        return copy;
    }
    if (item.type() == ItemType::TextString && tag == Tag::ShortUniqueIdentifier) {
        return Item::bytes(tag, text_bytes(*item.as_text()));
    }
    if (item.type() == ItemType::LongInteger &&
        (tag == Tag::ProtectionPeriod || tag == Tag::RotateInterval || tag == Tag::RotateOffset)) {
        constexpr std::int64_t longest = std::numeric_limits<std::uint32_t>::max();
        const std::int64_t seconds = *item.as_long_integer();
        return Item::interval(
            tag, static_cast<std::uint32_t>(seconds < 0 ? longest : std::min(seconds, longest)));
    }
    return item;
}

/// The State among these attributes, if there is one, must be an Enumeration: the one attribute
/// the checks of the tolerant reading compare the value of. Rust decodes them all.
static void expect_readable_state(const std::string& step, const std::vector<Item>& attributes) {
    const Item& state = items_get(attributes, Tag::State);
    if (!state.empty() && state.type() != ItemType::Enumeration) {
        throw Fail::unreadable(
            step,
            "the response cannot be read, even accepting the encodings of `kit::tolerable`: State "
            "is not an Enumeration");
    }
}

Exported export_object(Session& s, const ExportRequest& request) {
    const Item payload = send_tolerant(s, "Export", request);
    Exported out;
    out.object_type = child_enumeration<ObjectType>(payload, Tag::ObjectType);
    out.unique_identifier = child_text(payload, Tag::UniqueIdentifier);
    out.attributes = child(payload, Tag::Attributes).children();
    // The object is the field that is a managed object.
    for (const Item& field : payload.children()) {
        if (Structures::object_type_of(field)) {
            out.object = field;
        }
    }
    if (out.object.empty()) {
        throw Fail::wrong("Export: the response has no object");
    }
    expect_readable_state("Export", out.attributes);
    return out;
}

std::vector<Item> all_attributes(Session& s, const std::string& id) {
    const Item payload = send_tolerant(
        s, "Get Attributes", GetAttributesRequest{.unique_identifier = Id::of(id)});
    std::vector<Item> found = child(payload, Tag::Attributes).children();
    expect_readable_state("Get Attributes", found);
    return found;
}

} // namespace kmipkit::verify::kit
