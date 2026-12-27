/*
 * Managed objects, base objects, transparent key structures and key format
 * types. The counterpart of ../c/checks_objects.c: the same checks, in the
 * same order.
 */

#include "checks.hpp"

#include <algorithm>
#include <array>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/objects.h>

namespace kmipkit::verify {

namespace {

const auto SIGN = CryptographicUsageMask::Sign;
const auto VERIFY = CryptographicUsageMask::Verify;

/// What a private key that is registered to be used may do, and its public key.
const auto PRIVATE_USAGE =
    SIGN | CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey;
const auto PUBLIC_USAGE =
    VERIFY | CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey;

/// The curve of the EC keys these checks register.
constexpr int CURVE = NID_X9_62_prime256v1;

// ---- Small things

/// `first` followed by `second`: the parts of a Data, absent ones included.
Bytes joined(const std::optional<Secret>& first, const std::optional<Secret>& second) {
    Bytes all;
    for (const auto* part : {&first, &second}) {
        if (*part) {
            all.insert(all.end(), (*part)->bytes().begin(), (*part)->bytes().end());
        }
    }
    return all;
}

/// The Integer `tag` directly inside `parent`; -1 if there is none.
std::int32_t child_integer(const Item& parent, Tag tag) {
    return kit::child(parent, tag).as_integer().value_or(-1);
}

/// Fails unless Get returned the kind of object `tag` is the item of.
void expect_object(const Item& object, Tag tag) {
    ensure(!object.empty() && object.tag() == tag, [&] {
        return "Get returned a " + kit::describe(object);
    });
}

KeyFormatType format_of(const Item& block) {
    return kit::child_enumeration<KeyFormatType>(block, Tag::KeyFormatType);
}

void expect_format(const Item& block, KeyFormatType format) {
    const auto found = format_of(block);
    ensure(found == format, [&] {
        return std::format(
            "the key came in the format {}, expected {}", to_string(found), to_string(format));
    });
}

/// The OpenSSL curve of a transparent EC key; fails the check for one this suite does not use.
int curve_of(const Item& material) {
    const auto curve = kit::child_enumeration<RecommendedCurve>(material, Tag::RecommendedCurve);
    switch (curve) {
    case RecommendedCurve::P256:
        return NID_X9_62_prime256v1;
    case RecommendedCurve::P384:
        return NID_secp384r1;
    case RecommendedCurve::P521:
        return NID_secp521r1;
    case RecommendedCurve::SECP256K1:
        return NID_secp256k1;
    case RecommendedCurve::P224:
        return NID_secp224r1;
    case RecommendedCurve::P192:
        return NID_X9_62_prime192v1;
    case RecommendedCurve::BRAINPOOLP256R1:
        return NID_brainpoolP256r1;
    default:
        throw Fail::wrong("the key is on the curve " + to_string(curve));
    }
}

// ---- Keys out of key blocks

/// The bytes of the Big Integer or Byte String `tag` of a transparent key structure, for the
/// functions of local.h; no data if it has none.
kmip_bytes number_of(const Item& material, Tag tag) {
    const auto bytes = kit::child(material, tag).as_bytes();
    return bytes ? kmip_bytes{bytes->data(), bytes->size()} : kmip_bytes{};
}

/// Whether a key block is a transparent structure of `format` with these fields.
bool transparent_with(const Item& block, KeyFormatType format, std::initializer_list<Tag> fields) {
    const Item& material = kit::key_material(block);
    return format_of(block) == format && !material.empty() &&
        material.type() == ItemType::Structure &&
        std::ranges::all_of(fields, [&](Tag tag) { return material.child(tag) != nullptr; });
}

} // namespace

namespace {

/// The private key in a key block, read as its format says.
EVP_PKEY* read_private(Session& s, const Item& block) {
    const Item& material = kit::key_material(block);
    if (!material.empty() && material.type() == ItemType::ByteString) {
        const auto der = material.as_bytes().value();
        EVP_PKEY* key = local_private_key_from_der(
            s.raw(), static_cast<std::uint32_t>(format_of(block)), local_argument(der));
        if (key == nullptr) {
            throw Fail::wrong(
                std::format(
                    "OpenSSL cannot read the {} private key: {}", to_string(format_of(block)),
                    local_reason(s.raw())));
        }
        ERR_clear_error();
        return key;
    }
    if (transparent_with(
            block, KeyFormatType::TransparentRSAPrivateKey,
            {Tag::Modulus, Tag::PrivateExponent, Tag::PublicExponent})) {
        // In the order local_rsa_private() takes them.
        const std::array<kmip_bytes, LOCAL_RSA_NUMBERS> numbers = {
            number_of(material, Tag::Modulus),
            number_of(material, Tag::PublicExponent),
            number_of(material, Tag::PrivateExponent),
            number_of(material, Tag::P),
            number_of(material, Tag::Q),
            number_of(material, Tag::PrimeExponentP),
            number_of(material, Tag::PrimeExponentQ),
            number_of(material, Tag::CRTCoefficient)};
        return made(s, local_rsa_private(s.raw(), numbers.data()));
    }
    if (transparent_with(block, KeyFormatType::TransparentECPrivateKey, {Tag::D})) {
        return made(s, local_ec_private(s.raw(), curve_of(material), number_of(material, Tag::D)));
    }
    throw Fail::wrong(
        std::format(
            "the {} key block does not hold a private key this suite can read",
            to_string(format_of(block))));
}

} // namespace

EVP_PKEY* private_of(Session& s, const Item& block) {
    EVP_PKEY* key = read_private(s, block);
    bool works = false;
    if (!local_ok(s.raw(), local_private_key_works(s.raw(), key, &works))) {
        throw Fail(s.raw());
    }
    ensure(works, "the private key does not belong to its public key");
    return key;
}

EVP_PKEY* public_of(Session& s, const Item& block) {
    const Item& material = kit::key_material(block);
    if (!material.empty() && material.type() == ItemType::ByteString) {
        const auto der = material.as_bytes().value();
        const unsigned char* cursor = der.data();
        EVP_PKEY* key =
            format_of(block) == KeyFormatType::PKCS1
            ? local_keep_key(
                  s.raw(),
                  d2i_PublicKey(EVP_PKEY_RSA, nullptr, &cursor, static_cast<long>(der.size())))
            : local_public_key_from_der(s.raw(), local_argument(der)); // a SubjectPublicKeyInfo
        if (key == nullptr) {
            throw Fail::wrong(
                std::format(
                    "OpenSSL cannot read the {} public key: {}", to_string(format_of(block)),
                    local_reason(s.raw())));
        }
        ERR_clear_error();
        return key;
    }
    if (transparent_with(
            block, KeyFormatType::TransparentRSAPublicKey, {Tag::Modulus, Tag::PublicExponent})) {
        return made(
            s,
            local_rsa_public(
                s.raw(), number_of(material, Tag::Modulus),
                number_of(material, Tag::PublicExponent)));
    }
    if (transparent_with(block, KeyFormatType::TransparentECPublicKey, {Tag::QString})) {
        return made(
            s, local_ec_public(s.raw(), curve_of(material), number_of(material, Tag::QString)));
    }
    throw Fail::wrong(
        std::format(
            "the {} key block does not hold a public key this suite can read",
            to_string(format_of(block))));
}

namespace {

/// Fails unless both are the same key: their public parts are compared, so one may be private
/// and the other public.
void same_key(EVP_PKEY* found, EVP_PKEY* expected) {
    ensure(EVP_PKEY_eq(found, expected) == 1, "the key returned is not the key that was stored");
}

/// The key in a key block: the private one, or the public one.
EVP_PKEY* key_of(Session& s, const Item& block, bool is_private) {
    return is_private ? private_of(s, block) : public_of(s, block);
}

/// Get in the format `asked` (zero: the server's choice) and fail unless the key block comes in
/// the format `expected` (zero: whichever) and holds the key `key`.
void get_is_key(
    Session& s, const std::string& id, KeyFormatType asked, KeyFormatType expected, bool is_private,
    EVP_PKEY* key) {
    const Item block = kit::get_block(s, id, asked);
    if (kit::given(expected)) {
        expect_format(block, expected);
    }
    same_key(key_of(s, block, is_private), key);
}

/// Fails unless the public key `id` of the server is `key`.
void public_is_key(Session& s, const std::string& id, EVP_PKEY* key) {
    EVP_PKEY* found =
        local_public_key_from_der(s.raw(), local_argument(kit::public_key_info(s, id)));
    if (found == nullptr) {
        throw Fail::wrong(
            std::format("OpenSSL cannot read the public key: {}", local_reason(s.raw())));
    }
    same_key(found, key);
}

/// KMIP says of PKCS#8 that it is an encoded private key: a server that refuses to have a public key
/// so does nothing wrong. The first time, the standard way, it may be refused for something else.
template <std::invocable Body>
void of_private_keys(const Session& s, const Body& body) {
    try {
        body();
    } catch (const Fail& fail) {
        if (!fail.was_refused() || !s.flexible()) {
            throw;
        }
        throw Fail::not_in_version(
            std::format("KMIP has PKCS#8 for private keys only ({})", fail.what()));
    }
}

/// Registers a local key pair (PKCS#8 and SubjectPublicKeyInfo) and activates both keys.
kit::Pair register_pair(
    Session& s, EVP_PKEY* key, CryptographicAlgorithm algorithm, std::int32_t bits) {
    const Item private_object = Item::structure(
        Tag::PrivateKey,
        {kit::key_block(
            KeyFormatType::PKCS8, local(s, local_private_key_to_pkcs8, key), algorithm, bits)});
    const std::string private_id = kit::register_object(
        s, private_object, kit::key_attributes(algorithm, bits, PRIVATE_USAGE));
    const Item public_object = Item::structure(
        Tag::PublicKey,
        {kit::key_block(
            KeyFormatType::X509, local(s, local_public_key_to_der, key), algorithm, bits)});
    const std::string public_id =
        kit::register_object(s, public_object, kit::key_attributes(algorithm, bits, PUBLIC_USAGE));
    kit::activate(s, private_id);
    kit::activate(s, public_id);
    return kit::Pair{private_id, public_id};
}

} // namespace

kit::Pair register_rsa(Session& s) {
    return register_pair(s, local_rsa(), CryptographicAlgorithm::RSA, 2048);
}

kit::Pair register_ec(Session& s, int curve) {
    const auto bits = [&] {
        switch (curve) {
        case NID_secp384r1:
            return 384;
        case NID_secp521r1:
            return 521;
        default:
            return 256;
        }
    }();
    return register_pair(s, local_ec(curve), CryptographicAlgorithm::EC, bits);
}

namespace {

// ---- Managed objects

void symmetric_create_and_get(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    expect_object(kit::get(s, id), Tag::SymmetricKey);
}

void symmetric_register_and_get(Session& s) {
    const auto material = kit::bytes(20, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    ensure(kit::same(kit::get_bytes(s, id), material), "Get returned other key material");
}

void secret_register_and_get(Session& s) {
    const auto secret = kit::text_bytes("a secret that is not a key");
    const auto attributes = Attributes{}.usage(CryptographicUsageMask::DeriveKey);
    const std::string id =
        kit::register_object(s, kit::password_object(KeyFormatType::Raw, secret), attributes);
    const Item got = kit::get(s, id);
    expect_object(got, Tag::SecretData);
    const auto type = kit::child_enumeration<SecretDataType>(got, Tag::SecretDataType);
    ensure(type == SecretDataType::Password, [&] {
        return "the Secret Data Type is " + to_string(type);
    });
    ensure(
        kit::same(kit::block_bytes(kit::child(got, Tag::KeyBlock)), secret),
        "Get returned another secret");
}

void secret_create_and_get(Session& s) {
    const auto attributes = Attributes{}
                                .cryptographic_length(256)
                                .usage(CryptographicUsageMask::DeriveKey)
                                .name(s.name());
    const std::string id =
        s.go("Create",
             CreateRequest{.object_type = ObjectType::SecretData, .attributes = attributes})
            .unique_identifier.text;
    s.track(id);
    const Item got = kit::get(s, id);
    expect_object(got, Tag::SecretData);
    const auto bytes = kit::block_bytes(kit::child(got, Tag::KeyBlock));
    ensure(bytes.size() == 32, [&] {
        return std::format("the secret has {} bytes, expected 32", bytes.size());
    });
}

void private_create_and_get(Session& s) {
    const kit::Pair pair = kit::create_key_pair(
        s,
        {.algorithm = CryptographicAlgorithm::RSA,
         .bits = 2048,
         .private_usage = SIGN,
         .public_usage = VERIFY});
    const Item private_block = kit::get_block(s, pair.private_id);
    EVP_PKEY* private_key = private_of(s, private_block);
    const Item public_block = kit::get_block(s, pair.public_id);
    same_key(private_key, public_of(s, public_block));
}

void private_register_and_get(Session& s) {
    const kit::Pair pair = register_rsa(s);
    const Item object = kit::get(s, pair.private_id);
    expect_object(object, Tag::PrivateKey);
    same_key(private_of(s, kit::key_block_of(object)), local_rsa());
}

void public_register_and_get(Session& s) {
    const kit::Pair pair = register_rsa(s);
    const Item object = kit::get(s, pair.public_id);
    expect_object(object, Tag::PublicKey);
    same_key(public_of(s, kit::key_block_of(object)), local_rsa());
}

} // namespace

Item certificate_object(const Bytes& der) {
    return Structures::certificate(CertificateType::X509, der);
}

namespace {

void certificate_register_and_get(Session& s) {
    const auto der = local(s, local_certificate, local_rsa(), "kmipkit-interop-certificate");
    const std::string id = kit::register_object(s, certificate_object(der), {});
    const Item got = kit::get(s, id);
    expect_object(got, Tag::Certificate);
    const auto type = kit::child_enumeration<CertificateType>(got, Tag::CertificateType);
    ensure(type == CertificateType::X509, [&] {
        return "the Certificate Type is " + to_string(type);
    });
    ensure(
        kit::same(kit::child_bytes(got, Tag::CertificateValue), der),
        "Get returned another certificate");
}

void request_register_and_get(Session& s) {
    const auto der = local(s, local_certificate_request, local_rsa(), "kmipkit-interop-request");
    const Item object = Item::structure(
        Tag::CertificateRequest,
        {Item::enumeration(Tag::CertificateRequestType, CertificateRequestType::PKCS10),
         Item::bytes(Tag::CertificateRequestValue, der)});
    const std::string id = kit::register_object(s, object, {});
    const Item got = kit::get(s, id);
    expect_object(got, Tag::CertificateRequest);
    const auto type =
        kit::child_enumeration<CertificateRequestType>(got, Tag::CertificateRequestType);
    ensure(type == CertificateRequestType::PKCS10, [&] {
        return "the Certificate Request Type is " + to_string(type);
    });
    ensure(
        kit::same(kit::child_bytes(got, Tag::CertificateRequestValue), der),
        "Get returned another certificate request");
}

/// An extension value: the standard defines no Opaque Data Type.
constexpr std::uint32_t VENDOR_OPAQUE_DATA_TYPE = 0x80000001;

void opaque_register_and_get(Session& s) {
    const auto value = kit::bytes(21, 100);
    const Item object = Item::structure(
        Tag::OpaqueObject,
        {Item::enumeration(Tag::OpaqueDataType, VENDOR_OPAQUE_DATA_TYPE),
         Item::bytes(Tag::OpaqueDataValue, value)});
    const std::string id = kit::register_object(s, object, {});
    const Item got = kit::get(s, id);
    expect_object(got, Tag::OpaqueObject);
    ensure(
        kit::same(kit::child_bytes(got, Tag::OpaqueDataValue), value), "Get returned other data");
    const auto type = kit::child_enumeration<std::uint32_t>(got, Tag::OpaqueDataType);
    ensure(type == VENDOR_OPAQUE_DATA_TYPE, [&] {
        return std::format("the Opaque Data Type is 0x{:08X}", type);
    });
}

void split_register_and_get(Session& s) {
    const auto material = kit::bytes(22, 32);
    const Item object = Item::structure(
        Tag::SplitKey,
        {Item::integer(Tag::SplitKeyParts, 3), Item::integer(Tag::KeyPartIdentifier, 1),
         Item::integer(Tag::SplitKeyThreshold, 3),
         Item::enumeration(Tag::SplitKeyMethod, SplitKeyMethod::XOR),
         kit::key_block(KeyFormatType::Raw, material, CryptographicAlgorithm::AES, 256)});
    const std::string id = kit::register_object(
        s, object, kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage));
    const Item got = kit::get(s, id);
    expect_object(got, Tag::SplitKey);
    const auto parts = child_integer(got, Tag::SplitKeyParts);
    const auto part = child_integer(got, Tag::KeyPartIdentifier);
    const auto threshold = child_integer(got, Tag::SplitKeyThreshold);
    const auto method = kit::child_enumeration<SplitKeyMethod>(got, Tag::SplitKeyMethod);
    // The Rust verifier prints the whole Split Key here, with its key
    // material masked; the values compared say the same.
    ensure(parts == 3 && part == 1 && threshold == 3 && method == SplitKeyMethod::XOR, [&] {
        return std::format(
            "the split key came back with other values: Split Key Parts {}, Key Part Identifier "
            "{}, Split Key Threshold {}, Split Key Method {}",
            parts, part, threshold, to_string(method));
    });
    ensure(
        kit::same(kit::block_bytes(kit::child(got, Tag::KeyBlock)), material),
        "Get returned other key material");
}

void pgp_create_get_register(Session& s) {
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(CryptographicAlgorithm::RSA)
                                .cryptographic_length(2048)
                                .name(s.name());
    const std::string id =
        s.go("Create", CreateRequest{.object_type = ObjectType::PGPKey, .attributes = attributes})
            .unique_identifier.text;
    s.track(id);
    const Item key = kit::get(s, id);
    expect_object(key, Tag::PGPKey);
    const auto version = child_integer(key, Tag::PGPKeyVersion);
    s.note(
        std::format(
            "PGP Key Version {}, key block format {}", version,
            to_string(format_of(kit::child(key, Tag::KeyBlock)))));
    const std::string copy = kit::register_object(s, key, {});
    const Item again = kit::get(s, copy);
    expect_object(again, Tag::PGPKey);
    const auto copied = child_integer(again, Tag::PGPKeyVersion);
    ensure(copied == version, [&] {
        return std::format("the registered copy has PGP Key Version {}", copied);
    });
    const Item& material = kit::key_material(kit::key_block_of(key));
    const Item& copied_material = kit::key_material(kit::key_block_of(again));
    ensure(
        material.empty() ? copied_material.empty() : kit::item_equal(copied_material, material),
        "the registered copy has other key material");
}

void pgp_register_made_here(Session& s) {
    const Item object = Item::structure(
        Tag::PGPKey,
        {Item::integer(Tag::PGPKeyVersion, 4),
         kit::key_block(
             KeyFormatType::Raw, kit::bytes(23, 64), CryptographicAlgorithm::RSA, 2048)});
    try {
        kit::register_object(s, object, {});
    } catch (const Fail& f) {
        // The server parses the key and these bytes are not one; what
        // matters is that the request was understood.
        const std::string reason = f.refusal();
        if (f.was_refused() && reason != "Operation Not Supported" && reason != "Invalid Message") {
            s.note(
                std::format("refused as not an OpenPGP key: {}: {}", reason, f.refusal_message()));
            return;
        }
        throw;
    }
}

void object_types(Session& s) {
    constexpr ::area AREA = AREA_OBJECT_TYPE;

    s.check(
        AREA, "Symmetric Key", "Create and Get", "Create (Symmetric Key, AES-256); Get",
        symmetric_create_and_get);
    s.check(
        AREA, "Symmetric Key", "Register and Get", "Register (Symmetric Key, Raw); Get",
        symmetric_register_and_get);

    s.check(
        AREA, "Secret Data", "Register and Get", "Register (Secret Data, Password, Raw); Get",
        secret_register_and_get);
    s.check(
        AREA, "Secret Data", "Create and Get",
        "Create (Secret Data, Cryptographic Length 256); Get", secret_create_and_get);
    s.also(AREA_KEY_GENERATION, "Secret Data (Create)");

    s.check(
        AREA, "Private Key", "Create Key Pair and Get",
        "Create Key Pair (RSA 2048); Get the private key", private_create_and_get);
    s.also(AREA, "Public Key");
    s.check(
        AREA, "Private Key", "Register and Get", "Register (Private Key, RSA 2048, PKCS#8); Get",
        private_register_and_get);
    s.check(
        AREA, "Public Key", "Register and Get",
        "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get",
        public_register_and_get);

    s.check(
        AREA, "Certificate", "Register and Get", "Register (Certificate, X.509 DER); Get",
        certificate_register_and_get);
    s.also(AREA_KEY_FORMAT, "Certificate: X.509");

    s.check(
        AREA, "Certificate Request", "Register and Get",
        "Register (Certificate Request, PKCS#10 DER); Get", request_register_and_get);
    s.also(AREA_KEY_FORMAT, "Certificate Request: PKCS#10");

    s.check(
        AREA, "Opaque Object", "Register and Get",
        "Register (Opaque Object, a vendor Opaque Data Type); Get", opaque_register_and_get);

    s.check(
        AREA, "Split Key", "Register and Get",
        "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get",
        split_register_and_get);

    s.check(
        AREA, "PGP Key", "Create, Get, and Register what Get returned",
        "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
        pgp_create_get_register);
    s.check(
        AREA, "PGP Key", "Register a key block made here",
        "Register (PGP Key, version 4, Raw key block with arbitrary bytes)",
        pgp_register_made_here);
}

// ---- Base objects

void vendor_attribute(Session& s) {
    // A vendor attribute travels as an Attribute structure.
    const Item vendor = Item::structure(
        Tag::Attribute,
        {Item::text(Tag::VendorIdentification, "kmipkit"),
         Item::text(Tag::AttributeName, "interop-note"),
         Item::text(Tag::AttributeValue, "set by the client")});
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(CryptographicAlgorithm::AES)
                                .cryptographic_length(256)
                                .usage(kit::cipher_usage)
                                .add_item(vendor);
    const std::string id =
        s.go("Create",
             CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes})
            .unique_identifier.text;
    s.track(id);

    const Item reference = Item::structure(
        Tag::AttributeReference,
        {Item::text(Tag::VendorIdentification, "kmipkit"),
         Item::text(Tag::AttributeName, "interop-note")});
    const GetAttributesResponse answer = s.go(
        "Get Attributes",
        GetAttributesRequest{.unique_identifier = Id::of(id), .attribute_references = {reference}});
    const std::vector<Item> found = answer.attributes.items();
    ensure(kit::items_contain(found, vendor), [&] {
        return "Get Attributes returned " + kit::items_line(found);
    });
}

void credential_in_header(Session& s) {
    const Item credential = Item::structure(
        Tag::Credential,
        {Item::enumeration(Tag::CredentialType, CredentialType::UsernameAndPassword),
         Item::structure(
             Tag::CredentialValue,
             {Item::text(Tag::Username, "kmipkit"),
              Item::text(Tag::Password, "not checked by a server that trusts the certificate")})});
    s.with_credential(credential);
    s.go("Query", QueryRequest{.query_functions = {QueryFunction::QueryServerInformation}});
}

void device_in_header(Session& s) {
    const Item credential = Item::structure(
        Tag::Credential,
        {Item::enumeration(Tag::CredentialType, CredentialType::Device),
         Item::structure(
             Tag::CredentialValue,
             {Item::text(Tag::DeviceSerialNumber, "kmipkit-interop-serial"),
              Item::text(Tag::Password, "not checked by a server that trusts the certificate"),
              Item::text(Tag::DeviceIdentifier, "kmipkit-interop-device"),
              Item::text(Tag::NetworkIdentifier, "kmipkit-interop-network"),
              Item::text(Tag::MachineIdentifier, "kmipkit-interop-machine"),
              Item::text(Tag::MediaIdentifier, "kmipkit-interop-media")})});
    s.with_credential(credential);
    s.go("Query", QueryRequest{.query_functions = {QueryFunction::QueryServerInformation}});
}

void no_credential(Session& s) {
    if (option("username") == nullptr) {
        s.note("no request of this run has a Credential (no --username)");
    }
    struct reach how{};
    how.no_credential = true;
    s.reach(how);
    s.go("Query", QueryRequest{.query_functions = {QueryFunction::QueryServerInformation}});
}

void nonce_from_client(Session& s) {
    const Bytes material = kit::bytes(24, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const Bytes plaintext = kit::text_bytes("the nonce is the client's");
    const Bytes iv = kit::bytes(25, 12);
    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = gcm(),
            .data = OperationData::of(plaintext),
            .iv_counter_nonce = iv});
    const Sealed sealed = seal(s, EVP_aes_256_gcm(), material, iv, {}, plaintext);
    ensure(
        kit::same(encrypted.data, sealed.ciphertext),
        "the ciphertext is not AES-GCM under the IV the client gave");
    ensure(
        kit::same(encrypted.authenticated_encryption_tag, sealed.tag),
        "the tag is not the one OpenSSL computes");
}

void additional_data(Session& s) {
    const auto material = kit::bytes(26, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const auto plaintext = kit::text_bytes("bound to its header");
    const auto aad = kit::text_bytes("header");
    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = gcm_random_iv(),
            .data = OperationData::of(plaintext),
            .authenticated_encryption_additional_data = aad});
    ensure(encrypted.data.has_value(), "no Data");
    ensure(encrypted.iv_counter_nonce.has_value(), "no IV/Counter/Nonce");
    ensure(encrypted.authenticated_encryption_tag.has_value(), "no Authenticated Encryption Tag");
    const auto plain = attempt(
        s, local_open, EVP_aes_256_gcm(), material, *encrypted.iv_counter_nonce, aad,
        encrypted.data->span(), *encrypted.authenticated_encryption_tag);
    ensure(
        kit::same(plain, plaintext),
        "OpenSSL cannot open the ciphertext with the same additional data");
    const DecryptResponse same = s.go(
        "Decrypt with the same additional data",
        DecryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = gcm(),
            .data = OperationData::of(*encrypted.data),
            .iv_counter_nonce = encrypted.iv_counter_nonce,
            .authenticated_encryption_additional_data = aad,
            .authenticated_encryption_tag = encrypted.authenticated_encryption_tag});
    ensure(kit::same(same.data, plaintext), "Decrypt returned other data");
    try {
        s.go(
            "Decrypt with other additional data",
            DecryptRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_parameters = gcm(),
                .data = OperationData::of(*encrypted.data),
                .iv_counter_nonce = encrypted.iv_counter_nonce,
                .authenticated_encryption_additional_data = kit::text_bytes("another header"),
                .authenticated_encryption_tag = encrypted.authenticated_encryption_tag});
    } catch (const Fail& f) {
        if (!f.was_refused()) {
            throw;
        }
        s.note(std::format("Decrypt with other additional data: {}", f.refusal()));
        return;
    }
    throw Fail::wrong("Decrypt accepted other additional data");
}

void hash_in_parts(Session& s) {
    const Item parameters =
        CryptographicParameters{.hashing_algorithm = HashingAlgorithm::SHA256}.to_item();
    const HashResponse first = s.go(
        "Hash (Init)",
        HashRequest{
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("a")),
            .init_indicator = true});
    auto correlation = first.correlation_value;
    ensure(correlation.has_value(), "no Correlation Value after Init Indicator");
    const HashResponse middle = s.go(
        "Hash (middle)",
        HashRequest{
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("b")),
            .correlation_value = correlation});
    if (middle.correlation_value) {
        correlation = middle.correlation_value;
    }
    const HashResponse last = s.go(
        "Hash (Final)",
        HashRequest{
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("c")),
            .correlation_value = correlation,
            .final_indicator = true});
    const auto expected = local(s, local_hashed, HashingAlgorithm::SHA256, kit::text_bytes("abc"));
    ensure(kit::same(last.data, expected), "the digest of the parts is not SHA-256 of the whole");
}

void mac_in_parts(Session& s) {
    const auto material = kit::bytes(27, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::HMACSHA256, material, kit::mac_usage);
    const Item parameters = kit::padded(CryptographicAlgorithm::HMACSHA256, {});
    const MACResponse first = s.go(
        "MAC (Init)",
        MACRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("one ")),
            .init_indicator = true});
    auto correlation = first.correlation_value;
    ensure(correlation.has_value(), "no Correlation Value after Init Indicator");
    const MACResponse middle = s.go(
        "MAC (middle)",
        MACRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("two ")),
            .correlation_value = correlation});
    if (middle.correlation_value) {
        correlation = middle.correlation_value;
    }
    const MACResponse last = s.go(
        "MAC (Final)",
        MACRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(kit::text_bytes("three")),
            .correlation_value = correlation,
            .final_indicator = true});
    const auto expected =
        local(s, local_hmac, HashingAlgorithm::SHA256, material, kit::text_bytes("one two three"));
    ensure(kit::same(last.mac_data, expected), "the MAC of the parts is not the MAC of the whole");
}

void cipher_in_parts(Session& s) {
    const auto material = kit::bytes(28, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const auto iv = kit::bytes(29, 16);
    const Item parameters =
        kit::mode(CryptographicAlgorithm::AES, BlockCipherMode::CBC, PaddingMethod::PKCS5);
    const Secret head(kit::bytes(30, 32));
    const Secret tail(kit::bytes(31, 20));

    const EncryptResponse first = s.go(
        "Encrypt (Init)",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(head),
            .iv_counter_nonce = iv,
            .init_indicator = true});
    ensure(first.correlation_value.has_value(), "no Correlation Value after Init Indicator");
    const EncryptResponse last = s.go(
        "Encrypt (Final)",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(tail),
            .correlation_value = first.correlation_value,
            .final_indicator = true});
    const auto ciphertext = joined(first.data, last.data);
    const auto whole = joined(head, tail);
    const auto expected = local(s, local_crypt, EVP_aes_256_cbc(), true, material, iv, whole, true);
    ensure(
        kit::same(ciphertext, expected),
        "the ciphertext of the parts is not the ciphertext of the whole");

    // The ciphertext is the expected one: 64 bytes, split after two blocks.
    const auto encrypted_head = std::span(ciphertext).first(32);
    const auto encrypted_tail = std::span(ciphertext).subspan(32);
    const DecryptResponse first_plain = s.go(
        "Decrypt (Init)",
        DecryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(encrypted_head),
            .iv_counter_nonce = iv,
            .init_indicator = true});
    ensure(first_plain.correlation_value.has_value(), "no Correlation Value after Init Indicator");
    const DecryptResponse last_plain = s.go(
        "Decrypt (Final)",
        DecryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(encrypted_tail),
            .correlation_value = first_plain.correlation_value,
            .final_indicator = true});
    const auto plaintext = joined(first_plain.data, last_plain.data);
    ensure(
        kit::same(plaintext, whole),
        "the plaintext of the parts is not the plaintext of the whole");
}

void base_objects(Session& s) {
    constexpr ::area AREA = AREA_BASE_OBJECT;

    s.check(
        AREA, "Attribute", "a vendor attribute, set with Create and read back",
        "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute "
        "Value: Text String); Get Attributes (Attribute Reference: vendor, name)",
        vendor_attribute);
    s.also(AREA_ATTRIBUTE, "Vendor Attribute");

    s.check(
        AREA, "Credential", "Username and Password in the request header",
        "Query with a Credential (Username and Password)", credential_in_header);
    s.check(
        AREA, "Credential", "Device in the request header",
        "Query with a Credential (Device: serial number, password, device, network, machine and "
        "media identifiers)",
        device_in_header);
    s.check(
        AREA, "Credential", "none in the request header",
        "Query (Server Information) without a Credential, even if --username gives one",
        no_credential);

    s.check(
        AREA, "Nonce", "IV/Counter/Nonce given by the client",
        "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL",
        nonce_from_client);

    s.check(
        AREA, "Authenticated Encryption Additional Data", "AES-GCM with additional data",
        "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; "
        "Decrypt with the same Additional Data, then with other (must fail)",
        additional_data);

    s.check(
        AREA, "Correlation Value", "Hash in three parts",
        "Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash (Correlation "
        "Value, Final Indicator, \"c\"); compare with SHA-256 of \"abc\"",
        hash_in_parts);
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");

    s.check(
        AREA, "Correlation Value", "MAC in three parts",
        "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC "
        "(Correlation Value, Final Indicator); compare with OpenSSL",
        mac_in_parts);
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");

    s.check(
        AREA, "Correlation Value", "Encrypt and Decrypt in parts (AES-256-CBC)",
        "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, "
        "Final Indicator); the same with Decrypt; compare with OpenSSL",
        cipher_in_parts);
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");
}

// ---- Transparent key structures

/// One number of a transparent key structure: its tag, and the name OpenSSL gives it in a key.
struct NumberField {
    Tag tag;
    const char* parameter;
    /// Left out if the key does not have it.
    bool optional{false};
};

/// A Key Material structure with these numbers of `key`, as Big Integers.
Item key_numbers(Session& s, EVP_PKEY* key, const std::vector<NumberField>& fields) {
    Item material = Item::structure(Tag::KeyMaterial);
    for (const NumberField& field : fields) {
        kmip_bytes number{};
        if (!local_key_number(s.raw(), key, field.parameter, &number)) {
            if (field.optional) {
                ERR_clear_error();
                continue;
            }
            local_ok(s.raw(), false);
            throw Fail(s.raw());
        }
        number = local_signed_number(s.raw(), number);
        material.add(Item::big_integer(field.tag, std::span(number.data, number.len)));
    }
    return material;
}

/// Registers a key that is a transparent structure: `material` is its Key Material.
std::string register_transparent(
    Session& s, Tag tag, KeyFormatType format, const Item& material,
    CryptographicAlgorithm algorithm, std::int32_t bits, CryptographicUsageMask usage) {
    const Item object =
        Item::structure(tag, {kit::transparent_block(format, material, algorithm, bits)});
    return kit::register_object(s, object, kit::key_attributes(algorithm, bits, usage));
}

void transparent_symmetric(Session& s) {
    const auto material = kit::bytes(40, 32);
    const Item structure = Item::structure(Tag::KeyMaterial, {Item::bytes(Tag::Key, material)});
    const std::string id = register_transparent(
        s, Tag::SymmetricKey, KeyFormatType::TransparentSymmetricKey, structure,
        CryptographicAlgorithm::AES, 256, kit::cipher_usage);
    const Item block = kit::get_block(s, id, KeyFormatType::Raw);
    expect_format(block, KeyFormatType::Raw);
    ensure(kit::same(kit::block_bytes(block), material), "Get returned other key material");
    const Item transparent = kit::get_block(s, id, KeyFormatType::TransparentSymmetricKey);
    expect_format(transparent, KeyFormatType::TransparentSymmetricKey);
    const Item got = kit::key_material(transparent);
    ensure(
        !got.empty() && got.type() == ItemType::Structure &&
            kit::same(kit::child_bytes(got, Tag::Key), material),
        "the transparent structure holds other key material");
}

void transparent_rsa_private(Session& s) {
    const Item material = key_numbers(
        s, local_rsa(),
        {{Tag::Modulus, OSSL_PKEY_PARAM_RSA_N},
         {Tag::PrivateExponent, OSSL_PKEY_PARAM_RSA_D},
         {Tag::PublicExponent, OSSL_PKEY_PARAM_RSA_E},
         {Tag::P, OSSL_PKEY_PARAM_RSA_FACTOR1},
         {Tag::Q, OSSL_PKEY_PARAM_RSA_FACTOR2},
         {Tag::PrimeExponentP, OSSL_PKEY_PARAM_RSA_EXPONENT1},
         {Tag::PrimeExponentQ, OSSL_PKEY_PARAM_RSA_EXPONENT2},
         {Tag::CRTCoefficient, OSSL_PKEY_PARAM_RSA_COEFFICIENT1}});
    const std::string id = register_transparent(
        s, Tag::PrivateKey, KeyFormatType::TransparentRSAPrivateKey, material,
        CryptographicAlgorithm::RSA, 2048, SIGN);
    get_is_key(s, id, KeyFormatType::PKCS8, {}, true, local_rsa());
    get_is_key(
        s, id, KeyFormatType::TransparentRSAPrivateKey, KeyFormatType::TransparentRSAPrivateKey,
        true, local_rsa());
}

void transparent_generated(
    Session& s, const kit::PairRequest& asked, KeyFormatType private_format,
    KeyFormatType public_format) {
    const kit::Pair pair = kit::create_key_pair(s, asked);
    const Item private_block = kit::get_block(s, pair.private_id, private_format);
    expect_format(private_block, private_format);
    const Item public_block = kit::get_block(s, pair.public_id, public_format);
    expect_format(public_block, public_format);
    EVP_PKEY* private_key = private_of(s, private_block);
    same_key(private_key, public_of(s, public_block));
}

void transparent_rsa_public(Session& s) {
    const Item material = key_numbers(
        s, local_rsa(),
        {{Tag::Modulus, OSSL_PKEY_PARAM_RSA_N}, {Tag::PublicExponent, OSSL_PKEY_PARAM_RSA_E}});
    const std::string id = register_transparent(
        s, Tag::PublicKey, KeyFormatType::TransparentRSAPublicKey, material,
        CryptographicAlgorithm::RSA, 2048, VERIFY);
    public_is_key(s, id, local_rsa());
    get_is_key(
        s, id, KeyFormatType::TransparentRSAPublicKey, KeyFormatType::TransparentRSAPublicKey,
        false, local_rsa());
}

void transparent_ec_private(Session& s) {
    EVP_PKEY* key = local_ec(CURVE);
    const Bytes d = local(s, local_key_number, key, OSSL_PKEY_PARAM_PRIV_KEY);
    const kmip_bytes number = local_signed_number(s.raw(), local_argument(d));
    const Item material = Item::structure(
        Tag::KeyMaterial,
        {Item::enumeration(Tag::RecommendedCurve, RecommendedCurve::P256),
         Item::big_integer(Tag::D, std::span(number.data, number.len))});
    const std::string id = register_transparent(
        s, Tag::PrivateKey, KeyFormatType::TransparentECPrivateKey, material,
        CryptographicAlgorithm::EC, 256, SIGN);
    get_is_key(s, id, KeyFormatType::PKCS8, {}, true, key);
    get_is_key(
        s, id, KeyFormatType::TransparentECPrivateKey, KeyFormatType::TransparentECPrivateKey, true,
        key);
}

void transparent_ec_public(Session& s) {
    EVP_PKEY* key = local_ec(CURVE);
    const Item material = Item::structure(
        Tag::KeyMaterial,
        {Item::enumeration(Tag::RecommendedCurve, RecommendedCurve::P256),
         Item::bytes(Tag::QString, local(s, local_ec_point, key))});
    const std::string id = register_transparent(
        s, Tag::PublicKey, KeyFormatType::TransparentECPublicKey, material,
        CryptographicAlgorithm::EC, 256, VERIFY);
    get_is_key(
        s, id, KeyFormatType::TransparentECPublicKey, KeyFormatType::TransparentECPublicKey, false,
        key);
}

/// Whether two structures hold the same numbers in these fields, whatever their leading zeros.
/// The optional one, the Q of a DH key, is not compared.
bool same_numbers(const Item& found, const Item& expected, const std::vector<NumberField>& fields) {
    if (found.empty() || found.type() != ItemType::Structure) {
        return false;
    }
    const auto significant = [](const Item& material, Tag tag) {
        auto bytes = kit::child_bytes(material, tag);
        if (bytes) {
            bytes->erase(bytes->begin(), std::ranges::find_if(*bytes, [](std::uint8_t b) {
                             return b != 0;
                         }));
        }
        return bytes;
    };
    return std::ranges::all_of(fields, [&](const NumberField& field) {
        const auto number = significant(found, field.tag);
        return field.optional || (number && number == significant(expected, field.tag));
    });
}

/// A key of four numbers registered in its transparent structure (DSA and DH). Get must answer
/// in the same format, with the same numbers.
void transparent_numbers(
    Session& s, EVP_PKEY* key, Tag tag, KeyFormatType format, CryptographicAlgorithm algorithm,
    CryptographicUsageMask usage, const std::vector<NumberField>& fields) {
    const Item material = key_numbers(s, made(s, key), fields);
    const std::string id = register_transparent(s, tag, format, material, algorithm, 2048, usage);
    const Item got = kit::get_block(s, id);
    expect_format(got, format);
    ensure(same_numbers(kit::key_material(got), material, fields), [&] {
        return std::format(
            "Get returned another {} key", algorithm == CryptographicAlgorithm::DH ? "DH" : "DSA");
    });
}

void dsa_private(Session& s) {
    transparent_numbers(
        s, local_dsa(), Tag::PrivateKey, KeyFormatType::TransparentDSAPrivateKey,
        CryptographicAlgorithm::DSA, SIGN,
        {{Tag::P, OSSL_PKEY_PARAM_FFC_P},
         {Tag::Q, OSSL_PKEY_PARAM_FFC_Q},
         {Tag::G, OSSL_PKEY_PARAM_FFC_G},
         {Tag::X, OSSL_PKEY_PARAM_PRIV_KEY}});
}

void dsa_public(Session& s) {
    transparent_numbers(
        s, local_dsa(), Tag::PublicKey, KeyFormatType::TransparentDSAPublicKey,
        CryptographicAlgorithm::DSA, VERIFY,
        {{Tag::P, OSSL_PKEY_PARAM_FFC_P},
         {Tag::Q, OSSL_PKEY_PARAM_FFC_Q},
         {Tag::G, OSSL_PKEY_PARAM_FFC_G},
         {Tag::Y, OSSL_PKEY_PARAM_PUB_KEY}});
}

void dh_private_key(Session& s) {
    transparent_numbers(
        s, local_dh(s.raw()), Tag::PrivateKey, KeyFormatType::TransparentDHPrivateKey,
        CryptographicAlgorithm::DH, CryptographicUsageMask::KeyAgreement,
        {{Tag::P, OSSL_PKEY_PARAM_FFC_P},
         {Tag::Q, OSSL_PKEY_PARAM_FFC_Q, true},
         {Tag::G, OSSL_PKEY_PARAM_FFC_G},
         {Tag::X, OSSL_PKEY_PARAM_PRIV_KEY}});
}

void dh_public_key(Session& s) {
    transparent_numbers(
        s, local_dh(s.raw()), Tag::PublicKey, KeyFormatType::TransparentDHPublicKey,
        CryptographicAlgorithm::DH, CryptographicUsageMask::KeyAgreement,
        {{Tag::P, OSSL_PKEY_PARAM_FFC_P},
         {Tag::Q, OSSL_PKEY_PARAM_FFC_Q, true},
         {Tag::G, OSSL_PKEY_PARAM_FFC_G},
         {Tag::Y, OSSL_PKEY_PARAM_PUB_KEY}});
}

void transparent_keys(Session& s) {
    constexpr ::area AREA = AREA_TRANSPARENT_KEY;

    s.check(
        AREA, "Symmetric Key", "Register in this structure, Get in it and in Raw",
        "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key "
        "Format Type Transparent Symmetric Key)",
        transparent_symmetric);
    s.also(AREA_KEY_FORMAT, "Symmetric Key: Transparent Symmetric Key");

    s.check(
        AREA, "RSA Private Key", "Register in this structure and Get",
        "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get "
        "(Transparent RSA Private Key)",
        transparent_rsa_private);
    s.also(AREA_KEY_FORMAT, "RSA Private Key: Transparent RSA Private Key");
    s.check(
        AREA, "RSA Private Key", "Get a key the server generated",
        "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public "
        "(Transparent RSA Public Key); compare the moduli",
        [](Session& x) {
            transparent_generated(
                x,
                {.algorithm = CryptographicAlgorithm::RSA,
                 .bits = 2048,
                 .private_usage = SIGN,
                 .public_usage = VERIFY},
                KeyFormatType::TransparentRSAPrivateKey, KeyFormatType::TransparentRSAPublicKey);
        });
    s.also(AREA, "RSA Public Key");

    s.check(
        AREA, "RSA Public Key", "Register in this structure and Get",
        "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA "
        "Public Key)",
        transparent_rsa_public);
    s.also(AREA_KEY_FORMAT, "RSA Public Key: Transparent RSA Public Key");

    s.check(
        AREA, "EC Private Key", "Register in this structure and Get",
        "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent "
        "EC Private Key)",
        transparent_ec_private);
    s.also(AREA_KEY_FORMAT, "EC Private Key: Transparent EC Private Key");
    s.check(
        AREA, "EC Private Key", "Get a key the server generated",
        "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public "
        "(Transparent EC Public Key); compare",
        [](Session& x) {
            transparent_generated(
                x,
                {.algorithm = CryptographicAlgorithm::EC,
                 .bits = 256,
                 .curve = RecommendedCurve::P256,
                 .private_usage = SIGN,
                 .public_usage = VERIFY},
                KeyFormatType::TransparentECPrivateKey, KeyFormatType::TransparentECPublicKey);
        });
    s.also(AREA, "EC Public Key");

    s.check(
        AREA, "EC Public Key", "Register in this structure and Get",
        "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get "
        "(Transparent EC Public Key)",
        transparent_ec_public);
    s.also(AREA_KEY_FORMAT, "EC Public Key: Transparent EC Public Key");

    s.check(
        AREA, "DSA Private Key", "Register in this structure and Get",
        "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get", dsa_private);
    s.also(AREA_KEY_FORMAT, "DSA Private Key: Transparent DSA Private Key");
    s.check(
        AREA, "DSA Public Key", "Register in this structure and Get",
        "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get", dsa_public);
    s.also(AREA_KEY_FORMAT, "DSA Public Key: Transparent DSA Public Key");

    // J, which is optional, is not sent.
    s.check(
        AREA, "DH Private Key", "Register in this structure and Get",
        "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get",
        dh_private_key);
    s.check(
        AREA, "DH Public Key", "Register in this structure and Get",
        "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get",
        dh_public_key);
}

// ---- Key format types: symmetric keys and secrets

void raw_by_default(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    expect_format(kit::get_block(s, id), KeyFormatType::Raw);
}

void raw_asked_for(Session& s) {
    const auto material = kit::bytes(41, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::cipher_usage);
    const Item block = kit::get_block(s, id, KeyFormatType::Raw);
    expect_format(block, KeyFormatType::Raw);
    ensure(kit::same(kit::block_bytes(block), material), "Get returned other key material");
    const kit::Exported out = kit::export_object(
        s, ExportRequest{.unique_identifier = Id::of(id), .key_format_type = KeyFormatType::Raw});
    const auto bytes = kit::key_bytes(s, out.object);
    ensure(
        kit::same(bytes, material), [&] { return "Export returned " + kit::describe(out.object); });
}

void transparent_symmetric_generated(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    const auto raw = kit::get_bytes(s, id);
    const Item block = kit::get_block(s, id, KeyFormatType::TransparentSymmetricKey);
    expect_format(block, KeyFormatType::TransparentSymmetricKey);
    ensure(
        kit::same(kit::block_bytes(block), raw),
        "the transparent structure holds other key material");
}

void opaque_asked_for(Session& s) {
    const std::string id = kit::create_aes(s, 256, kit::cipher_usage);
    expect_format(kit::get_block(s, id, KeyFormatType::Opaque), KeyFormatType::Opaque);
}

void secret_raw_by_default(Session& s) {
    const std::string id = register_password(s, kit::text_bytes("a password"));
    const Item got = kit::get(s, id);
    expect_object(got, Tag::SecretData);
    expect_format(kit::child(got, Tag::KeyBlock), KeyFormatType::Raw);
}

void secret_opaque(Session& s) {
    const auto secret = kit::bytes(42, 24);
    const std::string id =
        kit::register_object(s, kit::password_object(KeyFormatType::Opaque, secret), {});
    const Item got = kit::get(s, id);
    expect_object(got, Tag::SecretData);
    const Item& block = kit::child(got, Tag::KeyBlock);
    s.note(std::format("returned as {}", to_string(format_of(block))));
    ensure(kit::same(kit::block_bytes(block), secret), "Get returned another secret");
}

void symmetric_formats(Session& s) {
    constexpr ::area AREA = AREA_KEY_FORMAT;

    s.check(
        AREA, "Symmetric Key: Raw", "the default format of Get",
        "Create (AES-256); Get without Key Format Type", raw_by_default);
    s.check(
        AREA, "Symmetric Key: Raw", "Get and Export asking for the format",
        "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)",
        raw_asked_for);
    s.check(
        AREA, "Symmetric Key: Transparent Symmetric Key", "Get a key the server generated",
        "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
        transparent_symmetric_generated);
    s.also(AREA_TRANSPARENT_KEY, "Symmetric Key");
    s.check(
        AREA, "Symmetric Key: Opaque", "Get asking for the format",
        "Create (AES-256); Get (Key Format Type Opaque)", opaque_asked_for);

    s.check(
        AREA, "Secret Data: Raw", "the default format of Get",
        "Register (Secret Data, Raw); Get without Key Format Type", secret_raw_by_default);
    s.check(
        AREA, "Secret Data: Opaque", "Register in the format and Get",
        "Register (Secret Data, Opaque key block); Get", secret_opaque);
}

// ---- Key format types: RSA and EC keys

/// One check of the formats of a key of the run: of the EC pair or of the RSA one, the private
/// key or the public one, and the Key Format Type the check is about.
struct FormatCase {
    std::string row;
    bool ec;
    bool is_private;
    KeyFormatType format;

    /// Whether it is a public key in PKCS#8, which KMIP does not have.
    [[nodiscard]] bool misnamed() const { return !is_private && format == KeyFormatType::PKCS8; }

    [[nodiscard]] EVP_PKEY* key() const { return ec ? local_ec(CURVE) : local_rsa(); }

    /// Registers the key pair of the case and gives the key it is about.
    [[nodiscard]] std::string registered(Session& s) const {
        const kit::Pair pair = ec ? register_ec(s, CURVE) : register_rsa(s);
        return is_private ? pair.private_id : pair.public_id;
    }
};

/// Get without Key Format Type: the format is the one of the case.
void default_format(Session& s, const FormatCase& c) {
    get_is_key(s, c.registered(s), {}, c.format, c.is_private, c.key());
}

/// Get and Export a key in the format of the case, checking it is the local key.
void fetch_in_format(Session& s, const FormatCase& c) {
    const std::string id = c.registered(s);
    get_is_key(s, id, c.format, c.format, c.is_private, c.key());
    const kit::Exported out = kit::export_object(
        s, ExportRequest{.unique_identifier = Id::of(id), .key_format_type = c.format});
    const Item& block = kit::key_block_of(out.object);
    if (block.empty()) {
        throw Fail::wrong("Export returned no key block");
    }
    expect_format(block, c.format);
    same_key(key_of(s, block, c.is_private), c.key());
}

/// A function of local.h that encodes a key in DER.
using Encoder = bool (*)(session*, EVP_PKEY*, kmip_bytes*);

/// Register a key in the format of the case and Get it: a private key in PKCS#8, a public one in
/// X.509.
void register_in_format(Session& s, const FormatCase& c, Encoder encoder) {
    const auto algorithm = c.ec ? CryptographicAlgorithm::EC : CryptographicAlgorithm::RSA;
    const std::int32_t bits = c.ec ? 256 : 2048;
    const Item object = Item::structure(
        c.is_private ? Tag::PrivateKey : Tag::PublicKey,
        {kit::key_block(c.format, local(s, encoder, c.key()), algorithm, bits)});
    const std::string id = kit::register_object(
        s, object, kit::key_attributes(algorithm, bits, c.is_private ? SIGN : VERIFY));
    if (c.is_private) {
        get_is_key(s, id, KeyFormatType::PKCS8, KeyFormatType::PKCS8, true, c.key());
    } else {
        public_is_key(s, id, c.key());
    }
}

/// Runs the checks "Get and Export asking for the format" of a table: what
/// is sent names the format of each row. `registered` is what the
/// check registers first.
void fetch_checks(Session& s, const std::vector<FormatCase>& cases, const std::string& registered) {
    for (const FormatCase& c : cases) {
        const std::string format = to_string(c.format);
        s.check(
            AREA_KEY_FORMAT, c.row, "Get and Export asking for the format",
            std::format(
                "Register ({}); Get (Key Format Type {}); Export (the same)", registered, format),
            [&](Session& x) {
                if (c.misnamed()) {
                    of_private_keys(x, [&] { fetch_in_format(x, c); });
                } else {
                    fetch_in_format(x, c);
                }
            });
    }
}

void register_check(Session& s, const FormatCase& c, const std::string& sent, Encoder encoder) {
    s.check(AREA_KEY_FORMAT, c.row, "Register in the format and Get", sent, [&](Session& x) {
        if (c.misnamed()) {
            of_private_keys(x, [&] { register_in_format(x, c, encoder); });
        } else {
            register_in_format(x, c, encoder);
        }
    });
}

void rsa_formats(Session& s) {
    constexpr ::area AREA = AREA_KEY_FORMAT;

    const auto private_default =
        FormatCase{"RSA Private Key: PKCS#1", false, true, KeyFormatType::PKCS1};
    s.check(
        AREA, private_default.row, "the default format of Get",
        "Register (RSA private key, PKCS#8); Get without Key Format Type",
        [&](Session& x) { default_format(x, private_default); });
    const auto public_default =
        FormatCase{"RSA Public Key: PKCS#1", false, false, KeyFormatType::PKCS1};
    s.check(
        AREA, public_default.row, "the default format of Get",
        "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
        [&](Session& x) { default_format(x, public_default); });

    fetch_checks(
        s,
        {{"RSA Private Key: PKCS#1", false, true, KeyFormatType::PKCS1},
         {"RSA Private Key: PKCS#8", false, true, KeyFormatType::PKCS8},
         {"RSA Private Key: Transparent RSA Private Key", false, true,
          KeyFormatType::TransparentRSAPrivateKey}},
        "RSA private key, PKCS#8");
    fetch_checks(
        s,
        {{"RSA Public Key: PKCS#1", false, false, KeyFormatType::PKCS1},
         {"RSA Public Key: PKCS#8", false, false, KeyFormatType::PKCS8},
         {"RSA Public Key: Transparent RSA Public Key", false, false,
          KeyFormatType::TransparentRSAPublicKey},
         {"RSA Public Key: X.509", false, false, KeyFormatType::X509}},
        "RSA public key, SubjectPublicKeyInfo");

    register_check(
        s, FormatCase{"RSA Private Key: PKCS#1", false, true, KeyFormatType::PKCS1},
        "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)", local_private_key_to_der);
    register_check(
        s, FormatCase{"RSA Private Key: PKCS#8", false, true, KeyFormatType::PKCS8},
        "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)",
        local_private_key_to_pkcs8);
    register_check(
        s, FormatCase{"RSA Public Key: PKCS#1", false, false, KeyFormatType::PKCS1},
        "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)", local_public_key_to_pkcs1);
    register_check(
        s, FormatCase{"RSA Public Key: PKCS#8", false, false, KeyFormatType::PKCS8},
        "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
        local_public_key_to_der);
    register_check(
        s, FormatCase{"RSA Public Key: X.509", false, false, KeyFormatType::X509},
        "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)",
        local_public_key_to_der);
}

void compressed_point(
    Session& s, KeyCompressionType compression, std::size_t length,
    std::initializer_list<std::uint8_t> first, std::string_view wrong) {
    const kit::Pair pair = register_ec(s, CURVE);
    const GetResponse got = s.go(
        "Get",
        GetRequest{
            .unique_identifier = Id::of(pair.public_id),
            .key_format_type = KeyFormatType::TransparentECPublicKey,
            .key_compression_type = compression});
    const Item& block = kit::key_block_of(got.object);
    if (block.empty()) {
        throw Fail::wrong("no key block");
    }
    const auto point =
        transparent_with(block, KeyFormatType::TransparentECPublicKey, {Tag::QString})
        ? kit::child_bytes(kit::key_material(block), Tag::QString)
        : std::nullopt;
    ensure(
        point && point->size() == length && std::ranges::find(first, point->front()) != first.end(),
        wrong);
    same_key(public_of(s, block), local_ec(CURVE));
}

void ec_formats(Session& s) {
    constexpr ::area AREA = AREA_KEY_FORMAT;

    const auto private_default = FormatCase{
        "EC Private Key: Transparent EC Private Key", true, true,
        KeyFormatType::TransparentECPrivateKey};
    s.check(
        AREA, private_default.row, "the default format of Get",
        "Register (EC P-256 private key, PKCS#8); Get without Key Format Type",
        [&](Session& x) { default_format(x, private_default); });
    const auto public_default = FormatCase{
        "EC Public Key: Transparent EC Public Key", true, false,
        KeyFormatType::TransparentECPublicKey};
    s.check(
        AREA, public_default.row, "the default format of Get",
        "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
        [&](Session& x) { default_format(x, public_default); });

    fetch_checks(
        s,
        {{"EC Private Key: Transparent EC Private Key", true, true,
          KeyFormatType::TransparentECPrivateKey},
         {"EC Private Key: PKCS#8", true, true, KeyFormatType::PKCS8},
         {"EC Private Key: ECPrivateKey", true, true, KeyFormatType::ECPrivateKey}},
        "EC P-256 private key, PKCS#8");
    fetch_checks(
        s,
        {{"EC Public Key: Transparent EC Public Key", true, false,
          KeyFormatType::TransparentECPublicKey},
         {"EC Public Key: PKCS#8", true, false, KeyFormatType::PKCS8},
         {"EC Public Key: X.509", true, false, KeyFormatType::X509}},
        "EC P-256 public key, SubjectPublicKeyInfo");

    register_check(
        s, FormatCase{"EC Private Key: PKCS#8", true, true, KeyFormatType::PKCS8},
        "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)", local_private_key_to_pkcs8);
    register_check(
        s, FormatCase{"EC Private Key: ECPrivateKey", true, true, KeyFormatType::ECPrivateKey},
        "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)",
        local_private_key_to_der);
    register_check(
        s, FormatCase{"EC Public Key: PKCS#8", true, false, KeyFormatType::PKCS8},
        "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
        local_public_key_to_der);
    register_check(
        s, FormatCase{"EC Public Key: X.509", true, false, KeyFormatType::X509},
        "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)",
        local_public_key_to_der);

    s.check(
        AREA, "Key Compression Type: EC Public Key Type Uncompressed", "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
        "Compression Type Uncompressed)",
        [](Session& x) {
            compressed_point(
                x, KeyCompressionType::ECPublicKeyTypeUncompressed, 65, {4},
                "the point is not an uncompressed P-256 point");
        });
    s.check(
        AREA, "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
        "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "
        "Compression Type X9.62 Compressed Prime)",
        [](Session& x) {
            compressed_point(
                x, KeyCompressionType::ECPublicKeyTypeX9_62CompressedPrime, 33, {2, 3},
                "the point is not a compressed P-256 point");
        });
}

// ---- Key format types: PKCS#12 and certificates

constexpr const char* PKCS12_PASSWORD = "kmipkit-interop-password";

/// What `importPkcs12` asked for and what the server answered.
struct Imported {
    std::string asked;
    std::string imported;
};

/// Import: a PKCS#12 archive with the EC key of the run, as a Private Key
/// with `link`, its PKCS#12 Password Link.
Imported import_pkcs12(Session& s, const Bytes& archive, const Item& link) {
    const Item object = Item::structure(
        Tag::PrivateKey,
        {kit::key_block(KeyFormatType::PKCS12, archive, CryptographicAlgorithm::EC, 256)});
    const auto attributes = Attributes{}.add_item(link);
    const std::string asked = s.name();
    const ImportResponse answer = s.go(
        "Import",
        ImportRequest{
            .unique_identifier = Id::of(asked),
            .object_type = ObjectType::PrivateKey,
            .attributes = attributes,
            .object = object});
    const std::string imported = answer.unique_identifier.text;
    s.track(imported);
    return Imported{asked, imported};
}

void pkcs12_import(Session& s) {
    const auto archive = local(s, local_pkcs12, local_ec(CURVE), PKCS12_PASSWORD);
    const std::string secret = register_password(s, kit::text_bytes(PKCS12_PASSWORD));
    const Imported ids = import_pkcs12(
        s, archive, Structures::link(LinkType::PKCS12PasswordLink, secret, s.version()));
    // Cosmian KMS also makes a public key, which no Link of the private
    // key names: "<identifier>_pk".
    if (s.server_is("cosmian")) {
        s.track(std::format("{}_pk", ids.asked));
    }
    get_is_key(s, ids.imported, KeyFormatType::PKCS8, {}, true, local_ec(CURVE));
    // In 2.x both are in Link.
    std::vector<Tag> tags = {kit::link_tag(s, LinkType::PKCS12CertificateLink)};
    if (const Tag other = kit::link_tag(s, LinkType::CertificateLink); other != tags[0]) {
        tags.push_back(other);
    }
    const std::vector<Item> links = kit::attributes(s, ids.imported, tags);
    s.note("links of the private key: " + kit::items_line(links));
    std::optional<std::string> certificate;
    for (const Item& link : links) {
        const auto linked = Structures::linked_object_of(link);
        if (!linked || linked == secret) {
            continue;
        }
        s.track(*linked);
        const auto type = Structures::link_type_of(link);
        if (type == LinkType::PKCS12CertificateLink || type == LinkType::CertificateLink) {
            certificate = linked;
        }
    }
    ensure(certificate.has_value(), [&] {
        return "the private key has no link to its certificate: " + kit::items_line(links);
    });
    const Bytes expected = local(s, local_pkcs12_certificate, archive, PKCS12_PASSWORD);
    ensure(
        get_certificate(s, *certificate).der == expected,
        "the certificate it links to is not the one of the archive");
}

void pkcs12_import_cosmian(Session& s) {
    const auto archive = local(s, local_pkcs12, local_ec(CURVE), PKCS12_PASSWORD);
    const Imported ids = import_pkcs12(
        s, archive, kit::make_link(s, LinkType::PKCS12PasswordLink, PKCS12_PASSWORD));
    s.track(std::format("{}_pk", ids.asked));
    for (const Item& link : kit::attributes(s, ids.imported, {Tag::Link})) {
        const auto linked = Structures::linked_object_of(link);
        if (linked) {
            s.track(*linked);
        }
    }
    get_is_key(s, ids.imported, KeyFormatType::PKCS8, {}, true, local_ec(CURVE));
}

void verify_with_certificate(Session& s) {
    EVP_PKEY* key = local_rsa();
    const auto der = local(s, local_certificate, key, "kmipkit-interop-verify");
    const std::string id = kit::register_object(
        s, certificate_object(der), Attributes{}.usage(CryptographicUsageMask::Verify));
    // A server may or may not have certificates activated: either is fine.
    try {
        kit::activate(s, id);
    } catch (const Fail&) {
        // Forgiven.
    }
    const auto data = kit::text_bytes("verified with a certificate");
    const auto signature =
        local(s, local_sign, key, HashingAlgorithm::SHA256, LOCAL_RSA_PKCS1, data);
    const auto verify = [&](const std::string& step, const Bytes& signed_data) {
        return s
            .go(step,
                SignatureVerifyRequest{
                    .unique_identifier = Id::of(id),
                    .cryptographic_parameters = kit::padded(
                        CryptographicAlgorithm::RSA, PaddingMethod::PKCS1V1_5,
                        HashingAlgorithm::SHA256),
                    .data = OperationData::of(signed_data),
                    .signature_data = signature})
            .validity_indicator;
    };
    const auto validity = verify("Signature Verify", data);
    ensure(validity == ValidityIndicator::Valid, [&] {
        return "a valid signature gives " + maybe_enum(validity);
    });
    const std::string what = "Signature Verify of altered data";
    expect_invalid(s, what, [&] { return verify(what, kit::text_bytes("something else")); });
}

void other_formats(Session& s) {
    constexpr ::area AREA = AREA_KEY_FORMAT;

    s.check(
        AREA, "Private Key: PKCS#12", "Import an archive with a key and its certificate",
        "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link "
        "PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate "
        "it links to, which must be the one of the archive",
        pkcs12_import);
    // The way Cosmian KMS documents: only against it (--vendor cosmian).
    if (s.server_is("cosmian")) {
        s.check(
            AREA, "Private Key: PKCS#12",
            "Import with the password in the link, as Cosmian documents",
            "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked "
            "Object Identifier is the password itself); Get",
            pkcs12_import_cosmian);
    }

    // Verifying with the registered certificate shows the server reads
    // the key inside an X.509 certificate.
    s.check(
        AREA, "Certificate: X.509", "Signature Verify with a registered certificate",
        "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature "
        "Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data)",
        verify_with_certificate);
}

} // namespace

} // namespace kmipkit::verify

void checks_objects(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    object_types(s);
    base_objects(s);
    transparent_keys(s);
    symmetric_formats(s);
    rsa_formats(s);
    ec_formats(s);
    other_formats(s);
}
