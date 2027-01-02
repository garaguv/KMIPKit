/*
 * Algorithms: keys, encryption, signatures, MACs, hashes, derivation and
 * wrapping, compared with what OpenSSL computes here. The counterpart of
 * ../c/checks_algorithms.c: the same checks, in the same order.
 */

#include "checks.hpp"

#include <openssl/objects.h>

namespace kmipkit::verify {

namespace {

const auto SIGN = CryptographicUsageMask::Sign;
const auto VERIFY = CryptographicUsageMask::Verify;

// ---- Small helpers

using kit::same;

/// The `length` bytes of `bytes` after the first `from`.
Bytes slice(std::span<const std::uint8_t> bytes, std::size_t from, std::size_t length) {
    const auto part = bytes.subspan(from, length);
    return Bytes(part.begin(), part.end());
}

/// A Validity Indicator of a response as the Rust verifier prints it.
std::string validity_text(std::optional<ValidityIndicator> indicator) {
    if (!indicator) {
        return "None";
    }
    switch (*indicator) {
    case ValidityIndicator::Valid:
        return "Some(Valid)";
    case ValidityIndicator::Invalid:
        return "Some(Invalid)";
    case ValidityIndicator::Unknown:
        return "Some(Unknown)";
    default:
        return std::format("Some(Unknown({}))", to_raw(*indicator));
    }
}

/// What a check does when the server may either answer Invalid or refuse: a refusal is noted,
/// with `what` naming what was verified, and the check goes on. `request` gives the Validity
/// Indicator of the answer.
template <std::invocable Request>
void invalid_or_refused(Session& s, const Request& request, const std::string& what) {
    std::optional<ValidityIndicator> indicator;
    try {
        indicator = request();
    } catch (const Fail& f) {
        s.note(std::format("{} is refused with {} instead of answered Invalid", what, f.refusal()));
        return;
    }
    ensure(indicator == ValidityIndicator::Invalid, [&] {
        return std::format("{} gives {}", what, validity_text(indicator));
    });
}

// ---- Create

struct GeneratedKey {
    std::string row;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    CryptographicUsageMask usage;
};

const std::vector<GeneratedKey> GENERATED_KEYS = {
    {"AES-128", CryptographicAlgorithm::AES, 128, kit::cipher_usage},
    {"AES-192", CryptographicAlgorithm::AES, 192, kit::cipher_usage},
    {"AES-256", CryptographicAlgorithm::AES, 256, kit::cipher_usage},
    {"AES-512 (for XTS)", CryptographicAlgorithm::AES, 512, kit::cipher_usage},
    {"ChaCha20-256", CryptographicAlgorithm::ChaCha20, 256, kit::cipher_usage},
    {"ChaCha20-Poly1305-256", CryptographicAlgorithm::ChaCha20Poly1305, 256, kit::cipher_usage},
    {"HMAC-SHA1", CryptographicAlgorithm::HMACSHA1, 160, kit::mac_usage},
    {"HMAC-SHA224", CryptographicAlgorithm::HMACSHA224, 224, kit::mac_usage},
    {"HMAC-SHA256", CryptographicAlgorithm::HMACSHA256, 256, kit::mac_usage},
    {"HMAC-SHA384", CryptographicAlgorithm::HMACSHA384, 384, kit::mac_usage},
    {"HMAC-SHA512", CryptographicAlgorithm::HMACSHA512, 512, kit::mac_usage},
    {"HMAC-SHA3-256", CryptographicAlgorithm::HMACSHA3_256, 256, kit::mac_usage},
    {"HMAC-SHA3-512", CryptographicAlgorithm::HMACSHA3_512, 512, kit::mac_usage},
    // The length the test cases of the standard give a three-key 3DES
    // key (SKFF-M-4-21 and the others of the kind).
    {"3DES-168", CryptographicAlgorithm::TripleDES, 168, kit::cipher_usage},
    {"Camellia-256", CryptographicAlgorithm::Camellia, 256, kit::cipher_usage},
    {"ARIA-256", CryptographicAlgorithm::ARIA, 256, kit::cipher_usage},
    {"SM4-128", CryptographicAlgorithm::SM4, 128, kit::cipher_usage},
    {"Twofish-256", CryptographicAlgorithm::Twofish, 256, kit::cipher_usage}};

void create_and_get(Session& s, const GeneratedKey& wanted) {
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(wanted.algorithm)
                                .cryptographic_length(wanted.bits)
                                .usage(wanted.usage)
                                .name(s.name());
    const std::string id =
        s.go("Create",
             CreateRequest{.object_type = ObjectType::SymmetricKey, .attributes = attributes})
            .unique_identifier.text;
    s.track(id);

    const auto key = kit::get_bytes(s, id);
    ensure(kit::key_bits(wanted.algorithm, key.size()) == wanted.bits, [&] {
        return std::format("the key has {} bits", key.size() * 8);
    });
    const std::vector<Item> found =
        kit::attributes(s, id, {Tag::CryptographicAlgorithm, Tag::CryptographicLength});
    const Item algorithm = Item::enumeration(Tag::CryptographicAlgorithm, wanted.algorithm);
    const Item length = Item::integer(Tag::CryptographicLength, wanted.bits);
    ensure(kit::items_contain(found, algorithm) && kit::items_contain(found, length), [&] {
        return "the attributes are " + kit::items_line(found);
    });
}

void key_generation(Session& s) {
    for (const GeneratedKey& key : GENERATED_KEYS) {
        const std::string sent = std::format(
            "Create (Symmetric Key, {}, {}); Get; Get Attributes (Cryptographic Algorithm, "
            "Cryptographic Length)",
            to_string(key.algorithm), key.bits);
        // [key-generation/create]
        // The server makes a key of that algorithm: Get gives as many bytes as its length says, and
        // its attributes are those that were asked for.
        // It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
        // KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
        // Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
        // It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
        // CryptographicLength, CryptographicUsageMask):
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
        //     </Attributes>
        //   </RequestPayload>
        s.check(AREA_KEY_GENERATION, key.row, "Create and Get", sent, [&](Session& x) {
            create_and_get(x, key);
        });
    }
}

// ---- Create Key Pair

/// What the public key of a generated pair must be.
enum class PairKind {
    /// `expected` is the number of bits.
    Rsa,
    /// `expected` is the OpenSSL NID of the curve.
    Ec,
    /// `expected` is the OpenSSL identifier of the key type.
    Other,
    /// `expected` is the number of bits.
    Dsa,
    /// `expected` is the number of bits.
    Dh,
    /// An algorithm this OpenSSL may not have: `expected` is its place in SPKIS.
    Spki,
};

/// FIPS 203, 204 and 205, with the object identifiers NIST gives them: the places in SPKIS.
enum SpkiPlace {
    SPKI_ML_KEM_512,
    SPKI_ML_KEM_768,
    SPKI_ML_KEM_1024,
    SPKI_ML_DSA_44,
    SPKI_ML_DSA_65,
    SPKI_ML_DSA_87,
    SPKI_SLH_DSA_SHA2_128S
};

const std::vector<Spki> SPKIS = {
    {{0x30, 0x82, 0x03, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x04, 0x01, 0x03, 0x82, 0x03, 0x21, 0x00},
     800},
    {{0x30, 0x82, 0x04, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x04, 0x02, 0x03, 0x82, 0x04, 0xA1, 0x00},
     1184},
    {{0x30, 0x82, 0x06, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x04, 0x03, 0x03, 0x82, 0x06, 0x21, 0x00},
     1568},
    {{0x30, 0x82, 0x05, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00},
     1312},
    {{0x30, 0x82, 0x07, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xA1, 0x00},
     1952},
    {{0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00},
     2592},
    {{0x30, 0x30, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
      0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03, 0x21, 0x00},
     32}};

/// An OpenSSL key type as the Rust verifier prints it.
std::string key_type_text(std::int32_t type) {
    return std::format("Id({})", type);
}

struct KeyPairCase {
    std::string row;
    std::string variant;
    CryptographicAlgorithm algorithm;
    bool by_value;
    std::int32_t bits;
    RecommendedCurve curve;
    PairKind kind;
    std::int32_t expected;
};

const std::string BY_VALUE = "by the KMIP 3.0 value, in this version's message";

const std::vector<KeyPairCase> KEY_PAIRS = {
    {"RSA-1024", "RSA", CryptographicAlgorithm::RSA, false, 1024, {}, PairKind::Rsa, 1024},
    {"RSA-2048", "RSA", CryptographicAlgorithm::RSA, false, 2048, {}, PairKind::Rsa, 2048},
    {"RSA-3072", "RSA", CryptographicAlgorithm::RSA, false, 3072, {}, PairKind::Rsa, 3072},
    {"RSA-4096", "RSA", CryptographicAlgorithm::RSA, false, 4096, {}, PairKind::Rsa, 4096},
    {"EC P-192", "EC", CryptographicAlgorithm::EC, false, 192, RecommendedCurve::P192, PairKind::Ec,
     NID_X9_62_prime192v1},
    {"EC P-224", "EC", CryptographicAlgorithm::EC, false, 224, RecommendedCurve::P224, PairKind::Ec,
     NID_secp224r1},
    {"EC P-256", "EC", CryptographicAlgorithm::EC, false, 256, RecommendedCurve::P256, PairKind::Ec,
     NID_X9_62_prime256v1},
    {"EC P-256", "ECDSA", CryptographicAlgorithm::ECDSA, false, 256, RecommendedCurve::P256,
     PairKind::Ec, NID_X9_62_prime256v1},
    {"EC P-256", "ECDH", CryptographicAlgorithm::ECDH, false, 256, RecommendedCurve::P256,
     PairKind::Ec, NID_X9_62_prime256v1},
    {"EC P-256",
     "EC, the curve implied by the length",
     CryptographicAlgorithm::EC,
     false,
     256,
     {},
     PairKind::Ec,
     NID_X9_62_prime256v1},
    {"EC P-384", "EC", CryptographicAlgorithm::EC, false, 384, RecommendedCurve::P384, PairKind::Ec,
     NID_secp384r1},
    {"EC P-521", "EC", CryptographicAlgorithm::EC, false, 521, RecommendedCurve::P521, PairKind::Ec,
     NID_secp521r1},
    {"EC secp256k1", "EC", CryptographicAlgorithm::EC, false, 256, RecommendedCurve::SECP256K1,
     PairKind::Ec, NID_secp256k1},
    {"EC brainpoolP256r1", "EC", CryptographicAlgorithm::EC, false, 256,
     RecommendedCurve::BRAINPOOLP256R1, PairKind::Ec, NID_brainpoolP256r1},
    {"X25519", "ECDH with CURVE25519", CryptographicAlgorithm::ECDH, false, 256,
     RecommendedCurve::CURVE25519, PairKind::Other, EVP_PKEY_X25519},
    {"X25519", "EC with CURVE25519", CryptographicAlgorithm::EC, false, 256,
     RecommendedCurve::CURVE25519, PairKind::Other, EVP_PKEY_X25519},
    {"X448", "ECDH with CURVE448", CryptographicAlgorithm::ECDH, false, 448,
     RecommendedCurve::CURVE448, PairKind::Other, EVP_PKEY_X448},
    {"Ed25519",
     "Cryptographic Algorithm Ed25519",
     CryptographicAlgorithm::Ed25519,
     false,
     256,
     {},
     PairKind::Other,
     EVP_PKEY_ED25519},
    {"Ed25519", "Cryptographic Algorithm Ed25519 with CURVE25519", CryptographicAlgorithm::Ed25519,
     false, 256, RecommendedCurve::CURVE25519, PairKind::Other, EVP_PKEY_ED25519},
    {"Ed448",
     "Cryptographic Algorithm Ed448",
     CryptographicAlgorithm::Ed448,
     false,
     456,
     {},
     PairKind::Other,
     EVP_PKEY_ED448},
    {"DSA-2048", "DSA", CryptographicAlgorithm::DSA, false, 2048, {}, PairKind::Dsa, 2048},
    {"DH-2048", "DH", CryptographicAlgorithm::DH, false, 2048, {}, PairKind::Dh, 2048},
    {"ML-KEM-512",
     "by name",
     CryptographicAlgorithm::MLKEM512,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_512},
    {"ML-KEM-512",
     BY_VALUE,
     CryptographicAlgorithm::MLKEM512,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_512},
    {"ML-KEM-768",
     "by name",
     CryptographicAlgorithm::MLKEM768,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_768},
    {"ML-KEM-768",
     BY_VALUE,
     CryptographicAlgorithm::MLKEM768,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_768},
    {"ML-KEM-1024",
     "by name",
     CryptographicAlgorithm::MLKEM1024,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_1024},
    {"ML-KEM-1024",
     BY_VALUE,
     CryptographicAlgorithm::MLKEM1024,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_KEM_1024},
    {"ML-DSA-44",
     "by name",
     CryptographicAlgorithm::MLDSA44,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_44},
    {"ML-DSA-44",
     BY_VALUE,
     CryptographicAlgorithm::MLDSA44,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_44},
    {"ML-DSA-65",
     "by name",
     CryptographicAlgorithm::MLDSA65,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_65},
    {"ML-DSA-65",
     BY_VALUE,
     CryptographicAlgorithm::MLDSA65,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_65},
    {"ML-DSA-87",
     "by name",
     CryptographicAlgorithm::MLDSA87,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_87},
    {"ML-DSA-87",
     BY_VALUE,
     CryptographicAlgorithm::MLDSA87,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_ML_DSA_87},
    {"SLH-DSA-SHA2-128s",
     "by name",
     CryptographicAlgorithm::SLHDSASHA2_128s,
     false,
     0,
     {},
     PairKind::Spki,
     SPKI_SLH_DSA_SHA2_128S},
    {"SLH-DSA-SHA2-128s",
     BY_VALUE,
     CryptographicAlgorithm::SLHDSASHA2_128s,
     true,
     0,
     {},
     PairKind::Spki,
     SPKI_SLH_DSA_SHA2_128S}};

void create_key_pair(Session& s, const KeyPairCase& pair) {
    CryptographicUsageMask private_usage = SIGN;
    CryptographicUsageMask public_usage = VERIFY;
    if (pair.kind == PairKind::Other &&
        (pair.expected == EVP_PKEY_X25519 || pair.expected == EVP_PKEY_X448)) {
        private_usage = CryptographicUsageMask::Decrypt;
        public_usage = CryptographicUsageMask::Encrypt;
    } else if (pair.kind == PairKind::Dh) {
        private_usage = public_usage = CryptographicUsageMask::KeyAgreement;
    } else if (pair.kind == PairKind::Spki && pair.expected <= SPKI_ML_KEM_1024) {
        private_usage = kem_private_usage;
        public_usage = kem_public_usage;
    }
    const kit::Pair created = kit::create_key_pair(
        s,
        {.algorithm = pair.algorithm,
         .bits = pair.bits,
         .curve = pair.curve,
         .private_usage = private_usage,
         .public_usage = public_usage,
         .by_value = pair.by_value});
    expect_link(s, created.private_id, LinkType::PublicKeyLink, created.public_id);
    expect_link(s, created.public_id, LinkType::PrivateKeyLink, created.private_id);
    const Bytes der = kit::public_key_info(s, created.public_id);
    if (pair.kind == PairKind::Spki) {
        const Spki& wanted = SPKIS[static_cast<std::size_t>(pair.expected)];
        ensure(
            der.size() == wanted.start.size() + wanted.key_bytes &&
                std::equal(wanted.start.begin(), wanted.start.end(), der.begin()),
            [&] {
                return std::format(
                    "the public key is not a SubjectPublicKeyInfo of {}: {}", pair.row,
                    kit::hex(der));
            });
        return;
    }
    EVP_PKEY* key = local_public_key_from_der(s.raw(), local_argument(der));
    if (key == nullptr) {
        throw Fail::wrong(
            std::format("OpenSSL cannot read the public key: {}", local_reason(s.raw())));
    }
    const int type = EVP_PKEY_get_base_id(key);
    const auto expect_bits = [&](bool right_type) {
        ensure(right_type && EVP_PKEY_get_bits(key) == pair.expected, [&] {
            return std::format(
                "the public key is {} of {} bits", key_type_text(type), EVP_PKEY_get_bits(key));
        });
    };
    switch (pair.kind) {
    case PairKind::Rsa:
        expect_bits(type == EVP_PKEY_RSA);
        break;
    case PairKind::Dsa:
        expect_bits(type == EVP_PKEY_DSA);
        break;
    case PairKind::Dh:
        expect_bits(type == EVP_PKEY_DH || type == EVP_PKEY_DHX);
        break;
    case PairKind::Ec: {
        const int curve = local_curve(key);
        ensure(curve == pair.expected, [&] {
            return std::format(
                "the public key is {} on {}", key_type_text(type),
                curve == NID_undef ? "None" : std::format("Some(Nid({}))", curve));
        });
        break;
    }
    case PairKind::Other:
        ensure(type == pair.expected, [&] {
            return std::format(
                "the public key is {}, expected {}", key_type_text(type),
                key_type_text(pair.expected));
        });
        break;
    case PairKind::Spki: // compared above
        break;
    }
}

void key_pairs(Session& s) {
    for (const KeyPairCase& pair : KEY_PAIRS) {
        const std::string algorithm = pair.by_value
            ? std::format("0x{:08X}", to_raw(pair.algorithm))
            : to_string(pair.algorithm);
        std::string sent = "Create Key Pair (Cryptographic Algorithm " + algorithm;
        if (pair.bits != 0) {
            sent += ", Cryptographic Length ";
            sent += std::to_string(pair.bits);
        }
        if (kit::given(pair.curve)) {
            sent += ", Recommended Curve ";
            sent += to_string(pair.curve);
        }
        sent += "); Get the public key (PKCS#8); Get Attributes (Link)";
        // [key-pairs/create]
        // The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
        // reads the public one as a key of that algorithm, length or curve.
        // It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and
        // more.
        // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
        // Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
        // It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
        // CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and
        // more):
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="1024"/>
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
        s.check(AREA_KEY_PAIR, pair.row, pair.variant, sent, [&](Session& x) {
            create_key_pair(x, pair);
        });
    }
}

// ---- Encrypt and Decrypt

/// A symmetric cipher to check against OpenSSL's (`local` null: none).
struct Symmetric {
    std::string row;
    std::string variant;
    CryptographicAlgorithm key_algorithm;
    std::size_t key_bytes;
    CryptographicAlgorithm algorithm;
    BlockCipherMode mode;
    PaddingMethod padding;
    std::size_t iv_bytes;
    std::size_t plaintext_bytes;
    const EVP_CIPHER* (*local)();
    bool pads;
    bool aead;

    [[nodiscard]] Item parameters() const {
        return kit::mode(algorithm, mode, padding);
    }
};

const auto AES = CryptographicAlgorithm::AES;

/*
 * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
 * Change: a Block Cipher Mode value outside the standard, tried only against
 *   that product (--vendor cosmian).
 *   It is BlockCipherModeGCMSIV in the table below.
 * Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
 *   Cosmian KMS adds for it.
 * Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
 *   from 0x80000000 are extensions.
 */
const std::vector<Symmetric> SYMMETRIC = {
    {"AES-GCM",
     "AES-128",
     AES,
     16,
     AES,
     BlockCipherMode::GCM,
     {},
     12,
     45,
     EVP_aes_128_gcm,
     false,
     true},
    {"AES-GCM",
     "AES-192",
     AES,
     24,
     AES,
     BlockCipherMode::GCM,
     {},
     12,
     45,
     EVP_aes_192_gcm,
     false,
     true},
    {"AES-GCM",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::GCM,
     {},
     12,
     45,
     EVP_aes_256_gcm,
     false,
     true},
    {"AES-CBC (PKCS#5 padding)", "AES-256", AES, 32, AES, BlockCipherMode::CBC,
     PaddingMethod::PKCS5, 16, 45, EVP_aes_256_cbc, true, false},
    {"AES-CBC (PKCS#5 padding)", "AES-128", AES, 16, AES, BlockCipherMode::CBC,
     PaddingMethod::PKCS5, 16, 45, EVP_aes_128_cbc, true, false},
    {"AES-CBC (no padding)", "AES-256, Padding Method None", AES, 32, AES, BlockCipherMode::CBC,
     PaddingMethod::None, 16, 48, EVP_aes_256_cbc, false, false},
    {"AES-CBC (PKCS#5 padding)",
     "AES-256, no Padding Method: the server pads (the standard gives no default)",
     AES,
     32,
     AES,
     BlockCipherMode::CBC,
     {},
     16,
     48,
     EVP_aes_256_cbc,
     true,
     false},
    {"AES-ECB", "AES-256, Padding Method None", AES, 32, AES, BlockCipherMode::ECB,
     PaddingMethod::None, 0, 48, EVP_aes_256_ecb, false, false},
    {"AES-ECB", "AES-256, PKCS5", AES, 32, AES, BlockCipherMode::ECB, PaddingMethod::PKCS5, 0, 45,
     EVP_aes_256_ecb, true, false},
    {"AES-CTR",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::CTR,
     {},
     16,
     45,
     EVP_aes_256_ctr,
     false,
     false},
    {"AES-CFB",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::CFB,
     {},
     16,
     45,
     EVP_aes_256_cfb128,
     false,
     false},
    {"AES-OFB",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::OFB,
     {},
     16,
     45,
     EVP_aes_256_ofb,
     false,
     false},
    {"AES-CCM",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::CCM,
     {},
     12,
     45,
     EVP_aes_256_ccm,
     false,
     true},
    {"AES-XTS",
     "a 512-bit key",
     AES,
     64,
     AES,
     BlockCipherMode::XTS,
     {},
     16,
     48,
     EVP_aes_256_xts,
     false,
     false},
    {"AES-XTS",
     "a 256-bit key",
     AES,
     32,
     AES,
     BlockCipherMode::XTS,
     {},
     16,
     48,
     EVP_aes_128_xts,
     false,
     false},
    {"AES-GCM-SIV",
     "AES-256, Cosmian's Block Cipher Mode 0x80000002",
     AES,
     32,
     AES,
     vendors::cosmian::BlockCipherMode::GCMSIV,
     {},
     12,
     45,
     nullptr,
     false,
     true},
    {"AES Key Wrap (RFC 3394) as a mode of Encrypt",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::NISTKeyWrap,
     {},
     0,
     32,
     nullptr,
     false,
     false},
    {"AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
     "AES-256",
     AES,
     32,
     AES,
     BlockCipherMode::AESKeyWrapPadding,
     {},
     0,
     20,
     nullptr,
     false,
     false},
    {"ChaCha20-Poly1305",
     "a ChaCha20-Poly1305 key",
     CryptographicAlgorithm::ChaCha20Poly1305,
     32,
     CryptographicAlgorithm::ChaCha20Poly1305,
     {},
     {},
     12,
     45,
     EVP_chacha20_poly1305,
     false,
     true},
    {"ChaCha20-Poly1305",
     "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
     CryptographicAlgorithm::ChaCha20,
     32,
     CryptographicAlgorithm::ChaCha20Poly1305,
     {},
     {},
     12,
     45,
     EVP_chacha20_poly1305,
     false,
     true},
    {"ChaCha20",
     "a 12-byte nonce (RFC 8439)",
     CryptographicAlgorithm::ChaCha20,
     32,
     CryptographicAlgorithm::ChaCha20,
     {},
     {},
     12,
     45,
     EVP_chacha20,
     false,
     false},
    {"ChaCha20",
     "an 8-byte nonce (the original ChaCha20)",
     CryptographicAlgorithm::ChaCha20,
     32,
     CryptographicAlgorithm::ChaCha20,
     {},
     {},
     8,
     45,
     EVP_chacha20,
     false,
     false},
    {"3DES-CBC", "a 192-bit key, PKCS5", CryptographicAlgorithm::TripleDES, 24,
     CryptographicAlgorithm::TripleDES, BlockCipherMode::CBC, PaddingMethod::PKCS5, 8, 45,
     EVP_des_ede3_cbc, true, false}};

/// What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data of
/// symmetric_cipher(): computed with OpenSSL 3.5, since older ones do not have it.
const Sealed GCM_SIV = {
    {0x8A, 0xE9, 0x23, 0xE8, 0xEE, 0x2F, 0x12, 0x45, 0x62, 0x11, 0x55, 0x70, 0x17, 0x70, 0xE4,
     0xA8, 0xEA, 0x18, 0x1D, 0x1C, 0x92, 0x84, 0xFF, 0x68, 0x1B, 0x79, 0xCC, 0x15, 0x9B, 0x6E,
     0x10, 0x28, 0xF6, 0xC6, 0x92, 0xE9, 0x98, 0x89, 0x8C, 0x38, 0x95, 0x07, 0x70, 0x25, 0x4E},
    {0x75, 0xDB, 0x0F, 0xD5, 0xE1, 0x61, 0x9D, 0x83, 0x1E, 0x48, 0xED, 0x14, 0xC7, 0x24, 0x5D,
     0x44}};

/// What OpenSSL makes of the plaintext of a check: no tag if the cipher has none.
Sealed expected_of(
    Session& s, const Symmetric& cipher, const Bytes& key, const Bytes& iv,
    const Bytes& plaintext) {
    if (cipher.local != nullptr && cipher.aead) {
        return seal(s, cipher.local(), key, iv, {}, plaintext);
    }
    if (cipher.local != nullptr) {
        Bytes local_iv = iv;
        if (cipher.row == "ChaCha20") {
            // OpenSSL's ChaCha20 takes the block counter, zero, in front of the nonce.
            local_iv.insert(local_iv.begin(), 16 - iv.size(), std::uint8_t{0});
        }
        return Sealed{
            local(s, local_crypt, cipher.local(), true, key, local_iv, plaintext, cipher.pads), {}};
    }
    if (cipher.mode == BlockCipherMode::NISTKeyWrap ||
        cipher.mode == BlockCipherMode::AESKeyWrapPadding) {
        const bool padded = cipher.mode == BlockCipherMode::AESKeyWrapPadding;
        return Sealed{local(s, local_aes_wrap, key, plaintext, padded), {}};
    }
    return GCM_SIV;
}

void symmetric_cipher(Session& s, const Symmetric& cipher) {
    const Bytes material = kit::bytes(50, cipher.key_bytes);
    const std::string id =
        kit::register_symmetric(s, cipher.key_algorithm, material, kit::cipher_usage);
    const Bytes plaintext = kit::bytes(51, cipher.plaintext_bytes);
    const Bytes iv = kit::bytes(52, cipher.iv_bytes);
    const std::optional<Bytes> sent_iv = iv.empty() ? std::nullopt : std::optional(iv);
    const Item parameters = cipher.parameters();

    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(plaintext),
            .iv_counter_nonce = sent_iv});
    if (!encrypted.data) {
        throw Fail::wrong("no Data");
    }
    const Bytes ciphertext = encrypted.data->bytes();
    const std::optional<Bytes> tag = encrypted.authenticated_encryption_tag;
    ensure(!cipher.aead || tag.has_value(), "no Authenticated Encryption Tag in the response");
    ensure(
        !encrypted.iv_counter_nonce || same(encrypted.iv_counter_nonce, iv),
        "the response has another IV/Counter/Nonce than the request");

    // The server's ciphertext is the one OpenSSL computes.
    const Sealed expected = expected_of(s, cipher, material, iv, plaintext);
    ensure(same(ciphertext, expected.ciphertext), [&] {
        return std::format(
            "the ciphertext ({}) is not the one OpenSSL computes ({})", kit::hex(ciphertext),
            kit::hex(expected.ciphertext));
    });
    ensure(!cipher.aead || same(tag, expected.tag), "the tag is not the one OpenSSL computes");

    // And the server decrypts it.
    const DecryptResponse decrypted = s.go(
        "Decrypt",
        DecryptRequest{
            .unique_identifier = Id::of(id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(expected.ciphertext),
            .iv_counter_nonce = sent_iv,
            .authenticated_encryption_tag = tag});
    ensure(same(decrypted.data, plaintext), "Decrypt returned other data");
}

void gcm_without_tag_length(Session& s) {
    const Bytes material = kit::bytes(50, 32);
    const std::string id = kit::register_symmetric(s, AES, material, kit::cipher_usage);
    const Bytes plaintext = kit::bytes(51, 45);
    Bytes iv = kit::bytes(52, 12);
    Sealed expected = seal(s, EVP_aes_256_gcm(), material, iv, {}, plaintext);
    const auto encrypt = [&](const std::optional<std::int32_t>& tag_length) {
        const CryptographicParameters parameters{
            .block_cipher_mode = BlockCipherMode::GCM,
            .cryptographic_algorithm = AES,
            .tag_length = tag_length};
        return s.go(
            "Encrypt",
            EncryptRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_parameters = parameters.to_item(),
                .data = OperationData::of(plaintext),
                .iv_counter_nonce = iv});
    };
    // Without this, a server that has no AES-GCM would pass.
    const EncryptResponse whole = encrypt(16);
    ensure(
        same(whole.data, expected.ciphertext) &&
            whole.authenticated_encryption_tag == expected.tag,
        "with a Tag Length, it is not what OpenSSL computes");
    // A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
    iv = kit::bytes(53, 12);
    expected = seal(s, EVP_aes_256_gcm(), material, iv, {}, plaintext);
    EncryptResponse encrypted;
    try {
        encrypted = encrypt({});
    } catch (const Fail& fail) {
        s.note(std::format(
            "refused with {}: KMIP 2.1 (4.16) says that it SHALL be provided", fail.refusal()));
        return;
    }
    const Bytes tag = encrypted.authenticated_encryption_tag.value_or(Bytes{});
    s.note(std::format("the server takes it, with a tag of {} bytes", tag.size()));
    ensure(
        same(encrypted.data, expected.ciphertext),
        "the ciphertext is not the one OpenSSL computes");
    ensure(tag.size() >= 4 && tag.size() <= expected.tag.size() &&
               std::equal(tag.begin(), tag.end(), expected.tag.begin()),
           "the tag is not the one OpenSSL computes");
}

void symmetric_encryption(Session& s) {
    for (const Symmetric& cipher : SYMMETRIC) {
        // KMIP has no Block Cipher Mode for GCM-SIV.
        const ::area area = cipher.row == "AES-GCM-SIV" ? AREA_VENDOR_COSMIAN : AREA_ENCRYPTION;
        std::string sent;
        sent += "Register (";
        sent += to_string(cipher.key_algorithm);
        sent += " key of ";
        sent += std::to_string(kit::key_bits(cipher.key_algorithm, cipher.key_bytes));
        sent += " bits); Activate; Encrypt (";
        sent += "Cryptographic Algorithm ";
        sent += to_string(cipher.algorithm);
        if (kit::given(cipher.mode)) {
            sent += ", Block Cipher Mode ";
            sent += to_string(cipher.mode);
        }
        if (kit::given(cipher.padding)) {
            sent += ", Padding Method ";
            sent += to_string(cipher.padding);
        }
        sent += ", IV/Counter/Nonce of ";
        sent += std::to_string(cipher.iv_bytes);
        sent += " bytes, ";
        sent += std::to_string(cipher.plaintext_bytes);
        sent += " bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext";
        // [encryption/symmetric]
        // With a key that was registered, the server encrypts what OpenSSL gives with the same key,
        // IV and data, and decrypts it again.
        // It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC
        // (PKCS#5 padding): AES-256 | and more.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
        // CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(45 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
        //   </RequestPayload>
        s.check(area, cipher.row, cipher.variant, sent, [&](Session& x) {
            symmetric_cipher(x, cipher);
        });
    }
    // What a server does then says something of it, and is no failure.
    // [encryption/aes-gcm]
    // With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
    // Without it, which KMIP says has to be given with GCM, it refuses, or gives the same
    // ciphertext and that tag, whole or its start.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(45 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
    //   </RequestPayload>
    s.check(
        AREA_ENCRYPTION, "AES-GCM", "AES-256, without Tag Length",
        "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag "
        "Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the "
        "ciphertext and the tag are those OpenSSL computes",
        gcm_without_tag_length);
}

/// Encrypts with one key and decrypts with the other, on the server.
void round_trip(
    Session& s, const std::string& encryption_key, const std::string& decryption_key,
    const std::optional<Item>& parameters) {
    const Bytes plaintext = kit::bytes(53, 32);
    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(encryption_key),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(plaintext)});
    if (!encrypted.data) {
        throw Fail::wrong("no Data");
    }
    ensure(!same(encrypted.data, plaintext), "the data came back as it was sent");
    const auto size = [](const std::optional<Bytes>& bytes) {
        return bytes ? std::format("{} bytes", bytes->size()) : "absent";
    };
    s.note(
        std::format(
            "{} bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce {}, tag {}",
            encrypted.data->size(), size(encrypted.iv_counter_nonce),
            size(encrypted.authenticated_encryption_tag)));
    const DecryptResponse decrypted = s.go(
        "Decrypt",
        DecryptRequest{
            .unique_identifier = Id::of(decryption_key),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(*encrypted.data),
            .iv_counter_nonce = encrypted.iv_counter_nonce,
            .authenticated_encryption_tag = encrypted.authenticated_encryption_tag});
    ensure(same(decrypted.data, plaintext), "Decrypt returned other data");
}

/// RSA parameters with a padding and a hash (zero: none).
CryptographicParameters rsa_padded(PaddingMethod padding, HashingAlgorithm hash) {
    return kit::padded_parameters(CryptographicAlgorithm::RSA, padding, hash);
}

CryptographicParameters oaep(HashingAlgorithm hash) {
    return rsa_padded(PaddingMethod::OAEP, hash);
}

/// The same parameters with nothing of the mask.
CryptographicParameters maskless(CryptographicParameters parameters) {
    parameters.mask_generator.reset();
    parameters.mask_generator_hashing_algorithm.reset();
    return parameters;
}

/// A check whose request leaves out the Mask Generator Hashing Algorithm, with SHA-256 for the
/// message. The standard says two things of it: SHA-1 (KMIP 2.1, 4.16), and SHA-256 in the test
/// case CS-AC-M-2. Either is right, and a note says which it is.
void with_either_mask(Session& s, const std::function<void(HashingAlgorithm)>& body) {
    auto hash = HashingAlgorithm::SHA1;
    try {
        body(hash);
    } catch (const Fail& fail) {
        if (!fail.was_wrong()) {
            throw;
        }
        hash = HashingAlgorithm::SHA256;
        body(hash);
    }
    s.note(std::format(
        "without a Mask Generator Hashing Algorithm this server takes {}", to_string(hash)));
}

/// A way of encrypting with RSA; `hash` is what OAEP uses locally, or zero for PKCS#1 v1.5.
struct RsaEncryption {
    std::string row;
    std::string variant;
    CryptographicParameters parameters;
    HashingAlgorithm hash;
};

const std::vector<RsaEncryption> RSA_ENCRYPTION = {
    {"RSA-OAEP", "Hashing Algorithm SHA-1", oaep(HashingAlgorithm::SHA1), HashingAlgorithm::SHA1},
    {"RSA-OAEP", "Hashing Algorithm SHA-256", oaep(HashingAlgorithm::SHA256),
     HashingAlgorithm::SHA256},
    {"RSA-OAEP", "Hashing Algorithm SHA-384", oaep(HashingAlgorithm::SHA384),
     HashingAlgorithm::SHA384},
    {"RSA-OAEP", "Hashing Algorithm SHA-512", oaep(HashingAlgorithm::SHA512),
     HashingAlgorithm::SHA512},
    {"RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsa_padded(PaddingMethod::PKCS1V1_5, {}), {}}};

/// RSA between the server and OpenSSL, in the two directions; `mask` is the hash of the mask here.
void rsa_encrypt_both_ways(Session& s, const RsaEncryption& scheme, HashingAlgorithm mask) {
    const kit::Pair pair = register_rsa(s);
    const auto plaintext = kit::bytes(54, 32);
    const EncryptResponse encrypted = s.go(
        "Encrypt",
        EncryptRequest{
            .unique_identifier = Id::of(pair.public_id),
            .cryptographic_parameters = scheme.parameters.to_item(),
            .data = OperationData::of(plaintext)});
    if (!encrypted.data) {
        throw Fail::wrong("no Data");
    }
    ensure(
        same(
            attempt(s, local_rsa_decrypt_masked, local_rsa(), scheme.hash, mask, encrypted.data->span()),
            plaintext),
        "OpenSSL cannot decrypt what the server encrypted with these parameters");
    const auto ciphertext = local(
        s, local_rsa_encrypt_masked, local_rsa(), scheme.hash, mask, plaintext);
    const DecryptResponse decrypted = s.go(
        "Decrypt",
        DecryptRequest{
            .unique_identifier = Id::of(pair.private_id),
            .cryptographic_parameters = scheme.parameters.to_item(),
            .data = OperationData::of(ciphertext)});
    ensure(same(decrypted.data, plaintext), "Decrypt returned other data");
}

void rsa_hybrid(Session& s) {
    const kit::Pair pair = register_rsa(s);
    round_trip(s, pair.public_id, pair.private_id, kit::padded(CryptographicAlgorithm::AES, {}));
}

/// A key pair the server generates to encrypt with.
struct EncryptionPair {
    std::string variant;
    CryptographicAlgorithm algorithm;
    RecommendedCurve curve;
    std::int32_t bits;
};

const std::vector<EncryptionPair> ECIES_PAIRS = {
    {"P-256", CryptographicAlgorithm::EC, RecommendedCurve::P256, 256},
    {"P-384", CryptographicAlgorithm::EC, RecommendedCurve::P384, 384},
    {"P-521", CryptographicAlgorithm::EC, RecommendedCurve::P521, 521}};

const auto X25519_PAIR = EncryptionPair{
    "an X25519 pair", CryptographicAlgorithm::ECDH, RecommendedCurve::CURVE25519, 256};

void pair_round_trip(Session& s, const EncryptionPair& pair) {
    const kit::Pair keys = kit::key_pair(
        s,
        {.algorithm = pair.algorithm,
         .bits = pair.bits,
         .curve = pair.curve,
         .private_usage = CryptographicUsageMask::Decrypt,
         .public_usage = CryptographicUsageMask::Encrypt});
    round_trip(s, keys.public_id, keys.private_id, {});
}

void asymmetric_encryption(Session& s) {
    for (const RsaEncryption& scheme : RSA_ENCRYPTION) {
        // [encryption/rsa]
        // OpenSSL decrypts what the server encrypts with the public key, and the server decrypts
        // with the private one what OpenSSL encrypts.
        // It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm
        // SHA-256 | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and
        // more.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
        // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="OAEP"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_ENCRYPTION, scheme.row, scheme.variant,
            "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and "
            "decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key",
            [&](Session& x) { rsa_encrypt_both_ways(x, scheme, scheme.hash); });
    }
    // [encryption/rsa-oaep]
    // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    // the server took that one or the hash of OAEP.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="OAEP"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_ENCRYPTION, "RSA-OAEP", "SHA-256, without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        [](Session& x) {
            with_either_mask(x, [&](HashingAlgorithm mask) {
                rsa_encrypt_both_ways(
                    x, {{}, {}, maskless(oaep(HashingAlgorithm::SHA256)), HashingAlgorithm::SHA256},
                    mask);
            });
        });

    // KMIP does not say how data is encrypted with these keys: each product has its own way.
    // [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
    // Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with
    // the RSA one: Decrypt gives the data back.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "RSA-OAEP with AES-128-GCM (hybrid)",
        "an RSA key, Cryptographic Algorithm AES",
        "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm "
        "AES); Decrypt with the private key",
        rsa_hybrid);
    for (const EncryptionPair& pair : ECIES_PAIRS) {
        // [vendor-cosmian/ecies]
        // Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
        // Decrypt gives the data back.
        // It makes 3 checks: P-256 | P-384 | P-521.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0).
        // It sends, in KMIP 2.1, for P-256:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_VENDOR_COSMIAN, "ECIES (NIST curves)", pair.variant,
            "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public "
            "key, no Cryptographic Parameters; Decrypt with the private key",
            [&](Session& x) { pair_round_trip(x, pair); });
    }
    // [vendor-cosmian/salsa-sealed-box-x25519]
    // Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have:
    // Decrypt gives the data back.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicDomainParameters>
    //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    //       </CryptographicDomainParameters>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Decrypt"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "Salsa sealed box (X25519)", X25519_PAIR.variant,
        "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public "
        "key, no Cryptographic Parameters; Decrypt with the private key",
        [&](Session& x) { pair_round_trip(x, X25519_PAIR); });
}

// ---- Sign and Signature Verify

/// Verifies with OpenSSL. An ECDSA signature may come as the two numbers one after the other
/// instead of as the usual DER structure.
bool verify_here(
    Session& s, EVP_PKEY* key, HashingAlgorithm hash, local_rsa_scheme scheme, const Bytes& data,
    const Bytes& signature) {
    bool valid = false;
    if (!local_verify_any(
            s.raw(), key, to_raw(hash), scheme, local_argument(data), local_argument(signature),
            &valid)) {
        throw Fail(s.raw());
    }
    return valid;
}

/// Says which signature scheme a signature the check did not expect is valid under, if any of the
/// usual ones.
std::string what_it_is(Session& s, EVP_PKEY* key, const Bytes& data, const Bytes& signature) {
    struct Scheme {
        local_rsa_scheme scheme;
        std::string name;
    };
    const std::vector<Scheme> schemes = EVP_PKEY_get_base_id(key) == EVP_PKEY_RSA
        ? std::vector<Scheme>{{LOCAL_RSA_PKCS1, "RSA PKCS#1 v1.5"}, {LOCAL_RSA_PSS, "RSASSA-PSS"}}
        : std::vector<Scheme>{{LOCAL_NO_SCHEME, "ECDSA"}};
    for (const Scheme& scheme : schemes) {
        for (const HashingAlgorithm hash :
             {HashingAlgorithm::SHA1, HashingAlgorithm::SHA256, HashingAlgorithm::SHA384,
              HashingAlgorithm::SHA512}) {
            bool valid = false;
            if (local_verify(
                    s.raw(), key, to_raw(hash), scheme.scheme, local_argument(data),
                    local_argument(signature), &valid) &&
                valid) {
                return std::format(
                    "it is a valid {} with {} signature", scheme.name, to_string(hash));
            }
        }
    }
    return "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or "
           "SHA-512 either";
}

/// Signature Verify: the Validity Indicator.
std::optional<ValidityIndicator> signature_verify(
    Session& s, const std::string& step, const std::string& public_id,
    const std::optional<Item>& parameters, const Bytes& data, const Bytes& signature) {
    return s
        .go(step,
            SignatureVerifyRequest{
                .unique_identifier = Id::of(public_id),
                .cryptographic_parameters = parameters,
                .data = OperationData::of(data),
                .signature_data = signature})
        .validity_indicator;
}

/// Sign: the signature, which the response must have.
Bytes sign(Session& s, const SignRequest& request) {
    const auto signature = s.go("Sign", request).signature_data;
    if (!signature) {
        throw Fail::wrong("no Signature Data");
    }
    return *signature;
}

/// Signs on the server and verifies here, signs here and verifies on the
/// server, and checks that the server rejects a signature of other data.
void sign_both_ways(
    Session& s, const kit::Pair& pair, EVP_PKEY* key, const Item& parameters, HashingAlgorithm hash,
    local_rsa_scheme scheme) {
    const auto data = kit::text_bytes("the message both ends sign");
    const auto signed_ = sign(
        s,
        SignRequest{
            .unique_identifier = Id::of(pair.private_id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(data)});
    if (!verify_here(s, key, hash, scheme, data, signed_)) {
        throw Fail::wrong(
            std::format(
                "OpenSSL does not accept the server's signature for these parameters; {}",
                what_it_is(s, key, data, signed_)));
    }

    const auto signature = local(s, local_sign, key, hash, scheme, data);
    const auto indicator =
        signature_verify(s, "Signature Verify", pair.public_id, parameters, data, signature);
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return std::format("a signature made by OpenSSL gives {}", validity_text(indicator));
    });
    invalid_or_refused(
        s,
        [&] {
            return signature_verify(
                s, "Signature Verify of other data", pair.public_id, parameters,
                kit::text_bytes("another message"), signature);
        },
        "a signature of other data");
}

} // namespace

void server_signature(
    Session& s, const kit::Pair& pair, const std::optional<Item>& parameters, bool here) {
    const auto data = kit::text_bytes("the message the server signs");
    const auto signature = sign(
        s,
        SignRequest{
            .unique_identifier = Id::of(pair.private_id),
            .cryptographic_parameters = parameters,
            .data = OperationData::of(data)});
    s.note(std::format("a signature of {} bytes", signature.size()));
    if (here) {
        const auto spki = kit::public_key_info(s, pair.public_id);
        EVP_PKEY* key = made(s, local_public_key_from_der(s.raw(), local_argument(spki)));
        bool valid = false;
        if (!local_ok(
                s.raw(),
                local_verify(
                    s.raw(), key, 0, LOCAL_NO_SCHEME, local_argument(data),
                    local_argument(signature), &valid))) {
            throw Fail(s.raw());
        }
        ensure(valid, "OpenSSL does not accept the server's signature");
    }
    const auto indicator =
        signature_verify(s, "Signature Verify", pair.public_id, parameters, data, signature);
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return std::format("the server's own signature gives {}", validity_text(indicator));
    });
    invalid_or_refused(
        s,
        [&] {
            return signature_verify(
                s, "Signature Verify of other data", pair.public_id, parameters,
                kit::text_bytes("another message"), signature);
        },
        "a signature of other data");
}

namespace {

/// Signs and verifies the digest of a message instead of the message.
void digested(
    Session& s, const kit::Pair& pair, EVP_PKEY* key, const std::optional<Item>& parameters,
    local_rsa_scheme scheme) {
    const auto data = kit::text_bytes("the message whose digest is signed");
    const auto digest = local(s, local_hashed, HashingAlgorithm::SHA256, data);
    const auto signed_ = sign(
        s,
        SignRequest{
            .unique_identifier = Id::of(pair.private_id),
            .cryptographic_parameters = parameters,
            .digested_data = digest});
    ensure(
        verify_here(s, key, HashingAlgorithm::SHA256, scheme, data, signed_),
        "OpenSSL does not accept the signature as one of the message with that digest");
    const auto signature = local(s, local_sign, key, HashingAlgorithm::SHA256, scheme, data);
    const auto verify = SignatureVerifyRequest{
        .unique_identifier = Id::of(pair.public_id),
        .cryptographic_parameters = parameters,
        .digested_data = digest,
        .signature_data = signature};
    const auto indicator = s.go("Signature Verify", verify).validity_indicator;
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return std::format("a valid signature gives {}", validity_text(indicator));
    });
}

CryptographicParameters by_signature_algorithm(DigitalSignatureAlgorithm algorithm) {
    return {.digital_signature_algorithm = algorithm};
}

CryptographicParameters pss_by_signature_algorithm() {
    CryptographicParameters parameters =
        rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA256);
    parameters.padding_method.reset();
    parameters.cryptographic_algorithm.reset();
    parameters.digital_signature_algorithm = DigitalSignatureAlgorithm::RSASSAPSS;
    return parameters;
}

CryptographicParameters ecdsa(HashingAlgorithm hash) {
    return {.hashing_algorithm = hash, .cryptographic_algorithm = CryptographicAlgorithm::ECDSA};
}

/// A signature scheme with a key made here: `curve` is the OpenSSL NID of an EC key, 0 for RSA.
struct SignatureCase {
    std::string row;
    std::string variant;
    int curve;
    CryptographicParameters parameters;
    HashingAlgorithm hash;
    local_rsa_scheme scheme;
};

const std::string PSS_AND_HASH = "Padding Method PSS and Hashing Algorithm";
const std::string PKCS1_AND_HASH = "Padding Method PKCS1 v1.5 and Hashing Algorithm";

const std::vector<SignatureCase> RSA_SIGNATURES = {
    {"RSASSA-PSS, SHA-256", PSS_AND_HASH, 0,
     rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA256), HashingAlgorithm::SHA256,
     LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-256", "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm", 0,
     pss_by_signature_algorithm(),
     HashingAlgorithm::SHA256, LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-384", PSS_AND_HASH, 0,
     rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA384), HashingAlgorithm::SHA384,
     LOCAL_RSA_PSS},
    {"RSASSA-PSS, SHA-512", PSS_AND_HASH, 0,
     rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA512), HashingAlgorithm::SHA512,
     LOCAL_RSA_PSS},
    {"RSA PKCS#1 v1.5, SHA-1", PKCS1_AND_HASH, 0,
     rsa_padded(PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA1), HashingAlgorithm::SHA1,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-256", PKCS1_AND_HASH, 0,
     rsa_padded(PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA256), HashingAlgorithm::SHA256,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-256", "Digital Signature Algorithm SHA-256 with RSA Encryption", 0,
     by_signature_algorithm(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
     HashingAlgorithm::SHA256, LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-384", PKCS1_AND_HASH, 0,
     rsa_padded(PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA384), HashingAlgorithm::SHA384,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-384", "Digital Signature Algorithm SHA-384 with RSA Encryption", 0,
     by_signature_algorithm(DigitalSignatureAlgorithm::SHA384WithRSAEncryption),
     HashingAlgorithm::SHA384, LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-512", PKCS1_AND_HASH, 0,
     rsa_padded(PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA512), HashingAlgorithm::SHA512,
     LOCAL_RSA_PKCS1},
    {"RSA PKCS#1 v1.5, SHA-512", "Digital Signature Algorithm SHA-512 with RSA Encryption", 0,
     by_signature_algorithm(DigitalSignatureAlgorithm::SHA512WithRSAEncryption),
     HashingAlgorithm::SHA512, LOCAL_RSA_PKCS1}};

const std::string ALGORITHM_AND_HASH = "Cryptographic Algorithm ECDSA and Hashing Algorithm";

const std::vector<SignatureCase> EC_SIGNATURES = {
    {"ECDSA P-256, SHA-256", ALGORITHM_AND_HASH, NID_X9_62_prime256v1,
     ecdsa(HashingAlgorithm::SHA256), HashingAlgorithm::SHA256, LOCAL_NO_SCHEME},
    {"ECDSA P-256, SHA-256", "Digital Signature Algorithm ECDSA with SHA256", NID_X9_62_prime256v1,
     by_signature_algorithm(DigitalSignatureAlgorithm::ECDSAWithSHA256), HashingAlgorithm::SHA256,
     LOCAL_NO_SCHEME},
    // The Cryptographic Parameters of this one are a structure with
    // nothing inside, as in the Rust verifier.
    {"ECDSA P-256, SHA-256",
     "no Cryptographic Parameters",
     NID_X9_62_prime256v1,
     {},
     HashingAlgorithm::SHA256,
     LOCAL_NO_SCHEME},
    {"ECDSA P-384, SHA-384", ALGORITHM_AND_HASH, NID_secp384r1, ecdsa(HashingAlgorithm::SHA384),
     HashingAlgorithm::SHA384, LOCAL_NO_SCHEME},
    {"ECDSA P-384, SHA-384", "Digital Signature Algorithm ECDSA with SHA384", NID_secp384r1,
     by_signature_algorithm(DigitalSignatureAlgorithm::ECDSAWithSHA384), HashingAlgorithm::SHA384,
     LOCAL_NO_SCHEME},
    {"ECDSA P-521, SHA-512", ALGORITHM_AND_HASH, NID_secp521r1, ecdsa(HashingAlgorithm::SHA512),
     HashingAlgorithm::SHA512, LOCAL_NO_SCHEME},
    {"ECDSA P-521, SHA-512", "Digital Signature Algorithm ECDSA with SHA512", NID_secp521r1,
     by_signature_algorithm(DigitalSignatureAlgorithm::ECDSAWithSHA512), HashingAlgorithm::SHA512,
     LOCAL_NO_SCHEME},
    {"ECDSA secp256k1, SHA-256", ALGORITHM_AND_HASH, NID_secp256k1, ecdsa(HashingAlgorithm::SHA256),
     HashingAlgorithm::SHA256, LOCAL_NO_SCHEME}};

void sign_with_local_key(Session& s, const SignatureCase& wanted) {
    const bool rsa = wanted.curve == 0;
    const kit::Pair pair = rsa ? register_rsa(s) : register_ec(s, wanted.curve);
    sign_both_ways(
        s, pair, rsa ? local_rsa() : local_ec(wanted.curve), wanted.parameters.to_item(),
        wanted.hash, wanted.scheme);
}

/// A signature algorithm the server makes the keys of.
struct ServerSigner {
    std::string row;
    std::string variant;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    bool here;
    bool by_value;
};

void sign_with_server_key(Session& s, const ServerSigner& signer) {
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = signer.algorithm,
         .bits = signer.bits,
         .private_usage = SIGN,
         .public_usage = VERIFY,
         .by_value = signer.by_value});
    server_signature(s, pair, {}, signer.here);
}

struct JwsSigner {
    std::string row;
    std::string name;
    CryptographicAlgorithm algorithm;
    std::int32_t bits;
    RecommendedCurve curve;
};

/// The signature of a token through the library, which verifies it before it gives it.
void sign_token(Session& s, const JwsSigner& signer) {
    const kit::Pair pair = kit::key_pair(s, {.algorithm = signer.algorithm,
                                             .bits = signer.bits,
                                             .curve = signer.curve,
                                             .private_usage = SIGN,
                                             .public_usage = VERIFY});
    Client& reader = s.client();
    const JwsKey key = s.settle("Read the public key", [&] {
        return JwsKey(reader, pair.public_id, signer.name);
    });
    Client& client = s.client();
    s.settle("Sign", [&] {
        return key.sign(client, pair.private_id,
                        std::string_view("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ"));
    });
}

void digested_rsa(Session& s) {
    const kit::Pair pair = register_rsa(s);
    digested(
        s, pair, local_rsa(), rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA256).to_item(),
        LOCAL_RSA_PSS);
}

void digested_rsa_pkcs1(Session& s) {
    const kit::Pair pair = register_rsa(s);
    CryptographicParameters parameters =
        rsa_padded(PaddingMethod::PKCS1V1_5, HashingAlgorithm::SHA256);
    parameters.digital_signature_algorithm = DigitalSignatureAlgorithm::SHA256WithRSAEncryption;
    digested(s, pair, local_rsa(), parameters.to_item(), LOCAL_RSA_PKCS1);
}

void digested_ec(Session& s) {
    const kit::Pair pair = register_ec(s, NID_X9_62_prime256v1);
    digested(
        s, pair, local_ec(NID_X9_62_prime256v1), ecdsa(HashingAlgorithm::SHA256).to_item(),
        LOCAL_NO_SCHEME);
}

void signatures(Session& s) {
    for (const SignatureCase& wanted : RSA_SIGNATURES) {
        // [signatures/rsa]
        // OpenSSL verifies what the server signs with an RSA key that was registered, and the
        // server what OpenSSL signs. A signature of other data is not Valid.
        // It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
        // RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
        // RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
        // Padding Method PSS and Hashing Algorithm | and more.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm
        // (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
        // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm and more):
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
        //     <Data type="ByteString" value="(26 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_SIGNATURE, wanted.row, wanted.variant,
            "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign "
            "with OpenSSL and Signature Verify; Signature Verify of other data",
            [&](Session& x) { sign_with_local_key(x, wanted); });
    }
    // [signatures/rsassa-pss-without-the-hash-of-the-mask]
    // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    // the server took that one or the hash of the signature.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(26 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_SIGNATURE, "RSASSA-PSS, SHA-256", "without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        [](Session& x) {
            with_either_mask(x, [&](HashingAlgorithm mask) {
                sign_both_ways(
                    x, register_rsa(x), local_rsa(),
                    maskless(rsa_padded(PaddingMethod::PSS, HashingAlgorithm::SHA256)).to_item(),
                    HashingAlgorithm::SHA256,
                    mask == HashingAlgorithm::SHA1 ? LOCAL_RSA_PSS_SHA1_MASK : LOCAL_RSA_PSS);
            });
        });
    for (const SignatureCase& wanted : EC_SIGNATURES) {
        // [signatures/ec]
        // OpenSSL verifies what the server signs with an EC key that was registered, and the server
        // what OpenSSL signs. A signature of other data is not Valid.
        // It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
        // Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA
        // P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic
        // Algorithm ECDSA and Hashing Algorithm | and more.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and
        // Hashing Algorithm (in the others change CryptographicAlgorithm,
        // DigitalSignatureAlgorithm, HashingAlgorithm):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(26 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_SIGNATURE, wanted.row, wanted.variant,
            "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with "
            "OpenSSL and Signature Verify; Signature Verify of other data",
            [&](Session& x) { sign_with_local_key(x, wanted); });
    }

    const std::vector<ServerSigner> edwards = {
        {"Ed25519", "a pair the server generates", CryptographicAlgorithm::Ed25519, 256, true,
         false},
        {"Ed448", "a pair the server generates", CryptographicAlgorithm::Ed448, 456, true, false}};
    for (const ServerSigner& signer : edwards) {
        // [signatures/edwards-curves]
        // OpenSSL verifies the signature with the public key of a pair that the server made. The
        // key says how to sign: the request has no parameters.
        // It makes 2 checks: Ed25519 | Ed448.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1, for Ed25519:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(28 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_SIGNATURE, signer.row, signer.variant,
            "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get "
            "the public key and verify with OpenSSL; Signature Verify (valid, then other data)",
            [&](Session& x) { sign_with_server_key(x, signer); });
    }

    // [signatures/digested-data/rsassa-pss]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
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
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_SIGNATURE, "Digested Data (RSASSA-PSS, SHA-256)", "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, "
        "SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        digested_rsa);
    // [signatures/digested-data/rsa-pkcs-1-v1-5]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_SIGNATURE, "Digested Data (RSA PKCS#1 v1.5, SHA-256)", "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
        "PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "
        "over the message; Signature Verify (Digested Data)",
        digested_rsa_pkcs1);
    // [signatures/digested-data/ecdsa]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_SIGNATURE, "Digested Data (ECDSA P-256, SHA-256)", "the digest computed here",
        "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, "
        "SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        digested_ec);

    const std::vector<ServerSigner> post_quantum = {
        {"ML-DSA-65", "by name", CryptographicAlgorithm::MLDSA65, 0, false, false},
        {"ML-DSA-65", BY_VALUE, CryptographicAlgorithm::MLDSA65, 0, false, true},
        {"SLH-DSA-SHA2-128s", "by name", CryptographicAlgorithm::SLHDSASHA2_128s, 0, false, false},
        {"SLH-DSA-SHA2-128s", BY_VALUE, CryptographicAlgorithm::SLHDSASHA2_128s, 0, false, true}};
    for (const ServerSigner& signer : post_quantum) {
        // [signatures/post-quantum]
        // A signature of a pair that the server made is Valid for its data, and is not for other
        // data. In KMIP 2.x the algorithm has no name: a check sends the number it has in 3.0.
        // It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
        // version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0
        // value, in this version's message.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
        // 3.0).
        // It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's message
        // (in the others change CryptographicAlgorithm, Name, NameType, NameValue):
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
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
            AREA_SIGNATURE, signer.row, signer.variant,
            std::format(
                "Create Key Pair ({}); Activate; Sign with no Cryptographic Parameters; "
                "Signature Verify (valid, then other data)",
                signer.row),
            [&](Session& x) { sign_with_server_key(x, signer); });
    }

    const std::vector<JwsSigner> jws = {
        {"JWS: RS256", "RS256", CryptographicAlgorithm::RSA, 2048, {}},
        {"JWS: PS256", "PS256", CryptographicAlgorithm::RSA, 2048, {}},
        {"JWS: ES256", "ES256", CryptographicAlgorithm::EC, 256, RecommendedCurve::P256},
        {"JWS: EdDSA (Ed25519)", "EdDSA", CryptographicAlgorithm::Ed25519, 256, {}}};
    for (const JwsSigner& signer : jws) {
        // [signing-tokens/generated-pair]
        // With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a
        // JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
        // It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
        // in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
        // CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
        // more):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(39 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_TOKENS, signer.row, "a pair the server generates",
            "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md "
            "gives); verify with OpenSSL the signature as JWS writes it",
            [&](Session& x) { sign_token(x, signer); });
    }
}

// ---- MAC and MAC Verify

/// MAC Verify: the Validity Indicator.
std::optional<ValidityIndicator> mac_verify_once(
    Session& s, const std::string& step, const std::string& id, const Bytes& data, const Bytes& mac,
    const std::optional<Item>& parameters) {
    return s
        .go(step,
            MACVerifyRequest{
                .unique_identifier = Id::of(id),
                .cryptographic_parameters = parameters,
                .data = OperationData::of(data),
                .mac_data = mac})
        .validity_indicator;
}

/// MAC Verify of the right data, and then of other data.
void mac_verify(
    Session& s, const std::string& id, const Bytes& data, const Bytes& mac,
    const std::optional<Item>& parameters) {
    const auto indicator = mac_verify_once(s, "MAC Verify", id, data, mac, parameters);
    ensure(indicator == ValidityIndicator::Valid, [&] {
        return std::format("a valid MAC gives {}", validity_text(indicator));
    });
    invalid_or_refused(
        s,
        [&] {
            return mac_verify_once(
                s, "MAC Verify of other data", id, kit::text_bytes("other data"), mac, parameters);
        },
        "the MAC of other data");
}

/// MAC: the code, which the response must have.
Bytes mac_of(
    Session& s, const std::string& id, const Bytes& data, const std::optional<Item>& parameters) {
    const auto mac = s.go("MAC",
                          MACRequest{
                              .unique_identifier = Id::of(id),
                              .cryptographic_parameters = parameters,
                              .data = OperationData::of(data)})
                         .mac_data;
    if (!mac) {
        throw Fail::wrong("no MAC Data");
    }
    return *mac;
}

struct Hmac {
    std::string row;
    CryptographicAlgorithm algorithm;
    HashingAlgorithm hash;
};

const std::vector<Hmac> HMACS = {
    {"HMAC-MD5", CryptographicAlgorithm::HMACMD5, HashingAlgorithm::MD5},
    {"HMAC-SHA1", CryptographicAlgorithm::HMACSHA1, HashingAlgorithm::SHA1},
    {"HMAC-SHA224", CryptographicAlgorithm::HMACSHA224, HashingAlgorithm::SHA224},
    {"HMAC-SHA256", CryptographicAlgorithm::HMACSHA256, HashingAlgorithm::SHA256},
    {"HMAC-SHA384", CryptographicAlgorithm::HMACSHA384, HashingAlgorithm::SHA384},
    {"HMAC-SHA512", CryptographicAlgorithm::HMACSHA512, HashingAlgorithm::SHA512},
    {"HMAC-SHA3-224", CryptographicAlgorithm::HMACSHA3_224, HashingAlgorithm::SHA3_224},
    {"HMAC-SHA3-256", CryptographicAlgorithm::HMACSHA3_256, HashingAlgorithm::SHA3_256},
    {"HMAC-SHA3-384", CryptographicAlgorithm::HMACSHA3_384, HashingAlgorithm::SHA3_384},
    {"HMAC-SHA3-512", CryptographicAlgorithm::HMACSHA3_512, HashingAlgorithm::SHA3_512}};

/// How the request says which HMAC it wants.
enum class HmacNaming { ByAlgorithm, ByKey, ByHash };

const std::vector<std::pair<HmacNaming, std::string>> HMAC_NAMINGS = {
    {HmacNaming::ByAlgorithm, "Cryptographic Algorithm in the parameters"},
    {HmacNaming::ByKey, "no Cryptographic Parameters: the key's algorithm"},
    {HmacNaming::ByHash, "Hashing Algorithm in the parameters"}};

void hmac_both_ways(Session& s, const Hmac& hmac, HmacNaming naming) {
    std::optional<Item> parameters;
    if (naming == HmacNaming::ByAlgorithm) {
        parameters = kit::padded(hmac.algorithm, {});
    } else if (naming == HmacNaming::ByHash) {
        parameters = kit::padded({}, {}, hmac.hash);
    }
    const auto material = kit::bytes(60, 32);
    const std::string id = kit::register_symmetric(s, hmac.algorithm, material, kit::mac_usage);
    const auto data = kit::text_bytes("the data both ends authenticate");
    const auto mac = mac_of(s, id, data, parameters);
    const auto expected = attempt(s, local_hmac, hmac.hash, material, data);
    if (!expected) {
        throw Fail::wrong("this OpenSSL does not have the hash");
    }
    ensure(same(mac, *expected), [&] {
        return std::format(
            "MAC Data is {}, OpenSSL computes {}", kit::hex(mac), kit::hex(*expected));
    });
    mac_verify(s, id, data, *expected, parameters);
}

void cmac_both_ways(Session& s, std::size_t bytes) {
    const auto material = kit::bytes(61, bytes);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::mac_usage);
    const auto data = kit::text_bytes("the data both ends authenticate");
    const Item parameters = kit::mode(CryptographicAlgorithm::AES, BlockCipherMode::CMAC);
    const auto mac = mac_of(s, id, data, parameters);
    const auto expected = local(s, local_cmac, material, data);
    ensure(same(mac, expected), [&] {
        return std::format(
            "MAC Data is {}, OpenSSL computes {}", kit::hex(mac), kit::hex(expected));
    });
    mac_verify(s, id, data, expected, parameters);
}

void gmac(Session& s) {
    const auto material = kit::bytes(62, 32);
    const std::string id =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, material, kit::mac_usage);
    const auto data = kit::text_bytes("the data both ends authenticate");
    const Item parameters = kit::mode(CryptographicAlgorithm::AES, BlockCipherMode::GCM);
    const auto mac = mac_of(s, id, data, parameters);
    ensure(mac.size() == 28, [&] {
        return std::format("MAC Data has {} bytes, expected IV (12) and tag (16)", mac.size());
    });
    const auto iv = slice(mac, 0, 12);
    const auto tag = slice(mac, 12, 16);
    // GMAC is GCM over no plaintext, with the data as additional data.
    const Sealed expected = seal(s, EVP_aes_256_gcm(), material, iv, data, {});
    ensure(same(tag, expected.tag), "the tag is not the GMAC OpenSSL computes");
    mac_verify(s, id, data, mac, parameters);
}

void macs(Session& s) {
    for (const Hmac& hmac : HMACS) {
        for (const auto& [naming, variant] : HMAC_NAMINGS) {
            // [macs/hmac]
            // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
            // for it and not for other data. The algorithm is said in one of three ways.
            // It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5:
            // no Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
            // parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
            // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
            // 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
            // 3.0).
            // It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in
            // the others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
            //   <Operation type="Enumeration" value="MAC"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(31 bytes)"/>
            //   </RequestPayload>
            s.check(
                AREA_MAC, hmac.row, variant,
                "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with "
                "OpenSSL; MAC Verify (valid, then other data)",
                [&, by = naming](Session& x) { hmac_both_ways(x, hmac, by); });
        }
    }

    for (const std::size_t bytes : {16u, 24u, 32u}) {
        // [macs/aes-cmac]
        // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
        // it and not for other data.
        // It makes 3 checks: AES-128 | AES-192 | AES-256.
        // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
        // 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
        // 3.0).
        // It sends, in KMIP 2.1, for AES-128:
        //   <Operation type="Enumeration" value="MAC"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="CMAC"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(31 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_MAC, "AES-CMAC", std::format("AES-{}", bytes * 8),
            "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode "
            "CMAC) compared with OpenSSL; MAC Verify (valid, then other data)",
            [&](Session& x) { cmac_both_ways(x, bytes); });
    }

    // The answer of MAC has no place for an IV: where it goes is its own.
    // [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
    // Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
    // it: OpenSSL computes the same tag with that IV.
    // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
    // 2.1, 6.1.39 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(31 bytes)"/>
    //   </RequestPayload>
    s.check(
        AREA_VENDOR_COSMIAN, "AES-GMAC, the IV before the tag", "AES-256",
        "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode "
        "GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other data)",
        gmac);
}

// ---- Hash

struct HashRow {
    std::string row;
    HashingAlgorithm algorithm;
};

const std::vector<HashRow> HASHES = {
    {"MD5", HashingAlgorithm::MD5},
    {"SHA-1", HashingAlgorithm::SHA1},
    {"SHA-224", HashingAlgorithm::SHA224},
    {"SHA-256", HashingAlgorithm::SHA256},
    {"SHA-384", HashingAlgorithm::SHA384},
    {"SHA-512", HashingAlgorithm::SHA512},
    {"SHA-512/224", HashingAlgorithm::SHA512_224},
    {"SHA-512/256", HashingAlgorithm::SHA512_256},
    {"SHA3-224", HashingAlgorithm::SHA3_224},
    {"SHA3-256", HashingAlgorithm::SHA3_256},
    {"SHA3-384", HashingAlgorithm::SHA3_384},
    {"SHA3-512", HashingAlgorithm::SHA3_512},
    {"RIPEMD-160", HashingAlgorithm::RIPEMD160}};

void hash_one_request(Session& s, const HashRow& wanted) {
    const auto data = kit::text_bytes("The quick brown fox jumps over the lazy dog");
    const auto hashed = s.go("Hash",
                             HashRequest{
                                 .cryptographic_parameters = kit::padded({}, {}, wanted.algorithm),
                                 .data = OperationData::of(data)})
                            .data;
    if (!hashed) {
        throw Fail::wrong("no Data");
    }
    const auto expected = attempt(s, local_hashed, wanted.algorithm, data);
    if (!expected) {
        s.note("this OpenSSL does not have the algorithm: the digest is not compared");
        return;
    }
    ensure(same(hashed, *expected), [&] {
        return std::format(
            "the digest is {}, OpenSSL computes {}", kit::hex(hashed->span()), kit::hex(*expected));
    });
}

void hashes(Session& s) {
    for (const HashRow& wanted : HASHES) {
        // [hashes/one-request]
        // The hash is the one that OpenSSL computes of the same data.
        // It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
        // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
        // (11.21 in 2.0 and 2.1, 11.23 in 3.0).
        // It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="Hash"/>
        //   <RequestPayload>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="MD5"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(43 bytes)"/>
        //   </RequestPayload>
        s.check(
            AREA_HASH, wanted.row, "one request",
            "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL",
            [&](Session& x) { hash_one_request(x, wanted); });
    }
}

// ---- Derive Key

Item derivation_parameters(
    const std::optional<CryptographicParameters>& cryptographic,
    const std::optional<Bytes>& initialization_vector, const std::optional<Bytes>& derivation_data,
    const std::optional<Bytes>& salt = {}, std::optional<std::int32_t> iteration_count = {}) {
    Item item = Item::structure(Tag::DerivationParameters);
    if (cryptographic) {
        item.add(cryptographic->to_item());
    }
    if (initialization_vector) {
        item.add(Item::bytes(Tag::InitializationVector, *initialization_vector));
    }
    if (derivation_data) {
        item.add(Item::bytes(Tag::DerivationData, *derivation_data));
    }
    if (salt) {
        item.add(Item::bytes(Tag::Salt, *salt));
    }
    if (iteration_count) {
        item.add(Item::integer(Tag::IterationCount, *iteration_count));
    }
    return item;
}

CryptographicParameters hashing(HashingAlgorithm hash) {
    return {.hashing_algorithm = hash};
}

/// Derive Key: an AES key of `bits` bits from `base`, and its bytes.
Bytes derive(
    Session& s, const std::string& base, DerivationMethod method, const Item& parameters,
    std::int32_t bits) {
    const auto request = DeriveKeyRequest{
        .object_type = ObjectType::SymmetricKey,
        .unique_identifiers = {Id::of(base)},
        .derivation_method = method,
        .derivation_parameters = parameters,
        .attributes = kit::key_attributes(CryptographicAlgorithm::AES, bits, kit::cipher_usage)};
    const std::string derived = s.go("Derive Key", request).unique_identifier.text;
    s.track(derived);
    return kit::get_bytes(s, derived);
}

/// A 256-bit AES key the check knows, allowed to derive keys.
std::string derivation_base(Session& s, const Bytes& material) {
    return kit::register_symmetric(
        s, CryptographicAlgorithm::AES, material,
        CryptographicUsageMask::DeriveKey | kit::cipher_usage);
}

/// A row of the table whose derivation takes a hash.
struct HashedDerivation {
    std::string row;
    HashingAlgorithm hash;
};

void derive_pbkdf2(Session& s, const HashedDerivation& wanted) {
    const auto password = kit::text_bytes("correct horse battery staple");
    const std::string base = register_password(s, password);
    const auto salt = kit::bytes(70, 16);
    const Item parameters = derivation_parameters(hashing(wanted.hash), {}, {}, salt, 1000);
    const auto key = derive(s, base, DerivationMethod::PBKDF2, parameters, 256);
    const auto expected =
        attempt(s, local_pbkdf2, wanted.hash, password, salt, 1000, std::size_t{32});
    ensure(same(expected, key), "the derived key is not what OpenSSL derives");
}

void derive_hkdf(Session& s, const HashedDerivation& wanted) {
    const auto material = kit::bytes(71, 32);
    const std::string base = derivation_base(s, material);
    const auto salt = kit::bytes(72, 16);
    const auto info = kit::text_bytes("kmipkit-interop");
    const Item parameters = derivation_parameters(hashing(wanted.hash), {}, info, salt);
    const auto key = derive(s, base, DerivationMethod::HKDF, parameters, 256);
    const auto expected = local(s, local_hkdf, wanted.hash, material, salt, info, std::size_t{32});
    ensure(same(key, expected), "the derived key is not what OpenSSL derives");
}

void derive_hash(Session& s) {
    const auto material = kit::bytes(73, 32);
    const std::string base = derivation_base(s, material);
    const Item parameters = derivation_parameters(hashing(HashingAlgorithm::SHA256), {}, {});
    const auto key = derive(s, base, DerivationMethod::HASH, parameters, 128);
    const auto expected = local(s, local_hashed, HashingAlgorithm::SHA256, material);
    ensure(
        same(key, slice(expected, 0, 16)),
        "the derived key is not the truncated hash of the base key");
}

void derive_hmac(Session& s) {
    const auto material = kit::bytes(74, 32);
    const std::string base = derivation_base(s, material);
    const auto data = kit::text_bytes("kmipkit-interop");
    const Item parameters = derivation_parameters(hashing(HashingAlgorithm::SHA256), {}, data);
    const auto key = derive(s, base, DerivationMethod::HMAC, parameters, 128);
    const auto expected = local(s, local_hmac, HashingAlgorithm::SHA256, material, data);
    ensure(
        same(key, slice(expected, 0, 16)),
        "the derived key is not the truncated HMAC of the derivation data");
}

/// One side of a key agreement: the shared secret of a private key and the
/// other side's public key, and a key derived from it.
Bytes agree(Session& s, const std::string& private_id, const std::string& public_id) {
    const auto attributes =
        Attributes{}.cryptographic_length(256).usage(CryptographicUsageMask::DeriveKey);
    const auto request = DeriveKeyRequest{
        .object_type = ObjectType::SecretData,
        .unique_identifiers = {Id::of(private_id), Id::of(public_id)},
        .derivation_method = DerivationMethod::AsymmetricKey,
        .derivation_parameters = derivation_parameters({}, {}, {}),
        .attributes = attributes};
    const std::string secret = s.go("Derive Key", request).unique_identifier.text;
    s.track(secret);
    kit::activate(s, secret);
    // The server does not let the shared secret out (Not Extractable), so
    // a key derived from it is compared.
    const Item parameters = derivation_parameters(
        hashing(HashingAlgorithm::SHA256), {}, kit::text_bytes("kmipkit-interop"),
        kit::bytes(78, 16));
    return derive(s, secret, DerivationMethod::HKDF, parameters, 256);
}

void derive_by_agreement(Session& s) {
    const CryptographicUsageMask usage =
        CryptographicUsageMask::KeyAgreement | CryptographicUsageMask::DeriveKey;
    const kit::PairRequest x25519{
        .algorithm = CryptographicAlgorithm::ECDH,
        .bits = 256,
        .curve = RecommendedCurve::CURVE25519,
        .private_usage = usage,
        .public_usage = usage};
    const kit::Pair a = kit::key_pair(s, x25519);
    const kit::Pair b = kit::key_pair(s, x25519);
    const auto one = agree(s, a.private_id, b.public_id);
    const auto other = agree(s, b.private_id, a.public_id);
    ensure(one.size() == 32 && same(one, other), "the two sides derive different keys");
    const kit::Pair c = kit::key_pair(s, x25519);
    ensure(
        !same(agree(s, a.private_id, c.public_id), one),
        "the key agreed with a third pair is the same");
}

/// A row of the table for one of the other derivation methods. The standard leaves open what
/// they give (the counter, the label), but for ENCRYPT.
struct OtherDerivation {
    std::string row;
    DerivationMethod method;
};

/// The Derivation Data of AWS Signature Version 4 are three, in order: the Date, the Region and the
/// Service (KMIP 2.1, 7.12). It is HMAC with SHA-256.
Item aws_parameters(const std::string& region) {
    Item item = derivation_parameters(hashing(HashingAlgorithm::SHA256), {}, {});
    for (const std::string& part : {std::string("20150830"), region, std::string("iam")}) {
        item.add(Item::bytes(Tag::DerivationData, Bytes(part.begin(), part.end())));
    }
    return item;
}

void derive_other(Session& s, const OtherDerivation& wanted) {
    const Bytes material = kit::bytes(75, 32);
    const std::string base = derivation_base(s, material);
    const CryptographicParameters cryptographic{
        .block_cipher_mode = BlockCipherMode::CBC,
        .hashing_algorithm = HashingAlgorithm::SHA256,
        .cryptographic_algorithm = CryptographicAlgorithm::AES};
    const Bytes iv = kit::bytes(76, 16);
    const bool aws = wanted.method == DerivationMethod::AWSSignatureVersion4;
    const auto derive_from = [&](const Bytes& data, const std::string& region) {
        const Item parameters =
            aws ? aws_parameters(region) : derivation_parameters(cryptographic, iv, data);
        return derive(s, base, wanted.method, parameters, 128);
    };
    const Bytes data = kit::bytes(77, 16);
    const Bytes key = derive_from(data, "us-east-1");
    ensure(
        key.size() == 16, [&] { return std::format("the derived key has {} bytes", key.size()); });
    if (wanted.method == DerivationMethod::ENCRYPT) {
        ensure(
            same(key, local(s, local_crypt, EVP_aes_256_cbc(), true, material, iv, data, false)),
            "the derived key is not the Derivation Data encrypted with the base key");
        return;
    }
    ensure(same(key, derive_from(data, "us-east-1")), "the same request gives another key");
    const Bytes other = derive_from(kit::bytes(79, 16), "eu-west-1");
    ensure(other.size() == 16, [&] {
        return std::format("the derived key has {} bytes", other.size());
    });
    ensure(
        !same(key, other),
        "other Derivation Data gives the same key");
}

void derivations(Session& s) {
    const std::vector<HashedDerivation> pbkdf2 = {
        {"PBKDF2, SHA-1", HashingAlgorithm::SHA1},
        {"PBKDF2, SHA-256", HashingAlgorithm::SHA256},
        {"PBKDF2, SHA-512", HashingAlgorithm::SHA512}};
    for (const HashedDerivation& wanted : pbkdf2) {
        // [derivations/pbkdf2]
        // The key derived from a password is the one that OpenSSL derives with the same salt,
        // iterations and hash.
        // It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        //       </CryptographicParameters>
        //       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
        //       <IterationCount type="Integer" value="1000"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA_DERIVATION, wanted.row, "from Secret Data, 1000 iterations",
            "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing "
            "Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL",
            [&](Session& x) { derive_pbkdf2(x, wanted); });
    }

    const std::vector<HashedDerivation> hkdf = {
        {"HKDF, SHA-256", HashingAlgorithm::SHA256}, {"HKDF, SHA-512", HashingAlgorithm::SHA512}};
    for (const HashedDerivation& wanted : hkdf) {
        // [derivations/hkdf]
        // The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data
        // are the `info` of HKDF.
        // It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="HKDF"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       </CryptographicParameters>
        //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
        //       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA_DERIVATION, wanted.row, "with Salt and Derivation Data as info",
            "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, "
            "Salt, Derivation Data; AES-256); Get; compare with OpenSSL",
            [&](Session& x) { derive_hkdf(x, wanted); });
    }

    // [derivations/hash-sha-256]
    // The key is the start of the hash of the base key.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="HASH"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_DERIVATION, "HASH, SHA-256", "the hash of the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; "
        "compare with the first 16 bytes of SHA-256 of the key",
        derive_hash);
    // [derivations/hmac-sha-256]
    // The key is the start of the HMAC of the Derivation Data with the base key.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="HMAC"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA_DERIVATION, "HMAC, SHA-256", "HMAC of the Derivation Data under the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; "
        "AES-128); Get; compare with the first 16 bytes of the HMAC",
        derive_hmac);

    // [derivations/asymmetric-key]
    // Two pairs agree on one secret, from both sides, and another pair does not get it. It is
    // looked at in the keys derived from it, because the secret may not leave the server.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicDomainParameters>
    //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    //       </CryptographicDomainParameters>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        AREA_DERIVATION, "Asymmetric Key",
        "key agreement between two X25519 pairs, from both sides",
        "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; Derive "
        "Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 "
        "bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both "
        "keys; compare; the same from the first side with a third pair, which must give another "
        "key",
        derive_by_agreement);

    const std::vector<OtherDerivation> others = {
        {"ENCRYPT", DerivationMethod::ENCRYPT},
        {"NIST 800-108-C", DerivationMethod::NIST800_108C},
        {"NIST 800-108-F", DerivationMethod::NIST800_108F},
        {"NIST 800-108-DPI", DerivationMethod::NIST800_108DPI},
        {"AWS Signature Version 4", DerivationMethod::AWSSignatureVersion4}};
    for (const OtherDerivation& wanted : others) {
        // [derivations/from-a-key]
        // The key is the one that is computed here in the same way if KMIP says enough to do it; if
        // not, the same request gives the same key, and other data another one.
        // It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
        // more.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
        // DerivationMethod, InitializationVector):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <BlockCipherMode type="Enumeration" value="CBC"/>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       </CryptographicParameters>
        //       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
        //       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA_DERIVATION, wanted.row, "from an AES-256 key",
            std::format(
                "Register (AES-256, Derive Key); Activate; Derive Key ({}; AES-128); {}",
                wanted.method == DerivationMethod::AWSSignatureVersion4
                    ? "the method, SHA-256, Derivation Data: a date, a region and a service"
                    : "the method, AES CBC / SHA-256 parameters, Initialization Vector, "
                      "Derivation Data",
                wanted.method == DerivationMethod::ENCRYPT
                    ? "Get; compare with OpenSSL"
                    : "Get; the same request again, which must give the same key; the same with "
                      "other Derivation Data, which must give another key"),
            [&](Session& x) { derive_other(x, wanted); });
    }
}

// ---- Key wrapping

/// An Encryption Key Information or MAC/Signature Key Information structure (`tag`).
Item key_information(
    Session& s, Tag tag, const std::string& key,
    const std::optional<CryptographicParameters>& parameters) {
    Item information =
        Item::structure(tag, {s.client().unique_identifier(Tag::UniqueIdentifier, key)});
    if (parameters) {
        information.add(parameters->to_item());
    }
    return information;
}

/// A Key Wrapping Specification that encrypts with `kek`.
Item specification(
    Session& s, const std::string& kek, const std::optional<CryptographicParameters>& parameters,
    std::optional<EncodingOption> encoding = EncodingOption::NoEncoding) {
    Item item = Item::structure(
        Tag::KeyWrappingSpecification,
        {Item::enumeration(Tag::WrappingMethod, WrappingMethod::Encrypt),
         key_information(s, Tag::EncryptionKeyInformation, kek, parameters)});
    if (encoding) {
        item.add(Item::enumeration(Tag::EncodingOption, *encoding));
    }
    return item;
}

/// What a wrapped key block holds: the wrapped bytes and its Key Wrapping Data.
struct Wrapped {
    Item object;
    Bytes bytes;
    Item data;
};

/// The wrapped bytes of a key block, which must say how it was wrapped.
Wrapped wrapped_bytes(const Item& object) {
    const Item& block = kit::key_block_of(object);
    if (block.empty()) {
        throw Fail::wrong("the response has no key block");
    }
    const Item& data = kit::child(block, Tag::KeyWrappingData);
    if (data.empty()) {
        throw Fail::wrong("the key block has no Key Wrapping Data: the key came unwrapped");
    }
    const auto value = kit::child_bytes(block, Tag::KeyValue);
    if (!value) {
        throw Fail::wrong(
            "the key block has Key Wrapping Data, and a Key Value that is a structure instead of "
            "the wrapped bytes");
    }
    return Wrapped{object, *value, data};
}

/// Get with a Key Wrapping Specification: what comes back, wrapped.
Wrapped get_wrapped(Session& s, const std::string& key, const Item& spec) {
    return wrapped_bytes(
        s.go("Get",
             GetRequest{.unique_identifier = Id::of(key), .key_wrapping_specification = spec})
            .object);
}

/// Key Wrapping Data must say how the key was encoded before it was wrapped: without an Encoding
/// Option, in TTLV (2.1 section 3.1, Key Wrapping Data).
void expect_encoding(const Item& data, EncodingOption expected) {
    const auto option = kit::child_enumeration<EncodingOption>(data, Tag::EncodingOption);
    const auto said = kit::given(option).value_or(EncodingOption::TTLVEncoding);
    ensure(said == expected, [&] {
        return std::format(
            "Key Wrapping Data says {}{}, and the key is wrapped with {}", to_string(said),
            kit::given(option) ? "" : " (it has no Encoding Option)", to_string(expected));
    });
}

/// A symmetric wrapping scheme to check against OpenSSL.
enum class WrapScheme {
    KeyWrap,
    KeyWrapPadded,
    /// The IV in Key Wrapping Data, "if required by the wrapping method" (KMIP 2.1, 3.3), and the
    /// tag after the ciphertext.
    Gcm,
    /// The IV before the ciphertext, and nothing in Key Wrapping Data.
    GcmIvInside
};

CryptographicParameters scheme_parameters(WrapScheme scheme) {
    CryptographicParameters parameters{
        .block_cipher_mode = scheme == WrapScheme::KeyWrap ? BlockCipherMode::NISTKeyWrap
            : scheme == WrapScheme::KeyWrapPadded          ? BlockCipherMode::AESKeyWrapPadding
                                                           : BlockCipherMode::GCM,
        .cryptographic_algorithm = CryptographicAlgorithm::AES};
    if (parameters.block_cipher_mode == BlockCipherMode::GCM) {
        parameters.tag_length = 16; // as kit::mode()
    }
    return parameters;
}

/// `result`, or the failure of the check if OpenSSL could not.
Bytes unwrapped_or(std::optional<Bytes> result, const std::string& failure) {
    if (!result) {
        throw Fail::wrong(failure);
    }
    return std::move(*result);
}

/// Unwraps with OpenSSL what the server wrapped; `data` is its Key Wrapping Data.
Bytes scheme_unwrap(
    Session& s, WrapScheme scheme, const Bytes& kek, const Bytes& wrapped, const Item& data) {
    if (scheme == WrapScheme::KeyWrap) {
        return unwrapped_or(
            attempt(s, local_aes_unwrap, kek, wrapped, false),
            "OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)");
    }
    if (scheme == WrapScheme::KeyWrapPadded) {
        return unwrapped_or(
            attempt(s, local_aes_unwrap, kek, wrapped, true),
            "OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)");
    }
    if (scheme == WrapScheme::Gcm) {
        const auto iv = kit::child_bytes(data, Tag::IVCounterNonce);
        ensure(iv.has_value(), "no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it");
        const std::size_t body = wrapped.size() > 16 ? wrapped.size() - 16 : 0;
        kit::is_sealed(*iv, slice(wrapped, body, wrapped.size() - body));
        return unwrapped_or(
            attempt(
                s, local_open, EVP_aes_256_gcm(), kek, *iv, Bytes{}, slice(wrapped, 0, body),
                slice(wrapped, body, wrapped.size() - body)),
            "OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data");
    }
    ensure(wrapped.size() > 28, "the wrapped key is too short");
    return unwrapped_or(
        attempt(
            s, local_open, EVP_aes_256_gcm(), kek, slice(wrapped, 0, 12), Bytes{},
            slice(wrapped, 12, wrapped.size() - 28), slice(wrapped, wrapped.size() - 16, 16)),
        "OpenSSL cannot open the wrapped key as IV || ciphertext || tag");
}

/// A key wrapped here, and the IV for Key Wrapping Data, if it has one.
struct WrappedHere {
    Bytes bytes;
    std::optional<Bytes> iv;
};

/// Wraps with OpenSSL, the way the server is expected to unwrap.
WrappedHere scheme_wrap(Session& s, WrapScheme scheme, const Bytes& kek, const Bytes& key) {
    if (scheme == WrapScheme::KeyWrap || scheme == WrapScheme::KeyWrapPadded) {
        return {local(s, local_aes_wrap, kek, key, scheme == WrapScheme::KeyWrapPadded), {}};
    }
    const Bytes iv = kit::bytes(80, 12);
    const Sealed sealed = seal(s, EVP_aes_256_gcm(), kek, iv, {}, key);
    const bool inside = scheme == WrapScheme::GcmIvInside;
    Bytes all = inside ? iv : Bytes{};
    all.insert(all.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
    all.insert(all.end(), sealed.tag.begin(), sealed.tag.end());
    return {std::move(all), inside ? std::nullopt : std::optional(iv)};
}

/// The key encryption key and the key to wrap, both known here.
struct WrappingPair {
    std::string kek;
    Bytes kek_material;
    std::string key;
    Bytes key_material;
};

/// Registers the key encryption key and the key to wrap.
/// A server wraps only with Cryptographic Parameters that the wrapping key has as an attribute (KMIP
/// 2.1, 7.18), so it is given those of `scheme`.
WrappingPair wrapping_pair(Session& s, WrapScheme scheme) {
    const auto kek_material = kit::bytes(81, 32);
    const auto key_material = kit::bytes(82, 32);
    const std::string kek = kit::register_symmetric(
        s, CryptographicAlgorithm::AES, kek_material, kit::wrap_usage, scheme_parameters(scheme));
    const std::string key =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, key_material, kit::cipher_usage);
    return WrappingPair{kek, kek_material, key, key_material};
}

/// A Symmetric Key whose key block holds a wrapped key and says how it was wrapped.
Item wrapped_key(
    Session& s, const std::string& kek, const CryptographicParameters& parameters,
    const Bytes& wrapped, const std::optional<Bytes>& iv = {}) {
    std::vector<Item> fields = {
        Item::enumeration(Tag::WrappingMethod, WrappingMethod::Encrypt),
        key_information(s, Tag::EncryptionKeyInformation, kek, parameters)};
    if (iv) {
        fields.push_back(Item::bytes(Tag::IVCounterNonce, *iv));
    }
    fields.push_back(Item::enumeration(Tag::EncodingOption, EncodingOption::NoEncoding));
    const Item data = Item::structure(Tag::KeyWrappingData, fields);
    const Item block = Item::structure(
        Tag::KeyBlock,
        {Item::enumeration(Tag::KeyFormatType, KeyFormatType::Raw),
         Item::bytes(Tag::KeyValue, wrapped),
         Item::enumeration(Tag::CryptographicAlgorithm, CryptographicAlgorithm::AES),
         Item::integer(Tag::CryptographicLength, 256), data});
    return Item::structure(Tag::SymmetricKey, {block});
}

/// Import of a wrapped key the server is to unwrap, and Get of the result:
/// its key bytes must be `key_material`.
void import_unwrapping(Session& s, const Item& object, const Bytes& key_material) {
    const auto request = ImportRequest{
        .unique_identifier = Id::of(s.name()),
        .object_type = ObjectType::SymmetricKey,
        .key_wrap_type = KeyWrapType::NotWrapped,
        .attributes = kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage),
        .object = object};
    const std::string imported = s.go("Import", request).unique_identifier.text;
    s.track(imported);
    const Item got = kit::get(s, imported);
    const auto bytes = kit::key_bytes(s, got);
    ensure(same(bytes, key_material), [&] { return "Get returned " + kit::describe(got); });
}

/// Get with a Key Wrap Type: the object.
Item get_as(Session& s, const std::string& step, const std::string& id, KeyWrapType key_wrap_type) {
    return s.go(step, GetRequest{.unique_identifier = Id::of(id), .key_wrap_type = key_wrap_type})
        .object;
}

void get_wrapped_and_unwrap(Session& s, WrapScheme scheme) {
    const WrappingPair pair = wrapping_pair(s, scheme);
    const Item spec = specification(s, pair.kek, scheme_parameters(scheme));
    const Wrapped wrapped = get_wrapped(s, pair.key, spec);
    const auto method = kit::child_enumeration<WrappingMethod>(wrapped.data, Tag::WrappingMethod);
    ensure(method == WrappingMethod::Encrypt, [&] {
        return "the Wrapping Method is " + to_string(method);
    });
    expect_encoding(wrapped.data, EncodingOption::NoEncoding);
    const auto unwrapped = scheme_unwrap(s, scheme, pair.kek_material, wrapped.bytes, wrapped.data);
    ensure(same(unwrapped, pair.key_material), [&] {
        return std::format("what OpenSSL unwraps ({} bytes) is not the key", unwrapped.size());
    });
}

void export_wrapped_and_unwrap(Session& s, WrapScheme scheme) {
    const WrappingPair pair = wrapping_pair(s, scheme);
    const auto request = ExportRequest{
        .unique_identifier = Id::of(pair.key),
        .key_wrapping_specification = specification(s, pair.kek, scheme_parameters(scheme))};
    const kit::Exported out = kit::export_object(s, request);
    const Wrapped wrapped = wrapped_bytes(out.object);
    expect_encoding(wrapped.data, EncodingOption::NoEncoding);
    const auto unwrapped = scheme_unwrap(s, scheme, pair.kek_material, wrapped.bytes, wrapped.data);
    ensure(same(unwrapped, pair.key_material), "what OpenSSL unwraps is not the key");
}

void register_wrapped(Session& s, WrapScheme scheme) {
    const auto kek_material = kit::bytes(83, 32);
    const std::string kek =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, kek_material, kit::wrap_usage);
    const auto key_material = kit::bytes(84, 32);
    const auto wrapped = scheme_wrap(s, scheme, kek_material, key_material);
    const Item object = wrapped_key(s, kek, scheme_parameters(scheme), wrapped.bytes, wrapped.iv);
    const std::string id = kit::register_object(
        s, object, kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage));
    const Item plain = get_as(s, "Get (Not Wrapped)", id, KeyWrapType::NotWrapped);
    const auto bytes = kit::key_bytes(s, plain);
    ensure(same(bytes, key_material), [&] {
        return "Get (Not Wrapped) returned " + kit::describe(plain);
    });
    const Item registered = get_as(s, "Get (As Registered)", id, KeyWrapType::AsRegistered);
    ensure(
        same(wrapped_bytes(registered).bytes, wrapped.bytes),
        "Get (As Registered) returned other bytes than the ones registered");
}

void import_wrapped(Session& s, WrapScheme scheme) {
    const auto kek_material = kit::bytes(85, 32);
    const std::string kek =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, kek_material, kit::wrap_usage);
    const auto key_material = kit::bytes(86, 32);
    const auto wrapped = scheme_wrap(s, scheme, kek_material, key_material);
    import_unwrapping(s, wrapped_key(s, kek, scheme_parameters(scheme), wrapped.bytes, wrapped.iv), key_material);
}

/// An Encoding Option of a response as the Rust verifier prints it.
std::string encoding_text(const Item& data) {
    const auto encoding = kit::child_enumeration<EncodingOption>(data, Tag::EncodingOption);
    if (!kit::given(encoding)) {
        return "None";
    }
    switch (encoding) {
    case EncodingOption::NoEncoding:
        return "Some(NoEncoding)";
    case EncodingOption::TTLVEncoding:
        return "Some(TtlvEncoding)";
    default:
        return std::format("Some(Unknown({}))", to_raw(encoding));
    }
}

/// The unwrapped bytes must be the TTLV encoding of a Key Value with the key.
void expect_ttlv_key_value(Session& s, const Bytes& unwrapped, const Bytes& key_material) {
    Item item;
    try {
        item = Item::decode(Encoding::Ttlv, unwrapped);
    } catch (const Error& e) {
        throw Fail::wrong(
            std::format(
                "the unwrapped data ({} bytes) is not TTLV: {}", unwrapped.size(), e.what()));
    }
    ensure(item.tag() == Tag::KeyValue, [&] {
        return std::format(
            "the unwrapped TTLV is a {}, expected a Key Value", to_string(item.tag()));
    });
    const Item& material = kit::child(item, Tag::KeyMaterial);
    if (material.empty()) {
        throw Fail::wrong("the Key Value has no Key Material");
    }
    s.note("the unwrapped data is a TTLV-encoded Key Value");
    const auto holds_key = [&](const Item& bytes) {
        return bytes.type() == ItemType::ByteString && same(bytes.as_bytes().value(), key_material);
    };
    if (material.type() == ItemType::ByteString) {
        ensure(holds_key(material), "the Key Material is not the key");
        return;
    }
    const Item& inner = kit::child(material, Tag::Key);
    ensure(
        !inner.empty() && holds_key(inner), "the Key Material structure does not hold the key");
}

/// What get_encoded() gives.
struct Encoded {
    Bytes key_material;
    Item data;
    Bytes unwrapped;
};

/// Get wrapped with AES Key Wrap with Padding and this Encoding Option (nothing: none), unwrapped
/// locally.
Encoded get_encoded(Session& s, std::optional<EncodingOption> encoding) {
    const WrappingPair pair = wrapping_pair(s, WrapScheme::KeyWrapPadded);
    const Wrapped wrapped = get_wrapped(
        s, pair.key,
        specification(s, pair.kek, scheme_parameters(WrapScheme::KeyWrapPadded), encoding));
    if (!encoding) {
        s.note(std::format("Encoding Option in the response: {}", encoding_text(wrapped.data)));
    }
    const auto unwrapped =
        scheme_unwrap(s, WrapScheme::KeyWrapPadded, pair.kek_material, wrapped.bytes, wrapped.data);
    return Encoded{pair.key_material, wrapped.data, unwrapped};
}

void ttlv_encoding_asked(Session& s) {
    const Encoded encoded = get_encoded(s, EncodingOption::TTLVEncoding);
    expect_encoding(encoded.data, EncodingOption::TTLVEncoding);
    expect_ttlv_key_value(s, encoded.unwrapped, encoded.key_material);
}

void ttlv_encoding_by_default(Session& s) {
    const Encoded encoded = get_encoded(s, {});
    if (same(encoded.unwrapped, encoded.key_material)) {
        expect_encoding(encoded.data, EncodingOption::NoEncoding);
        s.note("the server chose No Encoding and said so");
        return;
    }
    expect_encoding(encoded.data, EncodingOption::TTLVEncoding);
    expect_ttlv_key_value(s, encoded.unwrapped, encoded.key_material);
}

/// A way of wrapping with an RSA key.
struct RsaWrapping {
    ::area area;
    std::string row;
    std::string variant;
    HashingAlgorithm hash;
    CryptographicParameters parameters;
};

const std::vector<RsaWrapping> RSA_WRAPPING = {
    {AREA_WRAPPING, "RSA-OAEP", "SHA-256", HashingAlgorithm::SHA256,
     oaep(HashingAlgorithm::SHA256)},
    {AREA_WRAPPING, "RSA-OAEP", "SHA-1", HashingAlgorithm::SHA1, oaep(HashingAlgorithm::SHA1)},
    {AREA_WRAPPING, "RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", {},
     rsa_padded(PaddingMethod::PKCS1V1_5, {})},
    {AREA_VENDOR_COSMIAN, "Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)",
     "Padding Method None, SHA-256",
     HashingAlgorithm::SHA256, rsa_padded(PaddingMethod::None, HashingAlgorithm::SHA256)}};

void rsa_get_wrapped(Session& s, const RsaWrapping& wanted) {
    const std::string public_id = register_rsa_public(s, wanted.parameters);
    const Bytes key_material = kit::bytes(87, 32);
    const std::string key =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, key_material, kit::cipher_usage);
    const Wrapped got = get_wrapped(s, key, specification(s, public_id, wanted.parameters));
    expect_encoding(got.data, EncodingOption::NoEncoding);
    const Bytes& wrapped = got.bytes;
    Bytes unwrapped;
    if (wanted.parameters.padding_method == PaddingMethod::None) {
        // RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649.
        ensure(wrapped.size() > 256, [&] {
            return std::format("the wrapped key has only {} bytes", wrapped.size());
        });
        const Bytes aes = unwrapped_or(
            attempt(s, local_rsa_decrypt, local_rsa(), wanted.hash, slice(wrapped, 0, 256)),
            "OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
        unwrapped = unwrapped_or(
            attempt(s, local_aes_unwrap, aes, slice(wrapped, 256, wrapped.size() - 256), true),
            "OpenSSL cannot unwrap the rest with RFC 5649");
    } else {
        unwrapped = unwrapped_or(
            attempt(s, local_rsa_decrypt, local_rsa(), wanted.hash, wrapped),
            "OpenSSL cannot decrypt the wrapped key with these parameters");
    }
    ensure(same(unwrapped, key_material), "what OpenSSL unwraps is not the key");
}

/// A private key wrapped through the library, which asks for the two wrappings and reads nothing:
/// OpenSSL opens them.
void wrapped_for_a_cloud(Session& s) {
    const kit::Pair pair = register_rsa(s);
    const auto cloud = local(s, local_public_key_to_der, local_rsa());
    Client& client = s.client();
    const Bytes wrapped = s.settle("Wrap for a cloud", [&] {
        return Byok::wrap(client, pair.private_id, Cloud::Aws, cloud);
    });
    ensure(wrapped.size() > 256, [&] {
        return std::format("the wrapped key has only {} bytes", wrapped.size());
    });
    const Bytes aes = unwrapped_or(
        attempt(s, local_rsa_decrypt, local_rsa(), HashingAlgorithm::SHA256, slice(wrapped, 0, 256)),
        "OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
    const Bytes unwrapped = unwrapped_or(
        attempt(s, local_aes_unwrap, aes, slice(wrapped, 256, wrapped.size() - 256), true),
        "OpenSSL cannot unwrap the rest with RFC 5649");
    // Its bytes may be others: PKCS#8 has more than one way to write a key.
    EVP_PKEY* key = private_of(
        s, kit::key_block(KeyFormatType::PKCS8, unwrapped, CryptographicAlgorithm::RSA, 2048));
    ensure(EVP_PKEY_eq(key, local_rsa()) == 1, "what OpenSSL unwraps is not the key");
}

void rsa_register_wrapped(Session& s) {
    const kit::Pair pair = register_rsa(s);
    const auto key_material = kit::bytes(88, 32);
    const auto wrapped =
        local(s, local_rsa_encrypt, local_rsa(), HashingAlgorithm::SHA256, key_material);
    const Item object = wrapped_key(s, pair.private_id, oaep(HashingAlgorithm::SHA256), wrapped);
    const std::string id = kit::register_object(
        s, object, kit::key_attributes(CryptographicAlgorithm::AES, 256, kit::cipher_usage));
    const Item plain = get_as(s, "Get (Not Wrapped)", id, KeyWrapType::NotWrapped);
    const auto bytes = kit::key_bytes(s, plain);
    ensure(same(bytes, key_material), [&] {
        return "Get (Not Wrapped) returned " + kit::describe(plain);
    });
}

/// Adds to `parent` the item `tag` of `source`, if it has one.
void copy_child(Item& parent, const Item& source, Tag tag) {
    const Item& child = kit::child(source, tag);
    if (!child.empty()) {
        parent.add(child);
    }
}

/// A key pair the server generates to wrap with.
struct WrappingPairRow {
    std::string row;
    std::string variant;
    CryptographicAlgorithm algorithm;
    RecommendedCurve curve;
};

void wrap_with_pair(Session& s, const WrappingPairRow& wanted) {
    const kit::Pair pair = kit::key_pair(
        s,
        {.algorithm = wanted.algorithm,
         .bits = 256,
         .curve = wanted.curve,
         .private_usage = CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey,
         .public_usage = CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey});
    const auto key_material = kit::bytes(89, 32);
    const std::string key =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, key_material, kit::cipher_usage);
    const Item spec = specification(s, pair.public_id, {});
    const Wrapped wrapped = get_wrapped(s, key, spec);
    expect_encoding(wrapped.data, EncodingOption::NoEncoding);
    ensure(!same(wrapped.bytes, key_material), "the key came back unwrapped");
    // The block as it came, with the private key named as the one that
    // unwraps it.
    const Item& data = wrapped.data;
    Item new_data = Item::structure(Tag::KeyWrappingData);
    copy_child(new_data, data, Tag::WrappingMethod);
    new_data.add(key_information(s, Tag::EncryptionKeyInformation, pair.private_id, {}));
    copy_child(new_data, data, Tag::MACSignatureKeyInformation);
    copy_child(new_data, data, Tag::MACSignature);
    copy_child(new_data, data, Tag::IVCounterNonce);
    copy_child(new_data, data, Tag::EncodingOption);
    const Item& block = kit::key_block_of(wrapped.object);
    Item new_block = Item::structure(Tag::KeyBlock);
    copy_child(new_block, block, Tag::KeyFormatType);
    copy_child(new_block, block, Tag::KeyCompressionType);
    copy_child(new_block, block, Tag::KeyValue);
    copy_child(new_block, block, Tag::CryptographicAlgorithm);
    copy_child(new_block, block, Tag::CryptographicLength);
    new_block.add(new_data);
    const Item again = Item::structure(Tag::SymmetricKey, {new_block});
    import_unwrapping(s, again, key_material);
}

void get_with_mac(Session& s) {
    const Bytes mac_material = kit::bytes(90, 32);
    const Bytes key_material = kit::bytes(91, 32);
    const CryptographicParameters parameters{
        .cryptographic_algorithm = CryptographicAlgorithm::HMACSHA256};
    const std::string mac_key = kit::register_symmetric(
        s, CryptographicAlgorithm::HMACSHA256, mac_material, kit::mac_usage, parameters);
    const std::string key =
        kit::register_symmetric(s, CryptographicAlgorithm::AES, key_material, kit::cipher_usage);
    const Item spec = Item::structure(
        Tag::KeyWrappingSpecification,
        {Item::enumeration(Tag::WrappingMethod, WrappingMethod::MACSign),
         key_information(s, Tag::MACSignatureKeyInformation, mac_key, parameters),
         Item::enumeration(Tag::EncodingOption, EncodingOption::NoEncoding)});
    const Item object =
        s.go("Get",
             GetRequest{.unique_identifier = Id::of(key), .key_wrapping_specification = spec})
            .object;
    const Item& block = kit::key_block_of(object);
    if (block.empty()) {
        throw Fail::wrong("no key block");
    }
    const Item& data = kit::child(block, Tag::KeyWrappingData);
    if (data.empty()) {
        throw Fail::wrong("the key block has no Key Wrapping Data");
    }
    const auto method = kit::child_enumeration<WrappingMethod>(data, Tag::WrappingMethod);
    ensure(method == WrappingMethod::MACSign, [&] {
        return "the Wrapping Method is " + to_string(method);
    });
    ensure(
        kit::child_text(
            kit::child(data, Tag::MACSignatureKeyInformation), Tag::UniqueIdentifier) == mac_key,
        "Key Wrapping Data does not name the MAC key");
    // Nothing is encrypted: the key is there, as it is.
    const auto bare = kit::child_bytes(block, Tag::KeyValue);
    const Bytes found = bare ? *bare : kit::block_bytes(block);
    ensure(same(found, key_material), "Get returned other key material");
    ensure(
        same(
            kit::child_bytes(data, Tag::MACSignature),
            local(s, local_hmac, HashingAlgorithm::SHA256, mac_material, key_material)),
        "the MAC/Signature is not the HMAC-SHA256 of the key");
}

void wrapping(Session& s) {
    struct SymmetricWrapping {
        ::area area;
        std::string row;
        WrapScheme scheme;
    };
    const std::vector<SymmetricWrapping> symmetric_wrapping = {
        {AREA_WRAPPING, "AES Key Wrap (RFC 3394)", WrapScheme::KeyWrap},
        {AREA_WRAPPING, "AES Key Wrap with Padding (RFC 5649)", WrapScheme::KeyWrapPadded},
        {AREA_WRAPPING, "AES-GCM", WrapScheme::Gcm},
        {AREA_VENDOR_COSMIAN, "Key wrapping: AES-GCM, the IV inside the wrapped key",
         WrapScheme::GcmIvInside}};
    for (const SymmetricWrapping& wanted : symmetric_wrapping) {
        const WrapScheme scheme = wanted.scheme;
        // [wrapping/aes-get]
        // OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
        // It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
        // Specification | AES Key Wrap with Padding (RFC 5649) | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // TagLength):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            wanted.area, wanted.row,
            "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
            "and a key (AES-256); Activate; Get (Key Wrapping "
            "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
            [&](Session& x) { get_wrapped_and_unwrap(x, scheme); });
        if (scheme == WrapScheme::KeyWrap) {
            s.also(AREA_BASE_OBJECT, "Key Wrapping Data");
            s.also(AREA_BASE_OBJECT, "Key Wrapping Specification");
        }
        // [wrapping/aes-export]
        // OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // TagLength):
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            wanted.area, wanted.row,
            "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
            "and a key (AES-256); Activate; Export (Key Wrapping "
            "Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
            [&](Session& x) { export_wrapped_and_unwrap(x, scheme); });
        // [wrapping/aes-register]
        // The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it
        // not wrapped, and the wrapped ones if it is asked for it as it was registered.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3);
        // Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // IVCounterNonce, KeyValue, TagLength):
        //   <Operation type="Enumeration" value="Register"/>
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
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue type="ByteString" value="(40 bytes)"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //         <KeyWrappingData>
        //           <WrappingMethod type="Enumeration" value="Encrypt"/>
        //           <EncryptionKeyInformation>
        //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //             <CryptographicParameters>
        //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //             </CryptographicParameters>
        //           </EncryptionKeyInformation>
        //           <EncodingOption type="Enumeration" value="NoEncoding"/>
        //         </KeyWrappingData>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(
            wanted.area, wanted.row,
            "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
            "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped "
            "bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key "
            "Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)",
            [&](Session& x) { register_wrapped(x, scheme); });
        // [wrapping/aes-import]
        // Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // IVCounterNonce, KeyValue, TagLength):
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <KeyWrapType type="Enumeration" value="NotWrapped"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue type="ByteString" value="(40 bytes)"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //         <KeyWrappingData>
        //           <WrappingMethod type="Enumeration" value="Encrypt"/>
        //           <EncryptionKeyInformation>
        //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //             <CryptographicParameters>
        //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //             </CryptographicParameters>
        //           </EncryptionKeyInformation>
        //           <EncodingOption type="Enumeration" value="NoEncoding"/>
        //         </KeyWrappingData>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(
            wanted.area, wanted.row,
            "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
            "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; "
            "the wrapped key block); Get",
            [&](Session& x) { import_wrapped(x, scheme); });
    }

    // [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
    // What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and
    // has the bytes of the key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA_WRAPPING, "Encoding Option: TTLV Encoding",
        "Get wrapped, Encoding Option TTLV Encoding",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
        "and a key; Activate; Get (Key Wrapping Specification: Encrypt, "
        "AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV",
        ttlv_encoding_asked);
    // [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
    // With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
    // Value.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA_WRAPPING, "Encoding Option: TTLV Encoding",
        "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) "
        "and a key; Activate; Get (Key Wrapping Specification: Encrypt, "
        "AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV",
        ttlv_encoding_by_default);

    for (const RsaWrapping& wanted : RSA_WRAPPING) {
        // [wrapping/rsa-get]
        // OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has
        // the bytes of the key.
        // It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
        // wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
        // v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
        // (Padding Method None, SHA-256); unwrap with OpenSSL.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
        // others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
        // PaddingMethod):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <PaddingMethod type="Enumeration" value="OAEP"/>
        //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //           <MaskGenerator type="Enumeration" value="MGF1"/>
        //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            wanted.area, wanted.row,
            std::format("Get wrapped ({}); unwrap with OpenSSL", wanted.variant),
            "Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) "
            "and an AES-256 key; Activate; Get (Key "
            "Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap "
            "with OpenSSL",
            [&](Session& x) { rsa_get_wrapped(x, wanted); });
    }
    // [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
    // A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an
    // RSA key. OpenSSL opens both, and has the key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="PKCS_8"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA_WRAPPING, "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
        "a private key, PKCS#8; unwrap with OpenSSL",
        "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "
        "key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "
        "Key Wrap with Padding); unwrap both with OpenSSL",
        wrapped_for_a_cloud);
    // [wrapping/rsa-oaep]
    // The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives
    // the bytes of the key.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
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
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue type="ByteString" value="(bytes)"/>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //         <KeyWrappingData>
    //           <WrappingMethod type="Enumeration" value="Encrypt"/>
    //           <EncryptionKeyInformation>
    //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //             <CryptographicParameters>
    //               <PaddingMethod type="Enumeration" value="OAEP"/>
    //               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //               <MaskGenerator type="Enumeration" value="MGF1"/>
    //               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //             </CryptographicParameters>
    //           </EncryptionKeyInformation>
    //           <EncodingOption type="Enumeration" value="NoEncoding"/>
    //         </KeyWrappingData>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        AREA_WRAPPING, "RSA-OAEP",
        "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
        "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); "
        "Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap "
        "Type Not Wrapped)",
        rsa_register_wrapped);

    const std::vector<WrappingPairRow> pairs = {
        {"ECIES (NIST curves)", "P-256", CryptographicAlgorithm::EC, RecommendedCurve::P256},
        {"Salsa sealed box (X25519)", "X25519", CryptographicAlgorithm::ECDH,
         RecommendedCurve::CURVE25519}};
    for (const WrappingPairRow& wanted : pairs) {
        // [vendor-cosmian/wrapped-with-a-public-key]
        // Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not
        // have, and unwraps it with the private one: the key is the same.
        // It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it
        // back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public
        // key; Import it back with the private key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
        // 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
        // It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
        // Import it back with the private key:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            AREA_VENDOR_COSMIAN, wanted.row,
            std::format(
                "Get wrapped with a {} public key; Import it back with the private key",
                wanted.variant),
            "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: "
            "Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped "
            "block naming the private key); Get",
            [&](Session& x) { wrap_with_pair(x, wanted); });
    }

    // [wrapping/wrapping-method-mac-sign]
    // Get gives the key with a MAC over it, which is the one that OpenSSL computes.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="MACSign"/>
    //       <MACSignatureKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //         </CryptographicParameters>
    //       </MACSignatureKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA_WRAPPING, "Wrapping Method: MAC/sign", "Get with a MAC over the key",
        "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) "
        "and an AES-256 key; Activate; Get (Key Wrapping "
        "Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and "
        "the MAC with OpenSSL",
        get_with_mac);
}

} // namespace

Bytes raw_public_info(CryptographicAlgorithm algorithm, const Bytes& raw) {
    // The keys of RFC 8410, by the algorithm that their key block says: one of SLH-DSA has as
    // many bytes as two of them.
    static const std::array<std::pair<CryptographicAlgorithm, Spki>, 4> EDWARDS = {{
        {CryptographicAlgorithm::Ed25519,
         {{0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00}, 32}},
        {CryptographicAlgorithm::Ed448,
         {{0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71, 0x03, 0x3A, 0x00}, 57}},
        {CryptographicAlgorithm::ECDH,
         {{0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00}, 32}},
        {CryptographicAlgorithm::ECDH,
         {{0x30, 0x42, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6F, 0x03, 0x39, 0x00}, 56}},
    }};
    const auto whole = [&raw](const Spki& spki) {
        Bytes info = spki.start;
        info.insert(info.end(), raw.begin(), raw.end());
        return info;
    };
    for (const auto& [of, spki] : EDWARDS) {
        if (of == algorithm && spki.key_bytes == raw.size()) {
            return whole(spki);
        }
    }
    for (const Spki& spki : SPKIS) {
        if (spki.key_bytes == raw.size()) {
            return whole(spki);
        }
    }
    throw Fail::wrong(std::format(
        "the public key came as {} bytes, of no known algorithm", raw.size()));
}

const Spki& ml_kem_768_spki() {
    return SPKIS[SPKI_ML_KEM_768];
}

const Spki& ml_dsa_65_spki() {
    return SPKIS[SPKI_ML_DSA_65];
}

} // namespace kmipkit::verify

void checks_algorithms(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    key_generation(s);
    key_pairs(s);
    symmetric_encryption(s);
    asymmetric_encryption(s);
    signatures(s);
    macs(s);
    hashes(s);
    derivations(s);
    wrapping(s);
}
