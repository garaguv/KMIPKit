/*
 * What the files of checks share with each other: the steps one of them has
 * and another needs. Each is defined in the file named, as in ../c/checks.h.
 */

#pragma once

#include <filesystem>

#include <kmipkit/agility/agility.hpp>

#include "kit.hpp"

namespace kmipkit::verify {

// ---- checks_operations.cpp ----

/// An item that may be absent, as Rust prints an Option: Some(...) or None.
[[nodiscard]] std::string maybe_line(const Item& item);
/// An enumeration value that may be absent, the same way.
template <typename Enum>
[[nodiscard]] std::string maybe_enum(std::optional<Enum> value) {
    return value ? std::format("Some({})", to_string(*value)) : "None";
}
/// The parameters of AES in GCM.
[[nodiscard]] Item gcm();

/// AES-GCM with an IV the server chooses: some servers refuse to choose the parameters, or the
/// IV, without being asked.
[[nodiscard]] Item gcm_random_iv();
/// Create: an AES key that Encrypts and Decrypts, with `name` (empty: none) and one more
/// attribute (empty: none). The attributes go in the order the Rust verifier sends them.
std::string create_aes(
    Session& s, std::int32_t bits, const std::string& name, const Item& extra = {});
/// Query with these functions.
QueryResponse query(
    Session& s, const std::string& step, const std::vector<QueryFunction>& functions);
/// Locate the objects that have these attributes.
LocateResponse locate(
    Session& s,
    const Attributes& attributes,
    std::optional<std::int32_t> maximum_items = {},
    std::optional<std::int32_t> offset_items = {});
/// Re-key, with an Offset and attributes or without: the new key, which must be another object.
std::string re_key(
    Session& s,
    const std::string& old,
    std::optional<std::uint32_t> offset = {},
    const std::optional<Attributes>& attributes = {});
/// What a check that changes the settings of the whole server needs: nobody runs it by accident
/// where there are other clients.
inline constexpr const char* OF_THE_SERVER[] = {"--server-settings", nullptr};
/// Runs `body`, which changes a setting of the whole server, and leaves the server with the one it
/// had, whatever happened in between.
void keeping(Session& s, setting what, const std::function<void()>& body);
/// Defaults Information with a Cryptographic Length of 256 for symmetric keys.
[[nodiscard]] Item length_defaults();
/// Registers and activates a password as Secret Data to derive keys from.
std::string register_password(Session& s, const Bytes& password);
/// Fails unless `from` has a Link of `type` to `to`.
void expect_link(Session& s, const std::string& from, LinkType type, const std::string& to);

/// Settles a verification that must not say Valid: the server may answer Invalid or refuse.
/// `verify` is the request; its Validity Indicator is checked if it is answered.
template <std::invocable Verify>
void expect_invalid(Session& s, const std::string& what, const Verify& verify) {
    std::optional<ValidityIndicator> indicator;
    try {
        indicator = verify();
    } catch (const Fail& f) {
        s.note(std::format("{}: refused with {} instead of answering Invalid", what, f.refusal()));
        return;
    }
    ensure(indicator == ValidityIndicator::Invalid, [&] {
        return std::format("{} gives {}, expected Invalid", what, maybe_enum(indicator));
    });
}

/// A certificate made by Certify, and its key pair.
struct Certified {
    std::string certificate;
    std::string private_id;
    std::string public_id;
};

/// Certify a new RSA public key, self-signed. The subject is given as the attributes KMIP
/// defines, or, the flexible way against Cosmian KMS, in the structure it reads.
Certified self_signed(Session& s, const std::string& common_name);
/// A certificate the server issued, for a check that needs one and does not care how it was
/// asked for: self_signed(), and if the server refuses to certify a public key from attributes,
/// a PKCS#10 request made here, which the server signs with an authority of its own.
std::string issued(Session& s, const std::string& common_name);

/// A certificate of the server, parsed, which the session keeps, and as it came.
struct StoredCertificate {
    X509* parsed;
    Bytes der;
};

/// Get of a certificate.
StoredCertificate get_certificate(Session& s, const std::string& id);

// ---- settings.cpp ----

/// The constraints or the defaults of the server, if it has some. It throws if a part of the answer
/// could not be read: then this is not all there is.
[[nodiscard]] std::optional<Item> read_setting(Client& client, setting what);
/// Gives the server these, or none. A server may refuse to have no Constraints as the test cases
/// TC-MD-22 to 24 say it, and is then given an empty one (2.1 Table 325 has the field REQUIRED).
void write_setting(Client& client, setting what, const std::optional<Item>& had);

// ---- checks_envelope.cpp ----

/// What the server has to have for any of the envelope.
inline constexpr const char* ENVELOPE_NEEDS[] = {"Encrypt", "Decrypt", nullptr};
/// An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check ends.
std::string kms_key(Session& s);
/// Fails unless `call` is refused as not authentic, and not for another reason.
template <std::invocable Call>
void refused(Session& s, const std::string& step, const Call& call) {
    try {
        call();
    } catch (const Error& error) {
        if (error.kind() == ErrorKind::Integrity) {
            return;
        }
        throw s.failed(step, error);
    }
    throw Fail::wrong(std::format("{} was not refused", step));
}

/// A folder for the files of a check, removed when it ends.
class Folder {
public:
    explicit Folder(Session& s);
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    ~Folder();
    [[nodiscard]] std::string file(const std::string& name) const {
        return (path_ / name).string();
    }
    [[nodiscard]] std::string path() const { return path_.string(); }
    /// Its name, which no other check of any run has.
    [[nodiscard]] std::string name() const { return path_.filename().string(); }

private:
    std::filesystem::path path_;
};
/// Writes a file of the check.
void write_file(const std::string& path, std::span<const std::uint8_t> bytes);

// ---- checks_algorithms.cpp ----

/// How a SubjectPublicKeyInfo starts, up to the key, and the bytes of the key.
struct Spki {
    Bytes start;
    std::size_t key_bytes;
};
[[nodiscard]] const Spki& ml_kem_768_spki();
[[nodiscard]] const Spki& ml_dsa_65_spki();
/// The SubjectPublicKeyInfo of a post-quantum public key that came as its bytes, told by how many
/// there are.
[[nodiscard]] Bytes raw_public_info(CryptographicAlgorithm algorithm, const Bytes& raw);
/// Signs and verifies on the server with a key pair; with `here`, OpenSSL verifies the signature
/// too, with the public key the server returns.
void server_signature(
    Session& s, const kit::Pair& pair, const std::optional<Item>& parameters, bool here);

// ---- checks_objects.cpp ----

/// The OpenSSL private key a key block holds, read as its format says, whose numbers must fit
/// together; kept by the session.
EVP_PKEY* private_of(Session& s, const Item& block);
/// The same for a public key.
EVP_PKEY* public_of(Session& s, const Item& block);
/// A Certificate object with an X.509 certificate.
[[nodiscard]] Item certificate_object(const Bytes& der);
/// Registers and activates the RSA key pair of the run (local_rsa).
kit::Pair register_rsa(Session& s);
/// Registers and activates the RSA public key of the run as a wrapping key, with these
/// Cryptographic Parameters as an attribute.
std::string register_rsa_public(
    Session& s, const kmipkit::CryptographicParameters& parameters);
/// Registers and activates the EC key pair of the run on `curve` (an OpenSSL NID, as local_ec
/// takes).
kit::Pair register_ec(Session& s, int curve);

// ---- checks_policies.cpp ----

/// The policy of the checks, with the length of its data keys.
[[nodiscard]] std::string policy_text(std::int32_t length);
/// What a check does under a guard.
using Guarded = std::function<void(Session&, agility::Guard&)>;
/// Runs `body` with every request of the connection under `guard`. The connection is dropped
/// afterwards, so that no other check has the guard.
void guarded(Session& s, agility::Guard& guard, const Guarded& body);
/// A key made by a recipe.
agility::Created make(
    Session& s, const agility::Guard& guard, const std::string& recipe, const std::string& name);
void expect_length(Session& s, const std::string& key, std::int32_t length);
/// A check that needs the rules of this program: with policies of the user (--policy) it is not
/// run, since theirs may say anything else.
void ours(
    Session& s,
    area table,
    const std::string& row,
    const std::string& variant,
    const std::string& sent,
    const Session::Body& body);

// ---- checks_versions.cpp ----

/// Ends the check in a version before `first`, which does not have `what`.
void since(Session& s, Version first, const std::string& what);

/// A Create the server left pending: the name of its key and its Asynchronous Correlation Value.
struct Pending {
    std::string name;
    Bytes correlation;
};

/// What the private and the public key of an encapsulation are for. KMIP has no usage of its own
/// for it; these are those of agreeing on a key.
inline constexpr auto kem_private_usage =
    CryptographicUsageMask::UnwrapKey | CryptographicUsageMask::Decrypt;
inline constexpr auto kem_public_usage =
    CryptographicUsageMask::WrapKey | CryptographicUsageMask::Encrypt;

/// Waits for a pending Create with Poll and tracks its key, found by its name, whatever Poll
/// says. The last answer must be that of the Create (KMIP 2.1 section 6.1.38), with the same
/// key. Returns how many times Poll said it was still pending.
int finish(Session& s, const Pending& create);

} // namespace kmipkit::verify
