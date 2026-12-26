/*
 * What a program does with the envelope besides sealing: the columns of a
 * database, the index to find them by (docs/field-encryption.md,
 * docs/blind-index.md), and a secret of its configuration read from the
 * server (docs/config-secrets.md).
 *
 * The counterpart of ../rust/src/checks/data.rs: the same checks, in the
 * same order, with the same rows, variants and texts.
 */

#include "checks.hpp"
#include "config_secret.hpp"

#include <algorithm>

#include <kmipkit/envelope.hpp>

namespace kmipkit::verify {

namespace {

constexpr std::string_view COLUMN = "users.iban";
constexpr std::string_view IBAN = "ES9121000418450200051332";

// ---- The columns of a database. C++ has no adapter of one: the column is the context, as
// ---- docs/cpp/envelope.md says.

void is_the_value(Session& s, const std::string& step, const Envelope& envelope,
                  std::span<const std::uint8_t> sealed, const std::string& what) {
    Client& client = s.client();
    const Secret opened = s.settle(step, [&] { return envelope.open(client, sealed, COLUMN); });
    ensure(kit::same(opened, kit::text_bytes(IBAN)), what);
}

Bytes seal_iban(Session& s, const Envelope& envelope) {
    Client& client = s.client();
    return s.settle("Seal", [&] { return envelope.seal(client, kit::text_bytes(IBAN), COLUMN); });
}

void its_column_only(Session& s) {
    const Envelope envelope(kms_key(s));
    const Bytes sealed = seal_iban(s, envelope);
    is_the_value(s, "Open", envelope, sealed, "the value read is not the one written");
    Client& client = s.client();
    refused(s, "Open in another column",
            [&] { (void)envelope.open(client, sealed, "users.phone"); });
}

void column_moved(Session& s) {
    const std::string old_key = kms_key(s);
    const std::string new_key = kms_key(s);
    const Envelope before(old_key);
    const Bytes sealed = seal_iban(s, before);
    // While they are moved, the program reads both and writes the new.
    Envelope during(new_key);
    during.accept(old_key);
    is_the_value(s, "Open with either key", during, sealed,
                 "the value read is not the one written");
    Client& client = s.client();
    const Bytes moved =
        s.settle("Rewrap", [&] { return before.rewrap(client, sealed, new_key); });
    is_the_value(s, "Open with the new key", Envelope(new_key), moved,
                 "the value moved is not the one written");
}

// ---- The blind index

Bytes new_index_key(Session& s, const Envelope& envelope) {
    Client& client = s.client();
    return s.settle("Make the key of the index",
                    [&] { return BlindIndex::new_key(envelope, client); });
}

BlindIndex open_index(Session& s, const Envelope& envelope, const Bytes& sealed) {
    Client& client = s.client();
    return s.settle("Open the key of the index",
                    [&] { return BlindIndex(envelope, client, sealed, COLUMN); });
}

template <typename Value>
std::string fingerprint(Session& s, const BlindIndex& index, const Value& value) {
    return s.settle("Make a fingerprint", [&] { return index.fingerprint(value); });
}

void index_opened_twice(Session& s) {
    const Envelope envelope(kms_key(s));
    const Bytes sealed = new_index_key(s, envelope);
    const BlindIndex one = open_index(s, envelope, sealed);
    const BlindIndex again = open_index(s, envelope, sealed);
    const Bytes bytes{0x61, 0, 0xff};
    const std::string value = fingerprint(s, one, bytes);
    ensure(value.size() == 64, [&] {
        return std::format("a fingerprint of {} characters, not 64", value.size());
    });
    ensure(fingerprint(s, again, bytes) == value, "the same value has two fingerprints");
    ensure(fingerprint(s, one, Bytes{0x61}) != value, "two values have the same fingerprint");
}

void index_moved(Session& s) {
    const Envelope old_one(kms_key(s));
    const std::string new_key = kms_key(s);
    const Bytes sealed = new_index_key(s, old_one);
    const BlindIndex before = open_index(s, old_one, sealed);
    Client& client = s.client();
    const Bytes moved =
        s.settle("Rewrap", [&] { return old_one.rewrap(client, sealed, new_key); });
    const BlindIndex after = open_index(s, Envelope(new_key), moved);
    ensure(fingerprint(s, before, IBAN) == fingerprint(s, after, IBAN),
           "the fingerprint is another with the key moved");
}

// ---- A secret of the configuration. C++ reads them with the client: the library has nothing of
// ---- its own for a configuration, but the command `kmipkit run`.

/// A password in the server, and its name.
struct Registered {
    std::string id;
    std::string name;
    Bytes password = kit::text_bytes("contrase\u00f1a de la base de datos");
};

Registered secret(Session& s) {
    Registered made;
    made.name = s.name();
    const Item object = kit::password_object(KeyFormatType::Raw, made.password);
    made.id = s.go("Register", s.client()
                                   .register_object(object)
                                   .usage(CryptographicUsageMask::DeriveKey)
                                   .name(made.name))
                  .unique_identifier.text;
    s.track(made.id);
    return made;
}

void is_the_password(Session& s, const Registered& made, const std::string& id) {
    ensure(kit::get_bytes_of(s, id, ObjectType::SecretData) == made.password,
           "the secret read is not the one registered");
}

void secret_by_name(Session& s) {
    const Registered made = secret(s);
    const LocateResponse found = locate(s, Attributes{}.name(made.name));
    ensure(found.unique_identifiers.size() == 1, [&] {
        return std::format("Locate found {} objects of a name that one has",
                           found.unique_identifiers.size());
    });
    is_the_password(s, made, found.unique_identifiers.front().text);
}

void secret_by_identifier(Session& s) {
    const Registered made = secret(s);
    is_the_password(s, made, made.id);
}

void secret_revoked(Session& s) {
    const Registered made = secret(s);
    kit::activate(s, made.id);
    kit::revoke(s, made.id, RevocationReasonCode::CessationOfOperation);
    std::string why;
    try {
        (void)config_secret(s.client(), "name=" + made.name);
    } catch (const std::runtime_error& error) {
        why = error.what();
    }
    ensure(!why.empty(), "a revoked secret was given");
    ensure(why.find("it was revoked") != std::string::npos,
           [&] { return "refused, but for another reason: " + why; });
}

} // namespace

} // namespace kmipkit::verify

void checks_data(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    s.check_if(AREA_FIELDS, "Columns: a value opens in its column and in no other",
               "a text in users.iban", "Create; Activate; Encrypt; Decrypt (twice)",
               ENVELOPE_NEEDS, its_column_only);
    s.check_if(AREA_FIELDS, "Columns: values moved to another KMS key",
               "a value of the old key, and one of the new",
               "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
               "Decrypt",
               ENVELOPE_NEEDS, column_moved);
    // The common case blind_index_with_a_new_key.
    s.check_if(AREA_BLIND_INDEX, "Blind index: a new key, opened twice",
               "the bytes 61 00 ff, and 61", "Create; Activate; Encrypt; Decrypt (twice)",
               ENVELOPE_NEEDS, index_opened_twice);
    s.check_if(AREA_BLIND_INDEX, "Blind index: its key moved to another KMS key",
               "the fingerprints do not change",
               "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); "
               "Decrypt (twice)",
               ENVELOPE_NEEDS, index_moved);
    static constexpr const char* by_name[] = {"Register", "Locate", "Get", nullptr};
    s.check_if(AREA_SECRETS, "Secrets: one by its Name", "a password",
               "Register (Secret Data, Name); Locate (Name); Get", by_name, secret_by_name);
    static constexpr const char* by_identifier[] = {"Register", "Get", nullptr};
    s.check_if(AREA_SECRETS, "Secrets: one by its identifier", "a password",
               "Register (Secret Data, Name); Get", by_identifier, secret_by_identifier);
    static constexpr const char* by_state[] = {"Register", "Activate", "Revoke",
                                               "Locate", "Get Attributes", nullptr};
    s.check_if(AREA_SECRETS, "Secrets: a revoked one is refused", "a password",
               "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
               by_state, secret_revoked);
}
