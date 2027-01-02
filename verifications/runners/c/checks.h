/*
 * What the files of checks share with each other: the steps one of them has
 * and another needs. Each is defined in the file named, as in the Rust
 * verifier (checks/operations.rs, checks/objects.rs).
 */

#ifndef KMIPKIT_VERIFY_CHECKS_H
#define KMIPKIT_VERIFY_CHECKS_H

#include "kit.h"
#include "kmipkit_agility.h"
#include "local.h"

/* ---- connection.c ------------------------------------------------------------ */

/* The options of a connection, and what they point to. */
typedef struct connecting {
    kmip_options options;
    uint32_t version;
    kmip_vendor vendor;
    uint8_t *archive; /* the file of --pkcs12, for the caller to free() */
} connecting;

/* How the run connects, as `r` changes it (NULL: nothing), for a check that
 * wants a pool or says more of the connection. */
void how_to_connect(connecting *how, transport t, uint32_t version, way w, const reach *r);
/* What an error says, in its words. */
const char *error_message(kmip_status status, const kmip_error *error);
/* The constraints or the defaults of the server, to free; NULL if it has none.
 * If `whole` is false a part of the answer could not be read (NOT_WHOLE): this
 * is not all there is. */
#define NOT_WHOLE "a part of the answer could not be read"
kmip_status read_setting(void *client, setting what, kmip_item **had, bool *whole,
                         kmip_error **error);
/* Gives the server these, or none (NULL). A server may refuse to have no
 * Constraints as the test cases TC-MD-22 to 24 say it, and is then given an
 * empty one (2.1 Table 325 has the field REQUIRED). */
kmip_status write_setting(void *client, setting what, const kmip_item *had, kmip_error **error);

/* ---- checks_operations.c ---------------------------------------------------- */

/* An enumeration value that may be absent (0), as Rust prints an Option:
 * Some(...) or None. Kept by the session. */
const char *maybe_enum(session *s, uint32_t tag, uint32_t value);
/* The parameters of AES in GCM. */
kmip_item *gcm(session *s);

/* AES-GCM with an IV the server chooses: some servers refuse to choose the
 * parameters, or the IV, without being asked. */
kmip_item *gcm_random_iv(session *s);
/* Create: an AES key that Encrypts and Decrypts, with `name` (NULL: none)
 * and one more attribute (NULL: none), which the request becomes the owner
 * of. The attributes go in the order the Rust verifier sends them. */
bool create_aes(session *s, int32_t bits, const char *name, kmip_item *extra, const char **id);
/* Query with these functions. */
bool query(session *s, const char *step, const uint32_t *functions, size_t count,
           kmip_query_response *answer);
/* Locate the objects that have these attributes. */
bool locate(session *s, const kmip_attributes *attributes, const int32_t *maximum_items,
            const int32_t *offset_items, kmip_locate_response *found);
/* Re-key, with an Offset and attributes or without (NULL): the new key, which
 * must be another object. */
bool re_key(session *s, const char *old, const uint32_t *offset,
            const kmip_attributes *attributes, const char **new_id);
/* What a check that changes the settings of the whole server needs: nobody runs
 * it by accident where there are other clients. */
extern const char *const OF_THE_SERVER[];
/* Runs `body`, which changes a setting of the whole server, and leaves the
 * server with the one it had, whatever happened in between. */
bool keeping(session *s, setting what, check_body *body, const void *argument);
/* Set Constraints and Set Defaults, inside keeping(). */
bool set_constraints(session *s, const kmip_item *constraints);
bool set_defaults(session *s, const kmip_item *defaults);
/* Defaults Information with a Cryptographic Length of 256 for symmetric
 * keys. Kept by the session. */
kmip_item *length_defaults(session *s);
/* Registers and activates a password as Secret Data to derive keys from. */
bool register_password(session *s, kmip_bytes password, const char **id);
/* Fails unless `from` has a Link of `link_type` to `to`. */
bool expect_link(session *s, const char *from, uint32_t link_type, const char *to);
/* Settles a verification that must not say Valid: the server may answer
 * Invalid or refuse. `answered` is whether the request succeeded, and
 * `indicator` the Validity Indicator of its response (0: none). */
bool expect_invalid(session *s, const char *what, bool answered, uint32_t indicator);
/* Certify a new RSA public key, self-signed. The subject is given as the
 * attributes KMIP defines, or, the flexible way against Cosmian KMS, the
 * way it reads it. Gives the certificate, the private and the public key. */
bool self_signed(session *s, const char *common_name, const char **certificate,
                 const char **private_id, const char **public_id);
/* A certificate the server issued, for a check that needs one and does not
 * care how it was asked for: self_signed(), and if the server refuses to
 * certify a public key from attributes, a PKCS#10 request made here, which
 * the server signs with an authority of its own. */
bool issued(session *s, const char *common_name, const char **certificate);
/* A certificate of the server, parsed and as it came; kept by the session. */
typedef struct stored_certificate {
    X509 *parsed;
    kmip_bytes der;
} stored_certificate;
/* Get of a certificate. */
bool get_certificate(session *s, const char *id, stored_certificate *certificate);

/* ---- checks_objects.c ------------------------------------------------------- */

/* The OpenSSL private key a key block holds, read as its format says, whose
 * numbers must fit together; kept by the session. NULL, with the failure
 * recorded, if it cannot be read. */
EVP_PKEY *private_of(session *s, const kmip_item *block);
/* The same for a public key. */
EVP_PKEY *public_of(session *s, const kmip_item *block);
/* A Certificate object with an X.509 certificate; kept by the session. */
const kmip_item *certificate_object(session *s, kmip_bytes der);
/* Registers and activates the RSA key pair of the run (local_rsa). */
bool register_rsa(session *s, const char **private_id, const char **public_id);
/* Registers and activates the RSA public key of the run as a wrapping key, with
 * these Cryptographic Parameters as an attribute. */
bool register_rsa_public(session *s, const crypto_parameters *parameters, const char **id);
/* Registers and activates the EC key pair of the run on `curve` (an
 * OpenSSL NID, as local_ec takes). */
bool register_ec(session *s, int curve, const char **private_id, const char **public_id);

/* ---- checks_algorithms.c ----------------------------------------------------- */

/* How a SubjectPublicKeyInfo of a post-quantum key starts, up to the bytes of
 * the key, and how many those are. */
typedef struct spki {
    kmip_bytes start;
    size_t key_bytes;
} spki;
extern const spki *const ML_KEM_768_SPKI;
extern const spki *const ML_DSA_65_SPKI;
/* The SubjectPublicKeyInfo of a post-quantum public key that came as its
 * bytes, told by how many there are. */
bool raw_public_info(session *s, uint32_t algorithm, kmip_bytes raw, kmip_bytes *der);
/* Signs and verifies on the server with a key pair; with `here`, OpenSSL
 * verifies the signature too, with the public key the server returns.
 * `parameters` may be NULL. */
bool server_signature(session *s, const char *private, const char *public,
                      const kmip_item *parameters, bool here);

/* ---- checks_envelope.c ------------------------------------------------------ */

/* An Active AES-256 key that may Encrypt and Decrypt, destroyed when the check
 * ends. */
bool kms_key(session *s, const char **id);
/* An envelope of `key`, kept by the session. */
bool kept_envelope(session *s, const char *key, kmip_envelope **envelope);
/* An Open that must be refused as not authentic, and not for another reason. */
bool envelope_refused(session *s, const char *step, kmip_envelope *envelope, kmip_bytes sealed,
                      const char *context);
/* A folder for the files of a check, removed with them when the check ends; NULL,
 * with the failure recorded, if it cannot be made. */
const char *new_folder(session *s);
bool write_file(session *s, const char *path, kmip_bytes data);

/* ---- checks_policies.c ------------------------------------------------------ */

/* The policy of the checks, with the length of its data keys; kept. */
const char *policy_text(session *s, int length);
/* What a step of the package of crypto-agility gave. What it says by itself
 * (`said`, which is freed), and is no failure of a request (s->error), is a
 * wrong result. */
bool agility_settle(session *s, const char *step, kmip_status status, kmip_agility_error *said);
char *keep_agility_string(session *s, char *string);
/* A store of `source`, which it takes, and a guard of its policies that
 * enforces them; kept by the session. */
bool new_store(session *s, kmip_agility_source *source, const kmip_agility_store_options *options,
               kmip_agility_store **store, kmip_agility_guard **guard);
typedef bool guarded_body(session *s, kmip_agility_guard *guard, const void *argument);
/* Runs `body` with every request of the connection under `guard`. The
 * connection is dropped afterwards, so that no other check has the guard, and
 * the guard may be freed. */
bool guarded(session *s, kmip_agility_guard *guard, guarded_body *body, const void *argument);
/* A check that needs the rules of this program: with policies of the user
 * (--policy) it is not run, since theirs may say anything else. */
void ours(session *s, area a, const char *row, const char *variant, const char *sent,
          check_body *body, const void *argument);
/* A key made by a recipe. */
bool make_by_recipe(session *s, const kmip_agility_guard *guard, const char *recipe,
                    const char *name, const kmip_agility_created **made);
bool expect_length(session *s, const char *id, int length);

/* The answers of the package in JSON. The value of the member `name` of the
 * object at `object`, or "" if it has none. */
const char *json_member(const char *object, const char *name);
/* The first object of an array, or the one after `object`; NULL: no more. */
const char *json_first(const char *array);
const char *json_next(const char *object);
/* The value as JSON writes it, a text without its quotes; kept.
 * shortcut: of the escapes of JSON only \" and \\ are read, until a check
 * compares a text with another. */
const char *json_text(session *s, const char *value);

/* ---- checks_signing.c ------------------------------------------------------- */

/* A pair of the server, as the library gives it; kept by the session. */
bool read_signing_key(session *s, const char *private_id, const char *public_id,
                      kmip_signing_key **key);

/* ---- checks_versions.c ------------------------------------------------------ */

/* What the private and the public key of an encapsulation are for. KMIP has
 * no usage of its own for it; these are those of agreeing on a key. */
#define KEM_PRIVATE_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_UNWRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT)
#define KEM_PUBLIC_USAGE \
    (KMIP_CRYPTOGRAPHIC_USAGE_MASK_WRAP_KEY | KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT)

/* Waits for a pending Create with Poll and tracks its key, found by its
 * name, whatever Poll says. The last answer must be that of the Create
 * (KMIP 2.1 section 6.1.38), with the same key. `pending` receives how many times Poll said it
 * was still pending. */
bool finish(session *s, const char *name, kmip_bytes correlation, unsigned *pending);

#endif /* KMIPKIT_VERIFY_CHECKS_H */
