/*
 * kmipkit_agility.h: the C ABI of kmipkit-agility, policies kept outside
 * the program (docs/agility.md; the guide for C is docs/c/agility.md).
 *
 * A library of its own, libkmipkit_agility_c, next to the core's
 * libkmipkit_c: a program links both. What passes between them is TTLV
 * and values of C (decision 0036), and the functions that join them,
 * kmip_agility_hook and those that take a kmip_client, are written here
 * with the functions of kmipkit.h.
 *
 * Rules of every function, as in kmipkit.h: a pointer is null only where
 * this header says it may be; text is UTF-8 and ends with a zero byte; an
 * object is freed once, by its _free function, and not used afterwards.
 * Every function that can fail returns a kmip_status and, if `error` is
 * not null, sets `*error` to a kmip_agility_error for the caller to free.
 *
 * Its logs are its own: kmip_agility_log_set says where they go, and
 * kmip_log_set of the core does not reach them. The environment, KMIPKIT_LOG
 * and KMIPKIT_LOG_FILE, turns on those of both.
 */

#ifndef KMIPKIT_AGILITY_H
#define KMIPKIT_AGILITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the version of the binary interface ---- */

/**
 * The version of the binary interface this header describes, as
 * KMIP_ABI_VERSION is the core's, and by the same rule
 * (docs/decisions/0021-versions-and-releases.md). A program compares it with
 * kmip_agility_abi_version() before anything else; the bindings refuse a
 * library of another one.
 */
#define KMIP_AGILITY_ABI_VERSION 3u

/**
 * The version of the binary interface of the library that is running: what
 * KMIP_AGILITY_ABI_VERSION was when it was built. A program compiled against
 * a header with another number must not use it.
 */
uint32_t kmip_agility_abi_version(void);

/* ---- statuses ---- */

/*
 * Besides the statuses of kmipkit.h (KMIP_STATUS_INVALID_ARGUMENT,
 * KMIP_STATUS_INTERNAL, and KMIP_STATUS_REFUSED for a key the policies do
 * not let be made):
 */

/** The text is not a valid policy: kmip_agility_error_line says where. */
#define KMIP_AGILITY_STATUS_INVALID_POLICY 120u
/** A file could not be read. */
#define KMIP_AGILITY_STATUS_IO 121u
/**
 * A key could not be read, or a signature made. A signed policy whose
 * signature is missing, of a key not trusted, or does not match its text
 * is KMIP_AGILITY_STATUS_INVALID_POLICY.
 */
#define KMIP_AGILITY_STATUS_SIGNATURE 122u
/** A store's source could not give its policies the first time. */
#define KMIP_AGILITY_STATUS_UNAVAILABLE 123u
/**
 * kmip_agility_deprecate or kmip_agility_restore could not write the new
 * version; or kmip_agility_check_with_server has no answers: the policy is
 * not valid, or no server answered.
 */
#define KMIP_AGILITY_STATUS_FAILED 124u
/** No Active key has the name. */
#define KMIP_AGILITY_STATUS_NOT_FOUND 125u
/** Several Active keys have the name: none is chosen. */
#define KMIP_AGILITY_STATUS_SEVERAL 126u
/** The key is not what the recipe says, or its mark names another recipe. */
#define KMIP_AGILITY_STATUS_NOT_AS_RECIPE 127u
/** The server did not say something that has to be known. */
#define KMIP_AGILITY_STATUS_NOT_KNOWN 128u
/** The new key could not protect data, for the dates it takes from the old. */
#define KMIP_AGILITY_STATUS_EXPIRED 129u
/**
 * kmip_agility_steps_next: a request was not answered, and nothing can be given
 * without it: the last that failed, or the one that kmip_agility_error_cause
 * says. Its error is the one the caller has. If the task
 * had sent others before, kmip_error_set_later_request says so of it.
 */
#define KMIP_AGILITY_STATUS_SENDING 130u
/**
 * There are keys of a migration that did not end, and they are not proved
 * to be one the replacement of the other: kmip_agility_error_named,
 * _replaced and _waiting say which. The data is under the replaced ones.
 */
#define KMIP_AGILITY_STATUS_UNFINISHED 131u
/**
 * The server does not re-encrypt without giving the plaintext to the
 * program, which did not allow it (KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT).
 */
#define KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED 132u
/**
 * What the server encrypted under the new key is not the data, or cannot be
 * decrypted: it is not given, and the program keeps the data it has.
 */
#define KMIP_AGILITY_STATUS_WRONG_DATA 133u
/**
 * The two signatures are not what was asked for: kmip_agility_error_check
 * says what each is. They are not good.
 */
#define KMIP_AGILITY_STATUS_NOT_VERIFIED 134u
/**
 * kmip_agility_key_or_create stopped after its Create, which was done or may
 * have been: kmip_agility_error_left says what is in the server,
 * kmip_agility_error_during what did not go well, and
 * kmip_agility_error_may_repeat whether to do it again. From 2.0.0 on.
 */
#define KMIP_AGILITY_STATUS_INTERRUPTED 135u

/* ---- the logs ---- */

/**
 * Turns the logs of this library on or off, and says where they go: what
 * kmip_log_set (kmipkit.h) does with those of the core, with the same levels
 * (KMIP_LOG_*), the same function and the same rules, of which the one of when
 * `context` can be freed matters most. A program that wants the lines of both
 * calls both. Its lines, of the target "kmipkit::agility", are what a store and
 * a central server find wrong, and why a KMS could not be checked; and, as the
 * connections of a store may be of this library, those of its clients. From
 * 1.6.0 on.
 */
kmip_status kmip_agility_log_set(uint32_t level, kmip_log_function function, void *context);

/** The level the logs of this library are at now, a KMIP_LOG_*. From 1.6.0 on. */
uint32_t kmip_agility_log_level(void);

/* ---- constants ---- */

/** How often a central server reads its folder, in milliseconds, by default. */
#define KMIP_AGILITY_DEFAULT_EVERY_MS 1000u
/** How often it asks each client whether it is there, in milliseconds. */
#define KMIP_AGILITY_DEFAULT_PING_MS 10000u
/** Its TLS handshakes at once. */
#define KMIP_AGILITY_DEFAULT_HANDSHAKES 64u
/** Those from one address. */
#define KMIP_AGILITY_DEFAULT_HANDSHAKES_PER_ADDRESS 8u
/** How long a handshake may take, in milliseconds. */
#define KMIP_AGILITY_DEFAULT_HANDSHAKE_TIMEOUT_MS 5000u
/** Its connections open at once. */
#define KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS 2048u
/** Those with one Common Name. */
#define KMIP_AGILITY_DEFAULT_MAX_CONNECTIONS_PER_CLIENT 256u
/** The largest answer to a check it reads, in bytes. */
#define KMIP_AGILITY_DEFAULT_MAX_MESSAGE_SIZE 2097152u
/** The file of the assignments, in the folder of the policies. */
#define KMIP_AGILITY_CLIENTS_FILE "clients.yaml"
/** The state folder, in the folder of the policies. */
#define KMIP_AGILITY_STATE_FOLDER ".state"
/** The file of the status, in the state folder. */
#define KMIP_AGILITY_STATUS_FILE "status.json"
/** The shortest and the longest wait of a store before it opens a lost
 * connection to a central server again, in milliseconds, by default. */
#define KMIP_AGILITY_DEFAULT_RECONNECT_SHORTEST_MS 1000u
#define KMIP_AGILITY_DEFAULT_RECONNECT_LONGEST_MS 300000u
/** The shortest interval of a store or a central server, in milliseconds: one
 * above zero and under it is it. */
#define KMIP_AGILITY_SHORTEST_INTERVAL_MS 10u

/** The namespace of the mark in Application Specific Information. */
#define KMIP_AGILITY_TAG_NAMESPACE "kmipkit-agility"
/** The vendor and name of the mark as a Vendor Attribute. */
#define KMIP_AGILITY_TAG_VENDOR "kmipkit"
#define KMIP_AGILITY_TAG_ATTRIBUTE "agility-policy"
/** What is added to a name to name the public key of a pair. */
#define KMIP_AGILITY_PUBLIC_SUFFIX "-public"
/** What is added to a name while kmip_agility_migrate makes the new key. */
#define KMIP_AGILITY_MIGRATING_SUFFIX "-migrating"
/** What is added to the name of a certificate while kmip_agility_renew_certificate has a Certify make the new one. */
#define KMIP_AGILITY_RENEWING_SUFFIX "-renewing"

/** The mode of a guard. Off: every request is sent as written. */
#define KMIP_AGILITY_MODE_OFF 0u
/** Warn: sent as written; what would be refused or filled is reported. */
#define KMIP_AGILITY_MODE_WARN 1u
/** Enforce: what is refused is not sent, and what is filled is added. */
#define KMIP_AGILITY_MODE_ENFORCE 2u

/** Where a guard writes the policies an object was made under (the default). */
#define KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION 0u
/** In a Vendor Attribute, KMIP_AGILITY_TAG_VENDOR / KMIP_AGILITY_TAG_ATTRIBUTE. */
#define KMIP_AGILITY_TAG_VENDOR_ATTRIBUTE 1u
/** In the Description, only if the request has none. */
#define KMIP_AGILITY_TAG_DESCRIPTION 2u
/** Nowhere. */
#define KMIP_AGILITY_TAG_OFF 3u

/** A rule refuses the request. */
#define KMIP_AGILITY_FINDING_REFUSED 1u
/** A warn rule found one of its values. */
#define KMIP_AGILITY_FINDING_WARNED 2u
/** A fill rule added a field. */
#define KMIP_AGILITY_FINDING_FILLED 3u
/** The store could not have its policy and refuses every request. */
#define KMIP_AGILITY_FINDING_UNAVAILABLE 4u
/**
 * The object was sent unmarked: the program wrote the attribute the mark
 * goes in (kmip_agility_guard_set_tag) itself. The rule is "".
 */
#define KMIP_AGILITY_FINDING_NOT_MARKED 5u
/* 0: a kind of a later library this one does not know. */

/** Send the message as it is. */
#define KMIP_AGILITY_VERDICT_SEND 0u
/** Do not send it: `reason` says why. */
#define KMIP_AGILITY_VERDICT_REFUSE 1u
/** Send `message` in its place: the same message with fields added. */
#define KMIP_AGILITY_VERDICT_FILL 2u

/** A recipe that makes one object: a Create. */
#define KMIP_AGILITY_KEY_OBJECT 1u
/** A recipe that makes a key pair: a Create Key Pair. */
#define KMIP_AGILITY_KEY_PAIR 2u

/*
 * The problems of a rotation or a migration that made its key (`problems`
 * of a kmip_agility_step), one bit for each kind.
 */

/**
 * A new key does not have the name: another program rotated the key first,
 * or the server does not move names. A migration that stopped before its
 * end always has it: call it again.
 */
#define KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED 1u
/** A new key is not Active, and does not wait for an Offset. */
#define KMIP_AGILITY_PROBLEM_NOT_ACTIVE 2u
/** A date of a new key ends its use, or will before its next rotation. */
#define KMIP_AGILITY_PROBLEM_DATES 4u
/**
 * With an Offset, a replaced key was not left Active: no key protects data
 * until it passes.
 */
#define KMIP_AGILITY_PROBLEM_REPLACED_NOT_ACTIVE 8u
/** A new key does not have the mark of the policies in force. */
#define KMIP_AGILITY_PROBLEM_NOT_MARKED 16u
/** Something could not be read, so it is not known to be right. */
#define KMIP_AGILITY_PROBLEM_UNREAD 32u
/**
 * The server made a key that is not what the recipe says, or answered with
 * the one to replace. A rotation neither activates nor marks it; a migration
 * does not move the name to it.
 */
#define KMIP_AGILITY_PROBLEM_NOT_AS_RECIPE 64u
/**
 * Of a migration: the links between the two keys could not be written, or
 * one has another: another program replaces the key too. The name was not
 * moved.
 */
#define KMIP_AGILITY_PROBLEM_NOT_LINKED 128u
/** Of a migration: the replaced key has other names, which lead to it. */
#define KMIP_AGILITY_PROBLEM_OTHER_NAMES 256u
/**
 * Of a renewal: the new certificate is not for the subject, the names or the
 * key it had to be, or the server answered with the one to replace. Do not
 * install it. After a Certify the names are still those of the old one; after a
 * Re-certify the server has moved them to it (docs/certificates.md). From 1.2.0
 * on.
 */
#define KMIP_AGILITY_PROBLEM_NOT_AS_REPLACED 512u
/**
 * Of a migration: the trial of the new pair could not be made, as when the program may
 * not sign (KMIP_AGILITY_OPTION_WITHOUT_TRIAL). The name was not moved. From 2.0.0 on.
 */
#define KMIP_AGILITY_PROBLEM_NOT_TRIED 1024u
/**
 * Of a migration: in the trial, the server did not say Valid of what the new pair
 * signed, or said it of another text. The name was not moved. From 2.0.0 on.
 */
#define KMIP_AGILITY_PROBLEM_WRONG_ANSWER 2048u
/* Any other bit: a kind of a later library. */

/*
 * What a signature is, for kmip_agility_verify_dual. Only
 * KMIP_AGILITY_CHECK_VALID is good: take any other number, also one that is
 * not here, as not known.
 */

/* 0: it was not looked at. */
/** The server says it is valid. */
#define KMIP_AGILITY_CHECK_VALID 1u
/** The server says it is not. */
#define KMIP_AGILITY_CHECK_INVALID 2u
/** The policies refuse its key or its parameters; the server was not asked. */
#define KMIP_AGILITY_CHECK_DENIED 3u
/**
 * Not known: the server did not say, no policy is in force, or a key of the
 * pair is Compromised, so anybody may have signed.
 */
#define KMIP_AGILITY_CHECK_UNKNOWN 4u

/* The options of a task, together; 0, the default, is the safe one. */

/**
 * kmip_agility_reencrypt: the plaintext may come to this program and go
 * back, the only way with a server that does not keep it between two
 * requests of a message, as Cosmian KMS 5.30.0. It is never given, and is
 * wiped in the memory of both libraries.
 */
#define KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT 1u
/**
 * kmip_agility_verify_dual: one valid signature is enough, for a verifier
 * that does not know one of the algorithms. Who can forge either can forge
 * the whole.
 */
#define KMIP_AGILITY_OPTION_ONE_IS_ENOUGH 2u
/**
 * kmip_agility_verify_dual: a signature counts although the policies refuse
 * its key or its parameters today, or that is not known: for what was signed
 * before they did.
 */
#define KMIP_AGILITY_OPTION_ACCEPT_DENIED 4u
/**
 * kmip_agility_verify_dual: a signature counts although the server does not
 * say the private key of its public key, or its state: for public keys that
 * were imported alone. Then nobody says that the private key is Compromised.
 */
#define KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY 8u
/**
 * kmip_agility_migrate_with: the new pair is not tried before it gets the name, for a
 * program that may not sign. From 2.0.0 on.
 */
#define KMIP_AGILITY_OPTION_WITHOUT_TRIAL 16u

/* ---- errors ---- */

/** What went wrong in a call of this library. */
typedef struct kmip_agility_error kmip_agility_error;

/** The status the failed call returned. */
kmip_status kmip_agility_error_status(const kmip_agility_error *error);
/** What happened, in English; null if `error` is null. */
const char *kmip_agility_error_message(const kmip_agility_error *error);
/** For an invalid policy, the line of the problem, from 1; 0 if none. */
size_t kmip_agility_error_line(const kmip_agility_error *error);
/** Its column, from 1; 0 if none. */
size_t kmip_agility_error_column(const kmip_agility_error *error);
/** The key of the policy it is in (`rules[2].allow`), or ""; null if `error` is null. */
const char *kmip_agility_error_key(const kmip_agility_error *error);
/**
 * With KMIP_AGILITY_STATUS_UNFINISHED, the Active key that has the name, or
 * null if none has it. Like those of the two functions after it, it belongs
 * to the error, is null with any other status, and its `kind` is KMIP_ID_TEXT,
 * or KMIP_ID_REFERENCE if a server of KMIP 3.0 names its objects so.
 */
const kmip_id *kmip_agility_error_named(const kmip_agility_error *error);
/**
 * The keys the new ones replace, from index 0 to the first null, and the one
 * in use: the data is under them, and they are not to be destroyed. None:
 * not known.
 */
const kmip_id *kmip_agility_error_replaced(const kmip_agility_error *error, size_t index);
/** The new keys that wait for the name, the same way. */
const kmip_id *kmip_agility_error_waiting(const kmip_agility_error *error, size_t index);
/**
 * With KMIP_AGILITY_STATUS_SEVERAL, the objects that have the name, from index
 * 0 to the first null, as those above. From 2.0.0 on.
 */
const kmip_id *kmip_agility_error_several(const kmip_agility_error *error, size_t index);
/**
 * With KMIP_AGILITY_STATUS_INTERRUPTED, and with KMIP_AGILITY_STATUS_SEVERAL of
 * a kmip_agility_key_or_create that made one, what the task made and is in the
 * server, or may be: from index 0 to the first null. It belongs to the error.
 * From 2.0.0 on.
 */
const kmip_left *kmip_agility_error_left(const kmip_agility_error *error, size_t index);
/**
 * With KMIP_AGILITY_STATUS_INTERRUPTED, the operation that did not go well
 * (KMIP_OPERATION_*); 0 with any other. From 2.0.0 on.
 */
uint32_t kmip_agility_error_during(const kmip_agility_error *error);
/** The same, whether to do the task again can make nothing twice. From 2.0.0 on. */
bool kmip_agility_error_may_repeat(const kmip_agility_error *error);
/**
 * For who sends the requests itself: with KMIP_AGILITY_STATUS_INTERRUPTED and
 * KMIP_AGILITY_STATUS_SENDING, which of the failures given to
 * kmip_agility_steps_answer is the reason: 1 is the last, 2 the one before it. 0:
 * none of them. From 2.0.0 on.
 */
size_t kmip_agility_error_cause(const kmip_agility_error *error);
/**
 * With KMIP_AGILITY_STATUS_NOT_VERIFIED, what the signature `index` (0 or 1)
 * is, KMIP_AGILITY_CHECK_*; 0 if it was not looked at: the same key or
 * signature twice, or two keys of the same algorithm and length.
 */
uint32_t kmip_agility_error_check(const kmip_agility_error *error, size_t index);
/** Why it is denied or not known; "" if it is neither, null if not looked at. */
const char *kmip_agility_error_check_why(const kmip_agility_error *error, size_t index);
/** Frees an error. Null is accepted. */
void kmip_agility_error_free(kmip_agility_error *error);
/** Frees text this library returned as `char *`. Null is accepted. */
void kmip_agility_string_free(char *text);

/* ---- policies ---- */

/** A policy, read and checked. */
typedef struct kmip_agility_policy kmip_agility_policy;
/** A public key a signed policy is checked with. */
typedef struct kmip_agility_trusted_key kmip_agility_trusted_key;
/** A private key that signs policies. */
typedef struct kmip_agility_signing_key kmip_agility_signing_key;

/** Reads and checks the policy in `text` (docs/policy-format.md). */
kmip_status kmip_agility_policy_from_yaml(
    const char *text,
    kmip_agility_policy **out,
    kmip_agility_error **error);

/** Reads and checks the policy in the file at `path`. */
kmip_status kmip_agility_policy_from_file(
    const char *path,
    kmip_agility_policy **out,
    kmip_agility_error **error);

/**
 * Reads and checks the policy in `text`, which must be signed by one of
 * the `count` keys of `keys`.
 */
kmip_status kmip_agility_policy_from_signed_yaml(
    const char *text,
    const kmip_agility_trusted_key *const *keys,
    size_t count,
    kmip_agility_policy **out,
    kmip_agility_error **error);

/**
 * `policy` under `floor`, for the caller to free: the floor's rules come
 * first and are always applied, with `floor/` before their names; then the
 * policy's own. The floor's recipes are not used. Of a policy that says
 * `deprecated: true`, only the floor is left. Fails with
 * KMIP_AGILITY_STATUS_INVALID_POLICY if a recipe of `policy` breaks a rule
 * of the floor. From 1.3.0 on.
 */
kmip_status kmip_agility_policy_under(
    const kmip_agility_policy *policy,
    const kmip_agility_policy *floor,
    kmip_agility_policy **out,
    kmip_agility_error **error);

/** Its `name`. */
const char *kmip_agility_policy_name(const kmip_agility_policy *policy);
/**
 * Its version: the first 16 hexadecimal digits of the SHA-256 of the text
 * it was read from, signature included.
 */
const char *kmip_agility_policy_version(const kmip_agility_policy *policy);
/** Its `serial`. */
uint64_t kmip_agility_policy_serial(const kmip_agility_policy *policy);
/** Whether it says `deprecated: true`. */
bool kmip_agility_policy_deprecated(const kmip_agility_policy *policy);
/** How many recipes it has. */
size_t kmip_agility_policy_recipe_count(const kmip_agility_policy *policy);
/**
 * The name of its recipe `index`; null past the last. What the recipe says
 * is in kmip_agility_policy_recipe, below.
 */
const char *kmip_agility_policy_recipe_name(const kmip_agility_policy *policy, size_t index);
/**
 * A copy of `policy`, for the caller to free; null for null. For a policy
 * that is lent, as kmip_agility_stored_policy lends it, to keep it longer.
 */
kmip_agility_policy *kmip_agility_policy_clone(const kmip_agility_policy *policy);
/** Frees a policy. Null is accepted. */
void kmip_agility_policy_free(kmip_agility_policy *policy);

/** A private key in PEM (`len` bytes), to sign policies with. */
kmip_status kmip_agility_signing_key_from_pem(
    const uint8_t *pem,
    size_t len,
    kmip_agility_signing_key **out,
    kmip_agility_error **error);

/**
 * `text` with its signature as the last line, for the caller to free with
 * kmip_agility_string_free.
 */
kmip_status kmip_agility_signing_key_sign(
    const kmip_agility_signing_key *key,
    const char *text,
    char **signed_text,
    kmip_agility_error **error);

/**
 * As kmip_agility_signing_key_sign, which signs the SHA-256, with the digest
 * named `digest`: "sha256", "sha384", "sha512", "sha3-256", "sha3-384",
 * "sha3-512" or "sm3"; no other is accepted. Null for a key that signs the
 * text itself, as Ed25519 and ML-DSA. KMIP_AGILITY_STATUS_SIGNATURE if the
 * key does not sign that way. From 1.3.0 on.
 */
kmip_status kmip_agility_signing_key_sign_with(
    const kmip_agility_signing_key *key,
    const char *text,
    const char *digest,
    char **signed_text,
    kmip_agility_error **error);

/** Frees a signing key. Null is accepted. */
void kmip_agility_signing_key_free(kmip_agility_signing_key *key);

/** A public key in PEM (`len` bytes), to check signed policies with. */
kmip_status kmip_agility_trusted_key_from_pem(
    const uint8_t *pem,
    size_t len,
    kmip_agility_trusted_key **out,
    kmip_agility_error **error);

/** Frees a trusted key. Null is accepted. */
void kmip_agility_trusted_key_free(kmip_agility_trusted_key *key);

/* ---- the guard ---- */

/**
 * A guard: a policy applied to every request of the clients it is the
 * request hook of. Its functions may be called from any thread.
 */
typedef struct kmip_agility_guard kmip_agility_guard;

/**
 * A guard with `policy` (copied: free yours when you like) in the mode
 * `mode` (KMIP_AGILITY_MODE_*).
 */
kmip_status kmip_agility_guard_new(
    const kmip_agility_policy *policy,
    uint32_t mode,
    kmip_agility_guard **out,
    kmip_agility_error **error);

/**
 * Frees a guard. A client or pool whose hook it is must not send anything
 * afterwards: give it another hook (or null), or free it first. Null is
 * accepted.
 */
void kmip_agility_guard_free(kmip_agility_guard *guard);

/** Puts `policy` (copied) in force, alone, for the requests from now on. */
kmip_status kmip_agility_guard_set_policy(
    const kmip_agility_guard *guard,
    const kmip_agility_policy *policy,
    kmip_agility_error **error);

/** Changes the mode (KMIP_AGILITY_MODE_*) for the requests from now on. */
kmip_status kmip_agility_guard_set_mode(
    const kmip_agility_guard *guard,
    uint32_t mode,
    kmip_agility_error **error);

/** The mode, KMIP_AGILITY_MODE_*; KMIP_AGILITY_MODE_OFF if `guard` is null. */
uint32_t kmip_agility_guard_mode(const kmip_agility_guard *guard);

/**
 * Where the guard writes which policies each object was made under,
 * KMIP_AGILITY_TAG_* (docs/agility.md).
 */
kmip_status kmip_agility_guard_set_tag(
    const kmip_agility_guard *guard,
    uint32_t tag,
    kmip_agility_error **error);

/**
 * Where the guard writes the mark, KMIP_AGILITY_TAG_*; 0 if `guard` is
 * null.
 */
uint32_t kmip_agility_guard_tag(const kmip_agility_guard *guard);

/**
 * How many policies are in force. With a store, or another thread that
 * sets the policy, they may change before kmip_agility_guard_policy is
 * called: kmip_agility_guard_policies takes them all at once.
 */
size_t kmip_agility_guard_policy_count(const kmip_agility_guard *guard);

/** The policy in force `index` (by name), for the caller to free. */
kmip_status kmip_agility_guard_policy(
    const kmip_agility_guard *guard,
    size_t index,
    kmip_agility_policy **out,
    kmip_agility_error **error);

/** A list of policies (kmip_agility_stored_count and the like below). */
typedef struct kmip_agility_stored kmip_agility_stored;

/**
 * Every policy in force, by name, taken at once: a list that does not
 * change, read with kmip_agility_stored_count and kmip_agility_stored_policy
 * (a guard's have no fingerprint), freed with kmip_agility_stored_free.
 */
kmip_status kmip_agility_guard_policies(
    const kmip_agility_guard *guard,
    kmip_agility_stored **out,
    kmip_agility_error **error);

/** What a rule did or found, lent to the listener for its call. */
typedef struct kmip_agility_finding {
    /** sizeof(kmip_agility_finding): read only the fields that fit. */
    size_t size;
    /** The policy's `name`. */
    const char *policy;
    /** The rule's `rule`; "" for KMIP_AGILITY_FINDING_UNAVAILABLE. */
    const char *rule;
    /** KMIP_AGILITY_FINDING_*. */
    uint32_t kind;
    /** The operation, KMIP_OPERATION_*, or 0. */
    uint32_t operation;
    /** What it found, in words: `Cryptographic Algorithm DES is denied`. */
    const char *message;
    /**
     * Whether it was applied: false in Warn mode for a refusal or a field
     * filled in, which were only reported.
     */
    bool enforced;
} kmip_agility_finding;

/**
 * Called with every finding, on the thread that sends the request, before
 * it is sent: with a pool, on several threads at once. It must be quick,
 * must not block, and must be safe to call from several threads. It may
 * use its guard (a request of its own is decided, and its findings told,
 * on the same thread), but not free it, nor change any listener, of a guard
 * or of a store. Nor may two listeners each free the other's guard or store:
 * each would wait for the other to return, for ever.
 */
typedef void (*kmip_agility_finding_listener)(void *user, const kmip_agility_finding *finding);

/**
 * Calls `listener` with `user` and every finding from now on; null stops
 * it. Once this returns, and once kmip_agility_guard_free returns, the old
 * listener is called no more, on any thread: `user` may then be freed. So
 * no listener can call this function, for its own guard or another
 * (KMIP_STATUS_INVALID_ARGUMENT), and it must not free its guard.
 */
kmip_status kmip_agility_guard_on_finding(
    const kmip_agility_guard *guard,
    kmip_agility_finding_listener listener,
    void *user,
    kmip_agility_error **error);

/* ---- decisions ---- */

/** What the guard says of a request message. */
typedef struct kmip_agility_decision {
    /** sizeof(kmip_agility_decision): set by KMIP_AGILITY_DECISION_INIT. */
    size_t size;
    /** KMIP_AGILITY_VERDICT_*. */
    uint32_t verdict;
    /** Why it is refused; null otherwise. */
    char *reason;
    /** The message to send in its place, in TTLV; null otherwise. */
    uint8_t *message;
    /** Its length. */
    size_t message_len;
} kmip_agility_decision;

/** A kmip_agility_decision ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_DECISION_INIT \
    ([] { kmip_agility_decision value = kmip_agility_decision(); value.size = sizeof(kmip_agility_decision); return value; }())
#else
#define KMIP_AGILITY_DECISION_INIT { .size = sizeof(kmip_agility_decision) }
#endif

/**
 * What the policies say of the request message `message` (TTLV, `len`
 * bytes, however many): what kmip_agility_hook answers. `out` starts as
 * KMIP_AGILITY_DECISION_INIT and is freed with kmip_agility_decision_free;
 * it is emptied first, without freeing what it pointed to. A verdict this
 * library does not know is KMIP_AGILITY_VERDICT_REFUSE. The message to send
 * in place of `message` may hold a key: kmip_agility_decision_free wipes it.
 */
kmip_status kmip_agility_guard_decide(
    const kmip_agility_guard *guard,
    const uint8_t *message,
    size_t len,
    kmip_agility_decision *out,
    kmip_agility_error **error);

/** Frees what a decision points to, and empties it. Null is accepted. */
void kmip_agility_decision_free(kmip_agility_decision *decision);

/**
 * The request hook of a guard: give it to a client with the guard as its
 * `user`,
 *
 *     kmip_client_set_request_hook(client, kmip_agility_hook, guard, &error);
 *
 * or in kmip_options (request_hook, request_hook_user) for a pool. A
 * message the guard cannot read is refused, not sent: the policies are
 * always followed.
 */
static inline void kmip_agility_hook(
    void *user,
    const uint8_t *message,
    size_t len,
    kmip_verdict *verdict)
{
    kmip_agility_decision decision = KMIP_AGILITY_DECISION_INIT;
    kmip_agility_error *failure = NULL;
    if (kmip_agility_guard_decide((const kmip_agility_guard *)user, message, len, &decision, &failure)
        != KMIP_STATUS_OK) {
        const char *why = kmip_agility_error_message(failure);
        kmip_verdict_refuse(verdict, why != NULL ? why : "kmipkit-agility: the guard failed", NULL);
        kmip_agility_error_free(failure);
        return;
    }
    /* Sent as written only when the guard says so. */
    if (decision.verdict == KMIP_AGILITY_VERDICT_FILL) {
        kmip_verdict_fill(verdict, decision.message, decision.message_len, NULL);
    } else if (decision.verdict != KMIP_AGILITY_VERDICT_SEND) {
        kmip_verdict_refuse(verdict,
                            decision.reason != NULL ? decision.reason
                                                    : "kmipkit-agility: a verdict this header does not know",
                            NULL);
    }
    kmip_agility_decision_free(&decision);
}

/* ---- keys by recipe ---- */

/**
 * The request that makes a key by recipe: each list of attributes as an
 * Attributes structure in TTLV, for kmip_item_decode.
 */
typedef struct kmip_agility_key_request {
    /** sizeof(kmip_agility_key_request): set by its _INIT macro. */
    size_t size;
    /** KMIP_AGILITY_KEY_OBJECT (a Create) or KMIP_AGILITY_KEY_PAIR. */
    uint32_t kind;
    /** For a Create, the Object Type (KMIP_OBJECT_TYPE_*). */
    uint32_t object_type;
    /** The attributes of a Create, or the common ones of a pair. */
    uint8_t *attributes;
    size_t attributes_len;
    /** The private key's attributes of a pair; null for a Create. */
    uint8_t *private_key_attributes;
    size_t private_key_attributes_len;
    /** The public key's attributes of a pair; null for a Create. */
    uint8_t *public_key_attributes;
    size_t public_key_attributes_len;
} kmip_agility_key_request;

/** A kmip_agility_key_request ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_KEY_REQUEST_INIT \
    ([] { kmip_agility_key_request value = kmip_agility_key_request(); value.size = sizeof(kmip_agility_key_request); return value; }())
#else
#define KMIP_AGILITY_KEY_REQUEST_INIT { .size = sizeof(kmip_agility_key_request) }
#endif

/**
 * The request kmip_agility_create_key sends: the key the recipe `recipe`
 * says, named `name`, in the KMIP version `version` (KMIP_VERSION_*,
 * usually kmip_client_version(client)), with the mark of the policies. To
 * send it another way: in a batch, through a pool. KMIP_STATUS_REFUSED if
 * no policy in force has the recipe, or its policy is deprecated. Freed
 * with kmip_agility_key_request_free.
 */
kmip_status kmip_agility_guard_key_request(
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    uint32_t version,
    kmip_agility_key_request *out,
    kmip_agility_error **error);

/**
 * What the recipe `recipe` of `policy` says, in `out`: what it makes and the
 * attributes it sets, as written, without a name or a mark. How old a key may
 * be before it is rotated (`rotate_every`) goes in `*rotate_every`, in
 * seconds, 0 if it is never due; `rotate_every` may be null.
 * KMIP_STATUS_INVALID_ARGUMENT if the policy does not have the recipe. Freed
 * with kmip_agility_key_request_free. From 1.3.0 on.
 */
kmip_status kmip_agility_policy_recipe(
    const kmip_agility_policy *policy,
    const char *recipe,
    kmip_agility_key_request *out,
    uint64_t *rotate_every,
    kmip_agility_error **error);

/** Frees what a key request points to, and empties it. Null is accepted. */
void kmip_agility_key_request_free(kmip_agility_key_request *request);

/**
 * The key kmip_agility_create_key made. The `kind` of each is KMIP_ID_TEXT, or
 * KMIP_ID_REFERENCE if a server of KMIP 3.0 names its objects so: pass it whole
 * to the next request.
 */
typedef struct kmip_agility_created {
    /** The object made; of a pair, the private key. */
    kmip_id unique_identifier;
    /** Of a pair, the public key; its `text` is null otherwise. */
    kmip_id public_key;
} kmip_agility_created;

/** Frees the identifiers of a kmip_agility_created, and empties it. */
static inline void kmip_agility_created_free(kmip_agility_created *created)
{
    if (created == NULL) {
        return;
    }
    free((void *)created->unique_identifier.text);
    free((void *)created->public_key.text);
    memset(created, 0, sizeof *created);
}

/** A copy of `id`, its text by malloc; null if there is none. */
static inline kmip_id kmip_agility_copy_(kmip_id id)
{
    if (id.text != NULL) {
        size_t len = strlen(id.text) + 1;
        char *copy = (char *)malloc(len);
        if (copy != NULL) {
            memcpy(copy, id.text, len);
        }
        id.text = copy;
    }
    return id;
}

/** The attributes in `items`, a structure, for the caller to free. */
static inline kmip_attributes *kmip_agility_listed_(const kmip_item *items)
{
    kmip_attributes *attributes = kmip_attributes_new();
    for (size_t index = 0; index < kmip_item_count(items); index++) {
        kmip_attributes_add_item(attributes, kmip_item_clone(kmip_item_at(items, index)));
    }
    return attributes;
}

/** A list of attributes from an Attributes structure in TTLV; null if empty. */
static inline kmip_status kmip_agility_attributes_(
    const uint8_t *data,
    size_t len,
    kmip_attributes **out,
    kmip_error **error)
{
    *out = NULL;
    if (data == NULL || len == 0) {
        return KMIP_STATUS_OK;
    }
    kmip_item *structure = NULL;
    kmip_status status = kmip_item_decode(KMIP_ENCODING_TTLV, data, len, NULL, &structure, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    *out = kmip_agility_listed_(structure);
    kmip_item_free(structure);
    return KMIP_STATUS_OK;
}

/**
 * Makes the key the recipe `recipe` of a policy in force says, named
 * `name` (a pair: the private key `name`, the public key `name` +
 * KMIP_AGILITY_PUBLIC_SUFFIX), and fills `created`, to be freed with
 * kmip_agility_created_free. On failure one of the two errors is set:
 * `agility_error` if the guard refused before anything was sent (no such
 * recipe: KMIP_STATUS_REFUSED), `error` if sending failed. Either may be
 * null. A null `created` is KMIP_STATUS_INVALID_ARGUMENT, with neither set.
 * KMIP_STATUS_INTERNAL, with neither set, if the identifiers could not be
 * copied (out of memory): the key was made.
 */
static inline kmip_status kmip_agility_create_key(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    kmip_agility_created *created,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (created == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    memset(created, 0, sizeof *created);
    kmip_agility_key_request made = KMIP_AGILITY_KEY_REQUEST_INIT;
    kmip_status status = kmip_agility_guard_key_request(
        guard, recipe, name, kmip_client_version(client), &made, agility_error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    kmip_attributes *lists[3] = {NULL, NULL, NULL};
    status = kmip_agility_attributes_(made.attributes, made.attributes_len, &lists[0], error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_attributes_(
            made.private_key_attributes, made.private_key_attributes_len, &lists[1], error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_attributes_(
            made.public_key_attributes, made.public_key_attributes_len, &lists[2], error);
    }
    if (status == KMIP_STATUS_OK && made.kind == KMIP_AGILITY_KEY_OBJECT) {
        kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
        request.object_type = made.object_type;
        request.attributes = lists[0];
        kmip_create_response response = KMIP_CREATE_RESPONSE_INIT;
        status = kmip_create(client, &request, &response, error);
        if (status == KMIP_STATUS_OK) {
            created->unique_identifier = kmip_agility_copy_(response.unique_identifier);
            if (created->unique_identifier.text == NULL) {
                status = KMIP_STATUS_INTERNAL;
            }
        }
        kmip_response_free(&response);
    } else if (status == KMIP_STATUS_OK && made.kind != KMIP_AGILITY_KEY_PAIR) {
        status = KMIP_STATUS_INTERNAL; /* Of a library later than this header. */
    } else if (status == KMIP_STATUS_OK) {
        kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
        request.common_attributes = lists[0];
        request.private_key_attributes = lists[1];
        request.public_key_attributes = lists[2];
        kmip_create_key_pair_response response = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
        status = kmip_create_key_pair(client, &request, &response, error);
        if (status == KMIP_STATUS_OK) {
            created->unique_identifier = kmip_agility_copy_(response.private_key_unique_identifier);
            created->public_key = kmip_agility_copy_(response.public_key_unique_identifier);
            if (created->unique_identifier.text == NULL || created->public_key.text == NULL) {
                kmip_agility_created_free(created);
                status = KMIP_STATUS_INTERNAL;
            }
        }
        kmip_response_free(&response);
    }
    for (size_t index = 0; index < 3; index++) {
        kmip_attributes_free(lists[index]);
    }
    kmip_agility_key_request_free(&made);
    return status;
}

/* ---- keys by name, rotation and the inventory ---- */

/*
 * The key in use is found by its name, and a rotation (Re-key, or Re-key
 * Key Pair) moves the name to the new key (docs/agility.md, "Keys by
 * name"). A program calls kmip_agility_key, kmip_agility_rotate,
 * kmip_agility_rotate_if_due and kmip_agility_inventory. Below them are
 * kmip_agility_migrate, kmip_agility_reencrypt, kmip_agility_sign_dual and
 * kmip_agility_verify_dual (decision 0040).
 *
 * The answers are JSON (UTF-8). A later version of the library may add a
 * key, or a word where this says which there are: ignore a key you do not
 * know, and take such a word as one you do not know. The order of the keys
 * says nothing. States, types and algorithms are the numbers of KMIP
 * (KMIP_STATE_*, KMIP_OBJECT_TYPE_*, KMIP_CRYPTOGRAPHIC_ALGORITHM_*); null:
 * the server did not say it.
 *
 * Next to each identifier of an object, "unique_identifier", "public_key" and
 * "replaced_by", there is another key with the same name and "_kind": what it is, as
 * the `kind` of a kmip_id (KMIP_ID_TEXT, or KMIP_ID_REFERENCE if a server of KMIP 3.0
 * wrote it so), or null with it. From 1.5.0 on.
 *
 * A rotation or a migration is an object:
 *
 *     "created", "replaced"   the new key and the one it replaced:
 *                             {"unique_identifier": text (of a pair, the
 *                              private key), "public_key": text or null,
 *                              "state", "public_state": number or null}
 *     "problems"              an array of what is not as it should be after
 *                             it, empty if all is well: {"kind": "name not
 *                             moved", "not active", "dates", "replaced not
 *                             active", "not marked", "unread", "not as
 *                             recipe", "not linked", "other names", "not
 *                             tried", "wrong answer" or, of a renewal, "not
 *                             as replaced", "message": text}
 *
 * The plan of a migration (kmip_agility_plan_migration, from 2.0.0 on) is an object:
 *
 *     "recipe", "name"        texts
 *     "replaced"              the key that loses the name (of a pair, the
 *                             private one): {"unique_identifier": text,
 *                             "algorithm", "length", "usage" (the KMIP_CRYPTOGRAPHIC_USAGE_MASK_*
 *                             added), "state": number or null}
 *     "replaced_public"       the same of its public key, or null
 *     "replacement",
 *     "replacement_public"    the same of the keys that get it; their
 *                             "unique_identifier" and their "state" are null
 *                             if they are still to be made
 *     "goes_on"               whether an earlier migration made them and did
 *                             not end
 *     "certificates"          those of the replaced public key: an array of
 *                             {"unique_identifier": text}; null: not known
 *     "other_operation"       the usages of the replaced keys that the new
 *                             ones do not have, added; 0 if none; null: not
 *                             known
 *     "trial"                 whether the new pair is tried before it gets
 *                             the name, unless that is turned off; null: not
 *                             known
 *     "text"                  all of it in words, a line for each thing
 *
 * An inventory is an object:
 *
 *     "complete"              false if the server did not give every key it
 *                             says it has
 *     "keys"                  an array of objects:
 *       "unique_identifier"   text
 *       "object_type"         number
 *       "names"               an array of texts
 *       "state"               number or null
 *       "algorithm"           number or null
 *       "length"              number or null
 *       "quantum_safe"        whether it resists a quantum computer, from
 *                             its algorithm and length (from 1.1.0 on);
 *                             null: not known
 *       "made_under"          "in force", "other", "unmarked" or "unknown"
 *       "policies"            the mark: an array of {"name", "version":
 *                             texts, "serial": a whole number up to 2^64 - 1}
 *       "recipe"              text or null
 *       "today"               {"rules": "allowed"}, {"rules": "refused",
 *                             "policy", "rule", "why": texts}, or {"rules":
 *                             "unknown", "why": text}
 *       "due"                 whether rotate_every says to rotate it; null:
 *                             not known
 *       "error"               why it could not be read, or null
 *
 * One without policies (kmip_agility_inventory_without_policies, from 1.3.0
 * on) says nothing of them: "made_under", "policies", "recipe", "today" and
 * "due" are not there. Its "error" is also there if the server gave the names,
 * the state, the algorithm or the length and they cannot be read ("its State
 * cannot be read"): the rest is known.
 *
 * The certificates of a server (from 1.2.0 on) are an object:
 *
 *     "complete"              as in an inventory
 *     "certificates"          an array of objects:
 *       "unique_identifier"   text
 *       "names"               an array of texts
 *       "state"               number or null; also null if it cannot be
 *                             read, which "error" says
 *       "subject", "issuer"   text ("CN=web.example.com, O=Example") or null
 *       "alternative_names"   an array of texts ("DNS:web.example.com")
 *       "serial_number"       text, in hexadecimal, or null
 *       "signature_algorithm" what it was signed with, by its name in OpenSSL
 *                             ("sha256WithRSAEncryption"), or null (from
 *                             1.3.0 on)
 *       "key_algorithm"       that of its public key, by its name in KMIP
 *                             ("RSA", "EC", "ML-DSA-65"), or null (from
 *                             1.3.0 on)
 *       "key_length"          the bits of an RSA, a DSA or an EC key, or null
 *                             (from 1.3.0 on)
 *       "not_before",
 *       "not_after"           the dates in the certificate, in seconds since
 *                             1970, or null
 *       "public_key"          the identifier of its public key, or null
 *       "replaced_by"         that of the one that replaces it, or null
 *       "expiring"            whether it ends within the time asked, or has
 *                             ended; false if it is not in use, or one that
 *                             is replaces it; null: not known, which is not
 *                             a no
 *       "error"               why it could not be read, or null
 *
 * A renewal is an object: "created" and "replaced", each one of those
 * objects, and "problems", as in a rotation.
 *
 * The texts come from the server: do not trust them, and escape their
 * control characters before a terminal sees them.
 */

/** Find the key in use with a name. */
#define KMIP_AGILITY_TASK_KEY 1u
/** Rotate it. */
#define KMIP_AGILITY_TASK_ROTATE 2u
/** Rotate it if it is older than the rotate_every of its recipe. */
#define KMIP_AGILITY_TASK_ROTATE_IF_DUE 3u
/** The inventory. */
#define KMIP_AGILITY_TASK_INVENTORY 4u
/** Replace a key that is not what its recipe says any more. */
#define KMIP_AGILITY_TASK_MIGRATE 5u
/** Encrypt data again, under the key in use. */
#define KMIP_AGILITY_TASK_REENCRYPT 6u
/** Sign with two keys. */
#define KMIP_AGILITY_TASK_SIGN_DUAL 7u
/** Verify the two signatures. */
#define KMIP_AGILITY_TASK_VERIFY_DUAL 8u
/** kmip_agility_key_or_create. From 2.0.0 on. */
#define KMIP_AGILITY_TASK_KEY_OR_CREATE 9u
/** Say what KMIP_AGILITY_TASK_MIGRATE would do. From 2.0.0 on. */
#define KMIP_AGILITY_TASK_PLAN_MIGRATION 10u

/**
 * Data a key encrypted, and all that Decrypt needs: what a program keeps,
 * whole. Bytes that are null are not there. In a task it is the caller's;
 * in a step it belongs to the step.
 */
typedef struct kmip_agility_encrypted {
    /** sizeof(kmip_agility_encrypted): set by its _INIT macro. */
    size_t size;
    /**
     * The key: its identifier and not its name, which will lead to another.
     * Its `kind` is KMIP_ID_TEXT or, of KMIP 3.0, KMIP_ID_REFERENCE.
     */
    kmip_id unique_identifier;
    /** Required: not null. */
    kmip_bytes data;
    kmip_bytes iv_counter_nonce;
    kmip_bytes authenticated_encryption_tag;
    kmip_bytes authenticated_encryption_additional_data;
    /**
     * The Cryptographic Parameters it was encrypted with, a structure in
     * TTLV (kmip_item_encode); null: the key's own.
     */
    kmip_bytes cryptographic_parameters;
} kmip_agility_encrypted;

/** A key to sign with: the one in use of a name, made by a recipe. */
typedef struct kmip_agility_sign_with {
    /** sizeof(kmip_agility_sign_with): set by its _INIT macro. */
    size_t size;
    /** A recipe that makes a key pair. */
    const char *recipe;
    const char *name;
    /** The Cryptographic Parameters to sign with, in TTLV; null: the key's. */
    kmip_bytes cryptographic_parameters;
} kmip_agility_sign_with;

/** A signature, and what verifies it. Its pointers are as those above. */
typedef struct kmip_agility_signature {
    /** sizeof(kmip_agility_signature): set by its _INIT macro. */
    size_t size;
    /** The public key of the one that signed, as the key above. */
    kmip_id public_key;
    /** Required: not null. */
    kmip_bytes signature;
    /**
     * The Cryptographic Parameters it was made with, in TTLV; null: the
     * key's own. If they come with the data, trust them as little as the
     * identifier: somebody else may choose a weak hash.
     */
    kmip_bytes cryptographic_parameters;
} kmip_agility_signature;

/**
 * An old key, and how the data under it was encrypted: what the program knows
 * of it, and not what the data says (kmip_agility_task.old_keys). From 1.6.0 on.
 */
typedef struct kmip_agility_old_key {
    /** sizeof(kmip_agility_old_key): set by its _INIT macro. */
    size_t size;
    /** The key, of the kinds of kmip_agility_encrypted. Required. */
    kmip_id unique_identifier;
    /**
     * The Cryptographic Parameters the data under it has to say, all of them, in
     * TTLV; null: it has to say none, and they are the key's own.
     */
    kmip_bytes cryptographic_parameters;
} kmip_agility_old_key;

/** A kmip_agility_old_key ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_OLD_KEY_INIT \
    ([] { kmip_agility_old_key value = kmip_agility_old_key(); value.size = sizeof(kmip_agility_old_key); return value; }())
#else
#define KMIP_AGILITY_OLD_KEY_INIT { .size = sizeof(kmip_agility_old_key) }
#endif

/** The three ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_ENCRYPTED_INIT \
    ([] { kmip_agility_encrypted value = kmip_agility_encrypted(); value.size = sizeof(kmip_agility_encrypted); return value; }())
#define KMIP_AGILITY_SIGN_WITH_INIT \
    ([] { kmip_agility_sign_with value = kmip_agility_sign_with(); value.size = sizeof(kmip_agility_sign_with); return value; }())
#define KMIP_AGILITY_SIGNATURE_INIT \
    ([] { kmip_agility_signature value = kmip_agility_signature(); value.size = sizeof(kmip_agility_signature); return value; }())
#else
#define KMIP_AGILITY_ENCRYPTED_INIT { .size = sizeof(kmip_agility_encrypted) }
#define KMIP_AGILITY_SIGN_WITH_INIT { .size = sizeof(kmip_agility_sign_with) }
#define KMIP_AGILITY_SIGNATURE_INIT { .size = sizeof(kmip_agility_signature) }
#endif

/** What kmip_agility_run does. A field the task does not use is ignored. */
typedef struct kmip_agility_task {
    /** sizeof(kmip_agility_task): set by its _INIT macro. */
    size_t size;
    /** KMIP_AGILITY_TASK_*. */
    uint32_t kind;
    /** Keys asked for in each Locate of an inventory; 0: 500. */
    uint32_t page_size;
    /** The recipe of the key. */
    const char *recipe;
    /** The name of the key. */
    const char *name;
    /**
     * The Offset of a rotation: the seconds until the new key is Active.
     * Null: none, and it is Active at once.
     */
    const uint32_t *offset;
    /** KMIP_AGILITY_OPTION_*, of those tasks; another one is an error. */
    uint32_t options;
    /** What to encrypt again. */
    const kmip_agility_encrypted *encrypted;
    /** The Cryptographic Parameters to do it with, in TTLV; null: the key's. */
    kmip_bytes cryptographic_parameters;
    /** What is signed, or was. Required: null is an error, and empty is not. */
    kmip_bytes data;
    /** The two keys that sign. */
    const kmip_agility_sign_with *keys[2];
    /** The two signatures to verify. */
    const kmip_agility_signature *signatures[2];
    /**
     * The old keys whose data is encrypted again, old_keys_count pointers, each
     * with the parameters of its data: the key and the parameters that
     * `encrypted` says have to be those of one of them. A key whose data has
     * several is there once for each. Null, or none: the key has to be the one
     * in use, or one it replaced, as the server's links say, and the data has to
     * have a tag that the server checks; other data is KMIP_STATUS_REFUSED. From
     * 1.6.0 on: a library before it refuses the field if it is not null.
     */
    const kmip_agility_old_key *const *old_keys;
    size_t old_keys_count;
} kmip_agility_task;

/** A kmip_agility_task ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_TASK_INIT \
    ([] { kmip_agility_task value = kmip_agility_task(); value.size = sizeof(kmip_agility_task); return value; }())
#else
#define KMIP_AGILITY_TASK_INIT { .size = sizeof(kmip_agility_task) }
#endif

/** How an inventory, or the certificates of a server, are read. From 1.6.0 on. */
typedef struct kmip_agility_inventory_options {
    /** sizeof(kmip_agility_inventory_options): set by its _INIT macro. */
    size_t size;
    /** Objects asked for in each Locate; 0: 500. */
    uint32_t page_size;
    /**
     * How long it may take in all, in milliseconds, from its first request. 0:
     * an hour; negative: for as long as it takes. It is looked at before each
     * request, and the one under way has the time limits of the client. If the
     * server has not ended its list by then, it is KMIP_STATUS_INVALID_RESPONSE;
     * if it has, the objects that were not read yet are given with their
     * "error", and are not asked for.
     */
    int64_t time_limit_ms;
} kmip_agility_inventory_options;

/** A kmip_agility_inventory_options ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_INVENTORY_OPTIONS_INIT \
    ([] { kmip_agility_inventory_options value = kmip_agility_inventory_options(); value.size = sizeof(kmip_agility_inventory_options); return value; }())
#else
#define KMIP_AGILITY_INVENTORY_OPTIONS_INIT { .size = sizeof(kmip_agility_inventory_options) }
#endif

/** How kmip_agility_renew_certificate renews one. From 1.2.0 on. */
typedef struct kmip_agility_renewal {
    /** sizeof(kmip_agility_renewal): set by its _INIT macro. */
    size_t size;
    /** The certificate, of the kinds of kmip_agility_encrypted. Required. */
    kmip_id certificate;
    /**
     * The seconds until the new certificate is Active in the server; null: at
     * once.
     */
    const uint32_t *offset;
    /**
     * The public key of a new pair in the server, for a certificate of
     * another key (Certify); with no `text`: the same key (Re-certify).
     */
    kmip_id public_key;
    /**
     * A PKCS#10 certificate request, DER or PEM, or null; not together with
     * `public_key`. If its key is that of the certificate it is a Re-certify,
     * otherwise a Certify.
     */
    kmip_bytes certificate_request;
    /**
     * The attributes of the request, an Attributes structure in TTLV
     * (kmip_item_encode); null: those KMIP has for the subject of the old
     * certificate, if a Certify needs them. No Name and, with an `offset`, no
     * Activation Date.
     */
    kmip_bytes attributes;
} kmip_agility_renewal;

/** A kmip_agility_renewal ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_RENEWAL_INIT \
    ([] { kmip_agility_renewal value = kmip_agility_renewal(); value.size = sizeof(kmip_agility_renewal); return value; }())
#else
#define KMIP_AGILITY_RENEWAL_INIT { .size = sizeof(kmip_agility_renewal) }
#endif

/**
 * What a task gave or, for who sends the requests itself, its next request.
 * Freed with kmip_agility_step_free.
 */
typedef struct kmip_agility_step {
    /** sizeof(kmip_agility_step): set by its _INIT macro. */
    size_t size;
    /**
     * 0: the task is done. Otherwise the operation to send
     * (KMIP_OPERATION_*): Locate, Get Attributes, Activate, Re-key, Re-key
     * Key Pair, Add Attribute or Modify Attribute; and, of the tasks of
     * decision 0040 and of kmip_agility_key_or_create, Query, Create, Create Key Pair, Delete Attribute, Encrypt,
     * Decrypt, Sign or Signature Verify; and, of the certificates and their
     * renewal, Get, Certify or Re-certify.
     */
    uint32_t operation;
    /** Maximum Items, of a Locate; 0: absent. */
    int32_t maximum_items;
    /** Offset Items, of a Locate; 0: absent. */
    int32_t offset_items;
    /** Offset, of a Re-key, a Re-key Key Pair or a Re-certify, if `has_offset`. */
    uint32_t offset;
    bool has_offset;
    /** Done, of a rotation, a migration or a renewal: KMIP_AGILITY_PROBLEM_*. */
    uint32_t problems;
    /**
     * Done: the key with the name, or the new one (of a pair, the private
     * key; of a renewal, the certificate); its `text` is null if there was
     * nothing to do, and for the other tasks. Otherwise the object of the
     * request; with no `text` for a Locate, a Query, a Create, a Create Key Pair
     * and a Certify of a request. Its `kind` is KMIP_ID_TEXT, or KMIP_ID_REFERENCE if a
     * server of KMIP 3.0 names its objects so.
     */
    kmip_id unique_identifier;
    /** Done: the public key of the new pair, or of the new certificate. */
    kmip_id public_key;
    /**
     * An Attributes structure in TTLV, for kmip_item_decode: the attributes
     * of a Locate or a Create; the references of a Get Attributes; the new
     * attribute of an Add Attribute; the new one and then the current one of
     * a Modify Attribute; the current one of a Delete Attribute. Null when
     * done.
     */
    uint8_t *items;
    size_t items_len;
    /** Done: the rotation, the plan of a migration, the inventory, the
     *  certificates or the renewal (above); null otherwise. */
    char *json;
    /**
     * A Request Payload structure in TTLV with the other fields of the
     * request, as KMIP writes them: the Storage Status Mask of a Locate, the
     * Query Function of a Query, the Object Type of a Create, the three
     * lists of attributes of a Create Key Pair, the certificate request and
     * the Attributes of a Certify and a Re-certify, the data, the parameters
     * and the rest of those that encrypt or sign. It may have a plaintext: never log it.
     * kmip_agility_step_free wipes it. Null when done.
     */
    uint8_t *fields;
    size_t fields_len;
    /** Whether the batch item says Ephemeral (kmip_batch_set_ephemeral). */
    bool ephemeral;
    /**
     * The request that goes after this one in the same message (a batch):
     * one names the output of another. Null: no more. There may be several.
     * It is freed with this one.
     */
    struct kmip_agility_step *next;
    /** Done: what was encrypted again; null if there was nothing to do. */
    const kmip_agility_encrypted *encrypted;
    /** Done: the two signatures, in the order of the keys; null otherwise. */
    const kmip_agility_signature *signatures[2];
    /** Done: what each signature is, KMIP_AGILITY_CHECK_*; 0 otherwise. */
    uint32_t checks[2];
    /** Why, if it is denied or not known. */
    const char *check_whys[2];
    /** The library's: what the five before it, and `left`, point to. */
    void *owner;
    /**
     * The request is not to be sent again once it may have reached the server,
     * whatever the client says of its operation (`send_once` of kmip_call):
     * every one that is not a read. The answer of the first could name an object
     * that nobody else knows. From 2.0.0 on.
     */
    bool send_once;
    /** Done, of kmip_agility_key_or_create: whether it made the key. From 2.0.0 on. */
    bool created;
    /**
     * What it may have made besides, `left_count` of them, when its Create had no
     * answer and the key of another was found; null: nothing. From 2.0.0 on.
     */
    const kmip_left *left;
    size_t left_count;
} kmip_agility_step;

/** A kmip_agility_step ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_STEP_INIT \
    ([] { kmip_agility_step value = kmip_agility_step(); value.size = sizeof(kmip_agility_step); return value; }())
#else
#define KMIP_AGILITY_STEP_INIT { .size = sizeof(kmip_agility_step) }
#endif

/** Frees what a step points to, and empties it. Null is accepted. */
void kmip_agility_step_free(kmip_agility_step *step);

/**
 * A task under way. The procedure and its checks are this library's; the
 * requests are sent by the caller with its client, which this library
 * cannot use (decision 0039): kmip_agility_run does it. One thread at a
 * time uses it.
 */
typedef struct kmip_agility_steps kmip_agility_steps;

/**
 * Begins `task` for a client that speaks the KMIP version `version`
 * (KMIP_VERSION_*); nothing is sent. `out` receives it, to be freed with
 * kmip_agility_steps_free; `guard` may be freed before it.
 */
kmip_status kmip_agility_guard_start(
    const kmip_agility_guard *guard,
    const kmip_agility_task *task,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/**
 * The same, to read the keys of a server without policies; `page_size` is that
 * of kmip_agility_inventory_without_policies. It needs no guard. From 1.3.0 on.
 */
kmip_status kmip_agility_inventory_start(
    uint32_t page_size,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/**
 * The same, to read the certificates of a server; `within_seconds` and
 * `page_size` are those of kmip_agility_certificates. It needs no guard.
 * From 1.2.0 on.
 */
kmip_status kmip_agility_certificates_start(
    uint64_t within_seconds,
    uint32_t page_size,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/**
 * An inventory with its `options` (null: the defaults), as
 * kmip_agility_inventory_with. `guard`: the one whose policies the keys are
 * compared with; null: without policies. It may be freed before `out`. From
 * 1.6.0 on.
 */
kmip_status kmip_agility_inventory_start_with(
    const kmip_agility_guard *guard,
    const kmip_agility_inventory_options *options,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/** kmip_agility_certificates_start with its `options`, as above. From 1.6.0 on. */
kmip_status kmip_agility_certificates_start_with(
    uint64_t within_seconds,
    const kmip_agility_inventory_options *options,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/**
 * The same, to renew a certificate (kmip_agility_renew_certificate). What
 * `renewal` points to is copied. It needs no guard. From 1.2.0 on.
 */
kmip_status kmip_agility_renewal_start(
    const kmip_agility_renewal *renewal,
    uint32_t version,
    kmip_agility_steps **out,
    kmip_agility_error **error);

/**
 * Why a request of a step has no answer: what the error of the client that
 * sent it says (kmip_agility_failure_of). From 2.0.0 on.
 */
typedef struct kmip_agility_failure {
    /** sizeof(kmip_agility_failure): set by its _INIT macro. */
    size_t size;
    /** Why, in words (kmip_error_message). */
    const char *message;
    /**
     * The Asynchronous Correlation Value of a request the server has not
     * answered yet (kmip_error_correlation_value); null: none.
     */
    kmip_bytes correlation_value;
    /** Its status (kmip_error_status); 0: not known. */
    kmip_status status;
    /** The Result Status of a refusal of the server; 0: none. */
    uint32_t result_status;
    /** Its Result Reason; 0: none. */
    uint32_t result_reason;
    /** Whether the connection failed: an inventory then asks no more. */
    bool connection_lost;
    /**
     * Whether it is certain that the server received nothing. False: it may
     * have done the request, unless it refused it.
     */
    bool nothing_was_sent;
} kmip_agility_failure;

/** A kmip_agility_failure ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_FAILURE_INIT \
    ([] { kmip_agility_failure value = kmip_agility_failure(); value.size = sizeof(kmip_agility_failure); return value; }())
#else
#define KMIP_AGILITY_FAILURE_INIT { .size = sizeof(kmip_agility_failure) }
#endif

/**
 * What `error`, of a client of kmipkit.h, says to a task. What it points to
 * is the error's. Null: nothing is known but that it failed. From 2.0.0 on.
 */
static inline kmip_agility_failure kmip_agility_failure_of(const kmip_error *error)
{
    kmip_agility_failure failure = KMIP_AGILITY_FAILURE_INIT;
    if (error != NULL) {
        failure.message = kmip_error_message(error);
        failure.correlation_value = kmip_error_correlation_value(error);
        failure.status = kmip_error_status(error);
        failure.result_status = kmip_error_result_status(error);
        failure.result_reason = kmip_error_result_reason(error);
        failure.connection_lost = kmip_error_is_connection_failure(error);
        failure.nothing_was_sent = kmip_error_nothing_was_sent(error);
    }
    return failure;
}

/**
 * Gives the answer of a request of the last step: its Response Payload as
 * the server sent it, in TTLV (kmip_send_raw), or else `failure`, why there
 * is none; null: there is one. Of a step with `next`, the answer of
 * each request in order, or one failure for all. Both are copied, and the
 * copy of the payload wiped.
 *
 * A failure must be given too, whatever it is: once the server made a key it
 * does not end the task, it is one of the problems, and the new key is told.
 */
void kmip_agility_steps_answer(
    kmip_agility_steps *steps,
    const uint8_t *payload,
    size_t payload_len,
    const kmip_agility_failure *failure);

/**
 * The next request in `out`, or what the task gave: the first time without
 * an answer, and then after that of the step before
 * (kmip_agility_steps_answer). KMIP_AGILITY_STATUS_SENDING is a failure that
 * ends the task. `out` starts as KMIP_AGILITY_STEP_INIT and is emptied
 * first, without freeing what it pointed to. Once it fails or is done, the
 * task has ended, except with KMIP_STATUS_INVALID_ARGUMENT, which drops the
 * answers and changes nothing else: give them again, and call it again.
 * KMIP_STATUS_INVALID_RESPONSE if the server gave an identifier with a zero
 * byte, which C text cannot hold: the message has it, escaped.
 */
kmip_status kmip_agility_steps_next(
    kmip_agility_steps *steps,
    kmip_agility_step *out,
    kmip_agility_error **error);

/** Frees a task under way, done or not. Null is accepted. */
void kmip_agility_steps_free(kmip_agility_steps *steps);

/**
 * How the request of a step goes: by itself, and `payload` is its answer, or
 * added to `batch`, and `receipt` is for its answer.
 */
typedef struct kmip_agility_way_ {
    kmip_client *client;
    kmip_batch *batch;
    size_t receipt;
    kmip_item *payload;
} kmip_agility_way_;

/** Sends `request`, that of `step`, or adds it to the batch. */
static inline kmip_status kmip_agility_go_(
    kmip_agility_way_ *way,
    const kmip_agility_step *step,
    const void *request,
    kmip_error **error)
{
    kmip_call call = KMIP_CALL_INIT;
    call.send_once = step->send_once;
    if (way->batch == NULL) {
        return kmip_send_raw(way->client, step->operation, request, &call, &way->payload, error);
    }
    kmip_status status =
        kmip_batch_add(way->batch, step->operation, request, &way->receipt, error);
    if (status == KMIP_STATUS_OK && step->ephemeral) {
        status = kmip_batch_set_ephemeral(way->batch, way->receipt, error);
    }
    if (status == KMIP_STATUS_OK && step->send_once) {
        status = kmip_batch_set_call(way->batch, &call, error);
    }
    return status;
}

/**
 * Sends the request of `step`, whose items are in `items` and the rest in
 * `fields`. A field this header does not know is an error: without it the
 * request would ask for something else.
 */
static inline kmip_status kmip_agility_send_(
    kmip_agility_way_ *way,
    const kmip_agility_step *step,
    const kmip_item *items,
    const kmip_item *fields,
    kmip_error **error)
{
    /* The fields of the four last operations. */
    const kmip_item *const parameters =
        kmip_item_child(fields, KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    const kmip_item *const input = kmip_item_child(fields, KMIP_TAG_DATA);
    const kmip_item *const iv = kmip_item_child(fields, KMIP_TAG_IV_COUNTER_NONCE);
    const kmip_item *const tag = kmip_item_child(fields, KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG);
    const kmip_item *const additional =
        kmip_item_child(fields, KMIP_TAG_AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA);
    const kmip_item *const signature = kmip_item_child(fields, KMIP_TAG_SIGNATURE_DATA);
    const kmip_bytes bytes = kmip_item_get_bytes(input);
    const kmip_bytes iv_bytes = kmip_item_get_bytes(iv);
    const kmip_bytes tag_bytes = kmip_item_get_bytes(tag);
    const kmip_bytes additional_bytes = kmip_item_get_bytes(additional);
    const kmip_bytes signature_bytes = kmip_item_get_bytes(signature);
    kmip_data data = {bytes.data, bytes.len, KMIP_DATA_BYTES, 0};
    uint32_t of = 0;
    if (kmip_item_get_enumeration(input, &of)) {
        data.kind = KMIP_DATA_OUTPUT_OF;
        data.number = (int32_t)of;
    }
    /* Those that could be read: one of another type is not known. */
    size_t known = (parameters != NULL) +
                   (size_t)(bytes.data != NULL || data.kind == KMIP_DATA_OUTPUT_OF);

    const kmip_id id = step->unique_identifier;
    const uint32_t *offset = step->has_offset ? &step->offset : NULL;
    /* How many items the request has, where it is not any number. */
    const size_t listed = kmip_item_count(items);
    switch (step->operation) {
    case KMIP_OPERATION_LOCATE:
    case KMIP_OPERATION_GET_ATTRIBUTES:
    case KMIP_OPERATION_CREATE:
        break;
    case KMIP_OPERATION_ADD_ATTRIBUTE:
    case KMIP_OPERATION_DELETE_ATTRIBUTE:
        if (listed != 1) {
            return KMIP_STATUS_INTERNAL;
        }
        break;
    case KMIP_OPERATION_MODIFY_ATTRIBUTE:
        if (listed != 2) {
            return KMIP_STATUS_INTERNAL;
        }
        break;
    default:
        if (listed != 0) {
            return KMIP_STATUS_INTERNAL;
        }
        break;
    }
    switch (step->operation) {
    case KMIP_OPERATION_LOCATE: {
        int32_t mask = 0;
        const bool has_mask =
            kmip_item_get_integer(kmip_item_child(fields, KMIP_TAG_STORAGE_STATUS_MASK), &mask);
        const uint32_t storage = (uint32_t)mask;
        if (kmip_item_count(fields) != (size_t)has_mask) {
            break;
        }
        kmip_attributes *attributes = kmip_agility_listed_(items);
        kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
        request.maximum_items = step->maximum_items != 0 ? &step->maximum_items : NULL;
        request.offset_items = step->offset_items != 0 ? &step->offset_items : NULL;
        request.storage_status_mask = has_mask ? &storage : NULL;
        request.attributes = attributes;
        kmip_status status = kmip_agility_go_(way, step, &request, error);
        kmip_attributes_free(attributes);
        return status;
    }
    case KMIP_OPERATION_GET_ATTRIBUTES: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        size_t count = kmip_item_count(items);
        const kmip_item **references =
            (const kmip_item **)malloc((count + 1) * sizeof(const kmip_item *));
        if (references == NULL) {
            return KMIP_STATUS_INTERNAL;
        }
        for (size_t index = 0; index < count; index++) {
            references[index] = kmip_item_at(items, index);
        }
        kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        request.unique_identifier = id;
        request.attribute_references.items = references;
        request.attribute_references.count = count;
        kmip_status status = kmip_agility_go_(way, step, &request, error);
        free((void *)references);
        return status;
    }
    case KMIP_OPERATION_QUERY: {
        uint32_t function = 0;
        if (kmip_item_count(fields) != 1 ||
            !kmip_item_get_enumeration(kmip_item_child(fields, KMIP_TAG_QUERY_FUNCTION),
                                       &function)) {
            break;
        }
        kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
        request.query_functions.items = &function;
        request.query_functions.count = 1;
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_ACTIVATE: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
        request.unique_identifier = id;
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_RE_KEY: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_re_key_request request = KMIP_RE_KEY_REQUEST_INIT;
        request.unique_identifier = id;
        request.offset = offset;
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_RE_KEY_KEY_PAIR: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_re_key_key_pair_request request = KMIP_RE_KEY_KEY_PAIR_REQUEST_INIT;
        request.private_key_unique_identifier = id;
        request.offset = offset;
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_ADD_ATTRIBUTE: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_add_attribute_request request = KMIP_ADD_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.new_attribute = kmip_item_at(items, 0);
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_MODIFY_ATTRIBUTE: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_modify_attribute_request request = KMIP_MODIFY_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.new_attribute = kmip_item_at(items, 0);
        request.current_attribute = kmip_item_at(items, 1);
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_DELETE_ATTRIBUTE: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_delete_attribute_request request = KMIP_DELETE_ATTRIBUTE_REQUEST_INIT;
        request.unique_identifier = id;
        request.current_attribute = kmip_item_at(items, 0);
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_CREATE: {
        kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
        if (kmip_item_count(fields) != 1 ||
            !kmip_item_get_enumeration(kmip_item_child(fields, KMIP_TAG_OBJECT_TYPE),
                                       &request.object_type)) {
            break;
        }
        kmip_attributes *attributes = kmip_agility_listed_(items);
        request.attributes = attributes;
        kmip_status status = kmip_agility_go_(way, step, &request, error);
        kmip_attributes_free(attributes);
        return status;
    }
    case KMIP_OPERATION_CREATE_KEY_PAIR: {
        const kmip_item *const common = kmip_item_child(fields, KMIP_TAG_COMMON_ATTRIBUTES);
        const kmip_item *const private_ =
            kmip_item_child(fields, KMIP_TAG_PRIVATE_KEY_ATTRIBUTES);
        const kmip_item *const public_ = kmip_item_child(fields, KMIP_TAG_PUBLIC_KEY_ATTRIBUTES);
        if (kmip_item_count(fields) !=
            (size_t)(common != NULL) + (private_ != NULL) + (public_ != NULL)) {
            break;
        }
        kmip_attributes *lists[3] = {kmip_agility_listed_(common),
                                     kmip_agility_listed_(private_),
                                     kmip_agility_listed_(public_)};
        kmip_create_key_pair_request request = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
        request.common_attributes = common != NULL ? lists[0] : NULL;
        request.private_key_attributes = private_ != NULL ? lists[1] : NULL;
        request.public_key_attributes = public_ != NULL ? lists[2] : NULL;
        kmip_status status = kmip_agility_go_(way, step, &request, error);
        for (size_t index = 0; index < 3; index++) {
            kmip_attributes_free(lists[index]);
        }
        return status;
    }
    case KMIP_OPERATION_ENCRYPT: {
        kmip_encrypt_request request = KMIP_ENCRYPT_REQUEST_INIT;
        request.unique_identifier = id;
        request.cryptographic_parameters = parameters;
        request.data = data;
        request.iv_counter_nonce = iv_bytes;
        request.authenticated_encryption_additional_data = additional_bytes;
        known += (size_t)(iv_bytes.data != NULL) + (additional_bytes.data != NULL);
        if (known != kmip_item_count(fields)) {
            break;
        }
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_DECRYPT: {
        kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
        request.unique_identifier = id;
        request.cryptographic_parameters = parameters;
        request.data = data;
        request.iv_counter_nonce = iv_bytes;
        request.authenticated_encryption_additional_data = additional_bytes;
        request.authenticated_encryption_tag = tag_bytes;
        known += (size_t)(iv_bytes.data != NULL) + (additional_bytes.data != NULL) +
                 (tag_bytes.data != NULL);
        if (known != kmip_item_count(fields)) {
            break;
        }
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_SIGN: {
        kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
        request.unique_identifier = id;
        request.cryptographic_parameters = parameters;
        request.data = data;
        if (known != kmip_item_count(fields)) {
            break;
        }
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_SIGNATURE_VERIFY: {
        kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
        request.unique_identifier = id;
        request.cryptographic_parameters = parameters;
        request.data = data;
        request.signature_data = signature_bytes;
        known += (size_t)(signature_bytes.data != NULL);
        if (known != kmip_item_count(fields)) {
            break;
        }
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_GET: {
        if (kmip_item_count(fields) != 0) {
            break;
        }
        kmip_get_request request = KMIP_GET_REQUEST_INIT;
        request.unique_identifier = id;
        return kmip_agility_go_(way, step, &request, error);
    }
    case KMIP_OPERATION_CERTIFY:
    case KMIP_OPERATION_RE_CERTIFY: {
        const kmip_item *const wanted = kmip_item_child(fields, KMIP_TAG_ATTRIBUTES);
        const kmip_bytes value =
            kmip_item_get_bytes(kmip_item_child(fields, KMIP_TAG_CERTIFICATE_REQUEST_VALUE));
        uint32_t kind = 0;
        const bool has_kind = kmip_item_get_enumeration(
            kmip_item_child(fields, KMIP_TAG_CERTIFICATE_REQUEST_TYPE), &kind);
        if (kmip_item_count(fields) !=
            (size_t)(wanted != NULL) + (value.data != NULL) + has_kind) {
            break;
        }
        kmip_attributes *attributes = wanted != NULL ? kmip_agility_listed_(wanted) : NULL;
        kmip_status status = KMIP_STATUS_OK;
        if (step->operation == KMIP_OPERATION_CERTIFY) {
            kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
            request.unique_identifier = id;
            request.certificate_request_type = kind;
            request.certificate_request_value = value;
            request.attributes = attributes;
            status = kmip_agility_go_(way, step, &request, error);
        } else {
            kmip_re_certify_request request = KMIP_RE_CERTIFY_REQUEST_INIT;
            request.unique_identifier = id;
            request.certificate_request_type = kind;
            request.certificate_request_value = value;
            request.offset = offset;
            request.attributes = attributes;
            status = kmip_agility_go_(way, step, &request, error);
        }
        kmip_attributes_free(attributes);
        return status;
    }
    default:
        break;
    }
    /* Of a library later than this header. */
    return KMIP_STATUS_INTERNAL;
}

/** Gives the library `payload`, or why there is none, and frees it. */
static inline kmip_status kmip_agility_answer_(
    kmip_agility_steps *steps,
    kmip_status status,
    kmip_item *payload,
    kmip_error **why)
{
    kmip_buffer answer = KMIP_BUFFER_INIT;
    const bool answered = status == KMIP_STATUS_OK;
    if (answered) {
        status = kmip_item_encode(payload, KMIP_ENCODING_TTLV, NULL, &answer, why);
    }
    kmip_agility_failure failure = kmip_agility_failure_of(*why);
    if (*why == NULL) {
        /* It was not even made. */
        failure.message = "the request could not be made";
        failure.status = status;
        failure.nothing_was_sent = true;
    }
    /* What failed then is to write it. */
    failure.nothing_was_sent = failure.nothing_was_sent && !answered;
    kmip_agility_steps_answer(steps, answer.data, answer.len,
                              status == KMIP_STATUS_OK ? NULL : &failure);
    kmip_buffer_free(&answer);
    kmip_item_free(payload);
    return status;
}

/**
 * The answer of a Decrypt or an Encrypt of a batch as a payload: what the
 * library reads of it, which is all but the identifier it asked with.
 */
static inline kmip_status kmip_agility_result_(
    const kmip_batch_results *results,
    size_t receipt,
    uint32_t operation,
    kmip_item **payload,
    kmip_error **error)
{
    kmip_decrypt_response decrypted = KMIP_DECRYPT_RESPONSE_INIT;
    kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
    kmip_bytes data = {NULL, 0};
    kmip_status status = KMIP_STATUS_INTERNAL; /* no other operation goes in one */
    if (operation == KMIP_OPERATION_DECRYPT) {
        status = kmip_batch_get(results, receipt, operation, &decrypted, error);
        data = decrypted.data;
    } else if (operation == KMIP_OPERATION_ENCRYPT) {
        status = kmip_batch_get(results, receipt, operation, &encrypted, error);
        data = encrypted.data;
    }
    if (status == KMIP_STATUS_OK) {
        const kmip_bytes iv = encrypted.iv_counter_nonce;
        const kmip_bytes tag = encrypted.authenticated_encryption_tag;
        *payload = kmip_item_structure(KMIP_TAG_RESPONSE_PAYLOAD);
        if (data.data != NULL) {
            kmip_item_add(*payload, kmip_item_bytes(KMIP_TAG_DATA, data.data, data.len));
        }
        if (iv.data != NULL) {
            kmip_item_add(*payload, kmip_item_bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.data, iv.len));
        }
        if (tag.data != NULL) {
            kmip_item_add(*payload, kmip_item_bytes(KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
                                                    tag.data, tag.len));
        }
    }
    kmip_response_free(&decrypted);
    kmip_response_free(&encrypted);
    return status;
}

/**
 * Sends the request of `step` or, if `way` has a batch, adds to it those of all,
 * whose receipts go to `receipts`.
 */
static inline kmip_status kmip_agility_ask_(
    kmip_agility_way_ *way,
    const kmip_agility_step *step,
    size_t *receipts,
    kmip_error **why)
{
    kmip_status status = KMIP_STATUS_OK;
    size_t index = 0;
    for (const kmip_agility_step *at = step; at != NULL && status == KMIP_STATUS_OK;
         at = at->next) {
        kmip_item *items = NULL;
        kmip_item *fields = NULL;
        status = kmip_item_decode(KMIP_ENCODING_TTLV, at->items, at->items_len, NULL, &items, why);
        if (status == KMIP_STATUS_OK) {
            status = kmip_item_decode(KMIP_ENCODING_TTLV, at->fields, at->fields_len, NULL, &fields, why);
        }
        if (status == KMIP_STATUS_OK) {
            status = kmip_agility_send_(way, at, items, fields, why);
        }
        receipts[index++] = way->receipt;
        kmip_item_free(fields);
        kmip_item_free(items);
    }
    return status;
}

/** How many requests `step` has. */
static inline size_t kmip_agility_count_(const kmip_agility_step *step)
{
    size_t count = 0;
    for (; step != NULL; step = step->next) {
        count++;
    }
    return count;
}

/**
 * Sends the requests of `step`, in one message if there are several, and
 * gives the library their answers. `why` is the error of the first that
 * failed.
 */
static inline kmip_status kmip_agility_exchange_(
    kmip_client *client,
    kmip_agility_steps *steps,
    const kmip_agility_step *step,
    kmip_error **why)
{
    const size_t count = kmip_agility_count_(step);
    const bool together = count > 1 || step->ephemeral;
    kmip_agility_way_ way = {client, NULL, 0, NULL};
    size_t *const receipts = (size_t *)malloc(count * sizeof(size_t));
    if (together) {
        way.batch = kmip_batch_new(client);
    }
    kmip_status status = KMIP_STATUS_OK;
    if (receipts == NULL || (together && way.batch == NULL)) {
        status = KMIP_STATUS_INTERNAL;
    } else {
        status = kmip_agility_ask_(&way, step, receipts, why);
    }
    kmip_batch_results *results = NULL;
    if (status == KMIP_STATUS_OK && together) {
        status = kmip_batch_send(way.batch, &results, why);
    }
    kmip_batch_free(way.batch);
    if (status != KMIP_STATUS_OK || !together) {
        /* One failure is the answer of all. */
        status = kmip_agility_answer_(steps, status, way.payload, why);
    } else {
        size_t index = 0;
        for (const kmip_agility_step *at = step; at != NULL; at = at->next) {
            kmip_item *payload = NULL;
            kmip_error *its = NULL;
            kmip_status got =
                kmip_agility_result_(results, receipts[index++], at->operation, &payload, &its);
            got = kmip_agility_answer_(steps, got, payload, &its);
            if (status == KMIP_STATUS_OK) {
                status = got;
                *why = its;
            } else {
                kmip_error_free(its);
            }
        }
    }
    kmip_batch_results_free(results);
    free(receipts);
    return status;
}

/** As kmip_agility_steps_next: what a reused step says is of another call. */
static inline void kmip_agility_empty_(kmip_agility_step *step)
{
    const kmip_agility_step none = KMIP_AGILITY_STEP_INIT;
    if (step != NULL) {
        *step = none;
    }
}

/**
 * The failures of a task that it may end by: the last one, and the last of a
 * request that is sent once, which it may end by after others.
 */
typedef struct kmip_agility_failures_ {
    kmip_error *last;
    kmip_error *once;
    kmip_status last_status;
    kmip_status once_status;
    /** How many came after `once`. */
    size_t after;
} kmip_agility_failures_;

/** Keeps `error`, null if there is none, of a request that failed with `status`. */
static inline void kmip_agility_failed_(
    kmip_agility_failures_ *all, bool once, kmip_status status, kmip_error *error)
{
    if (once) {
        kmip_error_free(all->once);
        all->once = error;
        all->once_status = status;
        all->after = 0;
    } else {
        kmip_error_free(all->last);
        all->last = error;
        all->last_status = status;
        all->after++;
    }
}

/**
 * The error of the failure `cause`, 1 being the last, and its status, which is
 * never KMIP_STATUS_OK; null if it had none, or is not kept.
 */
static inline kmip_error *kmip_agility_cause_(
    const kmip_agility_failures_ *all, size_t cause, kmip_status *status)
{
    kmip_error *error = NULL;
    *status = KMIP_STATUS_OK;
    if (cause == all->after + 1) {
        error = all->once;
        *status = all->once_status;
    } else if (cause == 1) {
        error = all->last;
        *status = all->last_status;
    }
    if (*status == KMIP_STATUS_OK) {
        *status = KMIP_STATUS_INTERNAL;
    }
    return error;
}

/** Frees them. */
static inline void kmip_agility_forget_(kmip_agility_failures_ *all)
{
    kmip_error_free(all->last);
    kmip_error_free(all->once);
}

/**
 * Goes on with `steps`, which a _start function began with `status`, to its
 * end, and frees it: the rest of kmip_agility_run.
 */
static inline kmip_status kmip_agility_finish_(
    kmip_client *client,
    kmip_status status,
    kmip_agility_steps *steps,
    kmip_agility_step *done,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (status != KMIP_STATUS_OK) {
        kmip_agility_empty_(done);
        return status;
    }
    kmip_agility_failures_ failures = {NULL, NULL, KMIP_STATUS_OK, KMIP_STATUS_OK, 0};
    kmip_agility_error *ended = NULL;
    bool sent = false; /* whether the server may have a request of the task */
    status = kmip_agility_steps_next(steps, done, &ended);
    while (status == KMIP_STATUS_OK && done->operation != 0) {
        const bool once = done->send_once;
        kmip_error *why = NULL;
        const kmip_status its = kmip_agility_exchange_(client, steps, done, &why);
        if (!kmip_error_nothing_was_sent(why)) {
            sent = true;
        } else if (sent) {
            kmip_error_set_later_request(why);
        }
        if (its != KMIP_STATUS_OK) {
            kmip_agility_failed_(&failures, once, its, why);
        }
        kmip_agility_step_free(done);
        status = kmip_agility_steps_next(steps, done, &ended);
    }
    kmip_agility_steps_free(steps);
    kmip_status sending = KMIP_STATUS_INTERNAL;
    const kmip_error *const its =
        kmip_agility_cause_(&failures, kmip_agility_error_cause(ended), &sending);
    if (status == KMIP_AGILITY_STATUS_SENDING) {
        status = sending;
        kmip_agility_error_free(ended);
        ended = NULL;
    }
    if (error != NULL && its != NULL) {
        *error = kmip_error_clone(its);
    }
    if (agility_error != NULL) {
        *agility_error = ended;
    } else {
        kmip_agility_error_free(ended);
    }
    kmip_agility_forget_(&failures);
    return status;
}

/**
 * Does `task` with `client`, and fills `done`, to be freed with
 * kmip_agility_step_free; it starts as KMIP_AGILITY_STEP_INIT. Each request
 * passes the hook of the client once, as any other. On failure one of the two
 * errors is set: `error` if sending failed, with its status, and otherwise
 * `agility_error` (KMIP_AGILITY_STATUS_NOT_FOUND and those after it;
 * KMIP_STATUS_REFUSED if no policy in force has the recipe); both, with
 * KMIP_AGILITY_STATUS_INTERRUPTED, if it is a request that failed. Either may be
 * null. KMIP_STATUS_INTERNAL with neither set: out of memory, or a request of
 * a library later than this header, which does not know it. If a rotation or a
 * migration fails, no key was made, unless it was the request that makes it
 * that failed, and not because the server or the hook refused it: without an
 * answer that can be read (KMIP_STATUS_CONNECTION, _TIMEOUT,
 * _INVALID_RESPONSE, _PENDING and any other) the server may have made the key.
 * Before trying a rotation again, ask for the key by name; a migration finds
 * the key itself. Once the request is answered it succeeds, and what failed
 * after it is in `problems`.
 */
static inline kmip_status kmip_agility_run(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const kmip_agility_task *task,
    kmip_agility_step *done,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_steps *steps = NULL;
    kmip_status status = kmip_agility_guard_start(
        guard, task, kmip_client_version(client), &steps, agility_error);
    return kmip_agility_finish_(client, status, steps, done, agility_error, error);
}

/**
 * Finds the Active key named `name`; of a pair, the private key. `found` starts
 * as KMIP_AGILITY_STEP_INIT and receives it in its `unique_identifier`; freed
 * with kmip_agility_step_free. It asks the server each time: keep it as long
 * as a rotation may take to be noticed. No recipe is needed. Fails as
 * kmip_agility_run.
 */
static inline kmip_status kmip_agility_key(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *name,
    kmip_agility_step *found,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY;
    task.name = name;
    return kmip_agility_run(client, guard, &task, found, agility_error, error);
}

/**
 * The Active key named `name`, or a new one that the recipe `recipe` says if
 * nobody has the name. `found` starts as KMIP_AGILITY_STEP_INIT and receives it
 * in its `unique_identifier`, whether this call made it in `created`, and in
 * `left` what else it may have made; freed with kmip_agility_step_free. The key
 * was read, and it is Active, unlike the one of kmip_agility_create_key, and
 * compared with the recipe. Symmetric keys only. Nothing of others is ever
 * activated, renamed nor destroyed, and what this call made stays.
 *
 * What is compared with the recipe: the type, the algorithm, the length and the
 * usage mask; Sensitive and Extractable, if it says them; a Protection Storage
 * Mask or a NIST Key Type that the server gives; and the recipe that the mark
 * of the key names. Nothing else that the recipe sets is, as an Object Group:
 * the server or somebody may have changed it since.
 *
 * KMIP_AGILITY_STATUS_UNFINISHED: a key waits for the name;
 * kmip_agility_migrate, called again, ends that. More than 16 objects with the
 * name are KMIP_AGILITY_STATUS_NOT_KNOWN.
 *
 * KMIP has no request that makes a key only if there is none: on a server that
 * repeats names (Eviden KMS does) two programs at once may make two, and one of
 * them at least gets KMIP_AGILITY_STATUS_SEVERAL. Fails as kmip_agility_run, and
 * with KMIP_AGILITY_STATUS_INTERRUPTED. From 2.0.0 on.
 */
static inline kmip_status kmip_agility_key_or_create(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    kmip_agility_step *found,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_KEY_OR_CREATE;
    task.recipe = recipe;
    task.name = name;
    return kmip_agility_run(client, guard, &task, found, agility_error, error);
}

/**
 * Replaces the Active key named `name`, made as the recipe `recipe` says,
 * with a new one that takes its name. `offset` is the seconds until the
 * new key is Active, or null. `rotated` starts as KMIP_AGILITY_STEP_INIT
 * and receives the identifiers of the new key, the `problems` and the
 * `json`: look at `problems`, for the rotation is done even if there are.
 * Freed with kmip_agility_step_free. Fails as kmip_agility_run.
 */
static inline kmip_status kmip_agility_rotate(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    const uint32_t *offset,
    kmip_agility_step *rotated,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE;
    task.recipe = recipe;
    task.name = name;
    task.offset = offset;
    return kmip_agility_run(client, guard, &task, rotated, agility_error, error);
}

/**
 * kmip_agility_rotate only if the key is older than the rotate_every of
 * its recipe: otherwise KMIP_STATUS_OK and a `rotated` whose
 * `unique_identifier` has no `text`.
 */
static inline kmip_status kmip_agility_rotate_if_due(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    const uint32_t *offset,
    kmip_agility_step *rotated,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_ROTATE_IF_DUE;
    task.recipe = recipe;
    task.name = name;
    task.offset = offset;
    return kmip_agility_run(client, guard, &task, rotated, agility_error, error);
}

/**
 * The keys of the server this client sees, compared with the policies in
 * force: `json` receives an inventory (above), to be freed with
 * kmip_agility_string_free. `page_size` is how many keys each Locate asks
 * for; 0: 500. It may take an hour; kmip_agility_inventory_with takes another
 * limit. Nothing is changed on the server. Fails as kmip_agility_run,
 * and only if the keys cannot be listed: a key that cannot be read has its
 * "error". A null `json` is KMIP_STATUS_INVALID_ARGUMENT, with neither error
 * set.
 */
static inline kmip_status kmip_agility_inventory(
    kmip_client *client,
    const kmip_agility_guard *guard,
    uint32_t page_size,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (json == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_INVENTORY;
    task.page_size = page_size;
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    kmip_status status = kmip_agility_run(client, guard, &task, &done, agility_error, error);
    *json = done.json;
    done.json = NULL;
    kmip_agility_step_free(&done);
    return status;
}

/**
 * The keys of the server this client sees, compared with nothing, for a program
 * without policies: `json` receives an inventory (above) that says nothing of
 * them. No guard is needed; the rest is as in kmip_agility_inventory. From
 * 1.3.0 on.
 */
static inline kmip_status kmip_agility_inventory_without_policies(
    kmip_client *client,
    uint32_t page_size,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (json == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    kmip_status status = kmip_agility_inventory_start(
        page_size, kmip_client_version(client), &steps, agility_error);
    status = kmip_agility_finish_(client, status, steps, &done, agility_error, error);
    *json = done.json;
    done.json = NULL;
    kmip_agility_step_free(&done);
    return status;
}

/** What the inventories and the certificates have in common: their JSON. */
static inline kmip_status kmip_agility_list_(
    kmip_client *client,
    kmip_status status,
    kmip_agility_steps *steps,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    status = kmip_agility_finish_(client, status, steps, &done, agility_error, error);
    *json = done.json;
    done.json = NULL;
    kmip_agility_step_free(&done);
    return status;
}

/**
 * kmip_agility_inventory with its `options`, which have how long it may take;
 * null: the defaults. With a null `guard` it is
 * kmip_agility_inventory_without_policies. From 1.6.0 on.
 */
static inline kmip_status kmip_agility_inventory_with(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const kmip_agility_inventory_options *options,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (json == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_inventory_start_with(
        guard, options, kmip_client_version(client), &steps, agility_error);
    return kmip_agility_list_(client, status, steps, json, agility_error, error);
}

/**
 * The certificates of the server this client sees: `json` receives them
 * (above), to be freed with kmip_agility_string_free. "expiring" is true for
 * those that end within `within_seconds`, or have ended. `page_size` is as in
 * kmip_agility_inventory. Nothing is changed on the server, and no guard is
 * needed (docs/certificates.md). Fails as kmip_agility_inventory, and only if
 * the certificates cannot be listed: one that cannot be read has its "error"
 * and an "expiring" of null, of which a monitor has to warn too. From 1.2.0 on.
 */
static inline kmip_status kmip_agility_certificates(
    kmip_client *client,
    uint64_t within_seconds,
    uint32_t page_size,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (json == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    kmip_agility_step done = KMIP_AGILITY_STEP_INIT;
    kmip_status status = kmip_agility_certificates_start(
        within_seconds, page_size, kmip_client_version(client), &steps, agility_error);
    status = kmip_agility_finish_(client, status, steps, &done, agility_error, error);
    *json = done.json;
    done.json = NULL;
    kmip_agility_step_free(&done);
    return status;
}

/**
 * kmip_agility_certificates with its `options`, which have how long it may
 * take; null: the defaults. From 1.6.0 on.
 */
static inline kmip_status kmip_agility_certificates_with(
    kmip_client *client,
    uint64_t within_seconds,
    const kmip_agility_inventory_options *options,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    if (json == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_certificates_start_with(
        within_seconds, options, kmip_client_version(client), &steps, agility_error);
    return kmip_agility_list_(client, status, steps, json, agility_error, error);
}

/**
 * Renews a certificate: the server issues another for the same subject, by
 * Re-certify or, for another key, by Certify, and its names move to it.
 * `renewed` starts as KMIP_AGILITY_STEP_INIT and is freed with
 * kmip_agility_step_free: its `unique_identifier` is the new certificate and
 * its `json` the renewal (above). No guard is needed.
 *
 * Look at `problems` before you install it. The old certificate is neither
 * revoked nor destroyed. Many servers do not have Re-certify: then it fails
 * with KMIP_STATUS_SERVER in `error`, and nothing changed. If it was
 * interrupted, or without an answer that can be read, call it again with the
 * same options: it goes on with the certificate made before. Otherwise it
 * fails as kmip_agility_run; KMIP_AGILITY_STATUS_NOT_KNOWN if the certificate
 * could not be read, and KMIP_STATUS_REFUSED if what is asked cannot be done
 * (docs/certificates.md). From 1.2.0 on.
 */
static inline kmip_status kmip_agility_renew_certificate(
    kmip_client *client,
    const kmip_agility_renewal *renewal,
    kmip_agility_step *renewed,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_steps *steps = NULL;
    kmip_status status = kmip_agility_renewal_start(
        renewal, kmip_client_version(client), &steps, agility_error);
    return kmip_agility_finish_(client, status, steps, renewed, agility_error, error);
}

/* ---- the same tasks over an asynchronous pool (from 1.6.0 on) ---- */

/* Not for a kmipkit_c built without its feature `async`. */
#ifndef KMIP_NO_ASYNC

/**
 * Called once when a task over a pool ended, with the `user` of its
 * kmip_agility_async: what kmip_agility_run would have returned, given in
 * `done`, and set in one of the two errors (null: that one was not set). `error`
 * is null too if `stopped` ended the task between two requests, which is
 * KMIP_STATUS_CANCELLED. All of them live only during the call: to keep `done`,
 * copy the structure and leave a KMIP_AGILITY_STEP_INIT in its place.
 */
typedef void (*kmip_agility_completion)(void *user, kmip_status status, kmip_agility_step *done,
                                        const kmip_agility_error *agility_error,
                                        const kmip_error *error);

/**
 * A task over a pool. The program gives the memory, zeroed, and sets the first
 * three fields; it leaves it where it is, and does not touch it, until
 * `completion` is called, which may free it.
 */
typedef struct kmip_agility_async {
    /** Required. */
    kmip_agility_completion completion;
    /** What `completion` and `stopped` are called with. */
    void *user;
    /**
     * Whether the program wants the task to stop; null: never. It is asked before
     * each request, on the thread that sends it. A task that makes nothing ends
     * there. One that makes a key or a certificate sends no more, and ends well if
     * the server made it, with what was left to do in its `problems`; or, a
     * kmip_agility_key_or_create, with KMIP_AGILITY_STATUS_INTERRUPTED.
     */
    bool (*stopped)(void *user);

    /** The task's own, from here on. */
    const kmip_async_pool *pool;
    kmip_agility_steps *steps;
    kmip_agility_step step;
    size_t *receipts;
    kmip_agility_failures_ failures;
    /** The error of the last request; null if it was answered. It is one of `failures`. */
    const kmip_error *why;
    /** Whether it makes an object. */
    bool makes;
    /** Whether the server may have a request of the task. */
    bool sent;
    bool cancelled;
    /** How many failures were told after it stopped, for requests it did not send. */
    size_t stops;
} kmip_agility_async;

/** Gives the program what the task gave, which is over. */
static inline void kmip_agility_ended_(
    kmip_agility_async *task,
    kmip_status status,
    kmip_agility_error *agility_error)
{
    kmip_agility_steps_free(task->steps);
    kmip_agility_failures_ failures = task->failures;
    kmip_agility_step done = task->step;
    size_t cause = kmip_agility_error_cause(agility_error);
    cause = cause > task->stops ? cause - task->stops : 0;
    kmip_status sending = KMIP_STATUS_INTERNAL;
    const kmip_error *its = kmip_agility_cause_(&failures, cause, &sending);
    /* What is left in the server is told, also of a task that was stopped. */
    const bool is_left = kmip_agility_error_left(agility_error, 0) != NULL;
    if (!is_left && (status == KMIP_AGILITY_STATUS_SENDING ||
                     (status != KMIP_STATUS_OK && task->cancelled))) {
        status = sending;
        if (task->cancelled) {
            status = KMIP_STATUS_CANCELLED;
            its = task->why;
        }
        kmip_agility_error_free(agility_error);
        agility_error = NULL;
    }
    /* It may free `task`. */
    task->completion(task->user, status, &done, agility_error, its);
    kmip_agility_step_free(&done);
    kmip_agility_error_free(agility_error);
    kmip_agility_forget_(&failures);
}

/** Tells the library why there is no answer: `lost` if it is to ask for no more than it has to. */
static inline void kmip_agility_refused_(
    kmip_agility_async *task, kmip_status status, kmip_error *why, bool lost)
{
    task->why = why;
    if (!kmip_error_nothing_was_sent(why)) {
        task->sent = true;
    } else if (task->sent) {
        kmip_error_set_later_request(why);
    }
    kmip_agility_failure failure = kmip_agility_failure_of(why);
    if (why == NULL) {
        failure.message = "the task was cancelled";
        failure.status = status;
    }
    failure.connection_lost = failure.connection_lost || lost;
    kmip_agility_steps_answer(task->steps, NULL, 0, &failure);
    kmip_agility_failed_(&task->failures, task->step.send_once, status, why);
}

static inline void kmip_agility_go_on_(kmip_agility_async *task);

/** The answers of the requests of a step, on the thread of the pool. */
static inline void kmip_agility_answered_(
    void *user, kmip_status status, const kmip_batch_results *results, const kmip_error *error)
{
    kmip_agility_async *const task = (kmip_agility_async *)user;
    if (status != KMIP_STATUS_OK) {
        /* The program may have cancelled it (kmip_async_pool_cancel). */
        task->cancelled = task->cancelled || status == KMIP_STATUS_CANCELLED;
        kmip_agility_refused_(task, status, kmip_error_clone(error), task->cancelled);
    } else {
        task->sent = true;
        size_t index = 0;
        for (const kmip_agility_step *at = &task->step; at != NULL; at = at->next) {
            kmip_item *payload = NULL;
            kmip_error *its = NULL;
            kmip_status got =
                kmip_batch_get_payload(results, task->receipts[index++], &payload, &its);
            got = kmip_agility_answer_(task->steps, got, payload, &its);
            if (got != KMIP_STATUS_OK && task->why == NULL) {
                task->why = its;
                kmip_agility_failed_(&task->failures, at->send_once, got, its);
            } else {
                kmip_error_free(its);
            }
        }
    }
    free(task->receipts);
    task->receipts = NULL;
    kmip_agility_go_on_(task);
}

/** Sends the requests of the step to the pool. If it fails, no answer comes. */
static inline kmip_status kmip_agility_post_(kmip_agility_async *task, kmip_error **why)
{
    kmip_agility_way_ way = {NULL, kmip_async_batch_new(task->pool), 0, NULL};
    task->receipts = (size_t *)malloc(kmip_agility_count_(&task->step) * sizeof(size_t));
    kmip_status status = KMIP_STATUS_INTERNAL;
    if (way.batch != NULL && task->receipts != NULL) {
        status = kmip_agility_ask_(&way, &task->step, task->receipts, why);
    }
    if (status == KMIP_STATUS_OK) {
        /* From here on the task is of the thread of the pool, unless it fails. */
        status = kmip_async_batch_send(task->pool, way.batch, kmip_agility_answered_, task, why);
    }
    kmip_batch_free(way.batch);
    return status;
}

/** Goes on until an answer has to come, or the end. */
static inline void kmip_agility_go_on_(kmip_agility_async *task)
{
    for (;;) {
        kmip_agility_error *agility_error = NULL;
        kmip_agility_step_free(&task->step);
        if (task->cancelled && !task->makes) {
            kmip_agility_ended_(task, KMIP_STATUS_CANCELLED, NULL);
            return;
        }
        const kmip_status status =
            kmip_agility_steps_next(task->steps, &task->step, &agility_error);
        if (status != KMIP_STATUS_OK || task->step.operation == 0) {
            kmip_agility_ended_(task, status, agility_error);
            return;
        }
        if (!task->cancelled && task->stopped != NULL && task->stopped(task->user)) {
            task->cancelled = true;
            if (!task->makes) {
                task->why = NULL;
                continue;
            }
        }
        if (task->cancelled) {
            /* What ended the last request stays: it is the error of the task. */
            kmip_agility_failure failure = KMIP_AGILITY_FAILURE_INIT;
            failure.message = "the task was cancelled";
            failure.status = KMIP_STATUS_CANCELLED;
            failure.connection_lost = true;
            failure.nothing_was_sent = true;
            task->stops++;
            kmip_agility_steps_answer(task->steps, NULL, 0, &failure);
            continue;
        }
        task->why = NULL;
        kmip_error *why = NULL;
        const kmip_status posted = kmip_agility_post_(task, &why);
        if (posted == KMIP_STATUS_OK) {
            return;
        }
        free(task->receipts);
        task->receipts = NULL;
        kmip_agility_refused_(task, posted, why, false);
    }
}

/** Goes on with `steps`, which a _start function began with `status`: the rest of the functions below. */
static inline kmip_status kmip_agility_begun_(
    const kmip_async_pool *pool,
    kmip_status status,
    kmip_agility_steps *steps,
    bool makes,
    kmip_agility_async *async)
{
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    const kmip_agility_step none = KMIP_AGILITY_STEP_INIT;
    async->pool = pool;
    async->steps = steps;
    async->step = none;
    async->receipts = NULL;
    const kmip_agility_failures_ no_failures = {NULL, NULL, KMIP_STATUS_OK, KMIP_STATUS_OK, 0};
    async->failures = no_failures;
    async->why = NULL;
    async->stops = 0;
    async->makes = makes;
    async->sent = false;
    async->cancelled = false;
    kmip_agility_go_on_(async);
    return KMIP_STATUS_OK;
}

/** Whether a task can begin. */
static inline bool kmip_agility_given_(
    const kmip_async_pool *pool, const kmip_agility_async *async)
{
    return pool != NULL && async != NULL && async->completion != NULL;
}

/**
 * kmip_agility_run over the connections of `pool`, without waiting: every task
 * of a kmip_agility_task, whose memory may be freed when this returns. With
 * KMIP_STATUS_OK the completion of `async` is called once: on the thread of the
 * pool or, if the task ends without an answer to wait for, before this returns.
 * With any other status it is never called: KMIP_STATUS_INVALID_ARGUMENT without
 * a pool or a completion, or why the task did not begin, in `agility_error`.
 *
 * `guard` may be freed before the task ends, unless it is the user of the hook of
 * the pool. The user of each request, in a trace, is `async`. To stop the task,
 * let its `stopped` say so; if it makes nothing, `kmip_async_pool_cancel(pool,
 * async)` ends the request under way too. In one that makes a key or a
 * certificate that would lose its answer, and with it which one was made: wait for
 * it. kmip_async_pool_free waits for the request under way, and the task then ends.
 */
static inline kmip_status kmip_agility_run_async(
    const kmip_async_pool *pool,
    const kmip_agility_guard *guard,
    const kmip_agility_task *task,
    kmip_agility_async *async,
    kmip_agility_error **agility_error)
{
    if (!kmip_agility_given_(pool, async) || task == NULL) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_guard_start(
        guard, task, kmip_async_pool_version(pool), &steps, agility_error);
    const bool makes = task->kind == KMIP_AGILITY_TASK_ROTATE ||
                       task->kind == KMIP_AGILITY_TASK_ROTATE_IF_DUE ||
                       task->kind == KMIP_AGILITY_TASK_MIGRATE ||
                       task->kind == KMIP_AGILITY_TASK_KEY_OR_CREATE;
    return kmip_agility_begun_(pool, status, steps, makes, async);
}

/**
 * kmip_agility_inventory_with over `pool`, as kmip_agility_run_async: the `json`
 * of `done` is the inventory. With a null `guard`, without policies.
 */
static inline kmip_status kmip_agility_inventory_async(
    const kmip_async_pool *pool,
    const kmip_agility_guard *guard,
    const kmip_agility_inventory_options *options,
    kmip_agility_async *async,
    kmip_agility_error **agility_error)
{
    if (!kmip_agility_given_(pool, async)) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_inventory_start_with(
        guard, options, kmip_async_pool_version(pool), &steps, agility_error);
    return kmip_agility_begun_(pool, status, steps, false, async);
}

/**
 * kmip_agility_certificates_with over `pool`, as kmip_agility_run_async: the
 * `json` of `done` has them.
 */
static inline kmip_status kmip_agility_certificates_async(
    const kmip_async_pool *pool,
    uint64_t within_seconds,
    const kmip_agility_inventory_options *options,
    kmip_agility_async *async,
    kmip_agility_error **agility_error)
{
    if (!kmip_agility_given_(pool, async)) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_certificates_start_with(
        within_seconds, options, kmip_async_pool_version(pool), &steps, agility_error);
    return kmip_agility_begun_(pool, status, steps, false, async);
}

/** kmip_agility_renew_certificate over `pool`, as kmip_agility_run_async. */
static inline kmip_status kmip_agility_renew_certificate_async(
    const kmip_async_pool *pool,
    const kmip_agility_renewal *renewal,
    kmip_agility_async *async,
    kmip_agility_error **agility_error)
{
    if (!kmip_agility_given_(pool, async)) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_agility_steps *steps = NULL;
    const kmip_status status = kmip_agility_renewal_start(
        renewal, kmip_async_pool_version(pool), &steps, agility_error);
    return kmip_agility_begun_(pool, status, steps, true, async);
}

#endif /* KMIP_NO_ASYNC */

/** kmip_agility_inventory_export: CSV, a header and a row for each key. */
#define KMIP_AGILITY_EXPORT_CSV 1u
/** kmip_agility_inventory_export: a CycloneDX 1.6 CBOM in JSON. */
#define KMIP_AGILITY_EXPORT_CBOM 2u

/**
 * The inventory `inventory` (the JSON kmip_agility_inventory or
 * kmip_agility_inventory_without_policies gave) written
 * as `format`, KMIP_AGILITY_EXPORT_CSV or KMIP_AGILITY_EXPORT_CBOM
 * (docs/agility.md, "The inventory"), in `out`, to be freed with
 * kmip_agility_string_free. No request is sent. From 1.1.0 on.
 * KMIP_STATUS_INVALID_ARGUMENT if `inventory` is not that JSON or `format`
 * is another number.
 */
kmip_status kmip_agility_inventory_export(
    const char *inventory,
    uint32_t format,
    char **out,
    kmip_agility_error **error);

/**
 * The CBOM of `inventory`, as kmip_agility_inventory_export writes it, with the
 * certificates of the same server: `certificates` is the JSON
 * kmip_agility_certificates gave (docs/agility.md, "The inventory"). `out` is to
 * be freed with kmip_agility_string_free. No request is sent. From 1.3.0 on.
 * KMIP_STATUS_INVALID_ARGUMENT if one of them is not that JSON.
 */
kmip_status kmip_agility_inventory_cbom(
    const char *inventory,
    const char *certificates,
    char **out,
    kmip_agility_error **error);

/**
 * kmip_agility_migrate with its `options`: 0, or KMIP_AGILITY_OPTION_WITHOUT_TRIAL. From
 * 2.0.0 on.
 */
static inline kmip_status kmip_agility_migrate_with(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    uint32_t options,
    kmip_agility_step *migrated,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_MIGRATE;
    task.recipe = recipe;
    task.name = name;
    task.options = options;
    return kmip_agility_run(client, guard, &task, migrated, agility_error, error);
}

/**
 * Replaces the Active key named `name` with one made as the recipe `recipe`
 * says now, if it is not what the recipe says (its algorithm, length or
 * usage mask, of either key of a pair). `migrated` starts as
 * KMIP_AGILITY_STEP_INIT and is freed with kmip_agility_step_free; its
 * `unique_identifier` has no `text` if there was nothing to do.
 *
 * Look at `problems`: with KMIP_AGILITY_PROBLEM_NAME_NOT_MOVED it stopped
 * before its end, and calling it again goes on with the same new key. The
 * old key is left Active and without the name, for the data under it
 * (kmip_agility_reencrypt); nothing here revokes or destroys a key. While
 * the name moves, for a moment no key has it. Fails as kmip_agility_run,
 * and with KMIP_AGILITY_STATUS_UNFINISHED.
 *
 * A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is tried before it gets the
 * name (from 2.0.0 on): it signs a text of the library's own, and the server has to say
 * that the signature is valid, and that it is not of another text. So the program needs to
 * be allowed to Sign and Signature Verify; one that is not calls
 * kmip_agility_migrate_with.
 */
static inline kmip_status kmip_agility_migrate(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    kmip_agility_step *migrated,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    return kmip_agility_migrate_with(client, guard, recipe, name, 0, migrated, agility_error, error);
}

/**
 * What kmip_agility_migrate would do, in the `json` of `plan` (above; "text" has
 * it for a person), or a null `json` if there is nothing to do. It changes nothing: it
 * only looks for the keys and reads their attributes, and it fails where
 * kmip_agility_migrate would before it makes a key. It is advice:
 * kmip_agility_migrate looks at everything again. `plan` starts as KMIP_AGILITY_STEP_INIT
 * and is freed with kmip_agility_step_free. From 2.0.0 on.
 */
static inline kmip_status kmip_agility_plan_migration(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    kmip_agility_step *plan,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_PLAN_MIGRATION;
    task.recipe = recipe;
    task.name = name;
    return kmip_agility_run(client, guard, &task, plan, agility_error, error);
}

/**
 * Encrypts `encrypted`, which an old key did, under the key in use named
 * `name`, made as `recipe` says now. `parameters` are the Cryptographic
 * Parameters to do it with, or null for the key's own; for a mode with an
 * IV, with Random IV. `options` is 0 or
 * KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT: without it the plaintext does not
 * leave the server, and one that cannot do it is
 * KMIP_AGILITY_STATUS_PLAINTEXT_NEEDED.
 *
 * `reencrypted` starts as KMIP_AGILITY_STEP_INIT and is freed with
 * kmip_agility_step_free: its `encrypted` is the new data, null if that key
 * had encrypted it already. Store it whole before letting go of the old.
 * Nothing is given that was not checked: if it fails (as kmip_agility_run,
 * and KMIP_AGILITY_STATUS_WRONG_DATA), keep the old data.
 *
 * `old_keys` are the keys whose data is encrypted again, `old_keys_count`
 * pointers, each with the parameters of its data, as in kmip_agility_task; with
 * null and 0, those that the key in use replaced. From 1.6.0 on.
 */
static inline kmip_status kmip_agility_reencrypt_with_old_keys(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    const kmip_agility_encrypted *encrypted,
    const kmip_item *parameters,
    uint32_t options,
    const kmip_agility_old_key *const *old_keys,
    size_t old_keys_count,
    kmip_agility_step *reencrypted,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_buffer encoded = KMIP_BUFFER_INIT;
    if (parameters != NULL) {
        kmip_status status = kmip_item_encode(parameters, KMIP_ENCODING_TTLV, NULL, &encoded, error);
        if (status != KMIP_STATUS_OK) {
            kmip_agility_empty_(reencrypted);
            return status;
        }
    }
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_REENCRYPT;
    task.recipe = recipe;
    task.name = name;
    task.encrypted = encrypted;
    task.cryptographic_parameters.data = encoded.data;
    task.cryptographic_parameters.len = encoded.len;
    task.options = options;
    task.old_keys = old_keys;
    task.old_keys_count = old_keys_count;
    kmip_status status = kmip_agility_run(client, guard, &task, reencrypted, agility_error, error);
    kmip_buffer_free(&encoded);
    return status;
}

/**
 * kmip_agility_reencrypt_with_old_keys without any: the key of `encrypted` has
 * to be the one in use, or one it replaced, as the server's links say, and the
 * data has to have a tag that the server checks; other data is
 * KMIP_STATUS_REFUSED (from 1.6.0 on), and is not decrypted.
 */
static inline kmip_status kmip_agility_reencrypt(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const char *recipe,
    const char *name,
    const kmip_agility_encrypted *encrypted,
    const kmip_item *parameters,
    uint32_t options,
    kmip_agility_step *reencrypted,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    return kmip_agility_reencrypt_with_old_keys(client, guard, recipe, name, encrypted, parameters,
                                                options, NULL, 0, reencrypted, agility_error,
                                                error);
}

/**
 * Signs `data`, which may be empty and not null, with the keys in use `one`
 * and `other`, pairs of two kinds (algorithm or length). `signed_` starts as
 * KMIP_AGILITY_STEP_INIT and is freed with kmip_agility_step_free: its
 * `signatures` are the two, which a program keeps whole. If either fails it
 * fails, as kmip_agility_run, and gives none.
 */
static inline kmip_status kmip_agility_sign_dual(
    kmip_client *client,
    const kmip_agility_guard *guard,
    const kmip_agility_sign_with *one,
    const kmip_agility_sign_with *other,
    kmip_bytes data,
    kmip_agility_step *signed_,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_SIGN_DUAL;
    task.keys[0] = one;
    task.keys[1] = other;
    task.data = data;
    return kmip_agility_run(client, guard, &task, signed_, agility_error, error);
}

/**
 * Verifies the two signatures of `data`: KMIP_STATUS_OK means that they are
 * what `options` asks for, with 0 both valid, and any other status that they
 * are not to be trusted. KMIP_AGILITY_STATUS_NOT_VERIFIED has in its error
 * what each is (kmip_agility_error_check). `checked` starts as
 * KMIP_AGILITY_STEP_INIT and is freed with kmip_agility_step_free: its
 * `checks` say, with KMIP_AGILITY_OPTION_ONE_IS_ENOUGH, which is valid.
 *
 * Whose the keys are is the program's to know: identifiers that came with
 * the data from somebody else prove nothing.
 */
static inline kmip_status kmip_agility_verify_dual(
    kmip_client *client,
    const kmip_agility_guard *guard,
    kmip_bytes data,
    const kmip_agility_signature *one,
    const kmip_agility_signature *other,
    uint32_t options,
    kmip_agility_step *checked,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
    task.kind = KMIP_AGILITY_TASK_VERIFY_DUAL;
    task.data = data;
    task.signatures[0] = one;
    task.signatures[1] = other;
    task.options = options;
    return kmip_agility_run(client, guard, &task, checked, agility_error, error);
}

/* ---- the store ---- */

/**
 * A connection a store is about to open, lent to the program's function,
 * which says it: with kmip_agility_connecting_use, or
 * kmip_agility_connecting_client, or why there is none, with
 * kmip_agility_connecting_fail. Only during that call.
 */
typedef struct kmip_agility_connecting kmip_agility_connecting;

/**
 * Called with the `connect_user` of a kmip_agility_connection for each
 * connection that a store opens, or that a check a central server asks for
 * does, on the thread that opens it: the program's
 * (kmip_agility_store_refresh, the first kmip_agility_store_guard) or one of
 * the library's, maybe two at once. So it must be safe to call from several
 * threads. The call says the connection of that moment: the password, the
 * certificate or the host may be others than the last time.
 *
 * It may take its time (to ask a vault), but it has to return: the store
 * waits for it, and so do a refresh, kmip_agility_store_free and the
 * kmip_agility_store_check_with that replaces it. The time limits of the
 * connection do not count it: they start when it returns. It cannot wait for
 * itself: in it, a refresh or a guard of the store whose source it is, and
 * kmip_agility_store_check_with, are KMIP_STATUS_INVALID_ARGUMENT.
 * It must not free the store.
 */
typedef void (*kmip_agility_connect_function)(void *user, kmip_agility_connecting *connecting);

/**
 * How a store connects to a KMIP server or a central server: `connect`, a
 * function that says it each time; `options`; or the fields before it, which
 * are those of TTLV over mutual TLS with the certificate in files.
 */
typedef struct kmip_agility_connection {
    /** sizeof(kmip_agility_connection): set by its _INIT macro. */
    size_t size;
    /** The host name of the server. Required, without `options`. */
    const char *host;
    /** Its port; 0 is 5696. */
    uint16_t port;
    /** A PEM file with the authority that signed the server's certificate; null for the system's. */
    const char *ca_file;
    /** A PEM file with the client's certificate. Required: mutual TLS. */
    const char *certificate_file;
    /** A PEM file with its key. Required. */
    const char *key_file;
    /** The KMIP version, KMIP_VERSION_*; 0 for the library's default. */
    uint32_t version;
    /**
     * A server profile: the product ("Cosmian KMS"); null for standard
     * KMIP. One built in, or loaded with kmip_agility_profile_load_file:
     * those the program loaded into the core's library are not seen here.
     */
    const char *profile_product;
    /** The version of the product ("5.30.0"). */
    const char *profile_version;
    /** How long a request may take, in milliseconds; 0 for 30 seconds. */
    uint64_t timeout_ms;
    /**
     * The whole options of a connection, those of kmip_connect (kmipkit.h),
     * in place of every other field: HTTPS, JSON, XML, a certificate from
     * memory or in PKCS #12, a user name and a password, and the rest. They
     * are copied during the call. Its profile is one of this library (see
     * `profile_product`), and so are its `vendors`, those built in or loaded
     * with kmip_agility_vendor_load_file. It has no `trace` nor `request_hook`
     * (KMIP_STATUS_INVALID_ARGUMENT): for them, `connect` gives a client that has
     * them (kmip_agility_connecting_client). Nor its `credentials`, which are items of
     * the other library: they go in the next field.
     */
    const kmip_options *options;
    /**
     * More credentials for `options`, after its user name: an Authentication
     * structure with a Credential for each, in TTLV (kmip_item_encode). Null
     * for none.
     */
    kmip_bytes credentials;
    /**
     * The function that says each connection when it is opened, in place of
     * every other field: for a password, a certificate in memory or a host
     * that changes while the store lives. It is not called now, but by the
     * first kmip_agility_store_guard, so what is wrong with the connection it
     * gives is told there. Null for none.
     */
    kmip_agility_connect_function connect;
    /**
     * What `connect` is called with. It must live until
     * kmip_agility_source_free or kmip_agility_store_free returns, or, given
     * to kmip_agility_store_check_with, until that returns for another
     * connection of the same name: from then on `connect` is called no more,
     * on any thread.
     */
    void *connect_user;
} kmip_agility_connection;

/** A kmip_agility_connection ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_CONNECTION_INIT \
    ([] { kmip_agility_connection value = kmip_agility_connection(); value.size = sizeof(kmip_agility_connection); return value; }())
#else
#define KMIP_AGILITY_CONNECTION_INIT { .size = sizeof(kmip_agility_connection) }
#endif

/**
 * Connects as `connection` says: `options`, or the fields before it, but not
 * another `connect`. It is copied before this returns, so the function may
 * free, and wipe, what it points to. If it cannot be used, this fails with
 * KMIP_STATUS_INVALID_ARGUMENT and the store does not connect, for the same
 * reason. Of several calls, of this and of the other functions of
 * kmip_agility_connecting, the last one counts.
 */
kmip_status kmip_agility_connecting_use(
    kmip_agility_connecting *connecting,
    const kmip_agility_connection *connection,
    kmip_agility_error **error);

/**
 * Uses a client of the core (kmipkit.h) that is connected already, as
 * kmip_client_relay describes it: any client, also one over a transport of the
 * program (kmip_client_over), with its trace, its request hook, its credentials
 * and its profile. The store's requests are requests of that client, which the
 * trace is told and the hook is asked about. For a central server the client is
 * one that kmip_client_serve would take: not over HTTPS nor with a connection for
 * each request. From 1.6.0 on.
 *
 * THE CLIENT IS THE LIBRARY'S from this call on, also when it fails: the program
 * neither uses nor frees it. The library calls it on one thread at a time, maybe
 * one of its own, and calls the `close` of the relay once, on any thread, when it
 * is done with it. For a central server that may be AFTER kmip_agility_store_free:
 * the client may be waiting then for the server, and is closed when the server
 * says something or the client's timeout ends. So what the trace, the hook and the
 * transport of the client use has to live until `close`, which a program that has
 * something to free replaces with its own (kmip_relay.close).
 */
kmip_status kmip_agility_connecting_relay(
    kmip_agility_connecting *connecting,
    const kmip_relay *relay,
    kmip_agility_error **error);

/**
 * kmip_agility_connecting_relay with `client`, which is freed with
 * kmip_client_free when the library is done with it. From 1.6.0 on.
 */
static inline kmip_status kmip_agility_connecting_client(
    kmip_agility_connecting *connecting,
    kmip_client *client,
    kmip_agility_error **error)
{
    kmip_relay relay = KMIP_RELAY_INIT;
    /* Without a client the relay says nothing, and the next call refuses it. */
    (void)kmip_client_relay(client, &relay, NULL);
    return kmip_agility_connecting_relay(connecting, &relay, error);
}

/**
 * Does not connect, for `reason` (UTF-8, required), which the store tells as
 * it tells that a server cannot be reached: in the error of the first guard,
 * in the change KMIP_AGILITY_CHANGE_UNAVAILABLE and in the logs. So it has no
 * secret. A central server is never told it. A function
 * that calls neither this nor kmip_agility_connecting_use does not connect
 * either.
 */
kmip_status kmip_agility_connecting_fail(
    kmip_agility_connecting *connecting,
    const char *reason,
    kmip_agility_error **error);

/**
 * Loads the server profile in the file `path` (docs/profiles/format.md) into
 * this library, as kmip_profile_load_file loads it into the core's: from
 * then on a kmip_agility_connection may name it. Each library has its own
 * profiles: kmip_agility_loaded is how a program loads one for both. Fails
 * with KMIP_STATUS_INVALID_ARGUMENT, and why, as kmip_profile_load_file.
 */
kmip_status kmip_agility_profile_load_file(const char *path, kmip_agility_error **error);

/** Loads a server profile from its text, as kmip_agility_profile_load_file does from a file. */
kmip_status kmip_agility_profile_load_text(const char *text, kmip_agility_error **error);

/**
 * Loads what a vendor's product adds to KMIP from the file `path`, a vendor.yaml
 * (vendors/README.md), into this library, as kmip_vendor_load_file loads it into
 * the core's: from then on the `vendors` of the options of a
 * kmip_agility_connection may name it. kmip_agility_loaded is how a program
 * loads one for both. Fails with KMIP_STATUS_INVALID_ARGUMENT, and all that is
 * wrong, as kmip_vendor_load_file. From 1.6.0 on.
 */
kmip_status kmip_agility_vendor_load_file(const char *path, kmip_agility_error **error);

/** Loads it from the text of a vendor.yaml. From 1.6.0 on. */
kmip_status kmip_agility_vendor_load_text(const char *text, kmip_agility_error **error);

/**
 * Loads the text of a server profile or of the file of a vendor, as `kind`, a
 * KMIP_LOADED_*, says. A program gives it to the core once,
 *
 *     kmip_loaded_also(kmip_agility_loaded);
 *
 * and what it has loaded there, before or after, is loaded here too. One that
 * this library refuses, as it has another of the same product, is said in its
 * logs. From 1.6.0 on.
 */
void kmip_agility_loaded(uint32_t kind, const char *text);

/** What a store reads its policies from. */
typedef struct kmip_agility_source kmip_agility_source;

/**
 * A folder: every policy in it (each *.yaml and *.yml file), each the file
 * that says its `name:`, whatever the file is called.
 */
kmip_status kmip_agility_source_folder(
    const char *path,
    kmip_agility_source **out,
    kmip_agility_error **error);

/**
 * A KMIP server: the `count` policies `names`, each the Opaque Object
 * whose Name it is. The store connects as `connection` says, with a
 * connection of its own (copied now; its `connect` is called each time),
 * again after a failure. With no names, the first kmip_agility_store_guard fails
 * (KMIP_AGILITY_STATUS_UNAVAILABLE): nothing is read.
 */
kmip_status kmip_agility_source_kmip(
    const kmip_agility_connection *connection,
    const char *const *names,
    size_t count,
    kmip_agility_source **out,
    kmip_agility_error **error);

/**
 * A central server of policies: every policy it gives this program, and
 * each new version it sends, on a connection of the store's own.
 */
kmip_status kmip_agility_source_central(
    const kmip_agility_connection *connection,
    kmip_agility_source **out,
    kmip_agility_error **error);

/** Frees a source that was not given to a store. Null is accepted. */
void kmip_agility_source_free(kmip_agility_source *source);

/** Keep the last valid policy in force when one cannot be had (the default). */
#define KMIP_AGILITY_UNAVAILABLE_KEEP_LAST 0u
/** Refuse every request of the store's guards until it can be had. */
#define KMIP_AGILITY_UNAVAILABLE_REFUSE 1u

/** How a store reads; zero is the default of each field. */
typedef struct kmip_agility_store_options {
    /** sizeof(kmip_agility_store_options): set by its _INIT macro. */
    size_t size;
    /**
     * Refresh every so many milliseconds (at least 10), on a thread of
     * the store's own; 0: no thread, the program calls
     * kmip_agility_store_refresh.
     */
    uint64_t every_ms;
    /** A local policy every policy of the store is put under; null for none. */
    const kmip_agility_policy *floor;
    /**
     * Accept only policies signed by one of these signed_by_count keys. Null:
     * no signature is asked for. Not null and a count of 0 is
     * KMIP_STATUS_INVALID_ARGUMENT, from 1.6.0 on.
     */
    const kmip_agility_trusted_key *const *signed_by;
    size_t signed_by_count;
    /** For a central server: the first wait before connecting again; 0: 1 second. */
    uint64_t reconnect_shortest_ms;
    /** The longest wait; 0: 5 minutes. */
    uint64_t reconnect_longest_ms;
    /**
     * With signatures: the file that keeps the highest serial taken; null:
     * none. The processes of one program may give the same one, and take turns
     * with the file beside it that ends in .lock; two programs, two files.
     * From 1.6.0 on it has the highest serial of each key, and only those of
     * the keys of signed_by count.
     */
    const char *remember_serials;
    /** KMIP_AGILITY_UNAVAILABLE_*. */
    uint32_t when_unavailable;
} kmip_agility_store_options;

/** A kmip_agility_store_options ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_STORE_OPTIONS_INIT \
    ([] { kmip_agility_store_options value = kmip_agility_store_options(); value.size = sizeof(kmip_agility_store_options); return value; }())
#else
#define KMIP_AGILITY_STORE_OPTIONS_INIT { .size = sizeof(kmip_agility_store_options) }
#endif

/** Policies read from a source, kept up to date, put in force in its guards. */
typedef struct kmip_agility_store kmip_agility_store;

/**
 * A store that reads from `source`, which it takes (even when it fails;
 * do not free it), as `options` say (null: the defaults). It reads
 * nothing yet: the first guard does.
 */
kmip_status kmip_agility_store_new(
    kmip_agility_source *source,
    const kmip_agility_store_options *options,
    kmip_agility_store **out,
    kmip_agility_error **error);

/**
 * Frees a store: its thread stops, once a refresh in progress ends; its
 * guards keep the policies they have. Until then the store goes on, whoever
 * has its guards. Null is accepted. A listener of the store may free it
 * (kmip_agility_change_listener).
 */
void kmip_agility_store_free(kmip_agility_store *store);

/**
 * A guard of every policy of the store, in the mode `mode`, which the store
 * keeps up to date. The first reads every policy of the source, and fails
 * if one cannot be had (KMIP_AGILITY_STATUS_UNAVAILABLE) or put in force
 * (KMIP_AGILITY_STATUS_INVALID_POLICY). Free it with
 * kmip_agility_guard_free.
 */
kmip_status kmip_agility_store_guard(
    const kmip_agility_store *store,
    uint32_t mode,
    kmip_agility_guard **out,
    kmip_agility_error **error);

/**
 * Every policy the store holds, deprecated ones too, by name, for the
 * caller to free with kmip_agility_stored_free.
 */
kmip_status kmip_agility_store_policies(
    const kmip_agility_store *store,
    kmip_agility_stored **out,
    kmip_agility_error **error);
/** How many. */
size_t kmip_agility_stored_count(const kmip_agility_stored *stored);
/** The policy `index`, which lives as long as the list; null past the last. */
const kmip_agility_policy *kmip_agility_stored_policy(const kmip_agility_stored *stored, size_t index);
/** Its fingerprint, as its source gives it; null past the last, and for a guard's. */
const char *kmip_agility_stored_fingerprint(const kmip_agility_stored *stored, size_t index);
/** Frees the list. Null is accepted. */
void kmip_agility_stored_free(kmip_agility_stored *stored);

/* ---- what a KMS can do ---- */

/*
 * Whether a KMS can make the keys of the recipes of a policy, before it is
 * published (docs/agility.md, "Can the KMS do it"). Only a Query is sent to
 * the KMS, nothing is made on it, and the policy is not applied.
 *
 * The answers are JSON (UTF-8), for the caller to free with
 * kmip_agility_string_free. A later version of the library may add a key,
 * or a value of "can" or of "state": ignore a key you do not know, and take
 * such a value as one you do not know. The order of the keys says nothing.
 *
 * A report on one KMS is an object:
 *
 *     "vendor", "server",     what the server says it is: its Vendor
 *     "product",              Identification, Server Name, Product Name and
 *     "server_version"        Server Version; each a text, or null
 *     "kmip"                  the KMIP version of the connection: "2.1"
 *     "measured"              the verification it was compared with,
 *                             {"product": text, "version": text}, or null
 *     "recipes"               an array, in the order of the policy, of
 *                             {"recipe": its name,
 *                              "can": "yes", "no" or "unknown",
 *                              "why": text}
 *
 * The answers of the programs of a central server are an array, in the
 * order of the Common Names, of objects:
 *
 *     "cn"                    the Common Name of the program's certificate
 *     "connection"            the number of its connection, from 1, as in
 *                             the status; null if it is not connected
 *     "trouble"               true if it did not answer, or one of its KMSs
 *                             could not be asked or answers "no" for a recipe
 *     "outcome"               an object: its "state", and what goes with it
 *
 * The "state" of an outcome:
 *
 *     "checked"               "connections" is an array, one for each
 *                             connection the program registered: a report
 *                             with its "name", or {"name": text,
 *                             "error": why that KMS could not be asked}
 *     "no connections"        the program registered none
 *     "invalid"               the program cannot read the policy: "why"
 *     "unsupported"           the program does not know how to check
 *     "not connected"         the program does not listen now
 *     "no answer"             it did not answer in time
 *     "failed"                it refused, its answer cannot be read, or it
 *                             has no line in clients.yaml any more and was
 *                             not asked: "why"
 *
 * The texts come from the programs and their KMSs: do not trust them, and
 * escape their control characters before a terminal sees them. The "error"
 * is the kind of failure: the whole one is in the log of that program.
 */

/**
 * Whether a KMS can make the key of each recipe of `policy`, from what it
 * answered to a Query of its operations, its objects and its server
 * information: `payload`, the Response Payload in TTLV, over the KMIP
 * version `version` (KMIP_VERSION_*). `json` receives a report (above). For
 * who sends the Query itself: kmip_agility_policy_check does it.
 * KMIP_STATUS_INVALID_RESPONSE if the answer cannot be read.
 */
kmip_status kmip_agility_policy_report(
    const kmip_agility_policy *policy,
    uint32_t version,
    const uint8_t *payload,
    size_t len,
    char **json,
    kmip_agility_error **error);

/**
 * Whether the server of `client` can make the key of each recipe of
 * `policy`: `json` receives a report (above), to be freed with
 * kmip_agility_string_free. A Query is sent and nothing else; it passes the
 * hook of the client, as any other request. On failure one of the two
 * errors is set: `error` if the Query failed, with its status, and otherwise
 * `agility_error`. Either may be null.
 */
static inline kmip_status kmip_agility_policy_check(
    kmip_client *client,
    const kmip_agility_policy *policy,
    char **json,
    kmip_agility_error **agility_error,
    kmip_error **error)
{
    static const uint32_t asks[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
                                    KMIP_QUERY_FUNCTION_QUERY_OBJECTS,
                                    KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    if (policy == NULL || json == NULL) {
        /* Refused, with its error, before anything is sent. */
        return kmip_agility_policy_report(policy, KMIP_VERSION_2_1, NULL, 0, json, agility_error);
    }
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = asks;
    request.query_functions.count = sizeof asks / sizeof *asks;
    kmip_item *payload = NULL;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    kmip_status status =
        kmip_send_raw(client, KMIP_OPERATION_QUERY, &request, NULL, &payload, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_item_encode(payload, KMIP_ENCODING_TTLV, NULL, &answer, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_policy_report(policy, kmip_client_version(client), answer.data,
                                            answer.len, json, agility_error);
    }
    kmip_buffer_free(&answer);
    kmip_item_free(payload);
    return status;
}

/**
 * Lets a central server check the KMS of `connection` (copied now), under
 * `name`: the store opens the connection for each check, on a thread of
 * its own, and the server is told `name`, what the KMS says it is and what
 * it can do. The same name again replaces it: this then waits for a call of
 * the old `connect` in progress, which is called no more once this returns,
 * so a listener cannot do it, nor a `connect` register any
 * (KMIP_STATUS_INVALID_ARGUMENT). Only a store of
 * kmip_agility_source_central is ever asked; one that registers none
 * answers that it has none.
 */
kmip_status kmip_agility_store_check_with(
    const kmip_agility_store *store,
    const char *name,
    const kmip_agility_connection *connection,
    kmip_agility_error **error);

/* ---- the changes of a store ---- */

/** A new version was read, checked whole and put in force. */
#define KMIP_AGILITY_CHANGE_APPLIED 1u
/** A new version is invalid, or below the floor: the previous one stays. */
#define KMIP_AGILITY_CHANGE_INVALID 2u
/** The policy cannot be had. */
#define KMIP_AGILITY_CHANGE_UNAVAILABLE 3u
/** It can be had again, unchanged. */
#define KMIP_AGILITY_CHANGE_AVAILABLE 4u
/** A new version says `deprecated: true`: it is no longer applied. */
#define KMIP_AGILITY_CHANGE_DEPRECATED 5u
/** The source no longer gives it, and it is no longer applied. */
#define KMIP_AGILITY_CHANGE_WITHDRAWN 6u
/** The source no longer gives it, and it stays in force: with signatures, or because another policy needs it. */
#define KMIP_AGILITY_CHANGE_KEPT 7u

/** What happened to a policy of a store. */
typedef struct kmip_agility_change {
    /** sizeof(kmip_agility_change): read only the fields that fit. */
    size_t size;
    /** The name of the policy; empty for a file of the folder that does not say it. */
    const char *policy;
    /** KMIP_AGILITY_CHANGE_*. */
    uint32_t kind;
    /** In words: the new fingerprint, or why. */
    const char *message;
} kmip_agility_change;

/** What a refresh changed. */
typedef struct kmip_agility_changes kmip_agility_changes;

/**
 * Reads the source again and puts in force what changed and is valid;
 * `changes` receives what happened (nothing for a policy that did not
 * change), for the caller to free with kmip_agility_changes_free.
 */
kmip_status kmip_agility_store_refresh(
    const kmip_agility_store *store,
    kmip_agility_changes **changes,
    kmip_agility_error **error);
/** How many. */
size_t kmip_agility_changes_count(const kmip_agility_changes *changes);
/** The change `index`, which lives as long as the list; null past the last. */
const kmip_agility_change *kmip_agility_changes_at(const kmip_agility_changes *changes, size_t index);
/** Frees the list. Null is accepted. */
void kmip_agility_changes_free(kmip_agility_changes *changes);

/**
 * Called with every change, on the thread that read the policy: the
 * store's, the program's (kmip_agility_store_refresh, the first
 * kmip_agility_store_guard) or the connection to a central server, maybe
 * two at once. It must be safe to call from several threads. It may use
 * its store (a refresh tells its changes on the same thread), and free it,
 * from 1.5.0 on: no other call begins, but nothing is waited for, so what
 * `user` points to has to live until this call, and one in progress on
 * another thread, return. It may not change any listener, nor may two
 * listeners each free the other's guard or store
 * (kmip_agility_finding_listener).
 */
typedef void (*kmip_agility_change_listener)(void *user, const kmip_agility_change *change);

/**
 * Calls `listener` with `user` and every change from now on; null stops
 * it. Once this returns, and once kmip_agility_store_free returns, the old
 * listener is called no more, on any thread: `user` may then be freed. So
 * no listener can call this function, for its own store or another
 * (KMIP_STATUS_INVALID_ARGUMENT).
 */
kmip_status kmip_agility_store_on_change(
    const kmip_agility_store *store,
    kmip_agility_change_listener listener,
    void *user,
    kmip_agility_error **error);

/* ---- the central server ---- */

/** A list of texts. */
typedef struct kmip_agility_strings kmip_agility_strings;
/** How many. */
size_t kmip_agility_strings_count(const kmip_agility_strings *strings);
/** The text `index`, which lives as long as the list; null past the last. */
const char *kmip_agility_strings_at(const kmip_agility_strings *strings, size_t index);
/** Frees the list. Null is accepted. */
void kmip_agility_strings_free(kmip_agility_strings *strings);

/**
 * Checks a folder of policies as a central server would publish it,
 * without starting anything or using the network: each file (its format,
 * its name, its signature if `count` keys are given; null and 0 are none, and
 * from 1.6.0 on `keys` with a count of 0 is KMIP_STATUS_INVALID_ARGUMENT), that
 * no two say the same name, the assignments (`clients_file`, or `clients.yaml` in the
 * folder if null), and, with the server's `state_folder` (null: none),
 * that no serial goes down. `mistakes` receives one line per mistake, as a
 * compiler writes them; none if the folder can be published.
 */
kmip_status kmip_agility_validate(
    const char *folder,
    const char *clients_file,
    const kmip_agility_trusted_key *const *keys,
    size_t count,
    const char *state_folder,
    kmip_agility_strings **mistakes,
    kmip_agility_error **error);

/**
 * Deprecates the policy `name` of `folder`: a new version of its file,
 * with `deprecated: true` and its serial raised by one; its rules and
 * recipes stay. A signed file is signed again with `signing`, then
 * required (null otherwise), and the key that signed it: with `signing`, a
 * file not signed by it, or changed since, is refused; and, from 1.6.0 on, so is
 * a file older than the version published last, as the journal of the server
 * says, if it is in .state, in `folder`. `written`, if not
 * null, receives the path of the file, for the caller to free with
 * kmip_agility_string_free.
 */
kmip_status kmip_agility_deprecate(
    const char *folder,
    const char *name,
    const kmip_agility_signing_key *signing,
    char **written,
    kmip_agility_error **error);

/** Restores the deprecated policy `name` of `folder`, as kmip_agility_deprecate writes it. */
kmip_status kmip_agility_restore(
    const char *folder,
    const char *name,
    const kmip_agility_signing_key *signing,
    char **written,
    kmip_agility_error **error);

/** How a central server starts; zero is the default of each field that has one. */
typedef struct kmip_agility_central_options {
    /** sizeof(kmip_agility_central_options): set by its _INIT macro. */
    size_t size;
    /** The folder of the policies. Required. */
    const char *folder;
    /**
     * The server's certificate (and its chain), a PEM file, with key_file.
     * The certificate is required, in one of three ways: these two files,
     * certificate_pem with key_pem, or pkcs12.
     */
    const char *certificate_file;
    /** Its key, a PEM file. If it is encrypted, key_passphrase is required. */
    const char *key_file;
    /**
     * The authorities of the clients' certificates, a PEM file. This, ca_pem
     * or both: every client shows a certificate.
     */
    const char *ca_file;
    /** Where it listens; null: "0.0.0.0:5696". */
    const char *address;
    /** How often it reads the folder, in milliseconds; 0: every second. */
    uint64_t every_ms;
    /** How often it asks each client something; 0: every 10 seconds. */
    uint64_t ping_ms;
    /**
     * Publish only policies signed by one of these signed_by_count keys. Null:
     * no signature is asked for. Not null and a count of 0 is
     * KMIP_STATUS_INVALID_ARGUMENT, from 1.6.0 on.
     */
    const kmip_agility_trusted_key *const *signed_by;
    size_t signed_by_count;
    /** The assignments; null: clients.yaml in the folder. */
    const char *clients_file;
    /** The state folder; null: .state in the folder. */
    const char *state_folder;
    /** TLS handshakes at once; 0: 64. */
    size_t handshakes;
    /** TLS handshakes at once from one address; 0: 8. */
    size_t handshakes_per_address;
    /** How long a handshake may take, in milliseconds; 0: 5 seconds. */
    uint64_t handshake_timeout_ms;
    /** Connections open at once; 0: 2048. */
    size_t max_connections;
    /**
     * The TLS 1.2 ciphers accepted, in OpenSSL's syntax. Null: those of
     * Mozilla's "intermediate" configuration for servers (ECDHE and DHE
     * with AES-GCM or ChaCha20-Poly1305). Whoever connects and shares none
     * fails the handshake; a list OpenSSL does not accept fails
     * kmip_agility_central_start with KMIP_STATUS_CONFIGURATION.
     */
    const char *cipher_list;
    /**
     * The TLS 1.3 cipher suites accepted, in OpenSSL's syntax. Null:
     * TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.
     */
    const char *cipher_suites;
    /** The oldest TLS accepted: KMIP_TLS_1_2 or KMIP_TLS_1_3; 0: TLS 1.2. */
    uint32_t minimum_tls_version;
    /**
     * How long a whole message may take on a connection, in milliseconds,
     * however its bytes are spread, a client's or the server's to it: past
     * it, the connection is closed, so that whoever sends a byte now and
     * then cannot hold it. 0: 120 seconds, or timeout_ms if that is longer
     * or for ever; negative ((uint64_t)-1), from 1.3.0 on: no bound beyond
     * timeout_ms for each read and write.
     */
    uint64_t message_timeout_ms;
    /**
     * The certificate (and its chain), PEM in memory, with key_pem. The
     * library copies what it is given, and erases its copy of a key. This
     * field and those after it are from 1.3.0 on: a library from 1.1.0 to
     * 1.2.x refuses them (KMIP_STATUS_INVALID_ARGUMENT), and 1.0.x ignores
     * them and says nothing.
     */
    kmip_bytes certificate_pem;
    /** Its key, PEM in memory. If it is encrypted, key_passphrase is required. */
    kmip_bytes key_pem;
    /** The certificate, its chain and its key as a PKCS #12 archive. */
    kmip_bytes pkcs12;
    /** The password of the archive; null: "". */
    const char *pkcs12_password;
    /**
     * The passphrase of the key of key_file or key_pem. An encrypted key
     * without it fails: nothing asks for it on the terminal.
     */
    const char *key_passphrase;
    /** The authorities of the clients' certificates, PEM in memory. */
    kmip_bytes ca_pem;
    /**
     * How long to wait for each read and write on a connection, in
     * milliseconds, and so for a client's next request. 0: 30 seconds;
     * negative: for ever.
     */
    int64_t timeout_ms;
    /**
     * How long each wait for a connection lasts, in milliseconds, before the
     * server waits again: nothing else is seen of it. 0: 5 minutes;
     * negative: for as long as it takes.
     */
    int64_t accept_timeout_ms;
    /**
     * The largest answer of a client to a check that is read, in bytes. 0: 2 MiB,
     * from 1.6.0 on. Anything else that a client sends has 64 KiB at most.
     */
    size_t max_message_size;
    /** The deepest nesting accepted. 0: 64 levels. At most 128: more is taken as 128. */
    size_t max_depth;
    /**
     * How many connections may be open at once with one Common Name: past it, a
     * new one is closed. The copies of a program that share a certificate are one
     * client. 0: 256. From 1.6.0 on; an older library refuses it.
     */
    size_t max_connections_per_client;
    /**
     * Refuses the clients whose certificate, or one of its chain, was revoked,
     * looked for in the certificate revocation lists (CRL) of this PEM file: the
     * list of every authority of the chain, one after another. It is read again
     * for each connection, so a new list is used from the next one on. WHILE IT
     * CANNOT BE USED, OR ITS Next Update HAS PASSED, NOBODY IS ACCEPTED. A
     * connection already open is not looked at again. Null: nothing is looked for.
     * This field and those after it are from 1.6.0 on; an older library refuses
     * them.
     */
    const char *crl_file;
    /** The lists, PEM in memory, for as long as the server lives. With crl_file, all count. */
    kmip_bytes crl_pem;
    /**
     * Accepts only clients whose certificate is for one of these
     * server_names_count names, a host name or an IP address, looked for as the
     * server_names of kmip_listener_options. None: any certificate of the
     * authorities.
     */
    const char *const *server_names;
    size_t server_names_count;
    /**
     * The most items of a message of a client, counting each structure and each
     * field; the answer to a check too. 0: 16,384.
     */
    size_t max_message_items;
    /**
     * More files like ca_file, ca_files_count of them: the authorities of all of
     * them, of ca_file and of ca_pem count. None by default.
     */
    const char *const *ca_files;
    size_t ca_files_count;
    /**
     * More files like crl_file, crl_files_count of them, each read again as it is:
     * the lists of all of them, of crl_file and of crl_pem count. None by default.
     */
    const char *const *crl_files;
    size_t crl_files_count;
} kmip_agility_central_options;

/** A kmip_agility_central_options ready to be filled. */
#ifdef __cplusplus
#define KMIP_AGILITY_CENTRAL_OPTIONS_INIT \
    ([] { kmip_agility_central_options value = kmip_agility_central_options(); value.size = sizeof(kmip_agility_central_options); return value; }())
#else
#define KMIP_AGILITY_CENTRAL_OPTIONS_INIT { .size = sizeof(kmip_agility_central_options) }
#endif

/** A central server of policies, running. */
typedef struct kmip_agility_central kmip_agility_central;

/**
 * Starts a central server as `options` say (docs/agility/central-server.md):
 * it reads the folder and clients.yaml, and fails if they cannot be
 * published, or if it cannot listen. It serves on threads of its own until
 * it is freed.
 */
kmip_status kmip_agility_central_start(
    const kmip_agility_central_options *options,
    kmip_agility_central **out,
    kmip_agility_error **error);

/** The address it listens on ("127.0.0.1:5696"): with port 0 asked for, the port given. */
const char *kmip_agility_central_address(const kmip_agility_central *central);
/** Its port. */
uint16_t kmip_agility_central_port(const kmip_agility_central *central);

/**
 * Reads the folder now, as it does every `every_ms`, and pushes what
 * changed; `names` receives the names of the policies with a new version.
 */
kmip_status kmip_agility_central_refresh(
    const kmip_agility_central *central,
    kmip_agility_strings **names,
    kmip_agility_error **error);

/**
 * The policies it gives, those that say `deprecated: true` too: `names`
 * receives their names, in order, and `identifiers`, in the same places, the
 * Unique Identifier of the version of each. Each is for the caller to free with
 * kmip_agility_strings_free. From 1.3.0 on.
 */
kmip_status kmip_agility_central_policies(
    const kmip_agility_central *central,
    kmip_agility_strings **names,
    kmip_agility_strings **identifiers,
    kmip_agility_error **error);

/**
 * What it knows now, in the JSON of its status.json, for the caller to free
 * with kmip_agility_string_free: an object with "policies", "clients" and
 * "problems", a list of texts. Each policy has its "name", the "version"
 * published (its Unique Identifier), its "serial", its "state" ("in force" or
 * "deprecated") and "since", in seconds since 1970. Each client has its
 * "number", its "identity", its "cn", the "line" of clients.yaml that decides
 * for it (null: none, and it is refused), "connected", "since" and "policies":
 * for each, "policy", "state" ("applied", "deprecated", "refused", "kept" or
 * "pending") and, if "refused" or "kept", "why". "written", from 1.6.0 on, is
 * when it was written, in seconds since 1970: the server writes its file every
 * 10 seconds. Another key, or another state, may be added. "identity", "cn" and "why" are texts of the clients: do
 * not trust them, and escape their control characters before a terminal or a
 * log sees them.
 */
kmip_status kmip_agility_central_status(
    const kmip_agility_central *central,
    char **json,
    kmip_agility_error **error);

/**
 * Whether something in `json`, what kmip_agility_central_status gave or the
 * text of a status.json, needs a person: `trouble` receives true if there is
 * a problem, a program that no line of clients.yaml names, a policy that a
 * program refused or, from 1.6.0 on, a "written" of over 60 seconds ago: the
 * server does not run, or cannot write. KMIP_STATUS_INVALID_ARGUMENT if `json` is not a status.
 * From 1.3.0 on.
 */
kmip_status kmip_agility_status_has_trouble(
    const char *json,
    bool *trouble,
    kmip_agility_error **error);

/**
 * What it knows of each connection, those open and the last 256 that ended:
 * `json` receives an array, for the caller to free with
 * kmip_agility_string_free. Each is an object with "number", from 1, in the
 * order they were accepted; "identity", the subject of the client's
 * certificate; "address", from where it connected ("10.0.0.7:51234"), or
 * null; "connected", whether it is open; "listening", whether new versions
 * are pushed on it; "policies", the names its line of clients.yaml gives it,
 * or null if no line matches and it is refused; and "deliveries", the last
 * version of each policy sent: "policy", "object" (the Unique Identifier of
 * the version, the "version" of that policy in kmip_agility_central_status),
 * "answer" ("applied", "refused", "failed": it could not be sent, or the
 * answer read; or "kept": the policy is no longer given, and the program
 * keeps it) and "why", null if "applied". Another key, or another answer, may
 * be added. "identity" and "why" are texts of the client: do not trust them, and
 * escape their control characters before a terminal or a log sees them. From
 * 1.3.0 on.
 */
kmip_status kmip_agility_central_clients(
    const kmip_agility_central *central,
    char **json,
    kmip_agility_error **error);

/**
 * Asks the programs that listen, and whose Common Name matches `cn` (where
 * `*` stands for any text), whether the KMSs they registered
 * (kmip_agility_store_check_with) can make the keys of `policy`: the text of
 * a policy, which need not be published nor signed. It waits for the
 * answers at most `wait_ms` milliseconds, an hour at most; 0 does not wait.
 * `json` receives the answers (above, "what a KMS can do"). Fails with
 * KMIP_AGILITY_STATUS_INVALID_POLICY, and where, if the policy is not valid.
 */
kmip_status kmip_agility_central_check(
    const kmip_agility_central *central,
    const char *policy,
    const char *cn,
    uint64_t wait_ms,
    char **json,
    kmip_agility_error **error);

/**
 * Has the central server that runs, in this process or another, with the
 * state folder `state_folder` do what kmip_agility_central_check does, as
 * the command `kmipkit-agility-server check`: the question is left in that
 * folder, where the caller must be able to write. Fails with
 * KMIP_AGILITY_STATUS_FAILED, and why, if the policy is not valid or no
 * server answers.
 */
kmip_status kmip_agility_check_with_server(
    const char *state_folder,
    const char *policy,
    const char *cn,
    uint64_t wait_ms,
    char **json,
    kmip_agility_error **error);

/**
 * Stops it, releasing the port and closing the connections that listen,
 * and frees it. Null is accepted.
 */
void kmip_agility_central_free(kmip_agility_central *central);

#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_AGILITY_H */
