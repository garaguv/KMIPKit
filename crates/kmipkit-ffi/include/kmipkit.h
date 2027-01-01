/*
 * KMIPKit for C: a client of the Key Management Interoperability Protocol
 * (KMIP 2.0, 2.1 and 3.0), every operation, over TLS or HTTPS, in TTLV, JSON
 * or XML.
 *
 * This header is the reference: every function, structure and field is
 * documented here. The guide is docs/c-abi.md with the pages of docs/c
 * (docs/c/memory.md is the one about who frees what); the examples are in
 * crates/kmipkit-ffi/examples, and quickstart.c there is a whole first
 * program.
 *
 * THE SHAPE
 *
 *   One function per operation: kmip_<operation>(client, &request, &response,
 *   &error). The request is a structure the caller fills; the response is a
 *   structure the library fills.
 *
 *       kmip_error *error = NULL;
 *       kmip_get_request request = KMIP_GET_REQUEST_INIT;
 *       kmip_get_response response = KMIP_GET_RESPONSE_INIT;
 *       request.unique_identifier.text = "a-key";
 *       if (kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
 *           ... response.object ...
 *       } else {
 *           ... kmip_error_message(error) ...
 *       }
 *       kmip_response_free(&response);
 *       kmip_error_free(error);
 *
 *   A handle only where a structure cannot do: a connection (kmip_client), a
 *   pool of them (kmip_pool), a list of attributes (kmip_attributes), a batch
 *   (kmip_batch) and an item of a message (kmip_item), with which any
 *   structure of KMIP that the header does not spell out is built and read.
 *   The structures almost every program builds have a function that makes
 *   the item from named fields: kmip_item_name, kmip_item_revocation_reason,
 *   kmip_item_cryptographic_parameters, kmip_item_cryptographic_domain_parameters,
 *   kmip_item_key_block with kmip_item_symmetric_key and the other objects
 *   of Register, kmip_item_cosmian_certificate_attributes for Cosmian KMS.
 *
 * THE RULES
 *
 *   Every structure the caller allocates starts with its size, so that the
 *   library can grow it: those the caller fills (requests, options,
 *   kmip_retry, kmip_header_fields, kmip_vendor, kmip_transport,
 *   kmip_async_transport, kmip_handler) and those the library fills (responses, kmip_settings,
 *   kmip_buffer). Always start from the _INIT macro, which sets it and leaves
 *   the rest at zero; each element of an array of kmip_vendor has it too.
 *   Only the values held inside another structure (kmip_bytes, kmip_id,
 *   kmip_data, the lists) have none: they are part of the layout of the
 *   structure that holds them, and do not change within one KMIP_ABI_VERSION.
 *   The library reads, and writes, only as many bytes as `size` says: a
 *   field a structure of an older header does not have is taken as zero
 *   when read, and is not written. A size that is not set (0, as {0}
 *   leaves it) is refused with KMIP_STATUS_INVALID_ARGUMENT. Zero or null
 *   means "not given": the library's default, or an optional field that is
 *   absent. For an optional number or boolean, which has no spare value,
 *   the field is a pointer: null if absent. The structures the library
 *   makes and lends (kmip_event, kmip_profile_entry, a response given to a
 *   completion) have their size set by it, which says which fields they
 *   have.
 *
 *   What the caller gives is only read during the call. Nothing given is
 *   kept, except where a function says it takes ownership (kmip_item_add,
 *   kmip_attributes_add_item, kmip_attributes_add_raw, the key block given
 *   to kmip_item_symmetric_key and the like) and the functions of
 *   a trace, a completion, a transport or a handler, which must stay valid,
 *   with the `user` given with them, as long as what uses them.
 *
 *   What the library gives belongs to an object the caller frees:
 *     - the fields of a response, to the response: kmip_response_free. A
 *       response starts from its _INIT macro, so that freeing it is right
 *       whether the call filled it or not;
 *     - a kmip_buffer: kmip_buffer_free; a char *: kmip_string_free;
 *     - a const pointer returned by a getter, to the object it was got from.
 *   What a function of the caller is called with (an event, a response, an
 *   error, a request of a server) is lent: it lives only during that call.
 *   Every _free accepts null. Secrets are erased when freed.
 *
 *   Text is UTF-8 and ends with a zero byte. Times are in milliseconds
 *   unless the name says otherwise.
 *
 * ERRORS
 *
 *   A function that can fail returns a kmip_status: KMIP_STATUS_OK, or what
 *   kind of failure it was. Its last parameter, which may be null, receives
 *   an object with the details (message, hint, the server's Result Reason),
 *   to free with kmip_error_free. Nothing is written to the other outputs of
 *   a call that fails.
 *
 *   The place for the error starts null. It is written only when a call
 *   fails, over whatever was there: an error is freed before its place is
 *   given to another call.
 *
 * THREADS
 *
 *   A client, a batch, a connection and the items and lists of attributes
 *   are for one thread at a time. A pool, an asynchronous pool and a
 *   listener can be shared. There is nothing to initialise and nothing to
 *   clean up at the end. Two things are the whole program's: the logs
 *   (kmip_log_set), and the server profiles and the vendors it loads
 *   (kmip_profile_load_file, kmip_vendor_load_file).
 *
 * This file is generated from the Rust source of crates/kmipkit-ffi by
 * `cargo xtask ffi`: it is always what the library exports.
 */

#ifndef KMIPKIT_H
#define KMIPKIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmipkit_constants.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- The kinds of error of the library (kmip_status) ---- */

/**
 * A setting cannot be used: a certificate or key that cannot be read,
 * a cipher list that is refused. Nothing was sent.
 */
#define KMIP_STATUS_CONFIGURATION 1u

/**
 * The connection could not be opened, or was lost while in use. The
 * server may or may not have received the request
 * (`kmip_options.retry`).
 */
#define KMIP_STATUS_CONNECTION 2u

/**
 * The server did not answer in the time allowed
 * (`kmip_options.timeout_ms`). It may
 * have received the request. For a listener: no server connected
 * within its accept timeout, which is not a failure; accept again.
 */
#define KMIP_STATUS_TIMEOUT 3u

/**
 * The TLS handshake failed: a certificate was not accepted by one of
 * the two ends, or they share no version or cipher suite. Nothing was
 * sent.
 */
#define KMIP_STATUS_TLS 4u

/**
 * The request is not one KMIP allows in the version the connection
 * speaks, is too large, cannot be written in the connection's encoding
 * (XML cannot hold some control characters), or uses something the
 * declared product does not have. Nothing was sent.
 */
#define KMIP_STATUS_INVALID_REQUEST 5u

/**
 * What the server answered is not a valid KMIP response to the
 * request: not valid TTLV, JSON or XML that arrived whole but is not
 * KMIP, or attributes not as KMIP defines them. The server may have
 * done what was asked.
 */
#define KMIP_STATUS_INVALID_RESPONSE 6u

/**
 * The server understood the request and refused or failed to do it:
 * the `kmip_error` has its *Result Status*, *Result Reason* and
 * *Result Message*.
 */
#define KMIP_STATUS_SERVER 7u

/**
 * The server accepted the request and is doing it asynchronously
 * (`kmip_error_correlation_value`). Not a failure: ask for the result later.
 */
#define KMIP_STATUS_PENDING 8u

/**
 * The server did not perform this request of a batch because an
 * earlier one failed.
 */
#define KMIP_STATUS_NOT_PERFORMED 9u

/**
 * Every connection of the pool was in use for as long as the pool was
 * told to wait. Nothing was sent.
 */
#define KMIP_STATUS_POOL_TIMEOUT 10u

/**
 * The server speaks none of the KMIP versions the client does.
 */
#define KMIP_STATUS_NO_COMMON_VERSION 11u

/**
 * The server did not answer the HTTPS request with a KMIP message: an
 * HTTP status other than 200 (a wrong path, a proxy that wants
 * credentials), or something that is not HTTP.
 */
#define KMIP_STATUS_HTTP 12u

/**
 * The listener was closed (`kmip_listener_close`) before or while
 * `kmip_listener_accept` waited for a server: not a failure, the end of accepting.
 * Nothing was sent.
 */
#define KMIP_STATUS_LISTENER_CLOSED 13u

/**
 * The request hook the program gave the client
 * (`kmip_options.request_hook`)
 * refused the request, or gave back one that changes what the program
 * wrote. Nothing was sent.
 */
#define KMIP_STATUS_REFUSED 14u

/**
 * Sealed data of envelope encryption does not open: it was changed, or
 * the context or the key is not the one it was sealed with, or it is
 * not sealed data of a format this library reads. From 1.1.0 on.
 */
#define KMIP_STATUS_INTEGRITY 15u

/**
 * What a plan says is not so any more (`Error::PlanChanged`). Nothing was
 * touched: make another plan. From 2.0.0 on.
 */
#define KMIP_STATUS_PLAN_CHANGED 16u

/* ---- The objects C only sees pointers to ---- */

/**
 * What a result of the library points into: everything it allocated to
 * fill a C structure, freed together. What may hold a secret is erased.
 */
typedef struct kmip_owner kmip_owner;

/**
 * The details of a failure. Freed with `kmip_error_free`.
 */
typedef struct kmip_error kmip_error;

/**
 * An item of a message: a value with its tag, or a structure of items.
 * One the caller made (`kmip_item_structure` and the like,
 * `kmip_item_clone`, `kmip_item_decode`) is freed with `kmip_item_free`;
 * one got from another object belongs to that object.
 */
typedef struct kmip_item kmip_item;

/**
 * A list of attributes. One the caller made (`kmip_attributes_new`) is
 * freed with `kmip_attributes_free`; the one of a response belongs to the
 * response.
 */
typedef struct kmip_attributes kmip_attributes;

/**
 * A connection to a server (or one lent by a pool). Used by one thread at
 * a time, but for `kmip_client_version` and `kmip_batch_new`, which any thread
 * may call, also while another uses it.
 */
typedef struct kmip_client kmip_client;

/**
 * What a request hook says of a request message, lent to the hook for its
 * call: the message is sent as it is unless the hook calls
 * `kmip_verdict_refuse` or `kmip_verdict_fill` on it
 * (`kmip_request_hook_answered` is for a hook that must say it).
 */
typedef struct kmip_verdict kmip_verdict;

/**
 * A server profile: one product at one version, and the settings that make
 * the client work with it: built into the library, or loaded from a file
 * (`kmip_profile_load_file`). The library never frees one: a pointer to one
 * (`kmip_profile_at`, `kmip_profile_find`, `kmip_profile_load_file`) stays
 * valid for as long as the program runs, from any thread.
 */
typedef struct kmip_profile kmip_profile;

/**
 * Connections to one server shared by several threads. Unlike a client, a
 * pool can be used by many threads at once.
 */
typedef struct kmip_pool kmip_pool;

/**
 * The turn of a call that waits for a connection of a pool. It must not outlive the
 * pool. The calls on one turn are made one at a time, `kmip_pool_turn_take` and
 * `kmip_pool_turn_free` too, and neither of these two is called inside its own `told`.
 */
typedef struct kmip_pool_turn kmip_pool_turn;

/**
 * Where a transport of the caller leaves the answer to a request. The
 * answer can carry a key: a copy given and then replaced, or left over
 * after a failure, is erased.
 */
typedef struct kmip_reply kmip_reply;

/**
 * Where the `tls_details` of a transport of the caller says what TLS agreed
 * on for its connection. From 1.5.0 on.
 */
typedef struct kmip_tls_details kmip_tls_details;

/**
 * Data that goes to the server in several requests: made by `kmip_parts_new`, and
 * freed with `kmip_parts_free`. Used by one thread at a time. From 2.0.0 on.
 */
typedef struct kmip_parts kmip_parts;

/**
 * A batch being filled. It belongs to the client it was made for, which
 * must outlive it and is not to be used until the batch is sent or freed.
 *
 * It is sent once. After that it takes no more requests and is not sent
 * again: make another. One that failed with nothing sent
 * (`kmip_error_nothing_was_sent`) stays as it was, and can be sent again.
 */
typedef struct kmip_batch kmip_batch;

/**
 * The results of a batch that was sent.
 */
typedef struct kmip_batch_results kmip_batch_results;

#ifndef KMIP_NO_ASYNC

/**
 * Connections to one server for requests that do not block. Can be used
 * by several threads at once.
 */
typedef struct kmip_async_pool kmip_async_pool;

/**
 * What ends a `kmip_async_pool_new` from another thread. From 1.6.0 on.
 */
typedef struct kmip_async_opening kmip_async_opening;

/**
 * One connection of an asynchronous pool, kept by the program for several
 * calls: what `kmip_pool_acquire` gives of a pool that blocks. From 1.5.0 on.
 */
typedef struct kmip_async_client kmip_async_client;

/**
 * Where a `kmip_async_transport` gives the answer to one request, at any
 * time and from any thread. The function `exchange` owns it, and gives it
 * back exactly once, with `kmip_async_reply_set` or
 * `kmip_async_reply_fail`, which free it: it must not be used after.
 *
 * It does not depend on the pool. If the call is over by then (its time
 * ran out, the pool was freed) the answer is erased and ignored, and the
 * reply is freed as always: a reply must be given even when it is late.
 */
typedef struct kmip_async_reply kmip_async_reply;

/**
 * Data that goes to the server in several requests without blocking: made by
 * `kmip_async_parts_new`, and freed with `kmip_async_parts_free`. From 2.0.0 on.
 */
typedef struct kmip_async_parts kmip_async_parts;

#endif /* KMIP_NO_ASYNC */

/**
 * Where a function of the handler says why it refuses a request.
 */
typedef struct kmip_refusal kmip_refusal;

/**
 * A port servers connect to. Can be used by several threads at once.
 */
typedef struct kmip_listener kmip_listener;

/**
 * A server that connected. Used by one thread at a time, but for
 * `kmip_connection_close`, `kmip_connection_peer`,
 * `kmip_connection_peer_certificate` and `kmip_connection_encoding`, which any
 * thread may call, also while `kmip_connection_serve` runs or in a function of
 * its handler (the second and the third since 1.3.0).
 */
typedef struct kmip_connection kmip_connection;

/**
 * A server that connected, before the TLS handshake
 * (`kmip_listener_incoming`). Used by one thread at a time, which need not
 * be the one that accepted it.
 */
typedef struct kmip_incoming kmip_incoming;

/**
 * Whether a server is ready for post-quantum cryptography, as far as it says so
 * (`kmip_post_quantum_readiness`). Freed with `kmip_readiness_free`.
 */
typedef struct kmip_readiness kmip_readiness;

/**
 * What a server says it is, and the profiles there are for it
 * (`kmip_profile_detect`, `kmip_profile_identify`). Freed with
 * `kmip_detected_free`; the profiles it gives live as long as the program.
 */
typedef struct kmip_detected kmip_detected;

/**
 * An envelope: the KMS key it seals with and its settings. Freed with
 * `kmip_envelope_free`.
 */
typedef struct kmip_envelope kmip_envelope;

/**
 * What `kmip_envelope_rewrap_files` did: how many files it rewrapped, how
 * many were already done, and each that failed with its error. Freed with
 * `kmip_rewrap_report_free`.
 */
typedef struct kmip_rewrap_report kmip_rewrap_report;

/**
 * The fingerprints of one column. Freed with `kmip_blind_index_free`.
 */
typedef struct kmip_blind_index kmip_blind_index;

/**
 * The public key of a pair of the KMS that signs tokens. Freed with
 * `kmip_jws_key_free`.
 */
typedef struct kmip_jws_key kmip_jws_key;

/**
 * A private key of the KMS that signs, by its name, and its public key. Freed
 * with `kmip_signing_key_free`.
 */
typedef struct kmip_signing_key kmip_signing_key;

/**
 * What a transfer did. Freed with `kmip_transfer_report_free`; everything it
 * gives lives as long as it does.
 */
typedef struct kmip_transfer_report kmip_transfer_report;

#ifndef KMIP_NO_PROBE

/**
 * What stops a probe from another thread, or from a signal handler: made
 * with `kmip_probe_stop_new`, given in the options of a run or to
 * `kmip_probe_command`, freed with `kmip_probe_stop_free`. Once told to
 * stop, it stays so.
 */
typedef struct kmip_probe_stop kmip_probe_stop;

/**
 * What `kmip_probe_run` or `kmip_probe_cleanup` found and did. Freed with
 * `kmip_probe_result_free`; everything it gives lives as long as it does.
 */
typedef struct kmip_probe_result kmip_probe_result;

#endif /* KMIP_NO_PROBE */

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_u32_list {
    const uint32_t *items;
    size_t count;
} kmip_u32_list;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_text_list {
    const char *const *items;
    size_t count;
} kmip_text_list;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_item_list {
    const kmip_item *const *items;
    size_t count;
} kmip_item_list;

/* ---- memory ---- */

/**
 * Bytes: a pointer and how many. A null pointer means "none", which is
 * not the same as empty.
 */
typedef struct kmip_bytes {
    /**
     * The first byte, or null.
     */
    const uint8_t *data;
    /**
     * How many bytes.
     */
    size_t len;
} kmip_bytes;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_bytes_list {
    const kmip_bytes *items;
    size_t count;
} kmip_bytes_list;

/**
 * Bytes the library allocated and the caller frees (`kmip_buffer_free`).
 * The caller starts it with `KMIP_BUFFER_INIT`.
 */
typedef struct kmip_buffer {
    /**
     * `sizeof(kmip_buffer)`: set by `KMIP_BUFFER_INIT`. The library writes
     * only the fields that fit in it.
     */
    size_t size;
    /**
     * The first byte, or null.
     */
    uint8_t *data;
    /**
     * How many bytes.
     */
    size_t len;
} kmip_buffer;

/** A `kmip_buffer` with nothing set. */
#ifdef __cplusplus
#define KMIP_BUFFER_INIT \
    ([] { kmip_buffer value = kmip_buffer(); value.size = sizeof(kmip_buffer); return value; }())
#else
#define KMIP_BUFFER_INIT { .size = sizeof(kmip_buffer) }
#endif

/**
 * Frees a buffer the library filled, erasing it first, and empties the
 * structure. Null, a structure never filled and one whose `size` is not
 * set are accepted.
 */
void kmip_buffer_free(kmip_buffer *buffer);

/**
 * Frees text the library returned as `char *`, and erases it: it may be a
 * password (`kmip_item_copy_text`). Null is accepted.
 */
void kmip_string_free(char *text);

/* ---- convert ---- */

/**
 * A *Unique Identifier*: almost always the text a server gave
 * (`kind` 0); the other forms of the specification are the other kinds.
 */
typedef struct kmip_id {
    /**
     * The text, for the kinds that have one. Null with kind 0: no identifier.
     */
    const char *text;
    /**
     * `KMIP_ID_*`.
     */
    uint32_t kind;
    /**
     * The value of the *Unique Identifier* enumeration (`KMIP_ID_PLACEHOLDER`)
     * or the index (`KMIP_ID_INDEX`).
     */
    int32_t number;
} kmip_id;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_id_list {
    const kmip_id *items;
    size_t count;
} kmip_id_list;

/**
 * The identifier is `text`: what a server returned.
 */
#define KMIP_ID_TEXT 0u

/**
 * A *Reference* (KMIP 3.0).
 */
#define KMIP_ID_REFERENCE 1u

/**
 * A *Name Reference* (KMIP 3.0): the *Name* of the object.
 */
#define KMIP_ID_NAME 2u

/**
 * A value of the *Unique Identifier* enumeration: `number` (ID
 * Placeholder...).
 */
#define KMIP_ID_PLACEHOLDER 3u

/**
 * The nth identifier of the batch: `number`.
 */
#define KMIP_ID_INDEX 4u

/**
 * *Data* of a cryptographic operation: the bytes (`kind` 0) or, in a
 * batch, data an earlier item of it produced.
 */
typedef struct kmip_data {
    /**
     * The bytes, with `KMIP_DATA_BYTES`. Null: no data.
     */
    const uint8_t *data;
    /**
     * How many bytes.
     */
    size_t len;
    /**
     * `KMIP_DATA_*`.
     */
    uint32_t kind;
    /**
     * The value of the *Data* enumeration (`KMIP_DATA_OUTPUT_OF`) or the
     * index (`KMIP_DATA_INDEX`).
     */
    int32_t number;
} kmip_data;

/**
 * The data is the bytes.
 */
#define KMIP_DATA_BYTES 0u

/**
 * The output of an earlier operation of the batch: `number` is a value of
 * the *Data* enumeration.
 */
#define KMIP_DATA_OUTPUT_OF 1u

/**
 * The nth data of the batch: `number`.
 */
#define KMIP_DATA_INDEX 2u

/* ---- status ---- */

/**
 * What a function returns: `0` if it worked, the number of an
 * `ErrorKind` if the library failed, or one of the numbers below.
 */
typedef uint32_t kmip_status;

/**
 * The call worked.
 */
#define KMIP_STATUS_OK 0u

/**
 * The caller gave something the ABI cannot use: a null pointer where one
 * is required, text that is not UTF-8, a number that names nothing.
 */
#define KMIP_STATUS_INVALID_ARGUMENT 100u

/**
 * The library could not do its part: it panicked, which is a defect, and
 * nothing is known about what was sent; or the system refused it a thread,
 * and nothing was sent (`kmip_error_nothing_was_sent`).
 */
#define KMIP_STATUS_INTERNAL 101u

/**
 * The program cancelled the request (`kmip_async_pool_cancel`): not
 * `KMIP_STATUS_TIMEOUT`, for no time ran out. From 1.4.0 on.
 */
#define KMIP_STATUS_CANCELLED 102u

/**
 * Where an error comes from (`kmip_error_origin`): the library, with no
 * KMIP answer to act on. Its own refusal, its settings, the network, TLS,
 * a timeout, an answer that is not valid KMIP, and the mistakes of the
 * caller (`KMIP_STATUS_INVALID_ARGUMENT`) and of the library
 * (`KMIP_STATUS_INTERNAL`). Its message starts with `KMIPKit: `.
 */
#define KMIP_ORIGIN_LIBRARY 1u

/**
 * Where an error comes from: a KMIP answer of the server that is not a
 * success (`KMIP_STATUS_SERVER`, `KMIP_STATUS_PENDING`,
 * `KMIP_STATUS_NOT_PERFORMED`). Its message starts with `KMIP server: `.
 */
#define KMIP_ORIGIN_SERVER 2u

/**
 * One thing that is wrong in the file of a profile or of a vendor
 * (`kmip_error_problem_at`). The library makes it, and it belongs to the
 * error; a later release may add fields at its end.
 */
typedef struct kmip_load_problem {
    /**
     * `sizeof(kmip_load_problem)` of the library that made it: a field that
     * does not fit in it is not there.
     */
    size_t size;
    /**
     * The line, from 1; 0 when it is about the whole file.
     */
    size_t line;
    /**
     * The column, from 1; 0 with no line.
     */
    size_t column;
    /**
     * The key it is in (`"tags.rows[2].value"`), or null.
     */
    const char *key;
    /**
     * What is wrong.
     */
    const char *message;
} kmip_load_problem;

/** A `kmip_load_problem` with nothing set. */
#ifdef __cplusplus
#define KMIP_LOAD_PROBLEM_INIT \
    ([] { kmip_load_problem value = kmip_load_problem(); value.size = sizeof(kmip_load_problem); return value; }())
#else
#define KMIP_LOAD_PROBLEM_INIT { .size = sizeof(kmip_load_problem) }
#endif

/**
 * Something a call did to an object of the program
 * (`kmip_error_values.done`). From 2.0.0 on.
 */
typedef struct kmip_done {
    /**
     * `sizeof(kmip_done)` of the library that made it.
     */
    size_t size;
    /**
     * What was asked for (`KMIP_OPERATION_*`).
     */
    uint32_t operation;
    /**
     * Whether it is of one object.
     */
    bool has_object;
    /**
     * The object, if there is one.
     */
    kmip_id object;
    /**
     * False: it was asked for, and its answer did not come.
     */
    bool sure;
} kmip_done;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_done_list {
    const kmip_done *items;
    size_t count;
} kmip_done_list;

/**
 * Something a call made and could not take away (`kmip_error_values.left`).
 * From 2.0.0 on.
 */
typedef struct kmip_left {
    /**
     * `sizeof(kmip_left)` of the library that made it.
     */
    size_t size;
    /**
     * Whether its identifier is known: if not, look for its name.
     */
    bool has_object;
    /**
     * Its identifier, if it is known.
     */
    kmip_id object;
    /**
     * Its *Name*, if the call gave it one; null if not.
     */
    const char *name;
    /**
     * What it is (`KMIP_OBJECT_TYPE_*`).
     */
    uint32_t object_type;
    /**
     * False: it may exist, now or in a while.
     */
    bool sure;
    /**
     * Why it was not taken away.
     */
    const char *why;
} kmip_left;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_left_list {
    const kmip_left *items;
    size_t count;
} kmip_left_list;

/**
 * What an error knows as values, apart from its text: null, empty or 0
 * where the failure has no such detail. The library makes it, and it
 * belongs to the error; a later release may add fields at its end.
 */
typedef struct kmip_error_values {
    /**
     * `sizeof(kmip_error_values)` of the library that made it: a field that
     * does not fit in it is not there.
     */
    size_t size;
    /**
     * The answer is about another object (`KMIP_IDENTIFIER_CHECK_*`): the
     * identifier the request named, or those the earlier requests of its
     * batch were answered with, separated by `, `.
     */
    const char *requested_identifier;
    /**
     * The identifier the answer carries.
     */
    const char *answered_identifier;
    /**
     * The tags of the attributes of the answer that are not as KMIP defines
     * them (`KMIP_UNREADABLE_ATTRIBUTES_*`).
     */
    kmip_u32_list unreadable_attributes;
    /**
     * No version of KMIP in common: those the server offered, as `"1.4"`.
     */
    kmip_text_list server_versions;
    /**
     * Every connection of the pool was in use: how long the call waited, in
     * milliseconds. Negative for any other failure.
     */
    int64_t waited_ms;
    /**
     * The version of KMIP (`kmip_version`), or that of the vendor's product
     * the client was told it talks to (`product_version`), lacks something
     * of the request: the name of the field, tag or value.
     */
    const char *item_name;
    /**
     * The version of KMIP that lacks it, or the one of a message this
     * library does not support: `"2.1"`.
     */
    const char *kmip_version;
    /**
     * The vendor's product, or the one a profile was asked for.
     */
    const char *product;
    /**
     * The version of the product: `"5.30.0"`. As it was given, if it is not
     * one.
     */
    const char *product_version;
    /**
     * The profile is not prepared for that version: those it knows.
     */
    kmip_text_list product_versions;
    /**
     * The tag of the item that is wrong, missing or not expected in a
     * message; 0 for any other failure.
     */
    uint32_t tag;
    /**
     * The tag of the structure that lacks it, or that it does not belong
     * in; 0 if the failure does not say.
     */
    uint32_t parent_tag;
    /**
     * The tag that was expected instead of `tag`; 0 if the failure is not
     * that.
     */
    uint32_t expected_tag;
    /**
     * The item has another type than this one, the one KMIP gives it
     * (`KMIP_ITEM_TYPE_*`); 0 if the failure is not that.
     */
    uint32_t expected_type;
    /**
     * The type the item has, or the number that is none; 0 if the failure
     * does not say.
     */
    uint32_t found_type;
    /**
     * What is wrong with the TTLV (`KMIP_TTLV_PROBLEM_*`), or 0.
     */
    uint32_t ttlv_problem;
    /**
     * The number `ttlv_problem` is about: the length, the boolean, or the
     * levels a message to send can have; 0 for the others.
     */
    uint64_t ttlv_value;
    /**
     * The byte of the message where the TTLV is wrong, from 0. Negative
     * for any other failure.
     */
    int64_t ttlv_offset;
    /**
     * Where the JSON or XML is wrong, the names of the items from the
     * outermost: `"ResponseMessage/BatchItem/Operation"`. Null for the
     * whole document.
     */
    const char *item_path;
    /**
     * What is wrong, alone: with a value of an item, a JSON or XML document
     * or a profile. The message says where too.
     */
    const char *problem;
    /**
     * What a call of several requests was doing when it stopped, and how to go
     * on (`interrupted`). The other fields are those of that failure.
     */
    const char *step;
    /**
     * A profile was refused: its file, if it was read from one.
     */
    const char *profile_file;
    /**
     * The line, from 1; 0 when it is about the whole profile.
     */
    size_t profile_line;
    /**
     * The column, from 1; 0 with no line.
     */
    size_t profile_column;
    /**
     * The key the problem is in: `"settings[2].value"`.
     */
    const char *profile_key;
    /**
     * Whether the item `tag` is missing in the structure `parent_tag`.
     */
    bool missing;
    /**
     * Whether the item `tag` does not belong in the structure `parent_tag`, or
     * is in it more times than KMIP allows.
     */
    bool unexpected;
    /**
     * A setting of TLS cannot be used: the name of its field in
     * `kmip_options` or `kmip_listener_options` (`"key_passphrase"`). From 1.5.0 on.
     */
    const char *setting;
    /**
     * A call of several requests (`kmip_wait_for`, `kmip_byok_wrap`) stopped after
     * one of them did something, or may have: `during`, `may_repeat`, `done` and
     * `left` say what. From 2.0.0 on.
     */
    bool interrupted;
    /**
     * The request that did not go well (`KMIP_OPERATION_*`). From 2.0.0 on.
     */
    uint32_t during;
    /**
     * Whether making the same call again can do nothing twice. From 2.0.0 on.
     */
    bool may_repeat;
    /**
     * What was done to objects of the program, in order. From 2.0.0 on.
     */
    kmip_done_list done;
    /**
     * What the call made and is in the server, or may be. From 2.0.0 on.
     */
    kmip_left_list left;
} kmip_error_values;

/**
 * The bytes end in the middle of an item (`kmip_error_values.ttlv_problem`).
 */
#define KMIP_TTLV_PROBLEM_TRUNCATED 1u

/**
 * Bytes remain after the message.
 */
#define KMIP_TTLV_PROBLEM_TRAILING_BYTES 2u

/**
 * The message is larger than `max_message_size`, or an item to send than
 * 4 GiB.
 */
#define KMIP_TTLV_PROBLEM_TOO_LARGE 3u

/**
 * Structures are nested deeper than `max_depth`.
 */
#define KMIP_TTLV_PROBLEM_TOO_DEEP 4u

/**
 * The tag is in a range KMIP leaves unused.
 */
#define KMIP_TTLV_PROBLEM_INVALID_TAG 5u

/**
 * The type is not one of KMIP.
 */
#define KMIP_TTLV_PROBLEM_UNKNOWN_ITEM_TYPE 6u

/**
 * The type of the item cannot have that length.
 */
#define KMIP_TTLV_PROBLEM_INVALID_LENGTH 7u

/**
 * A boolean is neither 0 nor 1.
 */
#define KMIP_TTLV_PROBLEM_INVALID_BOOLEAN 8u

/**
 * A text is not UTF-8.
 */
#define KMIP_TTLV_PROBLEM_INVALID_UTF8 9u

/**
 * What a structure contains does not end where it does.
 */
#define KMIP_TTLV_PROBLEM_STRUCTURE_OVERRUN 10u

/**
 * The message does not start with a structure.
 */
#define KMIP_TTLV_PROBLEM_NOT_A_STRUCTURE 11u

/**
 * The message has more items than `max_message_items`. From 1.6.0 on.
 */
#define KMIP_TTLV_PROBLEM_TOO_MANY_ITEMS 12u

/**
 * The status the failed call returned.
 */
kmip_status kmip_error_status(const kmip_error *error);

/**
 * What happened, in English.
 */
const char *kmip_error_message(const kmip_error *error);

/**
 * What may fix it, or null if the library has nothing to add.
 */
const char *kmip_error_hint(const kmip_error *error);

/**
 * The technical detail of the error, apart from its message: OpenSSL's
 * errors, what the operating system said, where in the server's answer
 * the problem is. Null if there is none. Never a secret.
 */
const char *kmip_error_detail(const kmip_error *error);

/**
 * Where the error comes from: `KMIP_ORIGIN_SERVER` for a KMIP answer of
 * the server that is not a success, `KMIP_ORIGIN_LIBRARY` for everything
 * else (no KMIP answer to act on). 0 if `error` is null.
 */
uint32_t kmip_error_origin(const kmip_error *error);

/**
 * Where an error with this status comes from: `KMIP_ORIGIN_SERVER` for
 * `KMIP_STATUS_SERVER`, `KMIP_STATUS_PENDING` and
 * `KMIP_STATUS_NOT_PERFORMED`; `KMIP_ORIGIN_LIBRARY` for every other
 * error. 0 for `KMIP_STATUS_OK`, which is no error, and for a number that
 * is not a status.
 */
uint32_t kmip_status_origin(kmip_status status);

/**
 * *Result Status* of the server's answer, or 0 if the error is not the
 * server's.
 */
uint32_t kmip_error_result_status(const kmip_error *error);

/**
 * *Result Reason* of the server's answer, or 0 if there is none.
 */
uint32_t kmip_error_result_reason(const kmip_error *error);

/**
 * *Result Message* of the server's answer, or null if there is none.
 */
const char *kmip_error_result_message(const kmip_error *error);

/**
 * *Asynchronous Correlation Value* of an operation the server left pending
 * (`KMIP_STATUS_PENDING`): what to give to Poll. Empty otherwise.
 */
kmip_bytes kmip_error_correlation_value(const kmip_error *error);

/**
 * Whether it is certain that the server received nothing: the request can
 * be sent again without doing anything twice.
 */
bool kmip_error_nothing_was_sent(const kmip_error *error);

/**
 * Says of the error of a request that the call it ends had sent others before: from then on
 * `kmip_error_nothing_was_sent` is false of it. For a function that sends several requests, as
 * those of `kmipkit_agility.h` do. Null is accepted. From 1.6.0 on.
 */
void kmip_error_set_later_request(kmip_error *error);

/**
 * Whether the connection is what failed (and connecting again may help).
 */
bool kmip_error_is_connection_failure(const kmip_error *error);

/**
 * Whether the connection of a listener ended because the program closed it
 * (`kmip_connection_close`), and not because it was lost: the end that was
 * asked for. From 1.5.0 on.
 */
bool kmip_error_closed_here(const kmip_error *error);

/**
 * Whether the request was refused by the library because something it
 * uses (a field, an attribute, a value) does not exist in the version of
 * KMIP the connection speaks: a `KMIP_STATUS_INVALID_REQUEST` that another
 * version of the protocol would not give.
 */
bool kmip_error_is_not_in_version(const kmip_error *error);

/**
 * The start of the answer that could not be read, exactly as the server
 * sent it: TTLV that is not valid (`KMIP_STATUS_INVALID_RESPONSE`), or JSON
 * or XML that is not KMIP. Only if the call was told to keep it
 * (`keep_unread_answer` of `kmip_options`, `kmip_call` or
 * `kmip_settings`); empty, with a null `data`, otherwise. The bytes belong
 * to the error and live as long as it does.
 *
 * They can hold secrets (keys, passwords, plaintext): for diagnosing a
 * server, never for a log others read. They are erased when the error is
 * freed; a copy is the caller's to erase. Nothing else of the error shows
 * them: not its message, its hint, nor the trace.
 */
kmip_bytes kmip_error_unread_answer(const kmip_error *error);

/**
 * The length of the whole answer that could not be read, of which
 * `kmip_error_unread_answer` is the start: larger than its `len` if only
 * the start was kept. 0 if nothing was kept.
 */
size_t kmip_error_unread_answer_length(const kmip_error *error);

/**
 * The encoding the answer that could not be read arrived in
 * (`KMIP_ENCODING_*`), kept or not. `KMIP_ENCODING_UNKNOWN` for an error of
 * anything else. From 1.6.0 on.
 */
uint32_t kmip_error_unread_encoding(const kmip_error *error);

/**
 * Whether the error is that an answer arrived whole and could not be read,
 * also if the call was not told to keep it: `kmip_error_unread_encoding`
 * says the encoding it arrived in. From 1.6.0 on.
 */
bool kmip_error_has_unread_answer(const kmip_error *error);

/**
 * The answer that could not be read as text for a person: JSON and XML as
 * they are, TTLV in hexadecimal, and, if only its start was kept, a last
 * line `[truncated: 64 of 1500 bytes kept]`. Null if nothing was kept.
 * It belongs to the error, can hold secrets as the bytes do, and is erased
 * when the error is freed.
 */
const char *kmip_error_unread_answer_text(const kmip_error *error);

/**
 * What the error knows as values, apart from its text: the identifiers of
 * an answer about another object, the versions the server offered, where a
 * profile is wrong... Null if it has none of them. It belongs to the error.
 */
const kmip_error_values *kmip_error_get_values(const kmip_error *error);

/**
 * How many things are wrong in the file of a profile or of a vendor that was
 * refused; 0 for any other error. Only the file of a vendor says more than
 * one, all of them. From 1.6.0 on.
 */
size_t kmip_error_problem_count(const kmip_error *error);

/**
 * The problem at `index` (from 0 to `kmip_error_problem_count() - 1`), in the
 * order of the file, or null beyond. The first is the one of
 * `kmip_error_get_values` too. It belongs to the error. From 1.6.0 on.
 */
const kmip_load_problem *kmip_error_problem_at(const kmip_error *error, size_t index);

/**
 * A copy of an error, to keep one that is only lent (the one a completion
 * function receives). For the caller to free with `kmip_error_free`. Null
 * if `error` is null.
 */
kmip_error *kmip_error_clone(const kmip_error *error);

/**
 * Frees an error. Null is accepted.
 */
void kmip_error_free(kmip_error *error);

/**
 * The name of a status (`"TIMEOUT"`, `"SERVER"`...), or null if the number
 * is not one.
 */
const char *kmip_status_name(kmip_status status);

/* ---- logs ---- */

/**
 * No logs: the default.
 */
#define KMIP_LOG_OFF 0u

/**
 * A call failed: its error, where it comes from, its hint.
 */
#define KMIP_LOG_ERROR 1u

/**
 * What the library tolerated or adjusted: a request sent again, a
 * connection opened again, attributes kept that are not as KMIP defines
 * them.
 */
#define KMIP_LOG_WARN 2u

/**
 * Connections opened and closed, pools, profiles, listeners.
 */
#define KMIP_LOG_INFO 3u

/**
 * Each request and response in short, and the settings in force.
 */
#define KMIP_LOG_DEBUG 4u

/**
 * Each message as text without its secrets, and the steps of the
 * transport.
 */
#define KMIP_LOG_TRACE 5u

/**
 * The function that receives the lines: called with the `context` given
 * with it, the level of the line (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
 * its target (`"kmipkit::client"`...) and its text, both lent for the call
 * only. It may be called from any thread, also from several at once, and
 * must return: it must not unwind into the library. `kmip_log_set` says
 * until when `context` is used.
 */
typedef void (*kmip_log_function)(void *, uint32_t, const char *, const char *);

/**
 * Turns the library's logs on or off, and says where they go: from the
 * most important down to `level` (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
 * each line given to `function` with `context`, or written to the standard
 * error if `function` is null. `KMIP_LOG_OFF` turns them off; the default
 * is off.
 *
 * What a program says here wins over the environment (`KMIPKIT_LOG`,
 * `KMIPKIT_LOG_FILE`), which the library reads once, when it is first used
 * (asking its version does not count): a program that calls this first has
 * nothing of the environment's. Nor has one with more rights than who started
 * it (setuid, setgid, or a file with capabilities). The logs are for developing and diagnosing
 * a program; one in production leaves them off. They never carry a secret
 * (keys, passwords, the data of cryptographic operations), but they do
 * carry host names, object identifiers and names.
 *
 * `function` may be called from any thread, also from several at once, and
 * must return. The library holds no lock of its own during a call. It is not
 * called by `kmip_log_set` itself: its first line is of what the library
 * does next. A line the function itself makes the library log is dropped.
 *
 * **When `context` can be freed.** When this returns, the functions given
 * before are called no more and none of their calls is still running, so
 * their contexts can be freed. It waits for those calls, so the caller holds
 * no lock that `function` takes; it does not wait for calls of the function
 * it sets.
 *
 * Called from inside `function`, also by several threads at once, it changes
 * the logs the same, but waits for nobody: the functions given before are
 * not called again, and calls of them may still be running, this one among
 * them. Their contexts can be freed once a later `kmip_log_set`, called from
 * outside, returns.
 *
 * Returns `KMIP_STATUS_INVALID_ARGUMENT` for a level that is not one of
 * the six, and changes nothing then.
 */
kmip_status kmip_log_set(uint32_t level, kmip_log_function function, void *context);

/**
 * The level the logs are at now: `KMIP_LOG_OFF` unless the program or the
 * environment turned them on.
 */
uint32_t kmip_log_level(void);

/* ---- item ---- */

/**
 * An empty structure. Null if `tag` is not a tag.
 */
kmip_item *kmip_item_structure(uint32_t tag);

/**
 * An Integer.
 */
kmip_item *kmip_item_integer(uint32_t tag, int32_t value);

/**
 * A Long Integer.
 */
kmip_item *kmip_item_long_integer(uint32_t tag, int64_t value);

/**
 * A Big Integer: two's complement, big endian.
 */
kmip_item *kmip_item_big_integer(uint32_t tag, const uint8_t *data, size_t len);

/**
 * An Enumeration.
 */
kmip_item *kmip_item_enumeration(uint32_t tag, uint32_t value);

/**
 * A Boolean.
 */
kmip_item *kmip_item_boolean(uint32_t tag, bool value);

/**
 * A Text String. Null if `text` is null or not UTF-8.
 */
kmip_item *kmip_item_text(uint32_t tag, const char *text);

/**
 * A Byte String.
 */
kmip_item *kmip_item_bytes(uint32_t tag, const uint8_t *data, size_t len);

/**
 * A Date Time: seconds since 1970-01-01 UTC.
 */
kmip_item *kmip_item_date_time(uint32_t tag, int64_t seconds);

/**
 * An Interval: seconds.
 */
kmip_item *kmip_item_interval(uint32_t tag, uint32_t seconds);

/**
 * A Date Time Extended: microseconds since 1970-01-01 UTC.
 */
kmip_item *kmip_item_date_time_extended(uint32_t tag, int64_t microseconds);

/**
 * An Identifier (KMIP 3.0).
 */
kmip_item *kmip_item_identifier(uint32_t tag, const char *text);

/**
 * The identifier of an object inside a structure built by hand (the
 * *Unique Identifier* of an *Encryption Key Information*, for example),
 * in the type the version of the connection gives it: a Text String in
 * KMIP 2.x, an Identifier from 3.0. `version` is a `KMIP_VERSION_*`,
 * usually `kmip_client_version(client)`. Null if `text` is null or not
 * UTF-8, or `version` is not a version.
 */
kmip_item *kmip_item_unique_identifier(uint32_t tag, const char *text, uint32_t version);

/**
 * An Integer that is a bit mask, given unsigned as the constants of the
 * header are (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`...).
 */
kmip_item *kmip_item_mask(uint32_t tag, uint32_t bits);

/**
 * A Reference (KMIP 3.0).
 */
kmip_item *kmip_item_reference(uint32_t tag, const char *text);

/**
 * A Name Reference (KMIP 3.0).
 */
kmip_item *kmip_item_name_reference(uint32_t tag, const char *text);

/**
 * A text of `len` bytes, of the type `item_type` says:
 * `KMIP_ITEM_TYPE_TEXT_STRING`, `KMIP_ITEM_TYPE_IDENTIFIER`,
 * `KMIP_ITEM_TYPE_REFERENCE` or `KMIP_ITEM_TYPE_NAME_REFERENCE`. It may have
 * zero bytes, which C text cannot hold: what `kmip_item_get_text` gives of an
 * item that was read is written again as it was. Null if `text` is null or
 * not UTF-8, or `item_type` is none of those. From 1.4.0 on.
 */
kmip_item *kmip_item_text_of(uint32_t tag, uint32_t item_type, const char *text, size_t len);

/**
 * Adds `child` at the end of the structure `parent`, which becomes its
 * owner: `child` is not to be used or freed afterwards, whatever the
 * result. Returns whether it was added, so that calls can be nested and
 * checked once: `ok &= kmip_item_add(p, kmip_item_integer(...))`. It is not
 * if either is null (`kmip_item_text` returns null for a text that is not
 * UTF-8, for example), if `parent` is not a structure, or, from 1.4.0 on, if
 * `child` would then be nested deeper than 128 levels, the most an item is
 * read with. (A message is sent with 64 at most: a request with more fails
 * before anything is sent.)
 * `parent` stays as it was, but the call that uses it fails with
 * `KMIP_STATUS_INVALID_ARGUMENT`, which says what was not added and why, as
 * the logs do.
 */
bool kmip_item_add(kmip_item *parent, kmip_item *child);

/**
 * A copy of an item, for the caller to free. Null if `item` is null, or
 * nested deeper than 128 levels.
 */
kmip_item *kmip_item_clone(const kmip_item *item);

/**
 * Whether two items are the same: the tag, the type and the value of each, and
 * of all that is inside, in the same order. A *Big Integer* is its bytes: `01`
 * is not `00 01`, though TTLV may write both alike. Two null are equal, and a
 * null is equal to no item; nor is one nested deeper than 128 levels. From
 * 1.6.0 on.
 */
bool kmip_item_equal(const kmip_item *item, const kmip_item *other);

/**
 * About how many bytes of memory an item takes, with everything in it: for a
 * program whose garbage collector sees only the pointer, to tell it. 0 if
 * `item` is null, or nested deeper than 128 levels. From 1.6.0 on.
 */
size_t kmip_item_memory(const kmip_item *item);

/**
 * Frees an item the caller owns, with everything in it. Null is accepted.
 */
void kmip_item_free(kmip_item *item);

/**
 * The tag of an item, or 0 if it is null.
 */
uint32_t kmip_item_tag(const kmip_item *item);

/**
 * The type of an item (`KMIP_ITEM_TYPE_*`), or 0 if it is null.
 */
uint32_t kmip_item_type(const kmip_item *item);

/**
 * How many items a structure has; 0 if it is not one.
 */
size_t kmip_item_count(const kmip_item *item);

/**
 * The item at `index` of a structure, or null. It belongs to the
 * structure: it lives while it does and is not freed.
 */
const kmip_item *kmip_item_at(const kmip_item *item, size_t index);

/**
 * The first item with tag `tag` directly inside a structure, or null.
 */
const kmip_item *kmip_item_child(const kmip_item *item, uint32_t tag);

/**
 * The first item with tag `tag` anywhere inside `item` (or `item`
 * itself), looking in depth and in order; null if there is none, or if
 * `item` is nested deeper than 128 levels.
 */
const kmip_item *kmip_item_find(const kmip_item *item, uint32_t tag);

/**
 * The item at `index` of a structure the caller owns, to change it
 * (`kmip_item_add`), or null. It belongs to the structure and is not
 * freed. It lasts until the structure itself is next changed: adding to
 * the structure may move its items, so ask for the item again after it.
 */
kmip_item *kmip_item_at_mut(kmip_item *item, size_t index);

/**
 * What `kmip_item_find` finds, in an item the caller owns, to change it
 * (`kmip_item_add`); null if there is none, or if `item` is nested deeper
 * than 128 levels. It belongs to `item` and is not freed. It lasts until a
 * structure that holds it is next changed: adding to one may move its items,
 * so find it again after that.
 */
kmip_item *kmip_item_find_mut(kmip_item *item, uint32_t tag);

/**
 * The value of an Integer. False, and `out` untouched, if it is not one.
 */
bool kmip_item_get_integer(const kmip_item *item, int32_t *out);

/**
 * The value of a Long Integer.
 */
bool kmip_item_get_long_integer(const kmip_item *item, int64_t *out);

/**
 * The value of an Enumeration.
 */
bool kmip_item_get_enumeration(const kmip_item *item, uint32_t *out);

/**
 * The value of a Boolean.
 */
bool kmip_item_get_boolean(const kmip_item *item, bool *out);

/**
 * The value of a Date Time (seconds) or a Date Time Extended
 * (microseconds).
 */
bool kmip_item_get_date_time(const kmip_item *item, int64_t *out);

/**
 * The value of an Interval.
 */
bool kmip_item_get_interval(const kmip_item *item, uint32_t *out);

/**
 * The text of a Text String, Identifier, Reference or Name Reference, as
 * UTF-8 bytes that belong to the item and do **not** end with a zero
 * byte; `data` is null if the item has no text.
 */
kmip_bytes kmip_item_get_text(const kmip_item *item);

/**
 * The same text as C text, for the caller to free with
 * `kmip_string_free`; null if the item has no text, or one with a zero
 * byte, which C text cannot hold (`kmip_item_get_text` gives it whole).
 */
char *kmip_item_copy_text(const kmip_item *item);

/**
 * The bytes of a Byte String or Big Integer, which belong to the item;
 * `data` is null if it is neither.
 */
kmip_bytes kmip_item_get_bytes(const kmip_item *item);

/**
 * TTLV, the binary encoding of the specification.
 */
#define KMIP_ENCODING_TTLV 0u

/**
 * JSON, as the KMIP profiles define it.
 */
#define KMIP_ENCODING_JSON 1u

/**
 * XML, as the KMIP profiles define it.
 */
#define KMIP_ENCODING_XML 2u

/**
 * The encoding is not known, or there was no message: only read, never given
 * to a function. From 2.0.0 on.
 */
#define KMIP_ENCODING_UNKNOWN 0xFFFFFFFFu

/**
 * How names are written and read in JSON and XML, besides the names of
 * the specification.
 */
typedef struct kmip_naming {
    /**
     * `sizeof(kmip_naming)`: set by `KMIP_NAMING_INIT`.
     */
    size_t size;
    /**
     * The products (`kmip_vendor_product`) whose names are understood
     * when reading.
     */
    kmip_text_list vendors;
    /**
     * Whether their items are written by name instead of in hexadecimal.
     */
    bool vendor_names;
    /**
     * Whether the enumeration values of KMIP are written in hexadecimal
     * instead of by name.
     */
    bool hexadecimal_enumerations;
    /**
     * Whether the tags of KMIP are written in hexadecimal instead of by
     * name.
     */
    bool hexadecimal_tags;
    /**
     * Whether masks are written as their numbers instead of the names of
     * their bits.
     */
    bool mask_numbers;
    /**
     * JSON only: whether Integer, Long Integer, Interval, Date-Time
     * Extended and Boolean values are written as hexadecimal strings
     * instead of JSON numbers and booleans.
     */
    bool hexadecimal_numbers;
    /**
     * JSON only: whether Date-Time values are written in hexadecimal
     * instead of ISO 8601 text.
     */
    bool hexadecimal_date_times;
    /**
     * Whether structures are written with their type.
     */
    bool structure_types;
    /**
     * XML only: whether the root element is in KMIP's namespace.
     */
    bool xml_namespace;
    /**
     * Whether reading accepts only the forms the KMIP Profiles define,
     * instead of also a name that differs from KMIP's only in underscores or
     * in upper and lower case and a hexadecimal number with fewer digits than
     * its width.
     */
    bool strict_reading;
} kmip_naming;

/** A `kmip_naming` with nothing set. */
#ifdef __cplusplus
#define KMIP_NAMING_INIT \
    ([] { kmip_naming value = kmip_naming(); value.size = sizeof(kmip_naming); return value; }())
#else
#define KMIP_NAMING_INIT { .size = sizeof(kmip_naming) }
#endif

/**
 * Writes an item in one of the three encodings: the bytes of TTLV, or the
 * UTF-8 text of JSON or XML (with no zero byte at the end), with the names
 * said by `names` (null: those of the specification only), which TTLV does
 * not use. `out`, from `KMIP_BUFFER_INIT`, is for the caller to free with
 * `kmip_buffer_free`.
 */
kmip_status kmip_item_encode(
    const kmip_item *item,
    uint32_t encoding_number,
    const kmip_naming *names,
    kmip_buffer *out,
    kmip_error **error);

/**
 * How an item is read (`kmip_item_decode`). A field that is 0 is its default.
 *
 * To give one is to read what the program does not trust. With
 * `KMIP_READING_INIT` as it is, TTLV has at most 16 MiB; with null in place of a
 * `kmip_reading` it may have any size; and one that is `{0}` is an error, for its
 * `size` is not set. From 2.0.0 on.
 */
typedef struct kmip_reading {
    /**
     * `sizeof(kmip_reading)`: set by `KMIP_READING_INIT`.
     */
    size_t size;
    /**
     * The names understood in JSON and XML. Null: those of the specification.
     */
    const kmip_naming *names;
    /**
     * The most bytes, in the three encodings. 0: 16 MiB.
     */
    size_t max_message_size;
    /**
     * The deepest nesting. 0: 64 levels. At most 128: more is taken as 128.
     */
    size_t max_depth;
    /**
     * The most items, counting each structure and each field. 0: 262,144, or
     * one for each 64 bytes of `max_message_size` if that is more.
     */
    size_t max_message_items;
} kmip_reading;

/** A `kmip_reading` with nothing set. */
#ifdef __cplusplus
#define KMIP_READING_INIT \
    ([] { kmip_reading value = kmip_reading(); value.size = sizeof(kmip_reading); return value; }())
#else
#define KMIP_READING_INIT { .size = sizeof(kmip_reading) }
#endif

/**
 * Reads an item from one of the three encodings. `out` receives an item
 * for the caller to free. `how` says the names and the limits; with null they
 * are the names of the specification, and TTLV may have any size, and JSON and
 * XML up to 16 MiB.
 */
kmip_status kmip_item_decode(
    uint32_t encoding_number,
    const uint8_t *data,
    size_t len,
    const kmip_reading *how,
    kmip_item **out,
    kmip_error **error);

/**
 * The size in bytes, header included, of the TTLV message that starts with
 * the `len` bytes of `header`, 8 or more: for a transport of the program
 * that reads its messages from a stream. It fails if they are not the
 * start of a KMIP message, or if the message is larger than
 * `max_message_size` (0: 16 MiB, as a connection of the library). Since
 * 1.4.0.
 */
kmip_status kmip_message_length(
    const uint8_t *header,
    size_t len,
    size_t max_message_size,
    size_t *out,
    kmip_error **error);

/**
 * The item as text for a person: names instead of numbers, one item per
 * line (a line break in a text is written `\n`, a backslash `\\`), the
 * bytes of a Byte String or a Big Integer hidden, and so is a password or
 * what else a credential holds and, from 1.6.0 on, a text or a number that KMIP
 * does not say what it is: the value of a vendor's attribute, and what is under
 * a tag that is not KMIP's. It is cut at 1 MiB, and its last line then says how
 * many items are not shown whole. For the caller to free with
 * `kmip_string_free`. With `names`, the items and values of the products in its
 * `vendors` are written by their names instead of their numbers. Null if `item`
 * is null, or nested deeper than 128 levels, or if `names` has a product the
 * library does not know.
 */
char *kmip_item_describe(const kmip_item *item, const kmip_naming *names);

/**
 * The bits of a mask by the names the specification gives them, joined
 * with `" | "` (`"Encrypt | Decrypt"`); a bit the standard does not define
 * is written as its number, and no bit at all as `"0"`. `tag` says which
 * mask (`KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK`...). For the caller to free
 * with `kmip_string_free`. Null if the tag does not hold a mask.
 */
char *kmip_mask_describe(uint32_t tag, uint32_t bits);

/**
 * The name of a tag in the specification (`"Unique Identifier"`), or null
 * if the standard does not define it.
 */
const char *kmip_tag_name(uint32_t tag);

/**
 * The name of a tag in JSON and XML (`"UniqueIdentifier"`), or null if the
 * standard does not define it. From 1.6.0 on.
 */
const char *kmip_tag_wire_name(uint32_t tag);

/**
 * How many tags the library knows: those of KMIP 2.0, 2.1 and 3.0. From
 * 1.6.0 on.
 */
size_t kmip_tag_count(void);

/**
 * The tag at `index` (from 0 to `kmip_tag_count() - 1`), in the order of
 * their numbers, or 0 beyond. `kmip_tag_in_version` says which versions have
 * it. From 1.6.0 on.
 */
uint32_t kmip_tag_at(size_t index);

/**
 * Whether the specification of `version` (`KMIP_VERSION_*`) defines the
 * tag. False if either is not one.
 */
bool kmip_tag_in_version(uint32_t tag, uint32_t version);

/**
 * The number of a tag from its name, as a program reads it from a
 * configuration: the one of the specification (`"Unique Identifier"`) or the
 * one of JSON and XML (`"UniqueIdentifier"`), written as they are. 0 if the
 * standard has none called so; for those of a vendor, `kmip_vendor_tag`.
 * From 1.6.0 on.
 */
uint32_t kmip_tag_from_name(const char *name);

/**
 * The number of a value of the enumeration the tag `tag` holds, or of one bit
 * of the mask it holds, from its name: the one of the specification
 * (`"SHA-256"`, for `KMIP_TAG_HASHING_ALGORITHM`) or the one of JSON and XML
 * (`"SHA_256"`), written as they are. `value` receives it. False, and nothing
 * is written, if the tag holds neither or the standard has no value called so;
 * for those of a vendor, `kmip_vendor_value`. 0 is a value: that of `Success`.
 * From 1.6.0 on.
 */
bool kmip_value_from_name(uint32_t tag, const char *name, uint32_t *value);

/**
 * The name in JSON and XML of a value of the enumeration the tag holds
 * (`"SymmetricKey"` for `KMIP_TAG_OBJECT_TYPE` and
 * `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`), or of one bit of the mask it holds. Null
 * as `kmip_value_name`. Those of a *PKCS#11 Function* and a *PKCS#11 Return
 * Code* are read in a message, and the library writes their number. From
 * 1.6.0 on.
 */
const char *kmip_value_wire_name(uint32_t tag, uint32_t value);

/**
 * How many values the enumeration the tag holds has, or how many bits the
 * mask it holds, in KMIP 2.0, 2.1 and 3.0 together; 0 if it holds neither.
 * From 1.6.0 on.
 */
size_t kmip_value_count(uint32_t tag);

/**
 * The value at `index` (from 0 to `kmip_value_count(tag) - 1`) of the
 * enumeration the tag holds, or the bit of the mask it holds, in the order of
 * their numbers. `value` receives it. False, and nothing is written, beyond
 * the last: 0 is a value. `kmip_value_in_version` says which versions have
 * it. From 1.6.0 on.
 */
bool kmip_value_at(uint32_t tag, size_t index, uint32_t *value);

/**
 * Whether the specification of `version` (`KMIP_VERSION_*`) defines that value
 * of the enumeration the tag holds, or that bit of the mask it holds: what the
 * library checks of a request before it sends it. False if the standard does
 * not define the value, which says nothing of one of a vendor. From 1.6.0 on.
 */
bool kmip_value_in_version(uint32_t tag, uint32_t value, uint32_t version);

/**
 * The version of the binary interface this header describes. It changes
 * only when a program compiled against an older header could misbehave
 * with this library: a function removed or with another signature, a
 * structure changed other than by a field added at the end of one that
 * starts with its `size`, a constant of the library that changed its
 * value. Adding a function, a constant or such a field keeps it. A
 * program compares it with `kmip_abi_version()` before anything else;
 * the bindings refuse a library of another ABI. The rule is
 * docs/decisions/0021-versions-and-releases.md.
 */
#define KMIP_ABI_VERSION 3u

/**
 * The version of the binary interface of the library that is running:
 * what `KMIP_ABI_VERSION` was when it was built. A program compiled
 * against a header with another number must not use it.
 */
uint32_t kmip_abi_version(void);

/**
 * The version of the library (`"1.6.1"`), for information: which release
 * it is. Whether a program can use it is `kmip_abi_version()`.
 */
const char *kmip_library_version(void);

/**
 * The OpenSSL the library runs with, as OpenSSL names itself
 * (`"OpenSSL 3.5.4 30 Sep 2025"`): the one loaded at run time, the
 * system's or the one built into the library. Whether a vulnerability of
 * OpenSSL reaches the program is a question of this version. Since
 * kmipkit_c 1.1.0.
 */
const char *kmip_openssl_version(void);

/**
 * Whether OpenSSL's FIPS module is in use by the library, and which: true
 * when what the library asks of OpenSSL goes to it, which is when both
 * `fips_by_default` and `provider_loaded` are true.
 *
 * - `fips_by_default`: whether the default properties of OpenSSL ask for
 *   `fips=yes`.
 * - `provider_loaded`: whether a provider with the name `fips` is loaded and
 *   active.
 * - `provider_name` and `provider_version`: what that provider says of
 *   itself (`"OpenSSL FIPS Provider"`, `"3.5.9"`), for the caller to free with
 *   `kmip_string_free`; null if it is not loaded, or does not say.
 *
 * A place that is null is not written. It is about the OpenSSL of the
 * library (`kmip_openssl_version`), which may be another than the program's,
 * and it says nothing of whether the program complies with FIPS 140: a
 * certificate is of one version of a module, on the platforms it was tested
 * on (docs/fips.md). It sends nothing and does not fail. From 1.5.0 on.
 */
bool kmip_copy_fips_state(
    bool *fips_by_default,
    bool *provider_loaded,
    char **provider_name,
    char **provider_version);

/**
 * The name the specification gives to a value of the enumeration the tag
 * holds (`"Symmetric Key"` for `KMIP_TAG_OBJECT_TYPE` and
 * `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`; `"Active"` for a *State*), or to one
 * bit of the mask it holds. Null if the tag holds neither or the standard
 * does not define the value. The tag says which enumeration: that of an
 * operation is `KMIP_TAG_OPERATION`, that of a *Result Reason*
 * `KMIP_TAG_RESULT_REASON`. From 1.6.0 on, a *PKCS#11 Function* and a
 * *PKCS#11 Return Code* have the names of PKCS#11 (`"C_Initialize"`, `"OK"`).
 */
const char *kmip_value_name(uint32_t tag, uint32_t value);

/**
 * The key (or secret) of an object as bytes: what is inside the *Key
 * Material* of a Symmetric Key, a Secret Data, a key in PKCS #8... as long
 * as it is not wrapped. `object` is the item of a response (`object` of
 * Get, for example), `version` the one of the client that got it
 * (`kmip_client_version`), and `out` (from `KMIP_BUFFER_INIT`) receives a
 * copy to free with `kmip_buffer_free`.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `out` left as it was, if
 * the object has no key in bytes; the message says why and the hint
 * what to read instead: a Certificate, a Certificate Request or an Opaque
 * Object holds no key (its bytes are its *Certificate Value*, *Certificate
 * Request Value* or *Opaque Data Value* item); a wrapped key is not the
 * key; a *Key Material* in a transparent format is a structure of fields;
 * a credential holds no key at all.
 */
kmip_status kmip_object_key_bytes(
    const kmip_item *object,
    uint32_t version,
    kmip_buffer *out,
    kmip_error **error);

/* ---- structures ---- */

/**
 * A *Name* of type *Uninterpreted Text String*: the attribute that
 * *Add Attribute*, *Modify Attribute* and a list of attributes take. It is a
 * structure of *Name Value* and *Name Type* in KMIP 2.x and a Text String
 * in 3.0: either form is sent as the connection's version writes it.
 * Null if `value` is null or not UTF-8.
 */
kmip_item *kmip_item_name(const char *value);

/**
 * A *Revocation Reason*, what *Revoke* takes: its code
 * (`KMIP_REVOCATION_REASON_CODE_*`) and, if `message` is not null, a
 * *Revocation Message*. Null if `code` is 0 or `message` is not UTF-8.
 */
kmip_item *kmip_item_revocation_reason(uint32_t code, const char *message);

/**
 * An *Attribute Reference* to an attribute by its tag: a standard one
 * (`KMIP_TAG_STATE`...) or one with a tag of a vendor (Rust's
 * `AttributeReference::Standard`). What *Delete Attribute* and
 * *Adjust Attribute* take, and each of the `attribute_references` of
 * *Get Attributes*. For a vendor's attribute named by its vendor and name,
 * `kmip_item_vendor_attribute_reference` (kmipkit_operations.h). Null if
 * `attribute_tag` is not a tag, or is of no attribute in any version.
 */
kmip_item *kmip_item_attribute_reference(uint32_t attribute_tag);

/**
 * The tag of the attribute a link of `link_type` (`KMIP_LINK_TYPE_*`) is in
 * KMIP `version` (`KMIP_VERSION_*`): `KMIP_TAG_LINK` in 2.0 and 2.1, and in
 * 3.0, which has an attribute for each kind of link, that of its kind
 * (`KMIP_TAG_REPLACEMENT_OBJECT_LINK`...). What `kmip_attributes_get`
 * looks for, and what `kmip_item_attribute_reference` takes to ask for
 * the links with *Get Attributes* (in 2.x, every *Link*: keep those of
 * the type with `kmip_item_link_type`). 0 for a type 3.0 does not have, or
 * an unknown version.
 */
uint32_t kmip_link_tag(uint32_t link_type, uint32_t version);

/**
 * A link to the object `linked_object` as an attribute of KMIP `version`
 * (`KMIP_VERSION_*`), for `kmip_attributes_add_item`: a *Link* of type
 * `link_type` (`KMIP_LINK_TYPE_*`) in 2.0 and 2.1, and in 3.0 the attribute
 * of that kind of link. Null if 3.0 has no attribute for the type, or an
 * argument is not valid.
 */
kmip_item *kmip_item_link(uint32_t link_type, const char *linked_object, uint32_t version);

/**
 * `kmip_item_link` to an identifier of any kind (`KMIP_ID_*`): in KMIP 3.0, a
 * *Reference* or, with `KMIP_ID_NAME`, the *Name* of the object. Null too if
 * `version` has not that kind. From 1.6.0 on.
 */
kmip_item *kmip_item_link_to(
    uint32_t link_type,
    const kmip_id *linked_object,
    uint32_t version);

/**
 * The *Link Type* (`KMIP_LINK_TYPE_*`) of an attribute that is a link: a
 * *Link* of 2.0 and 2.1, or a link attribute of 3.0 (*Replacement Object
 * Link*...), read the same. 0 for any other attribute, for null, and for
 * the links only 3.0 has (*Group Link*, *Credential Link*...).
 */
uint32_t kmip_item_link_type(const kmip_item *attribute);

/**
 * The identifier of the object an attribute that is a link points to (as
 * `kmip_item_link_type` reads it), for the caller to free with
 * `kmip_string_free`; null if it is not such a link, or if the identifier
 * has a zero byte, which C text cannot hold.
 */
char *kmip_item_copy_linked_object(const kmip_item *attribute);

/**
 * `kmip_item_copy_linked_object`, with the kind of the identifier
 * (`KMIP_ID_*`), which tells the *Name* of an object (KMIP 3.0) from its
 * identifier. `id->text` is for the caller to free with `kmip_string_free`: null
 * for the kinds that have a `number` instead. False, and `id` untouched, if the
 * attribute is not such a link, or its identifier has a zero byte. From 1.6.0
 * on.
 */
bool kmip_item_copy_linked_id(const kmip_item *attribute, kmip_id *id);

/**
 * The *Object Type* (`KMIP_OBJECT_TYPE_*`) of a managed object built as
 * an item (`kmip_item_symmetric_key`, `kmip_item_certificate`...), read
 * from its tag: what `object_type` of `kmip_register_request` must say for
 * it. 0 if `object` is null or not a managed object.
 */
uint32_t kmip_item_object_type(const kmip_item *object);

/**
 * *Cryptographic Domain Parameters*, what *Create Key Pair* takes for an
 * elliptic curve or a DSA or DH key: a curve (`KMIP_RECOMMENDED_CURVE_*`)
 * and the bit length of Q. 0 leaves either out: a length that is really 0 is
 * added with `kmip_item_add` to a structure of the program's own.
 */
kmip_item *kmip_item_cryptographic_domain_parameters(
    uint32_t recommended_curve,
    int32_t qlength);

/**
 * *Cryptographic Parameters*: how a key is used by *Encrypt*, *Sign*,
 * *MAC* and the other operations that take them, and an attribute. Every
 * field is optional: an enumeration is left out with 0, a number or a
 * Boolean with a null pointer, bytes with null `data`. Start from
 * `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT` and set what is wanted.
 */
typedef struct kmip_cryptographic_parameters {
    /**
     * `sizeof(kmip_cryptographic_parameters)`: set by
     * `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT`.
     */
    size_t size;
    /**
     * *Block Cipher Mode* (`KMIP_BLOCK_CIPHER_MODE_*`).
     */
    uint32_t block_cipher_mode;
    /**
     * *Padding Method* (`KMIP_PADDING_METHOD_*`).
     */
    uint32_t padding_method;
    /**
     * *Hashing Algorithm* (`KMIP_HASHING_ALGORITHM_*`).
     */
    uint32_t hashing_algorithm;
    /**
     * *Key Role Type* (`KMIP_KEY_ROLE_TYPE_*`).
     */
    uint32_t key_role_type;
    /**
     * *Digital Signature Algorithm* (`KMIP_DIGITAL_SIGNATURE_ALGORITHM_*`).
     */
    uint32_t digital_signature_algorithm;
    /**
     * *Cryptographic Algorithm* (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`).
     */
    uint32_t cryptographic_algorithm;
    /**
     * *Random IV*: whether the server generates the IV.
     */
    const bool *random_iv;
    /**
     * *IV Length*, in bits (96 for GCM).
     */
    const int32_t *iv_length;
    /**
     * *Tag Length*, in bytes, for authenticated encryption.
     */
    const int32_t *tag_length;
    /**
     * *Fixed Field Length*, in bits.
     */
    const int32_t *fixed_field_length;
    /**
     * *Invocation Field Length*, in bits.
     */
    const int32_t *invocation_field_length;
    /**
     * *Counter Length*, in bits.
     */
    const int32_t *counter_length;
    /**
     * *Initial Counter Value*.
     */
    const int32_t *initial_counter_value;
    /**
     * *Salt Length*, in bytes.
     */
    const int32_t *salt_length;
    /**
     * *Mask Generator* (`KMIP_MASK_GENERATOR_*`); MGF1 if absent.
     */
    uint32_t mask_generator;
    /**
     * *Mask Generator Hashing Algorithm*; SHA-1 if absent.
     */
    uint32_t mask_generator_hashing_algorithm;
    /**
     * *P Source*: the encoding input P of OAEP.
     */
    kmip_bytes p_source;
    /**
     * *Trailer Field* of PSS.
     */
    const int32_t *trailer_field;
    /**
     * *KEM Algorithm* (`KMIP_KEM_ALGORITHM_*`). KMIP 3.0.
     */
    uint32_t kem_algorithm;
    /**
     * *Deterministic*. KMIP 3.0.
     */
    const bool *deterministic;
    /**
     * *Context String*. KMIP 3.0.
     */
    kmip_bytes context_string;
    /**
     * *Input Key Material*. KMIP 3.0.
     */
    kmip_bytes input_key_material;
    /**
     * *Internal*. KMIP 3.0.
     */
    const bool *internal;
    /**
     * *External Mu*, for ML-DSA. KMIP 3.0.
     */
    const bool *external_mu;
    /**
     * *Random*. KMIP 3.0.
     */
    kmip_bytes random;
    /**
     * What the fields point into when the library filled the structure
     * (`kmip_cryptographic_parameters_from_item`), which
     * `kmip_cryptographic_parameters_free` frees. Null in one of the caller.
     */
    kmip_owner *owner;
} kmip_cryptographic_parameters;

/** A `kmip_cryptographic_parameters` with nothing set. */
#ifdef __cplusplus
#define KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT \
    ([] { kmip_cryptographic_parameters value = kmip_cryptographic_parameters(); value.size = sizeof(kmip_cryptographic_parameters); return value; }())
#else
#define KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT { .size = sizeof(kmip_cryptographic_parameters) }
#endif

/**
 * The *Cryptographic Parameters* `parameters` says, as an item: for the
 * `cryptographic_parameters` of a request, or an attribute
 * (`kmip_attributes_add_item`). A field of KMIP 3.0 makes a request of an
 * older version fail when it is sent, as the Rust API does. Null if
 * `parameters` is null or does not start from its `_INIT` macro.
 */
kmip_item *kmip_item_cryptographic_parameters(const kmip_cryptographic_parameters *parameters);

/**
 * A *Key Block* in the clear, not wrapped: the `key_material` bytes in the
 * format `key_format_type` (`KMIP_KEY_FORMAT_TYPE_RAW`, `_OPAQUE`,
 * `_PKCS_8`, `_PKCS_1`, `_X_509`...), with its algorithm
 * (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) and its length in bits, each left out
 * with 0. A length that is really 0 is added with `kmip_item_add`. What
 * `kmip_item_symmetric_key` and the others below hold. Null if
 * `key_format_type` is 0 or `key_material` is null.
 */
kmip_item *kmip_item_key_block(
    uint32_t key_format_type,
    const uint8_t *key_material,
    size_t len,
    uint32_t cryptographic_algorithm,
    int32_t cryptographic_length);

/**
 * A *Symmetric Key*: what *Register* takes for a key the program has
 * (`object` of `kmip_register_request`, with `object_type`
 * `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`). The key block is given away, as
 * `kmip_item_add` gives a child. Null if `key_block` is null or not a key
 * block.
 */
kmip_item *kmip_item_symmetric_key(kmip_item *key_block);

/**
 * A *Private Key* around a key block given away, as
 * `kmip_item_symmetric_key`.
 */
kmip_item *kmip_item_private_key(kmip_item *key_block);

/**
 * A *Public Key* around a key block given away, as
 * `kmip_item_symmetric_key`.
 */
kmip_item *kmip_item_public_key(kmip_item *key_block);

/**
 * A *Secret Data* of type `secret_data_type`
 * (`KMIP_SECRET_DATA_TYPE_PASSWORD`...) around a key block given away
 * (usually in the *Opaque* format), as `kmip_item_symmetric_key`. Null if
 * the type is 0 or `key_block` is null or not a key block.
 */
kmip_item *kmip_item_secret_data(uint32_t secret_data_type, kmip_item *key_block);

/**
 * A *Certificate* of type `certificate_type`
 * (`KMIP_CERTIFICATE_TYPE_X_509`...) with its `value` (DER for X.509): what
 * *Register* takes for a certificate. Null if the type is 0 or `value` is
 * null.
 */
kmip_item *kmip_item_certificate(uint32_t certificate_type, const uint8_t *value, size_t len);

/**
 * The version a *Protocol Version* item says (one of the `protocol_versions`
 * of a Discover Versions response), as the header numbers versions:
 * major × 256 + minor, `KMIP_VERSION_2_1` for 2.1. A server may list
 * versions this library does not speak (1.4): they are numbered the same
 * way. `kmip_version_name` writes it as people do. False, and `version`
 * untouched, if the item is not a Protocol Version.
 */
bool kmip_item_get_protocol_version(const kmip_item *item, uint32_t *version);

/**
 * A version as people write it: `"2.1"` for `KMIP_VERSION_2_1` (or a
 * number from `kmip_client_version`, `kmip_item_get_protocol_version`),
 * `"1.4"` for a version this library does not speak. The text belongs to
 * the library and lives as long as it: it is not freed. Null if `version`
 * is above 0xFFFF.
 */
const char *kmip_version_name(uint32_t version);

/**
 * The fields of Cosmian KMS's *Certificate Attributes* (its tag 0x540001):
 * the subject and issuer of the certificate *Certify* makes, as that
 * server reads them, which it wants instead of the attributes KMIP
 * defines for them, *Certificate Subject CN* and the others
 * (`docs/interop.md`). Each is C text, and null is an empty field. Start
 * from `KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT`.
 */
typedef struct kmip_cosmian_certificate_attributes {
    /**
     * `sizeof(kmip_cosmian_certificate_attributes)`: set by
     * `KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT`.
     */
    size_t size;
    /**
     * *Certificate Subject CN*: the common name.
     */
    const char *subject_cn;
    /**
     * *Certificate Subject O*: the organization.
     */
    const char *subject_o;
    /**
     * *Certificate Subject OU*: the organizational unit.
     */
    const char *subject_ou;
    /**
     * *Certificate Subject Email*.
     */
    const char *subject_email;
    /**
     * *Certificate Subject C*: the country.
     */
    const char *subject_c;
    /**
     * *Certificate Subject ST*: the state or province.
     */
    const char *subject_st;
    /**
     * *Certificate Subject L*: the locality.
     */
    const char *subject_l;
    /**
     * *Certificate Subject UID*.
     */
    const char *subject_uid;
    /**
     * *Certificate Subject Serial Number*.
     */
    const char *subject_serial_number;
    /**
     * *Certificate Subject Title*.
     */
    const char *subject_title;
    /**
     * *Certificate Subject DC*: the domain component.
     */
    const char *subject_dc;
    /**
     * *Certificate Subject DN Qualifier*.
     */
    const char *subject_dn_qualifier;
    /**
     * *Certificate Issuer CN*.
     */
    const char *issuer_cn;
    /**
     * *Certificate Issuer O*.
     */
    const char *issuer_o;
    /**
     * *Certificate Issuer OU*.
     */
    const char *issuer_ou;
    /**
     * *Certificate Issuer Email*.
     */
    const char *issuer_email;
    /**
     * *Certificate Issuer C*.
     */
    const char *issuer_c;
    /**
     * *Certificate Issuer ST*.
     */
    const char *issuer_st;
    /**
     * *Certificate Issuer L*.
     */
    const char *issuer_l;
    /**
     * *Certificate Issuer UID*.
     */
    const char *issuer_uid;
    /**
     * *Certificate Issuer Serial Number*.
     */
    const char *issuer_serial_number;
    /**
     * *Certificate Issuer Title*.
     */
    const char *issuer_title;
    /**
     * *Certificate Issuer DC*.
     */
    const char *issuer_dc;
    /**
     * *Certificate Issuer DN Qualifier*.
     */
    const char *issuer_dn_qualifier;
} kmip_cosmian_certificate_attributes;

/** A `kmip_cosmian_certificate_attributes` with nothing set. */
#ifdef __cplusplus
#define KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT \
    ([] { kmip_cosmian_certificate_attributes value = kmip_cosmian_certificate_attributes(); value.size = sizeof(kmip_cosmian_certificate_attributes); return value; }())
#else
#define KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT { .size = sizeof(kmip_cosmian_certificate_attributes) }
#endif

/**
 * Cosmian KMS's *Certificate Attributes* structure with every field, the
 * empty ones too, as `kmipkit::vendors::cosmian::CertificateAttributes`
 * writes it: an attribute of the vendor for a *Certify* request, added to
 * its list with `kmip_attributes_add_item` as any attribute (Rust's
 * `.attribute(subject)`). Null if `attributes` is null, does not start
 * from its `_INIT` macro, or has text that is not UTF-8.
 */
kmip_item *kmip_item_cosmian_certificate_attributes(
    const kmip_cosmian_certificate_attributes *attributes);

/* ---- types ---- */

/**
 * The item of a structure: what the field of a request, a list of
 * attributes or another item takes. `structure` points to the structure of
 * the type `structure_type` (`KMIP_TYPE_*`), and `item` receives the item,
 * for the caller to free with `kmip_item_free`; the structure is only read,
 * and needed no more. The typed `kmip_<structure>_to_item` functions call
 * this.
 *
 * Messages and headers use the version in the header.
 * Another structure is written as KMIP 2.1 writes it, or as the first of
 * 2.0 and 3.0 that has all its fields. A request accepts it in any of these
 * forms and sends it in the version of its connection. A field
 * that is required and absent is an error that names it.
 */
kmip_status kmip_type_to_item(
    uint32_t structure_type,
    const void *structure,
    kmip_item **item,
    kmip_error **error);

/**
 * Fills a structure with what an item says: a field of a response, an
 * attribute, an object. `structure` points to the structure of the type
 * `structure_type` (`KMIP_TYPE_*`), started from its `_INIT` macro; what
 * its fields point to is the structure's own, whatever becomes of the
 * item, until `kmip_type_free`. The typed `kmip_<structure>_from_item`
 * functions call this.
 *
 * The item is read as any of the versions of KMIP writes it. The number of
 * an enumeration the library does not know is given as it is. An item that
 * has a field the structure has no place for, that lacks a required one or
 * that repeats one that cannot be is an error that names the field, and
 * the structure is left as it was: nothing the item says is lost without a
 * word, and the item can still be read with the `kmip_item_*` functions.
 */
kmip_status kmip_type_from_item(
    uint32_t structure_type,
    const kmip_item *item,
    void *structure,
    kmip_error **error);

/**
 * Frees what `kmip_type_from_item` gave a structure, and overwrites the
 * secrets it had. The other fields are left as they were and must not be
 * used afterwards. Null, a structure never filled and one already freed
 * are accepted, as well as one the program filled itself: nothing of the
 * program is freed. The typed `kmip_<structure>_free` functions call this.
 */
void kmip_type_free(uint32_t structure_type, void *structure);

/* ---- parameters ---- */

/**
 * *Cryptographic Parameters* of AES-GCM with an IV of 96 bits and a tag of 16
 * bytes. `random_iv` asks the server to make the IV, which it returns with the
 * data: `true` to encrypt, `false` to decrypt or if the program gives the IV,
 * which must never be the same twice with a key.
 *
 * This and the functions below, `kmip_parameters_*`, put a new item in
 * `parameters`, which is the caller's. A request only points to it
 * (`cryptographic_parameters`), and it is freed with `kmip_item_free` after the
 * request is sent. A list of attributes takes it (`kmip_attributes_add_item`),
 * also when that fails, and it is then not freed.
 * `kmip_cryptographic_parameters_from_item` reads its fields. They need no
 * client and send nothing.
 *
 * ```c
 * kmip_item *gcm = NULL;
 * kmip_parameters_aes_gcm(true, &gcm, &error);
 * kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
 * encrypt.cryptographic_parameters = gcm;
 * ```
 *
 * They fail with `KMIP_STATUS_INVALID_ARGUMENT` if `parameters` is null or an
 * enumeration is not one of KMIP, and with `KMIP_STATUS_INVALID_REQUEST` if the
 * algorithm does not take what it is given; `parameters` is then null.
 */
kmip_status kmip_parameters_aes_gcm(bool random_iv, kmip_item **parameters, kmip_error **error);

/**
 * The same of AES-CCM (NIST SP 800-38C) for data of `data_length` bytes, with
 * a nonce of `iv_length` bits (56 to 104, in whole bytes) and a tag of
 * `tag_length` bytes (4 to 16, even). Fails if a length is another, or if the
 * data are too long for the nonce: with one of 104 bits CCM takes less than
 * 64 KiB, and with one of 96 bits, less than 16 MiB.
 */
kmip_status kmip_parameters_aes_ccm(
    uint64_t data_length,
    int32_t iv_length,
    int32_t tag_length,
    bool random_iv,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of AES-CBC with the padding of PKCS#5. CBC does not notice data
 * that somebody changed: for new data, use `kmip_parameters_aes_gcm`.
 */
kmip_status kmip_parameters_aes_cbc_pkcs5(
    bool random_iv,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of AES-CTR with a counter block of 128 bits (the *IV Length*, which
 * KMIP requires for this mode), whose last `counter_length` bits are the
 * counter. `initial_counter_value` is where it starts, or null if the IV says
 * it: 1, with a counter of 32 bits, is RFC 3686. CTR does not notice data that
 * somebody changed, and a counter block used twice with a key gives the data
 * away. Fails if the counter is not of 1 to 128 bits, or cannot start there; and
 * if the server is to make the IV and a counter of 128 bits that starts at a
 * given value leaves it nothing to choose.
 */
kmip_status kmip_parameters_aes_ctr(
    int32_t counter_length,
    const int32_t *initial_counter_value,
    bool random_iv,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with
 * `with_padding` that of RFC 5649 (*AESKeyWrapPadding*), which takes a key of
 * any number of bytes. For the *Key Information* of a key that wraps another.
 */
kmip_status kmip_parameters_aes_key_wrap(
    bool with_padding,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of
 * 16 bytes. `random_iv` asks the server to make the nonce: only of a server that
 * never repeats one, since 96 bits at random are too few for many messages with
 * a key (RFC 8439, section 2.6). If that is not known, the program gives one of
 * its own each time, a counter for example.
 */
kmip_status kmip_parameters_chacha20_poly1305(
    bool random_iv,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of RSA-OAEP with the hash `hashing_algorithm`
 * (`KMIP_HASHING_ALGORITHM_*`), and `mask_hashing_algorithm` in its mask
 * (MGF1). Both are said, since other programs do not agree on the second: KMIP
 * takes SHA-1 if it is left out. `p_source` is the label, empty in almost every
 * program, and then left out. Fails if a hash is not SHA-1 or one of SHA-2 and
 * SHA-3.
 */
kmip_status kmip_parameters_rsa_oaep(
    uint32_t hashing_algorithm,
    uint32_t mask_hashing_algorithm,
    kmip_bytes p_source,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of RSA-PSS with the hash `hashing_algorithm`, the same in its mask
 * (MGF1), and a salt of `salt_length` bytes: the size of the hash (32 for
 * SHA-256) is what most programs use. Fails if it is negative, or if the hash is
 * not SHA-1 or one of SHA-2 and SHA-3.
 */
kmip_status kmip_parameters_rsa_pss(
    uint32_t hashing_algorithm,
    int32_t salt_length,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of RSA with the padding of PKCS#1 v1.5, to sign and to verify, never
 * to encrypt. Fails if the hash is not SHA-224, SHA-256, SHA-384, SHA-512,
 * SHA3-256, SHA3-384 or SHA3-512.
 */
kmip_status kmip_parameters_rsa_pkcs1_v15(
    uint32_t hashing_algorithm,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of ECDSA with the hash `hashing_algorithm`. Fails if it is not
 * SHA-224, SHA-256, SHA-384 or SHA-512, the ones this takes.
 */
kmip_status kmip_parameters_ecdsa(
    uint32_t hashing_algorithm,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of HMAC with the hash `hashing_algorithm`, for *MAC* and *MAC
 * Verify*. Fails if it is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an
 * HMAC for (224, 256, 384 and 512 bits).
 */
kmip_status kmip_parameters_hmac(
    uint32_t hashing_algorithm,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of CMAC (NIST SP 800-38B) with the block cipher `algorithm`
 * (`KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`, `_3DES`), for *MAC* and *MAC Verify*.
 * Fails if it is another.
 */
kmip_status kmip_parameters_cmac(
    uint32_t algorithm,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of ML-DSA (FIPS 204) of the whole message, with `algorithm`
 * `KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_44`, `_65` or `_87`
 * (`kmip_algorithm_ml_dsa` gives it by its category). KMIP 3.0.
 *
 * `context` is a text of the program that whoever verifies has to give too, of
 * 255 bytes at most; empty is none. `deterministic` makes the same signature
 * each time for the same message; `false` is what FIPS 204 prefers. Fails if
 * the algorithm is another, or the context is longer.
 */
kmip_status kmip_parameters_ml_dsa(
    uint32_t algorithm,
    kmip_bytes context,
    bool deterministic,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of HashML-DSA (FIPS 204, section 5.4), which signs the hash of the
 * message: `algorithm` is
 * `KMIP_CRYPTOGRAPHIC_ALGORITHM_HASH_ML_DSA_44_WITH_SHA512` or that of 65 or
 * 87. The rest is as in `kmip_parameters_ml_dsa`. A signature of the one is not
 * valid for the other. KMIP 3.0.
 */
kmip_status kmip_parameters_hash_ml_dsa(
    uint32_t algorithm,
    kmip_bytes context,
    bool deterministic,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The same of SLH-DSA (FIPS 205), of the message or of its hash as `algorithm`
 * says, one of the 24 of KMIP (`kmip_algorithm_slh_dsa` gives it by its
 * category). The rest is as in `kmip_parameters_ml_dsa`. KMIP 3.0.
 */
kmip_status kmip_parameters_slh_dsa(
    uint32_t algorithm,
    kmip_bytes context,
    bool deterministic,
    kmip_item **parameters,
    kmip_error **error);

/**
 * The ML-KEM (FIPS 203) of a security category of NIST, as a
 * `KMIP_CRYPTOGRAPHIC_ALGORITHM_*` in `algorithm`: 1 is ML-KEM-512, 3
 * ML-KEM-768 and 5 ML-KEM-1024. It has no other: they fail with
 * `KMIP_STATUS_INVALID_REQUEST`, and `algorithm` is 0. KMIP 3.0.
 */
kmip_status kmip_algorithm_ml_kem(int32_t category, uint32_t *algorithm, kmip_error **error);

/**
 * The ML-DSA (FIPS 204) of a security category, as `kmip_algorithm_ml_kem`: 2
 * is ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87. With `pre_hash`, the one that signs
 * the hash of the message (Hash-ML-DSA-65-with-SHA512).
 */
kmip_status kmip_algorithm_ml_dsa(
    int32_t category,
    bool pre_hash,
    uint32_t *algorithm,
    kmip_error **error);

/**
 * The SLH-DSA (FIPS 205) of a security category (1, 3 or 5), as
 * `kmip_algorithm_ml_kem`, made of SHA-2 or, with `shake`, of SHAKE. With
 * `fast` it signs sooner and its signatures are longer (SLH-DSA-SHA2-128f, and
 * not -128s). With `pre_hash`, the one that signs the hash of the message.
 */
kmip_status kmip_algorithm_slh_dsa(
    int32_t category,
    bool shake,
    bool fast,
    bool pre_hash,
    uint32_t *algorithm,
    kmip_error **error);

/* ---- attributes ---- */

/**
 * An empty list, for the caller to free with `kmip_attributes_free`.
 */
kmip_attributes *kmip_attributes_new(void);

/**
 * Frees a list the caller owns. Null is accepted.
 */
void kmip_attributes_free(kmip_attributes *attributes);

/**
 * Adds an attribute whose value is an Integer (*Cryptographic Length*...;
 * for a bit mask, `kmip_attributes_add_mask`).
 *
 * Like every `kmip_attributes_add_*`, returns false if it adds nothing:
 * the list is null, `tag` is not a tag, a text is null or not UTF-8, the
 * bytes or an item are null, or an item is nested too deep
 * (`kmip_item_add`). The list stays as it was, but the call that uses it
 * fails with `KMIP_STATUS_INVALID_ARGUMENT`, which says what was not added
 * and why, as the logs do.
 */
bool kmip_attributes_add_integer(kmip_attributes *attributes, uint32_t tag, int32_t value);

/**
 * Adds an attribute whose value is a bit mask (*Cryptographic Usage Mask*
 * with `KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`...): an Integer, given unsigned
 * as the constants of the header are. A *Cryptographic Usage Mask* takes the
 * place of that of the purpose of a key, as every other way to add one.
 */
bool kmip_attributes_add_mask(kmip_attributes *attributes, uint32_t tag, uint32_t bits);

/**
 * Adds the attribute *Cryptographic Usage Mask*: what the new object may
 * be used for, the `KMIP_CRYPTOGRAPHIC_USAGE_MASK_*` it is given joined
 * with `|` (`ENCRYPT` and `DECRYPT`, for example). Rust's `.usage(mask)`
 * of a call (docs/shortcuts.md). False only if the list is null.
 *
 * An object has only one: it takes the place of the one that is in the list
 * already, as after `kmip_create_request_set_aes_key`.
 */
bool kmip_attributes_add_usage(kmip_attributes *attributes, uint32_t bits);

/**
 * Adds an *Activation Date* that has passed (one hour ago), which makes the new
 * object *Active*, ready to use, in the one request that creates or registers
 * it, without an *Activate* (KMIP 2.0, 2.1 and 3.0, the state model): Rust's
 * `.active()`. Of a pair, in the common attributes.
 *
 * The answer does not have the state. If a server does not take the date as one
 * that has passed, the object is there and is *Pre-Active*: *Get Attributes*
 * with `kmip_item_attribute_reference(KMIP_TAG_STATE)` says so, and
 * `kmip_activate` activates it.
 * A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field):
 * nothing is made then, and the program asks again without it and sends an
 * Activate. False if `attributes` is null.
 *
 * It takes the place of the *Activation Date* that is in the list already.
 */
bool kmip_attributes_add_active(kmip_attributes *attributes);

/**
 * Adds an attribute whose value is a Long Integer.
 */
bool kmip_attributes_add_long_integer(kmip_attributes *attributes, uint32_t tag, int64_t value);

/**
 * Adds an attribute whose value is an Enumeration (*Cryptographic
 * Algorithm*, *Object Type*, *State*...).
 */
bool kmip_attributes_add_enumeration(kmip_attributes *attributes, uint32_t tag, uint32_t value);

/**
 * Adds an attribute whose value is a Boolean (*Sensitive*, *Extractable*...).
 */
bool kmip_attributes_add_boolean(kmip_attributes *attributes, uint32_t tag, bool value);

/**
 * Adds an attribute whose value is a Text String (*Object Group*,
 * *Contact Information*...).
 */
bool kmip_attributes_add_text(kmip_attributes *attributes, uint32_t tag, const char *text);

/**
 * Adds an attribute whose value is a Byte String.
 */
bool kmip_attributes_add_bytes(
    kmip_attributes *attributes,
    uint32_t tag,
    const uint8_t *data,
    size_t len);

/**
 * Adds an attribute whose value is a Date Time, in seconds since
 * 1970-01-01 UTC (*Activation Date*, *Process Start Date*...).
 */
bool kmip_attributes_add_date_time(kmip_attributes *attributes, uint32_t tag, int64_t seconds);

/**
 * Adds an attribute whose value is an Interval, in seconds.
 */
bool kmip_attributes_add_interval(kmip_attributes *attributes, uint32_t tag, uint32_t seconds);

/**
 * Adds the attribute *Name*: the text and its type (*Uninterpreted Text
 * String* if `name_type` is 0).
 */
bool kmip_attributes_add_name(
    kmip_attributes *attributes,
    const char *name,
    uint32_t name_type);

/**
 * Adds an attribute that is any item: a structure (*Cryptographic
 * Parameters*, *Link*, a vendor's attribute...) or a value built with
 * `kmip_item_*`. The list becomes the owner of `item`, which is not to be
 * used or freed afterwards, whatever the result.
 */
bool kmip_attributes_add_item(kmip_attributes *attributes, kmip_item *item);

/**
 * Adds an attribute that is sent as it is: the library does not check it
 * against the specification, as it does every other (its type, whether
 * the version of KMIP in use has it, whether a value of an enumeration
 * exists in that version). For what a server accepts and KMIP does not
 * say, and for testing servers; the standard way is
 * `kmip_attributes_add_item`. The list becomes the owner of `item`,
 * whatever the result.
 */
bool kmip_attributes_add_raw(kmip_attributes *attributes, kmip_item *item);

/**
 * How many attributes the list has.
 */
size_t kmip_attributes_count(const kmip_attributes *attributes);

/**
 * The attribute at `index`, or null: an item that belongs to the list,
 * read with the `kmip_item_*` functions.
 */
const kmip_item *kmip_attributes_at(const kmip_attributes *attributes, size_t index);

/**
 * The first attribute with tag `tag`, or null.
 */
const kmip_item *kmip_attributes_get(const kmip_attributes *attributes, uint32_t tag);

/**
 * The text of the first attribute *Name*, for the caller to free with
 * `kmip_string_free`; null if the list has none, or one with a zero byte
 * (`kmip_item_copy_text`).
 */
char *kmip_attributes_copy_name(const kmip_attributes *attributes);

/* ---- client ---- */

/**
 * When to send a request again after the connection failed.
 */
typedef struct kmip_retry {
    /**
     * `sizeof` this structure, from its `_INIT` macro: the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * How many times more, at most. 0: never; with any other field given it is
     * refused, with `KMIP_STATUS_INVALID_ARGUMENT`.
     */
    uint32_t attempts;
    /**
     * How long to wait before the first, in milliseconds.
     */
    uint64_t delay_ms;
    /**
     * By how much the wait is multiplied each time. 0: the default, 2.
     */
    uint32_t backoff;
    /**
     * The longest wait, in milliseconds. 0: the default, 30 s.
     */
    uint64_t max_delay_ms;
    /**
     * Operations (`KMIP_OPERATION_*`) to repeat besides the ones that
     * only read.
     */
    kmip_u32_list also;
} kmip_retry;

/** A `kmip_retry` with nothing set. */
#ifdef __cplusplus
#define KMIP_RETRY_INIT \
    ([] { kmip_retry value = kmip_retry(); value.size = sizeof(kmip_retry); return value; }())
#else
#define KMIP_RETRY_INIT { .size = sizeof(kmip_retry) }
#endif

/**
 * Fields of the *Request Header* that only a program can say, for every
 * request of a connection (`kmip_options.header_fields`) or for one call or
 * batch (`kmip_call.header_fields`), whose fields come before the
 * connection's one by one. The library writes none by itself, but the *Time
 * Stamp* of a *Put* or a *Notify*. The rest of the header is not the
 * program's: the version, the credentials and the number of requests are the
 * library's to write.
 */
typedef struct kmip_header_fields {
    /**
     * `sizeof(kmip_header_fields)`: set by `KMIP_HEADER_FIELDS_INIT`.
     */
    size_t size;
    /**
     * *Maximum Response Size*: the most bytes of TTLV the program is able
     * to receive in the response. A server that would answer with more
     * refuses instead, with *Response Too Large*
     * (`KMIP_RESULT_REASON_RESPONSE_TOO_LARGE`). It is never said from
     * `kmip_options.max_message_size`, which is what the library reads and
     * not what the server writes. 0: not said.
     */
    int32_t maximum_response_size;
    /**
     * *Attestation Capable Indicator*: whether the client is able to
     * produce an attestation, should the server ask for one. Null: not
     * said.
     */
    const bool *attestation_capable;
    /**
     * *Attestation Type* (`KMIP_ATTESTATION_TYPE_*`): the kinds of
     * attestation the client supports. Empty: not said.
     */
    kmip_u32_list attestation_types;
    /**
     * *Server Correlation Value*: the text a server gave for its logs, in a
     * request that goes with an earlier answer of it. Null: not said.
     */
    const char *server_correlation_value;
    /**
     * `KMIP_TIME_STAMP_*`: whether the header has a *Time Stamp*. 0: not
     * said, which is none but in a *Put* or a *Notify*, where KMIP requires
     * it.
     */
    uint32_t time_stamp;
    /**
     * The time of `KMIP_TIME_STAMP_AT`, in seconds since the Unix epoch.
     */
    int64_t time_stamp_at;
} kmip_header_fields;

/** A `kmip_header_fields` with nothing set. */
#ifdef __cplusplus
#define KMIP_HEADER_FIELDS_INIT \
    ([] { kmip_header_fields value = kmip_header_fields(); value.size = sizeof(kmip_header_fields); return value; }())
#else
#define KMIP_HEADER_FIELDS_INIT { .size = sizeof(kmip_header_fields) }
#endif

/**
 * The header has no *Time Stamp*.
 */
#define KMIP_TIME_STAMP_OMITTED 1u

/**
 * The *Time Stamp* is the time of this machine when the message is made.
 */
#define KMIP_TIME_STAMP_NOW 2u

/**
 * The *Time Stamp* is `time_stamp_at`.
 */
#define KMIP_TIME_STAMP_AT 3u

/**
 * A product of a vendor the server is, so that its extensions have names.
 */
typedef struct kmip_vendor {
    /**
     * `sizeof` this structure, from its `_INIT` macro (each element of a list
     * too, alike): the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * The product: `"Cosmian KMS"`, or its first word.
     */
    const char *product;
    /**
     * Whether the version below is given.
     */
    bool versioned;
    /**
     * The version of the product.
     */
    uint16_t major;
    /**
     * The version of the product.
     */
    uint16_t minor;
    /**
     * The version of the product.
     */
    uint16_t patch;
} kmip_vendor;

/** A `kmip_vendor` with nothing set. */
#ifdef __cplusplus
#define KMIP_VENDOR_INIT \
    ([] { kmip_vendor value = kmip_vendor(); value.size = sizeof(kmip_vendor); return value; }())
#else
#define KMIP_VENDOR_INIT { .size = sizeof(kmip_vendor) }
#endif

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_vendor_list {
    const kmip_vendor *items;
    size_t count;
} kmip_vendor_list;

/**
 * What a client does, told to the trace function. The library makes it
 * and lends it for the call; a later release may add fields at its end.
 */
typedef struct kmip_event {
    /**
     * `sizeof(kmip_event)` of the library that made it: a field that does
     * not fit in it is not there (a program built with a newer header than
     * the library reads a field only if `offsetof` it is below `size`).
     */
    size_t size;
    /**
     * `KMIP_EVENT_*`.
     */
    uint32_t kind;
    /**
     * The event as text for a log: what Rust's trace prints. Its first
     * line says what happened; a request or a response follows on the next
     * lines, and a hint on a line of its own.
     */
    const char *text;
    /**
     * The message sent or received, as text for a person (secrets masked).
     */
    const char *message;
    /**
     * How long the server took, in microseconds (`KMIP_EVENT_RESPONSE`).
     */
    uint64_t elapsed_us;
    /**
     * Where it connects again (`KMIP_EVENT_RECONNECTING`).
     */
    const char *host;
    /**
     * Where it connects again.
     */
    uint16_t port;
    /**
     * Which attempt this is (`KMIP_EVENT_RETRYING`).
     */
    uint32_t attempt;
    /**
     * How many attempts there may be.
     */
    uint32_t attempts;
    /**
     * The error (`KMIP_EVENT_RETRYING`, `KMIP_EVENT_FAILED`).
     */
    const char *error;
    /**
     * What may fix it (`KMIP_EVENT_FAILED`), or null.
     */
    const char *hint;
    /**
     * The operation of the call, as KMIP names it, `Batch` for a batch,
     * `Message` for a message already encoded (`KMIP_EVENT_CALL`). From 1.2.0
     * on.
     */
    const char *operation;
    /**
     * How long the whole call took (`KMIP_EVENT_CALL`), or how long it
     * waited for a connection (`KMIP_EVENT_POOL_WAITED`), in microseconds.
     * From 1.2.0 on.
     */
    uint64_t duration_us;
    /**
     * `KMIP_STATUS_*`, the kind of error the call failed with; 0 if it
     * succeeded (`KMIP_EVENT_CALL`). From 1.2.0 on.
     */
    uint32_t error_kind;
    /**
     * The server's *Result Reason* as KMIP names it (`Item Not Found`),
     * or null (`KMIP_EVENT_CALL`). From 1.2.0 on.
     */
    const char *result_reason;
    /**
     * The request of an asynchronous pool the event is of: the `user`
     * given with its completion function (`kmip_async_send`,
     * `kmip_async_batch_send`...), in every event of that request, its
     * wait for a connection included. Null in the events of a client,
     * which the thread that makes the call is told. What the program keeps
     * by that `user` until the completion function is called says which
     * request it was: where it was made, and under which span. From 1.4.0
     * on.
     */
    void *call_user;
    /**
     * Of a call that was cancelled (`KMIP_EVENT_CALL`, with an `error_kind` of
     * `KMIP_STATUS_CANCELLED`): whether it is certain that nothing of it was
     * sent, as `kmip_error_nothing_was_sent` says of its error. False: the
     * server may have done it. In every other event it is false, and says
     * nothing. From 1.6.0 on.
     */
    bool nothing_was_sent;
} kmip_event;

/**
 * The trace function: called with the `trace_user` given with it and an
 * event that lives only during the call, by the thread that uses the
 * client. The clients of a pool each call it, perhaps at the same time;
 * those of an asynchronous pool call it on the thread of the pool. The
 * function and its `user` must stay valid as long as the client or the
 * pool they were given to; `kmip_async_pool_set_trace` says when those it
 * replaces are no longer used.
 */
typedef void (*kmip_trace_function)(void *, const kmip_event *);

/**
 * A request hook: asked about every request message before it leaves,
 * with the `request_hook_user` given with it, the message in TTLV
 * (without the credentials of its header; the bytes live only during the
 * call), and the verdict to fill. It is not asked about the messages that
 * agree on the KMIP version. It is called by the thread that makes the
 * call; the clients of a pool each call it, perhaps at the same time, and
 * those of an asynchronous pool call it on the thread of the pool, except
 * `kmip_async_request_validate` and `kmip_async_request_preview`, which call
 * it on the thread that calls them, perhaps at the same time. So it must be
 * quick, must not block, and must lock what it shares. The function and its
 * `user` must stay valid as long as the client or the pool they were
 * given to; `kmip_async_pool_set_request_hook` says when those it replaces
 * are no longer used. `kmipkit-agility` gives one; a program can write its own.
 */
typedef void (*kmip_request_hook)(void *, const uint8_t *, size_t, kmip_verdict *);

/**
 * Everything that can be said of a connection. Only `host` is required:
 * what is zero or null is the default of the library.
 */
typedef struct kmip_options {
    /**
     * `sizeof(kmip_options)`: set by `KMIP_OPTIONS_INIT`.
     */
    size_t size;
    /**
     * The server: a name, an IPv4 address or an IPv6 address without
     * brackets, never with a port (`port`).
     */
    const char *host;
    /**
     * Its port. 0: 5696.
     */
    uint16_t port;
    /**
     * A file with the CA certificates to trust, in PEM.
     */
    const char *ca_file;
    /**
     * The same, in memory.
     */
    kmip_bytes ca_pem;
    /**
     * The client's certificate (and its chain), a PEM file.
     */
    const char *certificate_file;
    /**
     * The client's private key, a PEM file. If it is encrypted,
     * `key_passphrase` is required.
     */
    const char *key_file;
    /**
     * The client's certificate, in memory.
     */
    kmip_bytes certificate_pem;
    /**
     * The client's private key, in memory.
     */
    kmip_bytes key_pem;
    /**
     * The client's certificate and key as a PKCS #12 archive.
     */
    kmip_bytes pkcs12;
    /**
     * The password of the archive.
     */
    const char *pkcs12_password;
    /**
     * The name the server's certificate must have, if not `host` (an IPv6
     * `host` without its zone).
     */
    const char *server_name;
    /**
     * Do not verify the server's certificate. For tests only.
     */
    bool insecure_skip_verification;
    /**
     * The TLS 1.2 ciphers, in OpenSSL's syntax.
     */
    const char *cipher_list;
    /**
     * The TLS 1.3 cipher suites, in OpenSSL's syntax.
     */
    const char *cipher_suites;
    /**
     * `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. 0: TLS 1.2.
     */
    uint32_t minimum_tls_version;
    /**
     * Send the messages in HTTPS POST requests instead of over TLS.
     */
    bool https;
    /**
     * The path of those requests: it turns `https` on by itself. Null: `/kmip`.
     */
    const char *https_path;
    /**
     * `KMIP_ENCODING_*`. 0: TTLV.
     */
    uint32_t encoding;
    /**
     * The versions of KMIP to agree on with the server (`KMIP_VERSION_*`),
     * which is asked which of them it has, also if there is one. None: every
     * one of the library. `version` asks nothing.
     */
    kmip_u32_list versions;
    /**
     * How long to wait for each read and each write (writing a request, each
     * part of reading its response), for the whole TLS handshake, and for the
     * connection to open unless `connect_timeout_ms` is set, in milliseconds. A
     * limit on each wait, not on a whole call. 0: the default, 30 seconds;
     * negative: for ever.
     */
    int64_t timeout_ms;
    /**
     * How long to wait for the connection to open (each address of the
     * host is given this long), in milliseconds; then `timeout_ms` applies.
     * 0: the default, as long as `timeout_ms` says; negative: for ever.
     */
    int64_t connect_timeout_ms;
    /**
     * The largest message accepted, in bytes. 0: the default, 16 MiB.
     */
    size_t max_message_size;
    /**
     * The deepest nesting accepted. 0: the default, 64 levels. At most
     * 128: more is taken as 128, so that no message can overflow the stack
     * of the thread that reads it.
     */
    size_t max_depth;
    /**
     * How long a pool makes a caller wait for a connection, in
     * milliseconds. 0: until 30 seconds pass without any coming back;
     * negative: for as long as it takes. `KMIP_NO_WAIT`, from 1.5.0 on: it
     * does not wait, and fails at once.
     */
    int64_t pool_wait_ms;
    /**
     * *Username* of a credential sent with every request.
     */
    const char *username;
    /**
     * Its *Password*.
     */
    const char *password;
    /**
     * The products the server is.
     */
    kmip_vendor_list vendors;
    /**
     * `KMIP_EXTENSION_NAMES_*`.
     */
    uint32_t extension_names;
    /**
     * `KMIP_ENUMERATION_NAMES_*`.
     */
    uint32_t enumeration_names;
    /**
     * `KMIP_UNREADABLE_ATTRIBUTES_*`.
     */
    uint32_t unreadable_attributes;
    /**
     * When to send again. Null: once, the operations that only read.
     */
    const kmip_retry *retry;
    /**
     * `KMIP_CONNECTION_*`.
     */
    uint32_t connection;
    /**
     * A function told what the client does.
     */
    kmip_trace_function trace;
    /**
     * What that function is given as its first argument.
     */
    void *trace_user;
    /**
     * The passphrase of the private key of `key_file` or `key_pem`, if it
     * is encrypted. Null, the default: an encrypted key fails with
     * `KMIP_STATUS_CONFIGURATION`; the library never asks for it on the
     * terminal. A PKCS #12 archive has `pkcs12_password` instead.
     */
    const char *key_passphrase;
    /**
     * `KMIP_TAG_NAMES_*`: how the tags of KMIP are written in JSON and
     * XML. 0: what the profile says, or by name.
     */
    uint32_t tag_names;
    /**
     * `KMIP_MASK_NAMES_*`: how masks are written in JSON and XML. 0: what
     * the profile says, or by the names of their bits.
     */
    uint32_t mask_names;
    /**
     * `KMIP_JSON_NUMBERS_*`: how numbers are written in JSON. 0: what the
     * profile says, or as JSON numbers.
     */
    uint32_t json_numbers;
    /**
     * `KMIP_JSON_DATE_TIMES_*`: how Date-Time values are written in JSON.
     * 0: what the profile says, or as text.
     */
    uint32_t json_date_times;
    /**
     * `KMIP_STRUCTURE_TYPES_*`: whether structures are written with their
     * type in JSON and XML. 0: what the profile says, or without.
     */
    uint32_t structure_types;
    /**
     * `KMIP_XML_NAMESPACE_*`: whether an XML message is in KMIP's
     * namespace. 0: what the profile says, or not.
     */
    uint32_t xml_namespace;
    /**
     * `KMIP_TEXT_READING_*`: how strictly a response in JSON or XML is
     * read. 0: what the profile says, or leniently.
     */
    uint32_t text_reading;
    /**
     * `KMIP_NEGOTIATION_*`: what the agreement on the version of KMIP
     * makes of an answer it cannot read. 0: what the profile says, or a
     * refusal of that version.
     */
    uint32_t negotiation;
    /**
     * The server's profile: the product (`"Cosmian KMS"`), with
     * `profile_version`. Its settings apply where these options say
     * nothing (0), and the product is told as `vendors` would. Null: no
     * profile, the standard. See `kmip_profile_check`.
     */
    const char *profile_product;
    /**
     * The version of the product of `profile_product`: `"5.30.0"`. A
     * version the profile was not prepared for fails with
     * `KMIP_STATUS_INVALID_ARGUMENT`, naming the versions it knows.
     */
    const char *profile_version;
    /**
     * Keeps the start of an answer that arrived whole and cannot be read
     * (TTLV that is not valid, JSON or XML that is not KMIP) in the error,
     * where `kmip_error_unread_answer` gives it: up to this many bytes
     * (never more than `KMIP_UNREAD_ANSWER_MAX`, 1 MiB). 0, the default,
     * or negative: nothing, unless a call (`kmip_call`) says otherwise; no
     * profile sets it. The answer can hold secrets (keys, passwords): for
     * diagnosing a server only.
     */
    int64_t keep_unread_answer;
    /**
     * How `kmip_connect` tries again when it cannot open the first
     * connection (nothing listens yet, the TLS handshake fails, the
     * connection is lost while the version is agreed), and how long it
     * waits before each attempt; `also` means nothing here. Null, the
     * default: it does not try again, and the failure is its error. A
     * pool's clients connect the same way. `retry` covers the requests of
     * a client that is connected.
     */
    const kmip_retry *connect_retry;
    /**
     * The longest a whole exchange may take, in milliseconds: writing a
     * request and reading its whole response. 0: the default, 120 seconds,
     * so that a server that answers a few bytes at a time, each within
     * `timeout_ms`, cannot hold a call for ever. Negative: no bound beyond
     * `timeout_ms` for each read and write. When it passes, the call fails
     * with `KMIP_STATUS_TIMEOUT`, and is sent again as `retry` says.
     */
    int64_t exchange_timeout_ms;
    /**
     * `KMIP_IDENTIFIER_CHECK_*`: whether a response must be about the
     * object its request named. 0: the default, it must; no profile sets
     * it.
     */
    uint32_t identifier_check;
    /**
     * `KMIP_TLS_1_2` or `KMIP_TLS_1_3`: the newest TLS offered, to see
     * whether a server accepts an older one. 0: the newest OpenSSL has.
     * Older than `minimum_tls_version` fails with
     * `KMIP_STATUS_CONFIGURATION` when connecting.
     */
    uint32_t maximum_tls_version;
    /**
     * A function asked about every request message before it leaves: to
     * send it, refuse it (the call fails with `KMIP_STATUS_REFUSED` and
     * nothing is sent) or send it with fields added. Null, the default:
     * nothing is asked, and what the program wrote is sent. Every client
     * of a pool asks it. See `kmip_request_hook`.
     */
    kmip_request_hook request_hook;
    /**
     * What that function is given as its first argument.
     */
    void *request_hook_user;
    /**
     * The key exchange groups to offer, in order of preference, in
     * OpenSSL's syntax: `"X25519MLKEM768:x25519"`. Null: OpenSSL's list.
     * A hybrid post-quantum group needs OpenSSL 3.5 or later; one this
     * OpenSSL does not have fails with `KMIP_STATUS_CONFIGURATION` when
     * connecting. `kmip_client_copy_tls_detail` says which one TLS agreed
     * on.
     */
    const char *groups;
    /**
     * More credentials sent with every request, after that of `username`:
     * *Credential* structures built with `kmip_item_*`, of any type
     * (device, attestation, one-time password, ticket...). Every
     * connection has them: those of a pool, synchronous or asynchronous,
     * and those opened again. They are copied, and the copies erased when
     * freed; the caller frees its items. One that is not a credential of
     * any version of `versions` fails with `KMIP_STATUS_INVALID_ARGUMENT`.
     */
    kmip_item_list credentials;
    /**
     * Fields of the header of every request, but those that agree on the
     * version. Null: none. It is copied.
     */
    const kmip_header_fields *header_fields;
    /**
     * The signature algorithms of the TLS handshake, in order of
     * preference, by the names OpenSSL gives them:
     * `"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"`. They are those the
     * server may sign with, and those this client signs with if it has a
     * certificate; TLS announces them for the signatures of the
     * certificates too. Null: OpenSSL's list. `mldsa87` and its like need
     * OpenSSL 3.5 or later; a name this OpenSSL does not have fails with
     * `KMIP_STATUS_CONFIGURATION` when connecting, and the message says
     * which.
     */
    const char *signature_algorithms;
    /**
     * A PEM file with the certificate revocation lists (CRL) that say
     * whether the server's certificate, or one of its chain, was revoked:
     * one of each authority of the chain, the root's included, one after
     * another. Null: nothing is checked. With a file, a certificate that
     * was revoked does not connect, and neither does one whose authority
     * has no list in it, or one out of date or signed by somebody else. The file
     * is read again for each connection that is opened; the library never
     * downloads a list. A file that cannot be read, or that has no list, or
     * something else in PEM, fails with `KMIP_STATUS_CONFIGURATION` when connecting. With
     * `insecure_skip_verification` nothing is checked.
     */
    const char *crl_file;
    /**
     * The version of KMIP to speak (`KMIP_VERSION_*`), without asking the
     * server whether it has it: one that does not refuses the first request.
     * 0: one of `versions` is agreed on. With this, `versions` does nothing.
     * From 1.5.0 on.
     */
    uint32_t version;
    /**
     * More files with certificate authorities, in PEM: those of all of them, of
     * `ca_file` and of `ca_pem` are trusted. None by default. A null text in the
     * list is refused. From 1.5.0 on.
     */
    kmip_text_list ca_files;
    /**
     * The revocation lists of `crl_file` as PEM bytes: one or several, one after
     * another. With `crl_file` too, the lists of both count. They are those of
     * the client, or of the pool, for as long as it lives: with new ones the program
     * makes another. From 1.5.0 on.
     */
    kmip_bytes crl_pem;
    /**
     * The most items a message may have, counting each structure and each
     * field: an item takes 8 bytes of a message and up to some 180 of memory
     * once it is read. 0: the default, 262,144, or one for each 64 bytes of
     * `max_message_size` if that is more. From 1.6.0 on.
     */
    size_t max_message_items;
    /**
     * Make a whole TLS handshake for every connection. false: the
     * connections of a client, or of a pool, after the first offer the server a
     * TLS session of the ones before, for five minutes at most, and the
     * handshake is shorter. A session is only for the same server and these
     * same options, and with a list of revoked certificates none is offered. From
     * 1.6.0 on.
     */
    bool disable_tls_session_reuse;
    /**
     * Take by its *Common Name* a certificate that has no host name in its
     * *Subject Alternative Name*, for a server with an old one. `false`: the name
     * of the server is looked for only in the second, as RFC 9525 says, and such a
     * certificate fails with `KMIP_STATUS_TLS`, and the message says so. From 2.0.0
     * on.
     */
    bool allow_common_name;
    /**
     * More files with revocation lists, in PEM, each read again when the client
     * connects: those of all of them, of `crl_file` and of `crl_pem` count. None by
     * default. A null text in the list is refused. From 1.6.0 on.
     */
    kmip_text_list crl_files;
} kmip_options;

/** A `kmip_options` with nothing set. */
#ifdef __cplusplus
#define KMIP_OPTIONS_INIT \
    ([] { kmip_options value = kmip_options(); value.size = sizeof(kmip_options); return value; }())
#else
#define KMIP_OPTIONS_INIT { .size = sizeof(kmip_options) }
#endif

/**
 * KMIP 2.0.
 */
#define KMIP_VERSION_2_0 0x0200u

/**
 * KMIP 2.1.
 */
#define KMIP_VERSION_2_1 0x0201u

/**
 * KMIP 3.0.
 */
#define KMIP_VERSION_3_0 0x0300u

/**
 * Do not wait: for a wait in milliseconds where 0 is one not given and any
 * other negative number is for as long as it takes. Only the settings whose
 * documentation names it take it so. From 1.5.0 on.
 */
#define KMIP_NO_WAIT INT64_MIN

/**
 * As long as it takes, in the times of a `kmip_wait`, where a negative is a time that
 * has ended. From 2.0.0 on.
 */
#define KMIP_NO_LIMIT INT64_MAX

/**
 * TLS 1.2.
 */
#define KMIP_TLS_1_2 12u

/**
 * TLS 1.3.
 */
#define KMIP_TLS_1_3 13u

/**
 * A vendor's tags and values are written by name in JSON and XML.
 */
#define KMIP_EXTENSION_NAMES_BY_NAME 1u

/**
 * A vendor's tags and values are written as numbers (the default: what
 * the profiles say).
 */
#define KMIP_EXTENSION_NAMES_HEXADECIMAL 2u

/**
 * Enumeration values are written by name in JSON and XML (the default).
 */
#define KMIP_ENUMERATION_NAMES_BY_NAME 1u

/**
 * Enumeration values are written as numbers.
 */
#define KMIP_ENUMERATION_NAMES_HEXADECIMAL 2u

/**
 * The tags of KMIP are written by name in JSON and XML (the default).
 */
#define KMIP_TAG_NAMES_BY_NAME 1u

/**
 * The tags of KMIP are written as numbers, in hexadecimal.
 */
#define KMIP_TAG_NAMES_HEXADECIMAL 2u

/**
 * Masks are written by the names of their bits in JSON and XML (the
 * default).
 */
#define KMIP_MASK_NAMES_BY_NAME 1u

/**
 * Masks are written as their numbers.
 */
#define KMIP_MASK_NAMES_NUMBER 2u

/**
 * Numbers are JSON numbers and booleans (the default).
 */
#define KMIP_JSON_NUMBERS_NUMBER 1u

/**
 * Numbers are hexadecimal strings in JSON.
 */
#define KMIP_JSON_NUMBERS_HEXADECIMAL 2u

/**
 * Date-Time values are ISO 8601 text in JSON (the default).
 */
#define KMIP_JSON_DATE_TIMES_TEXT 1u

/**
 * Date-Time values are hexadecimal strings in JSON.
 */
#define KMIP_JSON_DATE_TIMES_HEXADECIMAL 2u

/**
 * Structures are written without their type (the default).
 */
#define KMIP_STRUCTURE_TYPES_OMITTED 1u

/**
 * Structures are written with their type.
 */
#define KMIP_STRUCTURE_TYPES_WRITTEN 2u

/**
 * XML messages are in no namespace (the default).
 */
#define KMIP_XML_NAMESPACE_OMITTED 1u

/**
 * XML messages are in KMIP's namespace, `urn:oasis:tc:kmip:xmlns`.
 */
#define KMIP_XML_NAMESPACE_WRITTEN 2u

/**
 * JSON and XML are read with two forms the Profiles do not define: names
 * that differ only in underscores or in upper and lower case, and short
 * hexadecimal numbers (the default).
 */
#define KMIP_TEXT_READING_LENIENT 1u

/**
 * JSON and XML are read only in the forms the Profiles define.
 */
#define KMIP_TEXT_READING_STRICT 2u

/**
 * An answer to Discover Versions that cannot be read is a refusal of its
 * version, and the next one is tried (the default).
 */
#define KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL 1u

/**
 * Only a refusal is: an answer that cannot be read ends the agreement.
 */
#define KMIP_NEGOTIATION_ONLY_REFUSALS 2u

/**
 * The most bytes of an answer that cannot be read an error keeps
 * (`keep_unread_answer` of `kmip_options`, `kmip_call`, `kmip_settings`):
 * 1 MiB. A larger number keeps this many.
 */
#define KMIP_UNREAD_ANSWER_MAX 1048576u

/**
 * A response about another object than the one its request named (its
 * *Unique Identifier* is not the request's) fails with
 * `KMIP_STATUS_INVALID_RESPONSE` (the default): what KMIP says the
 * responses to Get, Activate, Revoke, Destroy, Encrypt, Decrypt, Sign and
 * the other operations on one object are. Nothing changes on the wire.
 */
#define KMIP_IDENTIFIER_CHECK_MATCH 1u

/**
 * The identifier of a response is not compared, for a server known to
 * write identifiers in a form of its own.
 */
#define KMIP_IDENTIFIER_CHECK_OFF 2u

/**
 * A response with an attribute the library cannot read is an error (the
 * default).
 */
#define KMIP_UNREADABLE_ATTRIBUTES_FAIL 1u

/**
 * Such attributes are set apart in `unread_attributes` and the rest is
 * read.
 */
#define KMIP_UNREADABLE_ATTRIBUTES_KEEP 2u

/**
 * One connection, kept open between requests (the default).
 */
#define KMIP_CONNECTION_PERSISTENT 1u

/**
 * A new connection for each request.
 */
#define KMIP_CONNECTION_PER_REQUEST 2u

/**
 * The client sent a request.
 */
#define KMIP_EVENT_REQUEST 1u

/**
 * The client received a response.
 */
#define KMIP_EVENT_RESPONSE 2u

/**
 * The client connects again.
 */
#define KMIP_EVENT_RECONNECTING 3u

/**
 * The client sends a request again, or tries again to connect
 * (`kmip_options.connect_retry`).
 */
#define KMIP_EVENT_RETRYING 4u

/**
 * An operation failed.
 */
#define KMIP_EVENT_FAILED 5u

/**
 * A call ended, well or not: one for each call, after its
 * `KMIP_EVENT_FAILED` if it failed. From 1.2.0 on.
 */
#define KMIP_EVENT_CALL 6u

/**
 * A call waited for a connection of a pool that had them all in use.
 * From 1.2.0 on.
 */
#define KMIP_EVENT_POOL_WAITED 7u

/**
 * Sends the request a request hook was asked about as it is. It is what a
 * hook that says nothing means, unless `kmip_request_hook_answered` called it,
 * which takes that for a refusal. Only during the call of the hook.
 */
kmip_status kmip_verdict_send(kmip_verdict *verdict, kmip_error **error);

/**
 * A request hook (`kmip_request_hook`) that asks another one and refuses the
 * request if that one says nothing: it has to call `kmip_verdict_send`,
 * `kmip_verdict_refuse` or `kmip_verdict_fill`. For a hook written in a
 * language where a function that C calls can end before its first line, as
 * with the exception of a signal: the request would be sent without having
 * been judged.
 *
 * It is given in place of the hook, with a `user` that points to the hook,
 * which is called with that same `user`: a structure whose first field is the
 * `kmip_request_hook` has the rest of what it needs. It must stay valid as
 * long as the hook. From 1.6.0 on.
 */
void kmip_request_hook_answered(
    void *user,
    const uint8_t *message,
    size_t len,
    kmip_verdict *verdict);

/**
 * Refuses the request a request hook was asked about: the call fails with
 * `KMIP_STATUS_REFUSED`, whose message carries `reason` (UTF-8, required),
 * and nothing is sent. Only during the call of the hook.
 */
kmip_status kmip_verdict_refuse(kmip_verdict *verdict, const char *reason, kmip_error **error);

/**
 * Sends, in place of the request a request hook was asked about, the
 * request message `message` (TTLV, `len` bytes, read before this returns):
 * the same message with fields added. Only its batch items are taken, and
 * they may only add to what the program wrote; anything else fails the
 * call with `KMIP_STATUS_REFUSED`. A message that is not a KMIP request
 * fails here with `KMIP_STATUS_INVALID_ARGUMENT`, and the request is then
 * refused, not sent as it was. Only during the call of the hook.
 */
kmip_status kmip_verdict_fill(
    kmip_verdict *verdict,
    const uint8_t *message,
    size_t len,
    kmip_error **error);

/**
 * Whether the library has a profile for `product` (`"Cosmian KMS"`) at
 * `version` (`"5.30.0"`): `KMIP_STATUS_OK` if it has, an error that names
 * the products or the versions it knows if not. For a program that reads
 * which server it talks to from its configuration, to say so before it
 * connects; `kmip_options.profile_product` and `profile_version` use it.
 */
kmip_status kmip_profile_check(const char *product, const char *version, kmip_error **error);

/**
 * The settings of a connection, a call or a profile as one value: what a
 * program reads from its configuration, gives to a client already
 * connected (`kmip_client_set_settings`) or reads back
 * (`kmip_client_settings`, `kmip_profile_settings`). Each field is the field
 * of `kmip_options` and `kmip_call` of the same name, with the same
 * constants; 0 says nothing about it, and the next level decides (a call,
 * then the connection, then its profile, then the standard:
 * docs/profiles.md). The agreement on the version (`negotiation`) is not
 * here: it is made once, when the connection opens. `keep_unread_answer`
 * is for diagnosing, not for a server: no profile sets it.
 */
typedef struct kmip_settings {
    /**
     * `sizeof(kmip_settings)`: set by `KMIP_SETTINGS_INIT`. In a structure
     * the library fills, it writes only the fields that fit in it.
     */
    size_t size;
    /**
     * `KMIP_TAG_NAMES_*`.
     */
    uint32_t tag_names;
    /**
     * `KMIP_ENUMERATION_NAMES_*`.
     */
    uint32_t enumeration_names;
    /**
     * `KMIP_MASK_NAMES_*`.
     */
    uint32_t mask_names;
    /**
     * `KMIP_EXTENSION_NAMES_*`.
     */
    uint32_t extension_names;
    /**
     * `KMIP_JSON_NUMBERS_*`.
     */
    uint32_t json_numbers;
    /**
     * `KMIP_JSON_DATE_TIMES_*`.
     */
    uint32_t json_date_times;
    /**
     * `KMIP_STRUCTURE_TYPES_*`.
     */
    uint32_t structure_types;
    /**
     * `KMIP_XML_NAMESPACE_*`.
     */
    uint32_t xml_namespace;
    /**
     * `KMIP_TEXT_READING_*`.
     */
    uint32_t text_reading;
    /**
     * `KMIP_UNREADABLE_ATTRIBUTES_*`.
     */
    uint32_t unreadable_attributes;
    /**
     * The most bytes of an answer that cannot be read kept in the error
     * (`kmip_error_unread_answer`); negative: none. It can hold secrets.
     */
    int64_t keep_unread_answer;
    /**
     * `KMIP_IDENTIFIER_CHECK_*`.
     */
    uint32_t identifier_check;
} kmip_settings;

/** A `kmip_settings` with nothing set. */
#ifdef __cplusplus
#define KMIP_SETTINGS_INIT \
    ([] { kmip_settings value = kmip_settings(); value.size = sizeof(kmip_settings); return value; }())
#else
#define KMIP_SETTINGS_INIT { .size = sizeof(kmip_settings) }
#endif

/**
 * One setting of a profile, with why the profile sets it: the fields of the
 * note of `INTEROP` the library keeps with it (docs/interop.md). The
 * library makes it, and every text in it, once, and never frees them; a
 * later release may add fields at its end.
 */
typedef struct kmip_profile_entry {
    /**
     * `sizeof(kmip_profile_entry)` of the library that made it: a field
     * that does not fit in it is not there (a program built with a newer
     * header than the library reads a field only if `offsetof` it is below
     * `size`).
     */
    size_t size;
    /**
     * The setting, as `kmip_options` and docs/profiles.md name it:
     * `"mask_names"`, `"negotiation"`...
     */
    const char *setting;
    /**
     * The value the profile gives it: the constant of that setting
     * (`KMIP_MASK_NAMES_NUMBER`).
     */
    uint32_t value;
    /**
     * The name of that value, as docs/profiles.md writes it: `"Number"`.
     */
    const char *value_name;
    /**
     * The first version of the product that needs it: `"5.30.0"`.
     */
    const char *since;
    /**
     * The last version that needs it, or null if the later ones the
     * profile knows need it too.
     */
    const char *until;
    /**
     * When the behaviour of the server was observed, `YYYY-MM-DD`.
     */
    const char *date;
    /**
     * What the client does with the setting that it would not do without.
     */
    const char *change;
    /**
     * What the server does, as observed.
     */
    const char *reason;
    /**
     * What the specification or the KMIP Profiles say, with the section.
     */
    const char *standard;
    /**
     * What shows it: the test that shows what the setting does without the
     * server, or the request that measured it.
     */
    const char *tested;
} kmip_profile_entry;

/**
 * How a request was written that the server refused (`kmip_error_sent`):
 * what tells whether a setting of the connection may be why. The library
 * makes it, and it belongs to the error; a later release may add fields at
 * its end.
 */
typedef struct kmip_sent {
    /**
     * `sizeof(kmip_sent)` of the library that made it: a field that does not
     * fit in it is not there.
     */
    size_t size;
    /**
     * The operation refused (`KMIP_OPERATION_*`, or the number of a
     * vendor's); 0 if it is not known.
     */
    uint32_t operation;
    /**
     * The encoding of the connection (`KMIP_ENCODING_*`).
     */
    uint32_t encoding;
    /**
     * The settings that wrote the request: the call's, then the
     * connection's, then its profile's. 0 where none says anything: the
     * standard's.
     */
    const kmip_settings *settings;
    /**
     * The profile of the connection, or null if it has none.
     */
    const kmip_profile *profile;
} kmip_sent;

/** A `kmip_sent` with nothing set. */
#ifdef __cplusplus
#define KMIP_SENT_INIT \
    ([] { kmip_sent value = kmip_sent(); value.size = sizeof(kmip_sent); return value; }())
#else
#define KMIP_SENT_INIT { .size = sizeof(kmip_sent) }
#endif

/**
 * How the request that the server refused was written: its operation, the
 * encoding, the settings in use and the profile. Null if the error is not a
 * refusal of the server (`KMIP_STATUS_SERVER`), or if the library did not
 * write the request. It belongs to the error. From 1.6.0 on.
 */
const kmip_sent *kmip_error_sent(const kmip_error *error);

/**
 * How many profiles the library has, built in and loaded: one per
 * product and version each was prepared for.
 */
size_t kmip_profile_count(void);

/**
 * The profile at `index` (from 0 to `kmip_profile_count() - 1`), or null
 * beyond. For a program that lists them, or shows what each sets and why.
 */
const kmip_profile *kmip_profile_at(size_t index);

/**
 * The profile of `product` (`"Cosmian KMS"`, in any case, or its name,
 * in lower case with `_` between its words, `"cosmian_kms"`) at `version` (`"5.30.0"`), as
 * `kmip_profile_check` finds it: `profile` receives it, or the error names
 * the products or the versions the library knows.
 */
kmip_status kmip_profile_find(
    const char *product,
    const char *version,
    const kmip_profile **profile_out,
    kmip_error **error);

/**
 * The product of the profile, as people call it: `"Cosmian KMS"`. Null if
 * `profile` is null.
 */
const char *kmip_profile_product(const kmip_profile *profile);

/**
 * The product's name in lower case with `_` between its words, which
 * `kmip_profile_find` also accepts, and which is the name of the
 * profile's function in Rust if it is built in: `"cosmian_kms"`. Null if
 * `profile` is null.
 */
const char *kmip_profile_name(const kmip_profile *profile);

/**
 * The version of the product: `"5.30.0"`. Null if `profile` is null.
 */
const char *kmip_profile_version(const kmip_profile *profile);

/**
 * The product whose extensions a connection with this profile is told, as
 * `kmip_vendor.product` names it (`"Cosmian KMS"`), at the profile's
 * version; null if the library has no extensions of the product, or if
 * `profile` is null.
 */
const char *kmip_profile_vendor(const kmip_profile *profile);

/**
 * How many settings the profile sets; 0 if `profile` is null.
 */
size_t kmip_profile_entry_count(const kmip_profile *profile);

/**
 * The setting at `index` (from 0 to `kmip_profile_entry_count - 1`), with
 * why the profile sets it, or null beyond. It lives as long as the
 * program.
 */
const kmip_profile_entry *kmip_profile_entry_at(const kmip_profile *profile, size_t index);

/**
 * Where what the profile sets was measured: the `source` of its file, as
 * its author wrote it (for Cosmian KMS, the reports of its verification).
 * Null if `profile` is null.
 */
const char *kmip_profile_source(const kmip_profile *profile);

/**
 * Whether the profile is built into the library (true) or was loaded from
 * a file or a text (`kmip_profile_load_file`); false if `profile` is null.
 */
bool kmip_profile_built_in(const kmip_profile *profile);

/**
 * The version of the product is the *Server Version* the server gives,
 * `major.minor.patch`.
 */
#define KMIP_VERSION_FROM_SERVER_VERSION 1u

/**
 * How a server says it is the product of a profile, in its answer to
 * *Query* (`kmip_profile_identifies`): what `kmip_profile_detect` compares,
 * each text without regard to case. A later release may add fields at its
 * end.
 */
typedef struct kmip_profile_identity {
    /**
     * `sizeof(kmip_profile_identity)`: set by `KMIP_PROFILE_IDENTITY_INIT`.
     * The library writes only the fields that fit in it.
     */
    size_t size;
    /**
     * The *Vendor Identification* the server gives: `"cosmian"`.
     */
    const char *vendor_identification;
    /**
     * The *Server Name* of its *Server Information*, or null if the profile
     * does not compare it: `"Cosmian KMS"`.
     */
    const char *server_name;
    /**
     * The *Product Name* of its *Server Information*, or null if the
     * profile does not compare it.
     */
    const char *product_name;
    /**
     * Where the version of the product is read (`KMIP_VERSION_FROM_*`).
     */
    uint32_t version_from;
} kmip_profile_identity;

/** A `kmip_profile_identity` with nothing set. */
#ifdef __cplusplus
#define KMIP_PROFILE_IDENTITY_INIT \
    ([] { kmip_profile_identity value = kmip_profile_identity(); value.size = sizeof(kmip_profile_identity); return value; }())
#else
#define KMIP_PROFILE_IDENTITY_INIT { .size = sizeof(kmip_profile_identity) }
#endif

/**
 * Fills `identity` (from `KMIP_PROFILE_IDENTITY_INIT`) with how a server
 * says it is the product of `profile`, with texts that live as long as the
 * program. False, and `identity` as it was, if the profile does not say
 * (it cannot be detected), or if `profile` or `identity` is null.
 */
bool kmip_profile_identifies(const kmip_profile *profile, kmip_profile_identity *identity);

/**
 * Loads the server profile in the file `path` (docs/profiles/format.md),
 * for the rest of the program: from then on `kmip_profile_find`,
 * `kmip_profile_at`, `kmip_options.profile_product`, the detection and the
 * hints know it. With `version` (`"1.2.0"`), `profile` receives the
 * profile at that version, which lives as long as the program; with null,
 * it is only loaded and `profile` may be null.
 *
 * The same profile loaded again is the one loaded first. The file is
 * refused, with its line and key in the message of the error
 * (`KMIP_STATUS_INVALID_ARGUMENT`), if it is not in the format, if it sets
 * what a profile never sets (TLS, credentials, the server's address,
 * `identifier_check`, `keep_unread_answer`), if it says something else
 * than a profile the library has for the same product and version (but for
 * a built-in one that sets nothing: the one loaded wins), or if
 * the program has loaded as many as it may (256). A `version` the file
 * does not have fails with the same status, and leaves the profile loaded
 * at the versions it has; a `version` that is not UTF-8, or one with
 * `profile` null, fails with it before anything is loaded. Safe from any
 * thread.
 */
kmip_status kmip_profile_load_file(
    const char *path,
    const char *version,
    const kmip_profile **profile,
    kmip_error **error);

/**
 * Loads a server profile from its text, as `kmip_profile_load_file` does
 * from a file: for a program that keeps its profiles elsewhere.
 */
kmip_status kmip_profile_load_text(
    const char *text,
    const char *version,
    const kmip_profile **profile,
    kmip_error **error);

/**
 * Checks the text of a profile as `kmip_profile_load_text` would, without
 * loading it: `KMIP_STATUS_OK`, or the error says where and what is
 * wrong. It does not compare it with the profiles the library has.
 */
kmip_status kmip_profile_validate(const char *text, kmip_error **error);

/**
 * Fills `settings` (from `KMIP_SETTINGS_INIT`) with what the profile sets:
 * 0 where it says nothing.
 */
kmip_status kmip_profile_settings(
    const kmip_profile *profile,
    kmip_settings *settings,
    kmip_error **error);

/**
 * Fills `naming` with how a client with these settings writes and reads JSON
 * and XML, for a codec (`kmip_item_encode`...) or a listener
 * (`kmip_listener_options.naming`) that should do as it does: `settings` are
 * those of the client (`kmip_client_settings`), and what they do not say is
 * the standard's. All of `naming` is written but its `vendors`, which stay as
 * they were: the products are not in the settings. From 1.6.0 on.
 */
kmip_status kmip_settings_naming(
    const kmip_settings *settings,
    kmip_naming *naming,
    kmip_error **error);

/**
 * What the profile says of the agreement on the version of KMIP
 * (`KMIP_NEGOTIATION_*`); 0 if it says nothing, or if `profile` is null.
 */
uint32_t kmip_profile_negotiation(const kmip_profile *profile);

/**
 * Checks the TLS settings of `options` without connecting: it reads the files
 * and gives everything to OpenSSL, as `kmip_connect` would, and keeps
 * nothing. `KMIP_STATUS_OK`, or `KMIP_STATUS_CONFIGURATION` with which one is wrong in
 * `kmip_error_values.setting`; or `KMIP_STATUS_INVALID_ARGUMENT`, and no `setting`, for
 * what these functions do not take: a certificate without its key, a number that is not
 * one of `KMIP_TLS_*`. Nothing is sent and no name is looked up: `host` and
 * the fields that are not of TLS are not looked at. Whether the server accepts them only
 * connecting says. A private key that OpenSSL reads from a device, with a provider
 * of its own, is asked for: its module is loaded, and may log in. From 1.5.0 on.
 */
kmip_status kmip_options_check_tls(const kmip_options *options, kmip_error **error);

/**
 * Connects to a server: TLS, and unless the options name one version, the
 * agreement on the version of KMIP. `client` receives the connection, to
 * free with `kmip_client_free`.
 */
kmip_status kmip_connect(const kmip_options *options, kmip_client **client, kmip_error **error);

/**
 * Closes a connection, or gives it back to its pool. Null is accepted.
 *
 * What was changed on a client of a pool (`kmip_client_set_trace`,
 * `kmip_client_add_credential`, `kmip_client_add_vendor`,
 * `kmip_client_set_settings`)
 * ends here: the pool lends the
 * connection again as it makes them, and a trace function set on it is not
 * called after this returns.
 */
void kmip_client_free(kmip_client *client);

/**
 * The version of KMIP the client speaks (`KMIP_VERSION_*`); 0 if `client`
 * is null. Any thread may call it, also while another uses the client.
 */
uint32_t kmip_client_version(kmip_client *client);

/**
 * The TLS version of the connection, as OpenSSL names it (`"TLSv1.3"`):
 * for `kmip_client_copy_tls_detail`.
 */
#define KMIP_TLS_DETAIL_VERSION 1u

/**
 * The cipher suite, by its OpenSSL name (`"TLS_AES_256_GCM_SHA384"`).
 */
#define KMIP_TLS_DETAIL_CIPHER_SUITE 2u

/**
 * The key exchange group, by its name in the IANA registry of TLS
 * Supported Groups (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`), the
 * name `kmip_options.groups` takes; a group without a name there is its
 * number (`"0x11ee"`).
 */
#define KMIP_TLS_DETAIL_GROUP 3u

/**
 * What TLS agreed on for the connection the client has open, as text for
 * the caller to free with `kmip_string_free`: `detail` is one of
 * `KMIP_TLS_DETAIL_*`. Over HTTPS, that of the last connection opened;
 * with `KMIP_CONNECTION_PER_REQUEST`, that of the last one closed after its
 * request.
 * Null when no connection is open (after a failure, until the next request
 * opens another), when the transport is not TLS, when the key exchange used
 * no group (TLS 1.2 with RSA key transport or finite-field Diffie-Hellman),
 * or when `detail` is not one of those.
 */
char *kmip_client_copy_tls_detail(kmip_client *client, uint32_t detail);

/**
 * What TLS agreed on for the connection the client has open, all of it at
 * once: its version, cipher suite and key exchange group, as
 * `kmip_client_copy_tls_detail` says each. The three are of one connection:
 * asked for one by one, a transport of the caller that connects again between
 * two of them may answer of two. Each text is for the caller to free with
 * `kmip_string_free`, and null when it is not known (a key exchange may use no
 * group); a place that is null is not written. False, with the three null,
 * when no connection is open, when the transport is not TLS or if `client` is
 * null. From 1.6.0 on.
 */
bool kmip_client_copy_tls_details(
    kmip_client *client,
    char **version,
    char **cipher_suite,
    char **group);

/**
 * Adds a credential sent with every request from now on: a *Credential*
 * structure built with `kmip_item_*`. For one the program has from the
 * start, `credentials` of `kmip_options`; this is for one it gets later,
 * such as the ticket of a *Login*.
 */
kmip_status kmip_client_add_credential(
    kmip_client *client,
    const kmip_item *credential,
    kmip_error **error);

/**
 * Stops sending a credential added with `kmip_client_add_credential` or
 * given in `kmip_options`: every one equal to `credential` is removed.
 * `removed`, if not null, receives whether there was one. For the ticket of
 * a *Login* after *Logout*, or a credential that changed.
 */
kmip_status kmip_client_remove_credential(
    kmip_client *client,
    const kmip_item *credential,
    bool *removed,
    kmip_error **error);

/**
 * Tells the client one more product the server is, so that a request
 * using something its version does not have fails without being sent.
 * It also gives the names the product uses in JSON and XML: from now on
 * every exchange writes and reads them so, as a vendor of `kmip_options`
 * does from the start.
 */
kmip_status kmip_client_add_vendor(
    kmip_client *client,
    const kmip_vendor *vendor,
    kmip_error **error);

/**
 * Changes the settings of the connection from now on: what `settings` says
 * over what the client had (its `kmip_options`, their profile, and what it
 * was told since); a field that is 0 leaves that setting as it was. A call
 * (`kmip_call`) still comes before them. They apply to the requests that
 * start after this returns, and to the connections the client opens again.
 *
 * Like every function that takes a client, not while another thread uses
 * it. On a client of a pool (`kmip_pool_acquire`) they last until it is freed:
 * the pool lends the connection again with its own options. A `kmip_pool`
 * has no settings to change once made: its threads share them; a request
 * that needs others says so in its `kmip_call`. Those of an asynchronous
 * pool are changed with `kmip_async_pool_set_settings`.
 */
kmip_status kmip_client_set_settings(
    kmip_client *client,
    const kmip_settings *settings,
    kmip_error **error);

/**
 * Fills `settings` (from `KMIP_SETTINGS_INIT`) with the settings of the
 * connection: what it was told, and what its profile says where it was not
 * told anything; 0 where neither says anything, which is the standard.
 */
kmip_status kmip_client_settings(
    kmip_client *client,
    kmip_settings *settings,
    kmip_error **error);

/**
 * Sets the function told what the client does from now on.
 */
kmip_status kmip_client_set_trace(
    kmip_client *client,
    kmip_trace_function trace,
    void *user,
    kmip_error **error);

/**
 * Sets the function asked about every request message from now on
 * (`kmip_options.request_hook`); null stops asking, and every request is
 * sent as the program wrote it.
 */
kmip_status kmip_client_set_request_hook(
    kmip_client *client,
    kmip_request_hook hook,
    void *user,
    kmip_error **error);

/**
 * A pool of at most `size` connections, opened as they are needed.
 */
kmip_status kmip_pool_new(
    const kmip_options *options,
    size_t size,
    kmip_pool **pool,
    kmip_error **error);

/**
 * Takes a connection of the pool, waiting for one if all are in use (as
 * long as `pool_wait_ms` says). It is a client like any other; freeing it
 * gives it back.
 */
kmip_status kmip_pool_acquire(
    const kmip_pool *pool_pointer,
    kmip_client **client,
    kmip_error **error);

/**
 * The same without waiting: if every connection is in use, `client`
 * receives null and the call succeeds.
 */
kmip_status kmip_pool_try_acquire(
    const kmip_pool *pool_pointer,
    kmip_client **client,
    kmip_error **error);

/**
 * Called when what a `kmip_pool_turn` waits for has come, with the `user` given
 * with it.
 */
typedef void (*kmip_turn_told)(void *);

/**
 * `kmip_pool_acquire` in two parts, for a program with a loop of its own, which must not
 * wait in a thread: this takes a turn, in the same queue as every other call, and does
 * not wait. When `kmip_pool_turn_left_ms` gives 0, `kmip_pool_turn_take` has a connection
 * for it, or its error. Ask it at once, and when `told` is called or that time passes.
 *
 * `told` may be null. It is called from any thread, and not once
 * `kmip_pool_turn_take` or `kmip_pool_turn_free` have returned; it must not block nor
 * use the pool. From 2.0.0 on.
 */
kmip_status kmip_pool_turn_new(
    const kmip_pool *pool_pointer,
    kmip_turn_told told,
    void *user,
    kmip_pool_turn **turn,
    kmip_error **error);

/**
 * How many milliseconds the call may still wait: 0 once it has a connection or an
 * error, negative if it has no limit. 0 if `turn` is null.
 */
int64_t kmip_pool_turn_left_ms(const kmip_pool_turn *turn);

/**
 * The connection of the turn, as `kmip_pool_acquire` gives it, which may have to open it;
 * or its error. If it is not its turn yet, it waits. It frees the turn, whatever it
 * returns.
 */
kmip_status kmip_pool_turn_take(kmip_pool_turn *turn, kmip_client **client, kmip_error **error);

/**
 * Leaves the queue: a turn that is not to be taken. Null is accepted.
 */
void kmip_pool_turn_free(kmip_pool_turn *turn);

/**
 * How many connections the pool may have.
 */
size_t kmip_pool_size(const kmip_pool *pool_pointer);

/**
 * How many connections nobody is using. One that was closed, after a failure, a cancelled
 * request or each request, counts too: its next request opens it again.
 */
size_t kmip_pool_idle(const kmip_pool *pool_pointer);

/**
 * How many connections the pool has lent and not had back. From 1.2.0
 * on.
 */
size_t kmip_pool_in_use(const kmip_pool *pool_pointer);

/**
 * Closes the pool and the clients it lent, each after the call it is in,
 * which ends as it would have. May be called from any thread.
 *
 * Then `kmip_pool_acquire`, one that waits for a connection too, and every call
 * of a client lent before fail with `KMIP_STATUS_CONFIGURATION`, and nothing
 * is sent. The connections nobody uses are closed now, and that of each
 * client lent when it is freed. The clients and the pool are still to be
 * freed. Closing twice does nothing. Null is accepted. It does not wait for
 * the calls under way: `kmip_pool_close_and_wait` does. From 1.5.0 on.
 */
void kmip_pool_close_now(const kmip_pool *pool_pointer);

/**
 * `kmip_pool_close_now`, and waits until no request of the clients it lent is
 * under way. It does not wait for those clients to be freed. Not to be called
 * from a function that a request waits for (a trace, a request hook, a
 * `kmip_transport`): it would wait for itself. Null is accepted. From 1.6.0 on.
 */
void kmip_pool_close_and_wait(const kmip_pool *pool_pointer);

/**
 * Whether the pool was closed (`kmip_pool_close_now`, `kmip_pool_close_and_wait`).
 * True if `pool` is null. From 1.6.0 on.
 */
bool kmip_pool_is_closed(const kmip_pool *pool_pointer);

/**
 * Closes the pool, as `kmip_pool_close_now` does, and frees it. No other call may
 * be using the pool: where another thread may be, call `kmip_pool_close_now` first,
 * and this once that thread is done. A client it lent may be freed before or
 * after; until then its calls fail with `KMIP_STATUS_CONFIGURATION`. Null is
 * accepted.
 */
void kmip_pool_free(kmip_pool *pool);

/**
 * Gives the answer: one whole message, in TTLV or in the encoding the
 * transport says (`kmip_transport.encoding`). Without bytes
 * (`data` null) there is no answer, also if one was given before, and the
 * exchange fails.
 */
void kmip_reply_set(kmip_reply *reply, const uint8_t *data, size_t len);

/**
 * Says why there is no answer: the exchange fails, also if an answer was
 * given, with `KMIP_STATUS_CONNECTION`, and the transport is closed.
 * `message` is copied, and may be null. If nothing was sent and the
 * connection is as it was, `kmip_reply_fail_unsent`; to say another kind of
 * error, `kmip_reply_fail_with`.
 */
void kmip_reply_fail(kmip_reply *reply, const char *message);

/**
 * `kmip_reply_fail` with the kind of error the call fails with, as those of the
 * library's own connections: `KMIP_STATUS_TIMEOUT` (the time of
 * `limit_next_exchange` was over), `KMIP_STATUS_TLS` (the TLS handshake
 * failed, so that nothing was sent), `KMIP_STATUS_HTTP` or
 * `KMIP_STATUS_INVALID_RESPONSE`. Any other `status` is
 * `KMIP_STATUS_CONNECTION`. The transport is closed. From 1.6.0 on.
 */
void kmip_reply_fail_with(kmip_reply *reply, kmip_status status, const char *message);

/**
 * Says that nothing was sent, why, and that the connection is as it was: the
 * call fails with `KMIP_STATUS_CONFIGURATION`, `kmip_error_nothing_was_sent`
 * is true, and the transport is not closed, so that the next call uses it.
 * For what the transport finds wrong before it writes. `message` is copied,
 * and may be null. From 1.5.0 on.
 */
void kmip_reply_fail_unsent(kmip_reply *reply, const char *message);

/**
 * Gives the details: the version of TLS (`"TLSv1.3"`), its cipher suite and
 * its key exchange group, as `KMIP_TLS_DETAIL_*` say them. They are copied.
 * `cipher_suite` and `group` may be null; a null `version` says that there
 * are none. From 1.5.0 on.
 */
void kmip_tls_details_set(
    kmip_tls_details *details,
    const char *version,
    const char *cipher_suite,
    const char *group);

/**
 * A way of the caller's own to carry messages (a tunnel, a test double...).
 */
typedef struct kmip_transport {
    /**
     * `sizeof` this structure, from its `_INIT` macro: the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * Given to the functions as their first argument.
     */
    void *user;
    /**
     * Sends one request message (in TTLV, or in `encoding`) and leaves the
     * response, written in the same, in `reply`
     * with `kmip_reply_set`, or the reason there is none with
     * `kmip_reply_fail` or `kmip_reply_fail_with`. If its connection is lost it
     * fails, and does not open another by itself: the library cannot see that,
     * and `kmip_purge` would destroy an object through a connection on which
     * nobody looked at it.
     */
    void (*exchange)(void *, const uint8_t *, size_t, kmip_reply *);
    /**
     * Called once: when the client is freed; when an exchange fails (the
     * function said `kmip_reply_fail`, or gave no answer), since a late
     * answer must not be read as the answer to the next request; an answer
     * given with `kmip_reply_set` keeps the transport even when it cannot
     * be read, and so does `kmip_reply_fail_unsent`; or by
     * `kmip_client_over` itself when it fails after taking the transport
     * (agreeing on the version, for one). Not called
     * when this structure is refused (a `size` not set, no `exchange`).
     * May be null.
     */
    void (*close)(void *);
    /**
     * `KMIP_ENCODING_*`: what the messages are written in. 0: TTLV. With
     * JSON or XML, `exchange` and `reply` are given the message as that
     * text, and what `exchange` and `receive` give is read as it: the
     * library translates, with the names and settings of the client. From
     * 1.4.0 on, as every field that follows.
     */
    uint32_t encoding;
    /**
     * The version of TLS of the connection the messages travel on, for
     * `kmip_client_copy_tls_detail` (`KMIP_TLS_DETAIL_VERSION`), if the
     * program opened one: `"TLSv1.3"`. Copied, as the two that follow.
     * Null: not TLS, or not said, and those two mean nothing. For a
     * connection that changes, `tls_details`.
     */
    const char *tls_version;
    /**
     * Its cipher suite (`KMIP_TLS_DETAIL_CIPHER_SUITE`). May be null.
     */
    const char *tls_cipher_suite;
    /**
     * Its key exchange group (`KMIP_TLS_DETAIL_GROUP`). May be null.
     */
    const char *tls_group;
    /**
     * Called before `exchange` for a call with a time limit of its own
     * (`kmip_call.exchange_timeout_ms`): the milliseconds the next
     * exchange, and only that one, may take; negative is no limit. The
     * transport keeps it: the library cannot interrupt `exchange`. False:
     * it cannot, and the call fails with `KMIP_STATUS_CONFIGURATION`,
     * nothing sent. Null: the same as false.
     */
    bool (*limit_next_exchange)(void *, int64_t);
    /**
     * Waits for the next request message of the server, once the two ends
     * exchanged roles, and leaves it in `reply` with `kmip_reply_set`; or
     * why it cannot with `kmip_reply_fail`. Neither: the server closed the
     * connection. With this and `reply`, `kmip_client_serve` works over
     * the transport; without either it fails with
     * `KMIP_STATUS_CONFIGURATION`, nothing sent.
     */
    void (*receive)(void *, kmip_reply *);
    /**
     * Sends the response message to the request just received. If it
     * cannot, it says why with `kmip_reply_fail`; nothing else is read of
     * `failure`.
     */
    void (*reply)(void *, const uint8_t *, size_t, kmip_reply *);
    /**
     * What TLS agreed on for the connection there is now, given with
     * `kmip_tls_details_set`: called each time `kmip_client_copy_tls_detail`
     * asks, on its thread. The three texts above are then not looked at.
     * Null: they are what is said. From 1.5.0 on, as every field that
     * follows.
     */
    void (*tls_details)(void *, kmip_tls_details *);
    /**
     * The largest message `receive` may give, in bytes. 0: the default, 16
     * MiB.
     */
    size_t max_message_size;
    /**
     * The deepest nesting of such a message. 0: the default, 64 levels. At
     * most 128: more is taken as 128.
     */
    size_t max_depth;
    /**
     * The most items of such a message, counting each structure and each
     * field. 0: the default, 262,144, or one for each 64 bytes of
     * `max_message_size` if that is more. From 1.6.0 on.
     */
    size_t max_message_items;
} kmip_transport;

/** A `kmip_transport` with nothing set. */
#ifdef __cplusplus
#define KMIP_TRANSPORT_INIT \
    ([] { kmip_transport value = kmip_transport(); value.size = sizeof(kmip_transport); return value; }())
#else
#define KMIP_TRANSPORT_INIT { .size = sizeof(kmip_transport) }
#endif

/**
 * A client over a transport of the caller. `version` is the version of
 * KMIP to speak (`KMIP_VERSION_*`), or 0 to ask the server which.
 *
 * The client cannot open the transport again, and repeats nothing: once
 * an exchange has failed and the transport is closed (its `close`), every
 * later call fails with `KMIP_STATUS_CONNECTION` without sending
 * anything. Make a new client over a new transport then.
 */
kmip_status kmip_client_over(
    const kmip_transport *transport,
    uint32_t version_number,
    kmip_client **client,
    kmip_error **error);

/**
 * The full name of a product the library has the extensions of
 * (`"Cosmian KMS"` for `"cosmian"`), or null if it knows none called so:
 * what `kmip_vendor.product` accepts.
 */
const char *kmip_vendor_product(const char *name);

/**
 * Loads what a vendor's product adds to KMIP from the file `path`, a
 * `vendor.yaml` (vendors/README.md), for the rest of the program: for a
 * product the library does not have. From then on the library takes its name
 * wherever it takes one (`kmip_vendor.product`, `kmip_vendor_tag`...).
 * `product`, which may be null, receives that name, which lives as long as
 * the program.
 *
 * The same table loaded again is the one loaded first. The file is refused,
 * with all that is wrong in the message of the error, each with its line and
 * key (`KMIP_STATUS_INVALID_ARGUMENT`; as values, `kmip_error_problem_at`), if it is not in the format, if it uses a
 * number or a name KMIP does not leave to vendors, if it says something else
 * than the table the library has of that product, or if the program has
 * loaded as many as it may (256). Its `attributes` are checked and not kept:
 * a vendor attribute is asked for with its two texts. Safe from any thread.
 */
kmip_status kmip_vendor_load_file(const char *path, const char **product, kmip_error **error);

/**
 * Loads what a vendor's product adds to KMIP from the text of a
 * `vendor.yaml`, as `kmip_vendor_load_file` does from a file.
 */
kmip_status kmip_vendor_load_text(const char *text, const char **product, kmip_error **error);

/**
 * Checks the text of a `vendor.yaml` without loading it, as the command
 * `kmipkit vendor check` does: `KMIP_STATUS_OK`, or the error has all that is
 * wrong (`kmip_error_problem_at`). It is stricter than `kmip_vendor_load_text`
 * in one thing: the file has to be in the format of now, and one of KMIPKit
 * 1.5.0, without `format`, is refused. It is not compared with the tables the
 * library has of that product. From 1.6.0 on.
 */
kmip_status kmip_vendor_validate(const char *text, kmip_error **error);

/**
 * How many products the library has the extensions of: those built into it,
 * then those loaded (`kmip_vendor_load_file`).
 */
size_t kmip_vendor_product_count(void);

/**
 * The full name of the product at `index` (from 0 to
 * `kmip_vendor_product_count() - 1`), or null beyond.
 */
const char *kmip_vendor_product_at(size_t index);

/**
 * One tag, or one enumeration value, that a vendor's product adds to KMIP.
 * The library makes it, and every text in it, once, and never frees them; a
 * later release may add fields at its end.
 */
typedef struct kmip_vendor_entry {
    /**
     * `sizeof(kmip_vendor_entry)` of the library that made it: a field that
     * does not fit in it is not there (a program built with a newer header
     * than the library reads a field only if `offsetof` it is below
     * `size`).
     */
    size_t size;
    /**
     * The number of the tag, or of the value.
     */
    uint32_t value;
    /**
     * The type of a tag's value (`KMIP_ITEM_TYPE_*`); 0 for an enumeration
     * value.
     */
    uint32_t item_type;
    /**
     * A name for people: `"Certificate Attributes"`.
     */
    const char *name;
    /**
     * The name the product uses in JSON and XML, which `kmip_vendor_tag`
     * and `kmip_vendor_value` take. Null if the product's name is one KMIP
     * gives to something else: it is always written in hexadecimal.
     */
    const char *wire_name;
    /**
     * The name of the enumeration in the specification (`"Block Cipher
     * Mode"`), or that of the vendor's tag it is of; null for a tag.
     */
    const char *enumeration;
    /**
     * The standard tags whose values are of that enumeration; empty for a
     * tag, and for an enumeration of the vendor's own.
     */
    kmip_u32_list tags;
    /**
     * The first version of the product known to have it: `"5.30.0"`;
     * `"0.0.0"` if its file says none.
     */
    const char *since;
    /**
     * Whether the product introduced it in `since`. If not, `since` is the
     * oldest version checked, and whether earlier ones have it is not
     * known.
     */
    bool introduced;
    /**
     * The last version that has it, or null while it is still there.
     */
    const char *until;
} kmip_vendor_entry;

/**
 * How many tags a vendor's product adds, from its name; 0 if the product is
 * not known.
 */
size_t kmip_vendor_tag_count(const char *product);

/**
 * The tag at `index` (from 0 to `kmip_vendor_tag_count - 1`) of those the
 * product adds, or null beyond. It lives as long as the program.
 */
const kmip_vendor_entry *kmip_vendor_tag_at(const char *product, size_t index);

/**
 * How many values a vendor's product adds to the enumerations of KMIP, from
 * its name; 0 if the product is not known.
 */
size_t kmip_vendor_value_count(const char *product);

/**
 * The value at `index` (from 0 to `kmip_vendor_value_count - 1`) of those
 * the product adds, or null beyond. It lives as long as the program.
 */
const kmip_vendor_entry *kmip_vendor_value_at(const char *product, size_t index);

/**
 * The number of a tag of a vendor from the name of its product and the
 * name the vendor writes the tag with in JSON and XML
 * (`kmip_vendor_tag("Cosmian KMS", "CertificateAttributes")`); 0 if the
 * product or the name is not known.
 */
uint32_t kmip_vendor_tag(const char *product, const char *name);

/**
 * The number of a value a vendor adds to the enumeration of the tag `tag`,
 * from its name; 0 if it is not known. The tag is one of the standard or, for
 * an enumeration of the vendor's own, one of the vendor.
 */
uint32_t kmip_vendor_value(const char *product, uint32_t tag, const char *name);

/* ---- operations ---- */

/**
 * What a request is sent with, besides its own fields.
 */
typedef struct kmip_call {
    /**
     * `sizeof(kmip_call)`: set by `KMIP_CALL_INIT`.
     */
    size_t size;
    /**
     * Whether the server may perform the request asynchronously
     * (`KMIP_ASYNCHRONOUS_INDICATOR_*`): Optional lets it, Mandatory
     * requires it, Prohibited forbids it. 0: nothing is said, which a
     * server takes as Prohibited. A server that takes the request without
     * performing it yet answers `KMIP_STATUS_PENDING`, with the value to
     * give to Poll or Cancel in `kmip_error_correlation_value`.
     */
    uint32_t asynchronous;
    /**
     * Fields of a vendor to send after those of the request: items built
     * from a tag of the vendor (`kmip_vendor_tag`). For a vendor's
     * *attribute*, `kmip_attributes_add_item` instead.
     */
    kmip_item_list extensions;
    /**
     * Sends the values of enumerations as the numbers given, without
     * checking that the version of KMIP in use defines them: a value of
     * KMIP 3.0 in a message of 2.1, wherever it is in the request (a
     * field, a structure, an attribute). Everything else is checked as
     * always. For what a server accepts and KMIP does not say, and for
     * testing servers; never needed for a value of a vendor, which is
     * always sent as given.
     */
    bool values_as_given;
    /**
     * How this call is written and read where servers differ, before what
     * the connection says (its `kmip_options` and their profile). Each is
     * the field of `kmip_options` of the same name, with the same
     * constants; 0 says nothing: the connection decides.
     * `KMIP_TAG_NAMES_*`.
     */
    uint32_t tag_names;
    /**
     * `KMIP_ENUMERATION_NAMES_*`.
     */
    uint32_t enumeration_names;
    /**
     * `KMIP_MASK_NAMES_*`.
     */
    uint32_t mask_names;
    /**
     * `KMIP_EXTENSION_NAMES_*`.
     */
    uint32_t extension_names;
    /**
     * `KMIP_JSON_NUMBERS_*`.
     */
    uint32_t json_numbers;
    /**
     * `KMIP_JSON_DATE_TIMES_*`.
     */
    uint32_t json_date_times;
    /**
     * `KMIP_STRUCTURE_TYPES_*`.
     */
    uint32_t structure_types;
    /**
     * `KMIP_XML_NAMESPACE_*`.
     */
    uint32_t xml_namespace;
    /**
     * `KMIP_TEXT_READING_*`.
     */
    uint32_t text_reading;
    /**
     * `KMIP_UNREADABLE_ATTRIBUTES_*`.
     */
    uint32_t unreadable_attributes;
    /**
     * The most bytes of an answer that cannot be read kept in the error
     * (`kmip_error_unread_answer`), as `kmip_options.keep_unread_answer`
     * says: 0, what the connection says; negative, nothing. It can hold
     * secrets: for diagnosing a server only.
     */
    int64_t keep_unread_answer;
    /**
     * `KMIP_IDENTIFIER_CHECK_*`: whether the response must be about the
     * object the request named. 0: what the connection says.
     */
    uint32_t identifier_check;
    /**
     * The longest the exchange of this call may take, in milliseconds,
     * instead of `kmip_options.exchange_timeout_ms`: 0, what the
     * connection says; negative, no limit. When it passes the call fails
     * with `KMIP_STATUS_TIMEOUT` and the connection is closed; the server
     * may still do what was asked.
     */
    int64_t exchange_timeout_ms;
    /**
     * The *Client Correlation Value* of the request's header: a text of
     * the program's own, such as the number of the order or of the trace
     * the request is made for, that a server may write in its logs and
     * return, so that both sides find the same request. Not a place for a
     * secret. Null: the header has none.
     */
    const char *client_correlation_value;
    /**
     * Other fields of the request's header, before those of
     * `kmip_options.header_fields`, one by one. Null: those of the
     * connection.
     */
    const kmip_header_fields *header_fields;
    /**
     * The *Message Extensions* of the request, what a vendor lets a client
     * say beside the payload: items that `kmip_message_extension_to_item`
     * makes. A server that does not know a critical one refuses the
     * request, and ignores one that is not critical. Those of the answer
     * are in the `message_extensions` of the response.
     */
    kmip_item_list message_extensions;
    /**
     * The request is never sent again once it may have reached the server,
     * whatever `kmip_options.retry_also` says of its operation: for a request that
     * is one of several, which `kmipkit-agility` sends. One of a client (not of a pool) that
     * changes an object that is there (*Re-key*, *Re-key Key Pair*, *Activate*, *Add*,
     * *Modify* and *Delete Attribute*) goes only on the connection that is open, where that
     * object was read: if it is lost, nothing is sent. With
     * `kmip_batch_set_call`, of the whole batch. From 2.0.0 on.
     */
    bool send_once;
} kmip_call;

/** A `kmip_call` with nothing set. */
#ifdef __cplusplus
#define KMIP_CALL_INIT \
    ([] { kmip_call value = kmip_call(); value.size = sizeof(kmip_call); return value; }())
#else
#define KMIP_CALL_INIT { .size = sizeof(kmip_call) }
#endif

/**
 * How long to wait for the answer of a request, and how. Starts as
 * `KMIP_WAIT_INIT`. From 2.0.0 on.
 */
typedef struct kmip_wait {
    /**
     * `sizeof(kmip_wait)`: set by `KMIP_WAIT_INIT`.
     */
    size_t size;
    /**
     * How long all of it may take, in milliseconds: opening a connection, each
     * *Poll* and the pauses. It has to be said: 0 is refused. `KMIP_NO_WAIT` is
     * one *Poll*; `KMIP_NO_LIMIT`, as long as it takes. Any other negative is a time
     * that has ended, as that of a date that passed: `KMIP_STATUS_PENDING`, and
     * nothing is sent.
     */
    int64_t up_to_ms;
    /**
     * The pause between two *Poll*s, always the same. 0: 200 ms, doubling up to
     * 5 seconds. A negative is refused.
     */
    int64_t every_ms;
    /**
     * How long without any answer of the server before it gives up, counted from
     * the last one. 0: 60 seconds; `KMIP_NO_LIMIT`: it never does. A negative is
     * refused. A pause that is longer (`every_ms`) does not end the wait: the
     * next *Poll* is sent.
     */
    int64_t silence_ms;
    /**
     * Stops the wait when it answers true: it is asked with `stop_user` before
     * each *Poll* and at least every 100 ms of a pause, on the thread of the call,
     * and may not use the client. A *Poll* under way ends by its own limit. Null:
     * nothing stops it. `kmip_async_wait_for` does not ask it: there it is
     * `kmip_async_pool_cancel`.
     */
    bool (*stop)(void *);
    /**
     * Given to `stop`.
     */
    void *stop_user;
} kmip_wait;

/** A `kmip_wait` with nothing set. */
#ifdef __cplusplus
#define KMIP_WAIT_INIT \
    ([] { kmip_wait value = kmip_wait(); value.size = sizeof(kmip_wait); return value; }())
#else
#define KMIP_WAIT_INIT { .size = sizeof(kmip_wait) }
#endif

/**
 * Sends the operation `operation` (`KMIP_OPERATION_*`) with the request
 * structure `request` and fills the response structure `response`, both
 * those of that operation. The typed `kmip_<operation>` functions of the
 * header call this; a binding for another language can call it directly.
 *
 * Every argument is checked before anything is sent, the response
 * structure too (not null, its `size` set by its `_INIT` macro): a
 * `KMIP_STATUS_INVALID_ARGUMENT` always means that nothing was sent, and
 * the server performed nothing.
 */
kmip_status kmip_send(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    void *response,
    kmip_error **error);

/**
 * `kmip_send` with what a request is sent with besides its own fields:
 * the *Asynchronous Indicator*, fields of a vendor, and whether the
 * values of enumerations are checked, in a `kmip_call` that starts as
 * `KMIP_CALL_INIT`. `call` null is `kmip_send`.
 */
kmip_status kmip_send_with(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    void *response,
    kmip_error **error);

/**
 * `kmip_send_with` through a client of the pool, taken for this request as
 * `kmip_pool_acquire` takes one and given back at the end. Several threads may
 * call it at once. `call` may be null. From 1.5.0 on.
 */
kmip_status kmip_pool_send_with(
    const kmip_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    void *response,
    kmip_error **error);

/**
 * Sends a request and gives the payload of the response as the server
 * sent it, without reading it: a *Response Payload* item with its fields,
 * for the caller to free with `kmip_item_free`. For a response the
 * library would refuse to read (`KMIP_STATUS_INVALID_RESPONSE`), to see
 * what a server that does not follow KMIP answered. The request is checked
 * and sent as always (`payload` null is refused before anything is sent),
 * and a refusal of the server is an error as always.
 * Nothing is taken out of the payload or rewritten:
 * `KMIP_UNREADABLE_ATTRIBUTES_KEEP` does not set attributes apart here,
 * whether the call, the connection or its profile says it; the settings of
 * JSON and XML still say how the message is written and read. `call` may
 * be null.
 */
kmip_status kmip_send_raw(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_item **payload,
    kmip_error **error);

/**
 * Reads the answer of a *Poll* as the response of the operation polled:
 * `polled` is the `kmip_poll_response` that `kmip_poll` filled,
 * `operation` the operation that was left pending (`KMIP_OPERATION_*`),
 * `version` that of the connection (`kmip_client_version`,
 * `kmip_async_pool_version`), and `response` its response structure, filled as
 * if the server had answered at once and freed with `kmip_response_free`.
 * `polled` is only read, and is freed apart. Nothing is sent. An answer that
 * is not one of that operation in that version is a
 * `KMIP_STATUS_INVALID_ARGUMENT`. The typed `kmip_<operation>_from_poll`
 * functions of the header call this. From 1.5.0 on.
 */
kmip_status kmip_from_poll(
    const void *polled,
    uint32_t operation,
    uint32_t version,
    void *response,
    kmip_error **error);

/**
 * The *Request Payload* item of a request, as `version` (`KMIP_VERSION_*`)
 * writes it: what goes in the *Batch Item* of a message the program writes
 * itself (`kmip_exchange_message`). `request` is the request structure of
 * `operation` (`KMIP_OPERATION_*`), only read; `payload` receives the item,
 * for the caller to free with `kmip_item_free`. Nothing is sent. A request
 * that `version` cannot say is a `KMIP_STATUS_INVALID_REQUEST`, as when it
 * is sent. From 1.6.0 on.
 */
kmip_status kmip_request_to_item(
    uint32_t operation,
    const void *request,
    uint32_t version,
    kmip_item **payload,
    kmip_error **error);

/**
 * Fills a request structure with what a *Request Payload* item says: that of
 * a request hook, or of a message a transport of the program carries.
 * `request` is the request structure of `operation` (`KMIP_OPERATION_*`),
 * started from its `_INIT` macro. What its fields point to belongs to
 * `owner`, which the caller frees with `kmip_owner_free`, whatever becomes of
 * the item. An item that is not the payload of that operation in `version`
 * is a `KMIP_STATUS_INVALID_ARGUMENT` that names the field, and nothing is
 * written. From 1.6.0 on.
 */
kmip_status kmip_request_from_item(
    uint32_t operation,
    const kmip_item *payload,
    uint32_t version,
    void *request,
    kmip_owner **owner,
    kmip_error **error);

/**
 * Frees what `kmip_request_from_item` gave a request, and erases its
 * secrets. Null is accepted. From 1.6.0 on.
 */
void kmip_owner_free(kmip_owner *owner);

/**
 * The *Response Payload* item of a response, as `version` (`KMIP_VERSION_*`)
 * writes it: for a transport of the program that answers by itself.
 * `response` is the response structure of `operation` (`KMIP_OPERATION_*`),
 * only read, whose `extensions` go after its fields; the message it came in,
 * its `unread_attributes` and its `message_extensions` are not of the
 * payload. `payload` receives the item, for the caller to free with
 * `kmip_item_free`. A response that `version` cannot say is a
 * `KMIP_STATUS_INVALID_ARGUMENT`. From 1.6.0 on.
 */
kmip_status kmip_response_to_item(
    uint32_t operation,
    const void *response,
    uint32_t version,
    kmip_item **payload,
    kmip_error **error);

/**
 * Fills a response structure with what a *Response Payload* item says: that
 * of an answer of `kmip_exchange_message` or `kmip_send_raw`. `response` is
 * the response structure of `operation` (`KMIP_OPERATION_*`), started from
 * its `_INIT` macro and freed with `kmip_response_free`. An item that is not
 * the payload of that operation in `version` is a
 * `KMIP_STATUS_INVALID_ARGUMENT` that names the field. From 1.6.0 on.
 */
kmip_status kmip_response_from_item(
    uint32_t operation,
    const kmip_item *payload,
    uint32_t version,
    void *response,
    kmip_error **error);

/**
 * Asks for an operation by its number, with a payload the program writes
 * itself: `operation` is one of a vendor, 0x80000000 to 0x8FFFFFFF, which KMIP
 * does not define, or, from 1.5.0 on, one of KMIP (`KMIP_OPERATION_*`), and
 * `payload` a *Request Payload* item with its fields (`kmip_item_structure`),
 * or null if it has none. `response_payload` receives the payload of the
 * response as the server sent it, a *Response Payload* item for the caller to
 * free with `kmip_item_free`.
 *
 * It is a call as any other: the version, the credentials and the header
 * of the connection, with what `call` says (it may be null), its errors,
 * its trace. **The payload is sent as given**, and none of its fields is
 * checked. An operation of KMIP is sent again (`kmip_options.retry`), and its
 * answer compared with the object it named (`identifier_check`), as with its own
 * function. The library cannot know what one of a vendor does, so that request
 * is only sent again if nothing of it had been sent. A number of neither, or an
 * operation the version of the connection does not have, fails with
 * `KMIP_STATUS_INVALID_REQUEST` and nothing is sent.
 */
kmip_status kmip_send_operation(
    kmip_client *client,
    uint32_t operation,
    const kmip_item *payload,
    const kmip_call *call,
    kmip_item **response_payload,
    kmip_error **error);

/**
 * Sends a message the program encoded itself, the `message_len` bytes of
 * `message`, in TTLV, through the connection of the client, and gives the answer
 * in TTLV, whatever it says: `answer`, from `KMIP_BUFFER_INIT`, is for the caller
 * to free with `kmip_buffer_free`. From 1.5.0 on.
 *
 * **The message is sent as it is.** The credentials of the client are not added,
 * nor anything of its header; the library does not check it, and it need not be
 * valid KMIP. A refusal of the server is an answer as any other. On a connection
 * in JSON or XML the message and its answer are translated, so there the message
 * has to be TTLV.
 *
 * The connection is the client's: its limits of time and size hold, a lost one is
 * opened again, and the trace is told. The message is never sent again once it may
 * have reached the server, since the library does not know what it does. A request
 * hook is shown it, and may only let it go or refuse it: one it would add fields
 * to, or that is not a request it can be shown, is not sent
 * (`KMIP_STATUS_REFUSED`). Of `call`, which may be null, only
 * `exchange_timeout_ms`, the settings of JSON and XML and `keep_unread_answer` are
 * for such a message: anything else that is given is refused, and nothing is sent,
 * but for what is so anyway (`KMIP_IDENTIFIER_CHECK_OFF`,
 * `KMIP_UNREADABLE_ATTRIBUTES_FAIL`).
 */
kmip_status kmip_client_exchange(
    kmip_client *client,
    const uint8_t *message,
    size_t message_len,
    const kmip_call *call,
    kmip_buffer *answer,
    kmip_error **error);

/**
 * Checks, without sending anything, everything about a request that needs
 * no server: that it can be written in the KMIP version of the connection
 * (every field, attribute and enumeration value exists in it), that it
 * uses nothing of a vendor that the declared product does not have, and
 * that it fits in a message. `operation`, `request` and `call` (which may
 * be null) are as in `kmip_send_with`, which makes the same checks:
 * calling this first is never necessary.
 */
kmip_status kmip_request_validate(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_error **error);

/**
 * The whole message `kmip_send_with` would send for the request, as
 * readable text without the values that may be secret, after the checks
 * of `kmip_request_validate`. Nothing is sent. `text` receives it, for the
 * caller to free with `kmip_string_free`.
 */
kmip_status kmip_request_preview(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    char **text,
    kmip_error **error);

/**
 * `kmip_request_validate` for a request that would go through a client of
 * the pool. It needs no connection: it neither opens one nor waits for
 * one, sends nothing, and may be called from any thread.
 *
 * The request is checked for the version of KMIP the pool speaks: the one
 * its first connection agreed on. Before the pool has opened one, it is the
 * newest of `kmip_options.versions`, or of all of them if it says none.
 * From 1.4.0 on.
 */
kmip_status kmip_pool_request_validate(
    const kmip_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_error **error);

/**
 * `kmip_request_preview` for a request that would go through a client of
 * the pool: like `kmip_pool_request_validate`, it needs no connection.
 * `text` receives the message, for the caller to free with
 * `kmip_string_free`. From 1.4.0 on.
 */
kmip_status kmip_pool_request_preview(
    const kmip_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    char **text,
    kmip_error **error);

/**
 * Frees what a response structure points to and clears its `owner`. The
 * other fields are left as they were and must not be used afterwards.
 * `response` is a pointer to any `kmip_*_response`; null, a structure
 * never filled (from its `_INIT` macro, or `{0}`) and one whose `size` is
 * too small for the library to have filled it are accepted.
 */
void kmip_response_free(void *response);

/* ---- parts ---- */

/**
 * Sends the data of `request` in several requests, for what is not whole in memory:
 * `operation` is *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify* or
 * *Hash* (`KMIP_OPERATION_*`), and `request` its structure, whose `data`, if it has any,
 * is the first part. `call` may be null. Nothing is sent yet. `kmip_encrypt_parts` and
 * the like are this with the types of each.
 *
 * ```c
 * kmip_parts *parts = NULL;
 * kmip_encrypt_parts(client, &request, NULL, &parts, &error);
 * while ((len = fread(block, 1, sizeof block, source)) > 0) {
 *     kmip_buffer out = KMIP_BUFFER_INIT;
 *     kmip_parts_add(parts, block, len, &out, &error);
 *     fwrite(out.data, 1, out.len, target);
 *     kmip_buffer_free(&out);
 * }
 * kmip_encrypt_response end = KMIP_ENCRYPT_RESPONSE_INIT;
 * kmip_encrypt_parts_finish(parts, &end, &error); // the rest, the IV and the tag
 * kmip_parts_free(parts);
 * ```
 *
 * One part is always held back here, so what `kmip_parts_add` gave lacks the end until
 * it is finished. The parameters have to say the *Block Cipher Mode* of an *Encrypt* or
 * a *Decrypt*, for what comes back is checked: that there is a tag where there has to be
 * one, and how much came out. With GCM, CTR and the like it is as much as went in; an
 * *Encrypt* with CBC, ECB or PCBC gives no less than that, and a *Decrypt* at most a block
 * less, if its *Padding Method* is said and is not *Zeros*.
 *
 * **Whatever cannot be added closes the parts**: if a function that adds fails, for any
 * reason, each later one fails too, and the data has to begin again. No part is sent again
 * by `retry_also`.
 *
 * **Meanwhile the client sends nothing else**: a function that would fails with
 * `KMIP_STATUS_INVALID_ARGUMENT`. What sends nothing may be called. The client and the
 * parts are freed in any order: without its client the parts are closed. From 2.0.0 on.
 *
 * Fails, and sends nothing, if the data cannot go in parts.
 */
kmip_status kmip_parts_new(
    kmip_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_parts **parts,
    kmip_error **error);

/**
 * Adds data, of any length. The part before leaves, and what the server gave for it
 * fills `out`, freed with `kmip_buffer_free`: often nothing, which is no sign of a
 * failure. Only an *Encrypt* gives something: for the others `out` may be null. A
 * *Decrypt* is refused: `kmip_decrypt_parts_add`. From 2.0.0 on.
 */
kmip_status kmip_parts_add(
    kmip_parts *parts,
    const uint8_t *data,
    size_t len,
    kmip_buffer *out,
    kmip_error **error);

/**
 * `kmip_parts_add` of a *Decrypt*. **Nothing says yet that the plaintext is right**: a
 * server may give it before it looks at the tag, and if the end is refused all of it is
 * false. Without a tag (CBC, CTR) nothing ever says it. From 2.0.0 on.
 */
kmip_status kmip_decrypt_parts_add(
    kmip_parts *parts,
    const uint8_t *data,
    size_t len,
    kmip_buffer *unverified,
    kmip_error **error);

/**
 * Adds a file, from its beginning to its end, in parts of `part_size` bytes (from 16 to
 * 16 MiB; 0: 64 KiB); then `kmip_parts_finish`. Not for an *Encrypt* or a *Decrypt*, which
 * are refused: `kmip_envelope_seal_file` is for files. From 2.0.0 on.
 */
kmip_status kmip_parts_add_file(
    kmip_parts *parts,
    const char *path,
    size_t part_size,
    kmip_error **error);

/**
 * Sends the last part, and fills `response`, that of the operation from its `_INIT`
 * macro, freed with `kmip_response_free`: what was left of the output, and the tag and
 * the IV, the signature, the MAC, the digest or whether it is valid. Those are never
 * missing: if the server gives none, it is an error. The parts are closed after it,
 * whatever its end, and are freed all the same. From 2.0.0 on.
 */
kmip_status kmip_parts_finish(kmip_parts *parts, void *response, kmip_error **error);

/**
 * The parts take nothing more, and the client can send again: for a program that had to
 * add something and could not. After it, to add or to finish is an error. They are freed all
 * the same. Null is accepted. From 2.0.0 on.
 */
void kmip_parts_close(const kmip_parts *parts);

/**
 * Frees the parts, finished or not, before or after their client, which can send again.
 * Null is accepted. From 2.0.0 on.
 */
void kmip_parts_free(kmip_parts *parts);

/* ---- purge ---- */

/**
 * What an object is linked to (`kmip_purge_plan.links`). From 2.0.0 on.
 */
typedef struct kmip_purge_link {
    /**
     * `sizeof(kmip_purge_link)` of the library that made it.
     */
    size_t size;
    /**
     * How (`KMIP_LINK_TYPE_*`).
     */
    uint32_t link_type;
    /**
     * To which object.
     */
    kmip_id object;
} kmip_purge_link;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_purge_link_list {
    const kmip_purge_link *items;
    size_t count;
} kmip_purge_link_list;

/**
 * What `kmip_purge` would do to an object, and all that it compares before:
 * what `kmip_plan_purge` read. Of one moment: it is not for later, nor for a
 * second time. Freed with `kmip_response_free`. From 2.0.0 on.
 */
typedef struct kmip_purge_plan {
    /**
     * `sizeof(kmip_purge_plan)`: set by `KMIP_PURGE_PLAN_INIT`.
     */
    size_t size;
    /**
     * What the fields point to.
     */
    kmip_owner *owner;
    /**
     * The plan, as `kmip_purge` reads it: **only this field**. The others are for
     * the program and for a person, and changing them changes nothing.
     */
    kmip_bytes plan;
    /**
     * All of it as text of several lines, for a person to read before saying yes.
     */
    const char *text;
    /**
     * The version of KMIP of the connection, as `"3.0"`.
     */
    const char *kmip_version;
    /**
     * Who the server says it is, or null: its *Vendor Identification*. With the
     * two after it, what tells one server from another.
     */
    const char *vendor_identification;
    /**
     * Its *Server Name*, or null.
     */
    const char *server_name;
    /**
     * Its *Server Serial Number*, or null.
     */
    const char *server_serial_number;
    /**
     * The object, as the server identifies it.
     */
    kmip_id unique_identifier;
    /**
     * Its *Object Type* (`KMIP_OBJECT_TYPE_*`).
     */
    uint32_t object_type;
    /**
     * When it was made: its *Initial Date*, in seconds since 1970.
     */
    int64_t initial_date;
    /**
     * Its *State* (`KMIP_STATE_*`).
     */
    uint32_t state;
    /**
     * Its names.
     */
    kmip_text_list names;
    /**
     * Its *Cryptographic Algorithm* (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`), or 0.
     */
    uint32_t cryptographic_algorithm;
    /**
     * Its *Cryptographic Length*, or 0.
     */
    int32_t cryptographic_length;
    /**
     * What it is linked to, which stays as it is.
     */
    kmip_purge_link_list links;
    /**
     * Why, as the program said it (`KMIP_REVOCATION_REASON_CODE_*`), or 0.
     */
    uint32_t reason_code;
    /**
     * The message of that reason, or null.
     */
    const char *reason_message;
    /**
     * What would be asked for, in order (`KMIP_OPERATION_*`).
     */
    kmip_u32_list steps;
} kmip_purge_plan;

/** A `kmip_purge_plan` with nothing set. */
#ifdef __cplusplus
#define KMIP_PURGE_PLAN_INIT \
    ([] { kmip_purge_plan value = kmip_purge_plan(); value.size = sizeof(kmip_purge_plan); return value; }())
#else
#define KMIP_PURGE_PLAN_INIT { .size = sizeof(kmip_purge_plan) }
#endif

/**
 * What `kmip_purge` did. Freed with `kmip_response_free`. From 2.0.0 on.
 */
typedef struct kmip_purged {
    /**
     * `sizeof(kmip_purged)`: set by `KMIP_PURGED_INIT`.
     */
    size_t size;
    /**
     * What the fields point to.
     */
    kmip_owner *owner;
    /**
     * The object that was.
     */
    kmip_id unique_identifier;
    /**
     * What was done to it, in order.
     */
    kmip_done_list done;
    /**
     * Whether the server, asked after, says that there is no such object: that it
     * no longer shows it to this client, and nothing of its disks.
     */
    bool confirmed;
} kmip_purged;

/** A `kmip_purged` with nothing set. */
#ifdef __cplusplus
#define KMIP_PURGED_INIT \
    ([] { kmip_purged value = kmip_purged(); value.size = sizeof(kmip_purged); return value; }())
#else
#define KMIP_PURGED_INIT { .size = sizeof(kmip_purged) }
#endif

/**
 * Says what `kmip_purge` would do to the object `unique_identifier`, and
 * **changes nothing**: it reads who the server is, what it does and what the
 * object is, and fills `plan`, from `KMIP_PURGE_PLAN_INIT` and freed with
 * `kmip_response_free`. A convenience of this library, not an operation of KMIP.
 *
 * The steps depend on the *State*: *Deactivate* if it is *Active*, or *Revoke* if
 * `reason` (`kmip_item_revocation_reason`, or null) is a compromise; *Destroy*,
 * unless it is destroyed already; and *Obliterate*. The reason is sent only with
 * the first. `call` says what each request is sent with, or null; an asynchronous
 * indicator, extensions and `values_as_given` are of one request, and are refused.
 *
 * KMIP 3.0 only: before it there is no *Obliterate*, and it is
 * `KMIP_STATUS_INVALID_REQUEST` with nothing sent; so is a server that does not
 * list one of the steps in its *Query*. A type, a state, a date or a name that the
 * server does not say, or that cannot be read, is `KMIP_STATUS_INVALID_RESPONSE`.
 *
 * ```c
 * kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
 * if (kmip_plan_purge(client, &id, NULL, NULL, &plan, &error) == KMIP_STATUS_OK) {
 *     puts(plan.text);
 *     kmip_purged purged = KMIP_PURGED_INIT;
 *     if (yes && kmip_purge(client, &plan, NULL, &purged, &error) == KMIP_STATUS_OK)
 *         puts(purged.confirmed ? "gone" : "not confirmed");
 *     kmip_response_free(&purged);
 *     kmip_response_free(&plan);
 * }
 * ```
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
 * `unique_identifier` is null, it has no text, `reason` is not a *Revocation
 * Reason*, or `plan` does not come from its `_INIT` macro. From 2.0.0 on.
 */
kmip_status kmip_plan_purge(
    kmip_client *client,
    const kmip_id *unique_identifier,
    const kmip_item *reason,
    const kmip_call *call,
    kmip_purge_plan *plan,
    kmip_error **error);

/**
 * Destroys the object of `plan` and has the server erase all trace of it, **for
 * ever**: the steps of the plan, all of them and no other. It fills `purged`, from
 * `KMIP_PURGED_INIT` and freed with `kmip_response_free`.
 *
 * Before the first it reads again who the server is and what the object is. If
 * anything is not as in the plan (another server or version, another state, a name
 * that it did not have, no such object), it is `KMIP_STATUS_PLAN_CHANGED`, and
 * nothing was touched. Every step is sent once. If one is refused or has no answer
 * no other is sent, and the error has `interrupted` in `kmip_error_get_values`, with
 * what was done and whether it is sure. After either, make another plan.
 *
 * **KMIP has no request that compares and destroys.** Between the last reading and
 * *Destroy* there is a moment in which another program can begin to use the object,
 * or give it a name, and it is destroyed all the same; or put another in its place
 * with the same identifier, and then that one is. While a purge runs, nobody else
 * should change the object.
 *
 * **What only the object opens is lost**: data, and every key that was wrapped with it,
 * which KMIP does not list. The audit log and the backups of the server stay, and so do the links of other
 * objects to it, the keys derived from it and the copies given out or wrapped.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
 * `plan` is null, `plan` is not one that `kmip_plan_purge` gave, or `purged` does not
 * come from its `_INIT` macro. From 2.0.0 on.
 */
kmip_status kmip_purge(
    kmip_client *client,
    const kmip_purge_plan *plan,
    const kmip_call *call,
    kmip_purged *purged,
    kmip_error **error);

/* ---- kem ---- */

/**
 * An AES key that the other side can make too: what `kmip_encapsulate_aes_key` and
 * `kmip_decapsulate_aes_key` fill, from `KMIP_SHARED_KEY_INIT`. Freed with
 * `kmip_response_free`, as a response. From 2.0.0 on.
 */
typedef struct kmip_shared_key {
    /**
     * `sizeof(kmip_shared_key)`: set by `KMIP_SHARED_KEY_INIT`.
     */
    size_t size;
    /**
     * What the other fields point to.
     */
    kmip_owner *owner;
    /**
     * The AES key, *Active* and in the server. It is not *Extractable*. Its name is
     * random: give it another with *Modify Attribute*.
     */
    kmip_id key;
    /**
     * What the other side needs to make the same key: it is no secret. Empty for who
     * received it.
     */
    kmip_bytes encapsulated;
    /**
     * The key of the KEM that was used, by its identifier.
     */
    kmip_id kem_key;
    /**
     * The shared secret, if it could not be destroyed. Whoever may use it can derive this
     * key again: destroy it. Empty: nothing was left.
     */
    kmip_left_list left;
} kmip_shared_key;

/** A `kmip_shared_key` with nothing set. */
#ifdef __cplusplus
#define KMIP_SHARED_KEY_INIT \
    ([] { kmip_shared_key value = kmip_shared_key(); value.size = sizeof(kmip_shared_key); return value; }())
#else
#define KMIP_SHARED_KEY_INIT { .size = sizeof(kmip_shared_key) }
#endif

/**
 * Makes a secret for the holder of the private key of `public_key`, an ML-KEM key of the
 * server, and derives from it an AES key of `bits` (128, 192 or 256) that stays in the
 * server: `shared`, from `KMIP_SHARED_KEY_INIT` and freed with `kmip_response_free`. The
 * other side makes the same key from its `encapsulated` with `kmip_decapsulate_aes_key` and
 * the same `information`: bytes that say what the key is for, not empty, and no secret.
 * KMIP 3.0. A convenience of this library over *Encapsulate* and *Derive Key* with HKDF, not
 * an operation of KMIP.
 *
 * **Nothing says who the other side is.** Anyone with the public key can do this, and bytes
 * that were changed on the way give another key and no error (FIPS 203): it is seen when the
 * first message does not open. The pair needs the usage *Key Agreement*. **It was only tried
 * on test servers.**
 *
 * ```c
 * kmip_shared_key sent = KMIP_SHARED_KEY_INIT;
 * kmip_encapsulate_aes_key(client, &their_public_key, 256, (const uint8_t *)"orders", 6, 0, NULL,
 *                          &sent, &error);
 * // Send them sent.encapsulated, and what sent.key encrypts.
 * kmip_response_free(&sent);
 * ```
 *
 * `usage` is what the key may be used for (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*`); 0: *Encrypt*
 * and *Decrypt*. `call` says what each request is sent with, or null; what is of one request
 * alone is refused.
 *
 * The secret and the key are made *Sensitive* and not *Extractable*, and if the server does
 * not say so of either it is an error, and both are destroyed. The secret is destroyed at the
 * end. A failure after the first request has `interrupted` in `kmip_error_get_values`, and in
 * `left` what could not be destroyed. If the key is good and the secret could not be destroyed,
 * it is no error: it is in `shared->left`. From 2.0.0 on.
 */
kmip_status kmip_encapsulate_aes_key(
    kmip_client *client,
    const kmip_id *public_key,
    int32_t bits,
    const uint8_t *information,
    size_t information_len,
    uint32_t usage,
    const kmip_call *call,
    kmip_shared_key *shared,
    kmip_error **error);

/**
 * Makes, with an ML-KEM private key of the server, the AES key of who sent `encapsulated`:
 * `kmip_encapsulate_aes_key` says how, with *Decapsulate*. `bits` and `information` have to
 * be the same. KMIP 3.0. From 2.0.0 on.
 */
kmip_status kmip_decapsulate_aes_key(
    kmip_client *client,
    const kmip_id *private_key,
    const uint8_t *encapsulated,
    size_t encapsulated_len,
    int32_t bits,
    const uint8_t *information,
    size_t information_len,
    uint32_t usage,
    const kmip_call *call,
    kmip_shared_key *shared,
    kmip_error **error);

/* ---- rotate ---- */

/**
 * The new key has not a name of the one it replaces, or not alone: another program
 * rotated that one first, or the server does not move names. From 2.0.0 on.
 */
#define KMIP_KEY_PROBLEM_NAME_NOT_MOVED 1u

/**
 * The new key is not *Active*. From 2.0.0 on.
 */
#define KMIP_KEY_PROBLEM_NOT_ACTIVE 2u

/**
 * The *Protect Stop Date* or the *Deactivation Date* of the new key has passed. From
 * 2.0.0 on.
 */
#define KMIP_KEY_PROBLEM_DATES 3u

/**
 * Something could not be read, so it is not known to be right. From 2.0.0 on.
 */
#define KMIP_KEY_PROBLEM_UNREAD 4u

/**
 * The new key is not of the type, the algorithm, the length or the usage of the one it
 * replaces; or it may leave the server, and that one could not; or the server answered
 * with the one to replace. It was not activated. From 2.0.0 on.
 */
#define KMIP_KEY_PROBLEM_NOT_AS_REPLACED 5u

/**
 * Something that is not as it should be although the new key was made
 * (`kmip_rotated_key.problems`). From 2.0.0 on.
 */
typedef struct kmip_key_problem {
    /**
     * `sizeof(kmip_key_problem)` of the library that made it.
     */
    size_t size;
    /**
     * What it is (`KMIP_KEY_PROBLEM_*`), for a program to decide by.
     */
    uint32_t kind;
    /**
     * The same in words, with the identifier of the key.
     */
    const char *message;
} kmip_key_problem;

/** Several values in a row. `items` null: none, not even an empty list;
 * with a `count` that is not 0, the list is refused. */
typedef struct kmip_key_problem_list {
    const kmip_key_problem *items;
    size_t count;
} kmip_key_problem_list;

/**
 * What `kmip_rotate_key` did: the server has the new key, whatever `problems` says. It
 * comes from `KMIP_ROTATED_KEY_INIT` and is freed with `kmip_response_free`. From 2.0.0
 * on.
 */
typedef struct kmip_rotated_key {
    /**
     * `sizeof(kmip_rotated_key)`: set by `KMIP_ROTATED_KEY_INIT`.
     */
    size_t size;
    /**
     * What the other fields point to.
     */
    kmip_owner *owner;
    /**
     * The new key; of a pair, the private one.
     */
    kmip_id unique_identifier;
    /**
     * Whether it is a pair, and so `public_key` and `replaced_public_key` are there.
     */
    bool is_pair;
    /**
     * Of a pair, the new public key.
     */
    kmip_id public_key;
    /**
     * The state of the new key (`KMIP_STATE_*`); 0 if it could not be read.
     */
    uint32_t state;
    /**
     * Of a pair, the state of the new public key; 0 if it could not be read.
     */
    uint32_t public_state;
    /**
     * The key it replaces, which the server keeps: what decrypts the data that was
     * encrypted before.
     */
    kmip_id replaced;
    /**
     * Of a pair, the public key that was replaced.
     */
    kmip_id replaced_public_key;
    /**
     * The state the server left the replaced key in; 0 if it could not be read.
     */
    uint32_t replaced_state;
    /**
     * Of a pair, the state of the replaced public key; 0 if it could not be read.
     */
    uint32_t replaced_public_state;
    /**
     * What is not as it should be although the new key was made. Empty if nothing is.
     */
    kmip_key_problem_list problems;
} kmip_rotated_key;

/** A `kmip_rotated_key` with nothing set. */
#ifdef __cplusplus
#define KMIP_ROTATED_KEY_INIT \
    ([] { kmip_rotated_key value = kmip_rotated_key(); value.size = sizeof(kmip_rotated_key); return value; }())
#else
#define KMIP_ROTATED_KEY_INIT { .size = sizeof(kmip_rotated_key) }
#endif

/**
 * Replaces `key` with a new key of the same kind, which takes its name: a symmetric key with
 * *Re-key*, and a pair, by its private key, with *Re-key Key Pair*. It fills `rotated`, from
 * `KMIP_ROTATED_KEY_INIT` and freed with `kmip_response_free`. A convenience of this library
 * over those operations of KMIP.
 *
 * `key` is an identifier, or a name (`KMIP_ID_NAME`): then the library looks for the one
 * *Active* key with that name, in every version of KMIP, and it is an error if there is none
 * or more than one. `call` says what each request is sent with, or null; what is of one
 * request alone is refused.
 *
 * ```c
 * kmip_rotated_key rotated = KMIP_ROTATED_KEY_INIT;
 * const kmip_id key = {.kind = KMIP_ID_NAME, .text = "payments"};
 * if (kmip_rotate_key(client, &key, NULL, &rotated, &error) == KMIP_STATUS_OK) {
 *     printf("%s takes the place of %s\n", rotated.unique_identifier.text, rotated.replaced.text);
 *     for (size_t each = 0; each < rotated.problems.count; each++)
 *         fprintf(stderr, "%s\n", rotated.problems.items[each].message);
 * }
 * kmip_response_free(&rotated);
 * ```
 *
 * Before anything changes it reads the key. It fails with `KMIP_STATUS_REFUSED`, and nothing
 * was done, if it is not *Active*; if it was replaced already, and then the error says by
 * which key; if it is neither a symmetric key nor the private key of a pair; or if the new key
 * could not protect data, since *Re-key* gives it the *Protect Stop Date* and the
 * *Deactivation Date* of the old one. What the server does not say and has to be known is
 * `KMIP_STATUS_INVALID_RESPONSE`.
 *
 * **Once the new key is made it does not fail**: what goes wrong then is in
 * `rotated->problems`. Look at them: with `KMIP_KEY_PROBLEM_NAME_NOT_MOVED`, say, the new key
 * is not the one that the name leads to. The new key is activated if the server did not, but
 * not if its algorithm, its length or its usage are others.
 *
 * **The old key stays** as the server leaves it, neither revoked nor destroyed: what was
 * encrypted with it needs it. Keep with the data the identifier of the key that encrypted it,
 * which *Encrypt* answers with: the name leads to another key now.
 *
 * The *Re-key* is sent once, on the connection on which the key was read. If it has no clear
 * answer, the error has `interrupted` in `kmip_error_get_values`, and its text says how to know
 * whether there is a new key. So it is too, with what was done, if an identifier of the answer
 * has a zero byte, which C text cannot hold. Rotate a key from one place: two programs that do it
 * at once may replace it twice. This looks at no policy. From 2.0.0 on.
 */
kmip_status kmip_rotate_key(
    kmip_client *client,
    const kmip_id *key,
    const kmip_call *call,
    kmip_rotated_key *rotated,
    kmip_error **error);

/* ---- batch ---- */

/**
 * An empty batch for `client`, to free with `kmip_batch_free` (also after
 * sending it). Null if `client` is null. Any thread may call it, also while
 * another uses the client.
 */
kmip_batch *kmip_batch_new(kmip_client *client);

/**
 * Frees a batch. Null is accepted.
 */
void kmip_batch_free(kmip_batch *batch);

/**
 * What the server does with the rest of the batch when an operation fails
 * (`KMIP_BATCH_ERROR_CONTINUATION_OPTION_*`).
 */
kmip_status kmip_batch_set_error_continuation(
    kmip_batch *batch_pointer,
    uint32_t option,
    kmip_error **error);

/**
 * Whether the server may answer later (`KMIP_ASYNCHRONOUS_INDICATOR_*`).
 */
kmip_status kmip_batch_set_asynchronous(
    kmip_batch *batch_pointer,
    uint32_t indicator,
    kmip_error **error);

/**
 * Whether the server may perform the requests in any order, and not in the
 * one they were added in (the *Batch Order Option*, false): for requests
 * that do not depend on one another. None of them may name the object of
 * another by the *ID Placeholder*. KMIP 2.0 and 2.1 only: in 3.0, where the
 * field does not exist, sending the batch fails before anything is sent.
 */
kmip_status kmip_batch_set_any_order(
    kmip_batch *batch_pointer,
    bool any_order,
    kmip_error **error);

/**
 * Sends the batch as `call` says (from `KMIP_CALL_INIT`): its
 * `asynchronous`, as `kmip_batch_set_asynchronous`, its settings
 * (`tag_names`, `mask_names`...) and its `header_fields`, which come before
 * those of the connection for the message of the batch. Its
 * `values_as_given`, from 1.5.0 on, is for the requests added after; it was
 * refused before. Its `extensions` and `message_extensions` must be empty:
 * what a vendor adds is of one request (`kmip_batch_set_extensions`,
 * `kmip_batch_set_message_extensions`).
 */
kmip_status kmip_batch_set_call(
    kmip_batch *batch_pointer,
    const kmip_call *call,
    kmip_error **error);

/**
 * Takes back what was said of how the batch is sent, as if nothing had been:
 * `kmip_batch_set_error_continuation`, `kmip_batch_set_asynchronous`,
 * `kmip_batch_set_any_order` and `kmip_batch_set_call`, but for its
 * `values_as_given` and `send_once`, which are of the requests. Its requests stay as they are.
 * For a batch that is sent again after an attempt that sent nothing, and in
 * another way. From 1.6.0 on.
 */
kmip_status kmip_batch_clear_settings(kmip_batch *batch_pointer, kmip_error **error);

/**
 * Adds the operation `operation` with its request structure; `receipt`
 * receives what to give to `kmip_batch_get`. The typed
 * `kmip_batch_add_<operation>` functions of the header call this.
 *
 * A request the KMIP version of the connection does not have, or that cannot
 * be written, is refused now (`KMIP_STATUS_INVALID_REQUEST`), and the batch
 * keeps the others. A receipt is only to be given back to the functions of
 * this batch and of its results: those of any other batch refuse it.
 */
kmip_status kmip_batch_add(
    kmip_batch *batch_pointer,
    uint32_t operation,
    const void *request,
    size_t *receipt,
    kmip_error **error);

/**
 * Adds a request of an operation by its number, as `kmip_send_operation`
 * takes it: `operation` one of a vendor, 0x80000000 to 0x8FFFFFFF, or, from
 * 1.5.0 on, of KMIP, and `payload` a *Request Payload* item, which is copied,
 * or null. `receipt` receives what to give to `kmip_batch_get_payload`. An
 * operation that the version of the connection does not have is refused, as
 * `kmip_batch_add` does.
 */
kmip_status kmip_batch_add_operation(
    kmip_batch *batch_pointer,
    uint32_t operation,
    const kmip_item *payload,
    size_t *receipt,
    kmip_error **error);

/**
 * Asks the server not to return the *Data* output of the request with
 * receipt `receipt` (*Ephemeral*): what it makes stays on the server, for a
 * later request of the batch to name (`KMIP_DATA_OUTPUT_OF`). So a key can
 * be changed under encrypted data without the plaintext reaching the
 * program: *Decrypt* with the old key, ephemeral, then *Encrypt* with the
 * new one of the output of that *Decrypt*. Its response then has no data.
 * Fails if `receipt` is not of this batch.
 */
kmip_status kmip_batch_set_ephemeral(
    kmip_batch *batch_pointer,
    size_t receipt,
    kmip_error **error);

/**
 * Adds `count` fields of a vendor to the payload of the request with
 * receipt `receipt`, after the fields it has: what `kmip_call.extensions` is
 * for a request sent alone. No other request of the batch has them. The items
 * are copied, and are still the caller's. Called again for the same request,
 * it adds after those of before. Fails if `receipt` is not of this batch.
 */
kmip_status kmip_batch_set_extensions(
    kmip_batch *batch_pointer,
    size_t receipt,
    const kmip_item *const *extensions,
    size_t count,
    kmip_error **error);

/**
 * Adds `count` *Message Extensions* to the request with receipt `receipt`:
 * what `kmip_call.message_extensions` is for a request sent alone. The rest
 * is as `kmip_batch_set_extensions` says.
 */
kmip_status kmip_batch_set_message_extensions(
    kmip_batch *batch_pointer,
    size_t receipt,
    const kmip_item *const *message_extensions,
    size_t count,
    kmip_error **error);

/**
 * Sends the batch and waits for the answer. `results` receives the
 * results, to free with `kmip_batch_results_free`. A batch is sent once: then
 * it is only to be freed. If the error says that nothing was sent
 * (`kmip_error_nothing_was_sent`), it stays as it was, and can be sent again.
 * `results` null is refused before anything is sent.
 */
kmip_status kmip_batch_send(
    kmip_batch *batch_pointer,
    kmip_batch_results **results,
    kmip_error **error);

/**
 * The result of the request with receipt `receipt`, which was the
 * operation `operation`: fills its response structure, or fails as the
 * operation alone would have. The typed `kmip_batch_get_<operation>`
 * functions of the header call this.
 */
kmip_status kmip_batch_get(
    const kmip_batch_results *results_pointer,
    size_t receipt,
    uint32_t operation,
    void *response,
    kmip_error **error);

/**
 * The payload of the response to the request with receipt `receipt`, as the
 * server sent it, or why there is none, as `kmip_batch_get` says it: a
 * *Response Payload* item for the caller to free with `kmip_item_free`. It
 * is how the answer to a request of `kmip_batch_add_operation` is read; for
 * any other request it is what
 * `kmip_send_raw` is for one alone.
 */
kmip_status kmip_batch_get_payload(
    const kmip_batch_results *results_pointer,
    size_t receipt,
    kmip_item **payload,
    kmip_error **error);

/**
 * How many requests the batch had.
 */
size_t kmip_batch_results_count(const kmip_batch_results *results_pointer);

/**
 * The whole response message as it arrived in `encoding`
 * (`KMIP_ENCODING_*`); `data` is null if it did not arrive in that one.
 * The bytes belong to the results.
 */
kmip_bytes kmip_batch_results_raw(const kmip_batch_results *results_pointer, uint32_t encoding);

/**
 * Frees the results of a batch. What their response structures point to
 * is freed apart, with `kmip_response_free`. Null is accepted.
 */
void kmip_batch_results_free(kmip_batch_results *results);

/* ---- aio ---- */

/* Not in a library built without its feature `async`. */
#ifndef KMIP_NO_ASYNC

/**
 * Called when a request is answered, on the thread of the pool, with the
 * `user` given with the request: `status` says how it went; if it went
 * well `response` points to the response structure of the operation (a
 * `const kmip_item *`, the payload, for `kmip_async_send_raw` and
 * `kmip_async_send_operation`; a `const kmip_bytes *`, the answer, for
 * `kmip_async_exchange`; a
 * `const kmip_detected *` for `kmip_async_detect_profile`; a
 * `const kmip_readiness *` for `kmip_async_post_quantum_readiness`), and if not
 * `error` has the details. Both live only during the call: what is
 * to be kept is copied (`kmip_item_clone` for a payload,
 * `kmip_error_clone` for the error), and nothing is freed. A response
 * structure has its `size` set by the library. `user` must stay valid
 * until the function has been called.
 */
typedef void (*kmip_completion)(void *, kmip_status, const void *, const kmip_error *);

/**
 * Called when a batch is answered, on the thread of the pool. `results`
 * lives only during the call; the response structures got from it with
 * `kmip_batch_get` are freed as always.
 */
typedef void (*kmip_batch_completion)(void *, kmip_status, const kmip_batch_results *, const kmip_error *);

/**
 * Called when there is a client for a `kmip_async_pool_acquire`, on the thread of
 * the pool. Unlike what other completion functions are given, `client` is
 * **the caller's from then on**, to free with `kmip_async_client_free`, also
 * if nobody waits for it any more; null if there is none, and `error` says why.
 */
typedef void (*kmip_async_client_completion)(void *, kmip_status, kmip_async_client *, const kmip_error *);

/**
 * What to give to `kmip_async_pool_new`, to free with
 * `kmip_async_opening_free`. From 1.6.0 on.
 */
kmip_async_opening *kmip_async_opening_new(void);

/**
 * Ends the `kmip_async_pool_new` that was given `opening`, or that is given
 * it later: it fails with `KMIP_STATUS_CANCELLED`, its connection closed. A
 * pool already made is left as it is. It does not wait, and may be called from
 * any thread, more than once. Null is accepted. From 1.6.0 on.
 */
void kmip_async_opening_cancel(const kmip_async_opening *opening);

/**
 * Frees what `kmip_async_opening_new` gave, once the
 * `kmip_async_pool_new` it was given to has returned. Null is accepted. From
 * 1.6.0 on.
 */
void kmip_async_opening_free(kmip_async_opening *opening);

/**
 * An asynchronous pool of at most `size` connections, with its thread.
 * The first connection is opened now, to agree with the server on the
 * version of KMIP: if the server cannot be reached, this is what fails.
 *
 * It returns when that is done. A program that must not wait calls it in
 * another thread, and may end it from there with `kmip_async_opening_cancel`,
 * if it gives an `opening`, which may be null. While the system looks for the
 * address of the host it returns once the system has answered, for that cannot
 * be interrupted.
 */
kmip_status kmip_async_pool_new(
    const kmip_options *options,
    size_t size,
    const kmip_async_opening *opening,
    kmip_async_pool **pool_out,
    kmip_error **error);

/**
 * The version of KMIP the pool speaks (`KMIP_VERSION_*`); 0 if it is null.
 */
uint32_t kmip_async_pool_version(const kmip_async_pool *pool_pointer);

/**
 * How many requests and batches sent with this pool are not finished: a
 * request counts from the moment it is sent until its completion function
 * has returned, not until its answer arrives. A program that waits in its
 * own way for the completion function (a condition variable, a future that
 * the function completes) can therefore resume while the count still
 * includes that request; it drops right after the function returns.
 */
size_t kmip_async_pool_in_flight(const kmip_async_pool *pool_pointer);

/**
 * Cancels the requests in flight that were given with this `user`, whatever
 * function gave them (`kmip_async_send_with`, `kmip_async_batch_send`,
 * `kmip_async_retire`...), and returns how many. From 1.4.0 on.
 *
 * Each still has its completion function called, once and on the thread of
 * the pool, soon after: with `KMIP_STATUS_CANCELLED`, unless its answer
 * arrived first. If nothing of it had been sent (it was waiting for a
 * connection, or its request hook was being asked), nothing is
 * (`kmip_error_nothing_was_sent`), and a connection it had may stay in the pool.
 * If its answer had not come, the exchange is abandoned: its connection is
 * closed before that function is called, and the next request opens another;
 * over a `kmip_async_transport`, the pool sends no more. Of a
 * `kmip_async_retire`, the requests not sent yet are not sent; between two of
 * them the connection stays too.
 * **Nothing is undone in the server**, which may have done what was sent, or
 * be doing it.
 *
 * It does not wait, and may be called from any thread, a completion function
 * included, and while `kmip_async_pool_free` waits, if a request with this
 * `user` is known to be in flight. Do not give the `user` of a request whose
 * function has returned: another may have the same address by then. 0 if
 * `pool` is null.
 */
size_t kmip_async_pool_cancel(const kmip_async_pool *pool_pointer, const void *user);

/**
 * Closes the pool without waiting, and may be called from any thread, a
 * completion function included. A request that waits for a connection, and
 * every one given from now on, fails with `KMIP_STATUS_CONFIGURATION` and is
 * not sent, those of the clients taken from the pool too; those under way end as they
 * would. The connections nobody uses are closed now, and each of the others
 * when its request ends. The pool is still to be freed, and
 * `kmip_async_pool_free` waits for the requests under way: to close it once
 * all that was given is answered, call only that one. Closing twice does
 * nothing. Null is accepted. It does nothing with the pool of a client
 * (`kmip_async_client_pool`). From 1.6.0 on.
 */
void kmip_async_pool_close_now(const kmip_async_pool *pool_pointer);

/**
 * Whether the pool was closed (`kmip_async_pool_close_now`), or is null; false for
 * the pool of a client (`kmip_async_client_pool`). From 1.6.0 on.
 */
bool kmip_async_pool_is_closed(const kmip_async_pool *pool_pointer);

/**
 * How many connections the pool may have open at once.
 */
size_t kmip_async_pool_size(const kmip_async_pool *pool_pointer);

/**
 * How many connections nobody is using. One that was closed, after a failure, a cancelled
 * request or each request, counts too: its next request opens it again.
 */
size_t kmip_async_pool_idle(const kmip_async_pool *pool_pointer);

/**
 * What TLS agreed on for the pool's connections: its version, cipher suite
 * and key exchange group, as `KMIP_TLS_DETAIL_*` say them, all three of one
 * connection. It is the one used last; while all are in use, the last one
 * seen, which there is from the moment the pool is made. Each text is for
 * the caller to free with `kmip_string_free`, and null when it is not known
 * (a key exchange may use no group); a place that is null is not written.
 * False, with the three null, when the transport is not TLS or `pool` is
 * null. From 1.4.0 on.
 */
bool kmip_async_pool_copy_tls_details(
    const kmip_async_pool *pool_pointer,
    char **version,
    char **cipher_suite,
    char **group);

/**
 * How many connections the pool has lent to requests running now. From
 * 1.2.0 on.
 */
size_t kmip_async_pool_in_use(const kmip_async_pool *pool_pointer);

/**
 * Sends `credential` (`kmip_client_add_credential`) with every request
 * that takes a connection of the pool from now on.
 *
 * This and the functions below that change the pool hold for the open
 * connections and for those opened later, and for what
 * `kmip_async_request_validate` and `kmip_async_request_preview` say. A
 * request already on a connection keeps what it had; one still waiting for
 * a connection gets the change. They send nothing and do not wait, and can
 * be called from any thread, a completion function included.
 */
kmip_status kmip_async_pool_add_credential(
    const kmip_async_pool *pool_pointer,
    const kmip_item *credential,
    kmip_error **error);

/**
 * Stops sending a credential added with `kmip_async_pool_add_credential` or
 * given in `kmip_options`, from the next request that takes a connection:
 * every one equal to `credential` is removed. `removed`, if not null,
 * receives whether there was one.
 */
kmip_status kmip_async_pool_remove_credential(
    const kmip_async_pool *pool_pointer,
    const kmip_item *credential,
    bool *removed,
    kmip_error **error);

/**
 * Tells the pool one more product the server is
 * (`kmip_client_add_vendor`), for the requests that take a connection from
 * now on.
 */
kmip_status kmip_async_pool_add_vendor(
    const kmip_async_pool *pool_pointer,
    const kmip_vendor *vendor,
    kmip_error **error);

/**
 * Changes the settings of the pool, for the requests that take a connection
 * from now on: what `settings` says over what the pool had; a field that is
 * 0 leaves that setting as it was (`kmip_client_set_settings`). A call
 * (`kmip_call`) still comes before them.
 */
kmip_status kmip_async_pool_set_settings(
    const kmip_async_pool *pool_pointer,
    const kmip_settings *settings,
    kmip_error **error);

/**
 * Fills `settings` (from `KMIP_SETTINGS_INIT`) with the settings of the
 * pool as they are now (`kmip_client_settings`).
 */
kmip_status kmip_async_pool_settings(
    const kmip_async_pool *pool_pointer,
    kmip_settings *settings,
    kmip_error **error);

/**
 * Sets the function told what the requests that take a connection from now
 * on do, instead of the one the pool had (`kmip_options.trace`, or an
 * earlier call of this). Null: nobody is told. It is called on the thread
 * of the pool. A client taken from the pool (`kmip_async_pool_acquire`) keeps the
 * one it had until it is given back.
 *
 * This returns without waiting, so the requests sent before it returned
 * may still call the old function. Each of them calls it for the last time
 * before its completion function is called; a request sent after this
 * returned never does. The old function and its `user` can therefore be
 * freed as soon as every request sent before this returned has called its
 * completion function: for one, once `kmip_async_pool_in_flight`, asked
 * after this returned, has said 0. With requests always in flight, keep
 * them until `kmip_async_pool_free` returns, which is always enough once
 * every client taken from the pool was given back. If
 * this fails, the pool goes on with the old function.
 */
kmip_status kmip_async_pool_set_trace(
    const kmip_async_pool *pool_pointer,
    kmip_trace_function trace,
    void *user,
    kmip_error **error);

/**
 * Sets the function asked about the request messages that take a
 * connection from now on, before they leave, instead of the one the pool
 * had (`kmip_options.request_hook`, or an earlier call of this). Null stops
 * asking, and every request is sent as the program wrote it. It is called
 * on the thread of the pool; `kmip_async_request_validate` and
 * `kmip_async_request_preview` call it on their own.
 *
 * This returns without waiting, and no request is sent unjudged because of
 * it: one already on a connection is judged by the old function, and one
 * sent after this returned by the new. The old function and its `user` can
 * be freed when those of a trace can (`kmip_async_pool_set_trace`), and not
 * before every `kmip_async_request_validate` and
 * `kmip_async_request_preview` in progress when this returned has returned.
 * If this fails, the pool goes on with the old function.
 */
kmip_status kmip_async_pool_set_request_hook(
    const kmip_async_pool *pool_pointer,
    kmip_request_hook hook,
    void *user,
    kmip_error **error);

/**
 * Waits until every request given has been answered and its function has
 * returned, closes the connections and stops the thread. Not to be called
 * on the thread of the pool: from a completion function, a trace function,
 * a request hook or a function of a `kmip_async_transport`; nor from the `close` or
 * the `tls_details` of one on any other thread. It would wait for itself for ever.
 * Null is accepted.
 * `kmip_async_pool_cancel` ends sooner what is not worth waiting for, and
 * `kmip_async_pool_close_now`, called before, what waits for a connection.
 *
 * The clients taken from the pool (`kmip_async_pool_acquire`) are closed too: from
 * then on their calls fail with `KMIP_STATUS_CONFIGURATION`, and nothing is
 * sent; so does data in parts. It does not wait for them to be freed: their
 * connections are closed before this returns (so the `close` of a
 * `kmip_async_transport` was called), and the thread ends when the last of them
 * is. Give them back before, for nothing of the pool to be left when this returns.
 * It waits for another thread that is giving one back, or asking what TLS agreed on
 * (`kmip_async_pool_copy_tls_details` of the pool of a client): call it with no lock held
 * that the `close` or the `tls_details` of a `kmip_async_transport` waits for.
 * While they are all its connections, a request that waits for one fails with
 * `KMIP_STATUS_CONFIGURATION`, and is not sent.
 *
 * A request a `kmip_async_transport` never answers fails when its time is
 * over (`kmip_async_transport.exchange_timeout_ms`, or that of its
 * `kmip_call`), so this does not wait for ever for it, unless it was given no
 * limit.
 */
void kmip_async_pool_free(kmip_async_pool *pool);

/**
 * Takes a connection of the pool, for several calls that go over the same one:
 * the session of a server that keeps one for each connection, or several
 * requests with nothing of the program's own between them. It returns at once;
 * `completion` is called on the thread of the pool with the client, or with why
 * there is none. If all are in use it waits for one, as long as `pool_wait_ms`
 * says. From 1.5.0 on.
 *
 * While it waits it is a request in flight as any other:
 * `kmip_async_pool_cancel` with this `user` ends it, and
 * `kmip_async_pool_free` waits for it. A cancel that comes when the client is on
 * its way does not stop it: `completion` is called once, with the client, which
 * is to be freed.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `completion` is never called,
 * if `pool` or `completion` is null, or if `pool` is the one of a client
 * (`kmip_async_client_pool`), whose only connection is taken.
 */
kmip_status kmip_async_pool_acquire(
    const kmip_async_pool *pool_pointer,
    kmip_async_client_completion completion,
    void *user,
    kmip_error **error);

/**
 * The pool of one connection that a client is: what every `kmip_async_*`
 * function that takes a pool is given to go through this client. It is the
 * client's, and is not used once the client is freed. Null if `client` is null.
 * From 1.5.0 on.
 *
 * - **Its calls go one after the other**, however many are given at once: each
 *   waits for the one before, for as long as it takes.
 * - **What is changed on it is its own** (a credential, the settings, the trace,
 *   the request hook), and ends when the client is given back. A change made on
 *   the pool it was taken from does not reach it.
 * - If its connection is lost, or a call of it is cancelled half way, the next
 *   call opens another, as in a pool: what the server kept of the first, such as
 *   a session, is gone.
 * - `kmip_async_pool_size` says 1; `kmip_async_pool_idle` 1 and
 *   `kmip_async_pool_in_use` 0 while no call of it runs, and the opposite while
 *   one does. `kmip_async_pool_in_flight` and `kmip_async_pool_cancel` are of the
 *   whole pool, its clients included.
 * - `kmip_async_pool_acquire` refuses it, and `kmip_async_pool_free` does nothing
 *   with it: the client is given back with `kmip_async_client_free`.
 */
const kmip_async_pool *kmip_async_client_pool(const kmip_async_client *client);

/**
 * Gives a client back to its pool. It does not wait, and may be called from any
 * thread, a completion function included: the calls of the client that are in
 * flight end as they would, and the connection is the pool's again when the last
 * one has. If the pool was freed, the connection was closed with it. Null is
 * accepted. From 1.5.0 on.
 *
 * Not to be called from the `tls_details` of a `kmip_async_transport` for the client
 * whose pool is being asked, nor from its `close` for the client being freed: what called
 * that function still uses the client.
 */
void kmip_async_client_free(kmip_async_client *client);

/**
 * Gives the answer, one whole response message in TTLV, and frees `reply`.
 * The bytes are copied before this returns. Without bytes (`data` null) the
 * exchange fails. May be called inside `exchange` itself. Null is accepted
 * as `reply`, and does nothing.
 */
void kmip_async_reply_set(kmip_async_reply *reply, const uint8_t *data, size_t len);

/**
 * Says why there is no answer, and frees `reply`. The call fails with
 * `KMIP_STATUS_CONNECTION` and the pool closes the transport. `message` is
 * copied, and may be null. May be called inside `exchange` itself. Null is
 * accepted as `reply`, and does nothing. If nothing was sent and the
 * connection is as it was, `kmip_async_reply_fail_unsent`; to say another kind
 * of error, `kmip_async_reply_fail_with`.
 */
void kmip_async_reply_fail(kmip_async_reply *reply, const char *message);

/**
 * `kmip_async_reply_fail` with the kind of error the call fails with: what
 * `kmip_reply_fail_with` is for a client, with the same `status`. It frees
 * `reply`. From 1.6.0 on.
 */
void kmip_async_reply_fail_with(
    kmip_async_reply *reply,
    kmip_status status,
    const char *message);

/**
 * Says that nothing was sent, why, and that the connection is as it was, and
 * frees `reply`: what `kmip_reply_fail_unsent` is for a client. The call fails
 * with `KMIP_STATUS_CONFIGURATION` and the pool keeps the transport. `message`
 * is copied, and may be null. May be called inside `exchange` itself. Null is
 * accepted as `reply`, and does nothing. From 1.5.0 on.
 */
void kmip_async_reply_fail_unsent(kmip_async_reply *reply, const char *message);

/**
 * A way of the caller's own to carry the messages of an asynchronous pool
 * without blocking a thread: what `kmip_transport` is for a client.
 */
typedef struct kmip_async_transport {
    /**
     * `sizeof` this structure, from its `_INIT` macro: the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * Given to the functions as their first argument.
     */
    void *user;
    /**
     * Starts sending one request message (in TTLV, or in `encoding`) and
     * returns without waiting for the answer: it is called on the thread of the pool, where every
     * request of the pool advances. The answer is given with
     * `kmip_async_reply_set`, or the reason there is none with
     * `kmip_async_reply_fail`: inside this function or later, from any
     * thread, and exactly once.
     *
     * The bytes of the request live only until this function returns: what
     * is needed later is copied, and erased after, as they can carry a key
     * or a password. One request is given at a time: the next comes after
     * the answer to this one. An exchange not answered in 120 seconds, in
     * `exchange_timeout_ms`, or in the `kmip_call.exchange_timeout_ms` of the call, fails with
     * `KMIP_STATUS_TIMEOUT`, and the pool closes the transport.
     */
    void (*exchange)(void *, const uint8_t *, size_t, kmip_async_reply *);
    /**
     * Called once, when the pool will give the transport no more requests:
     * when an exchange fails, its time runs out or it is cancelled (before the
     * completion function of that request), since a late answer must not be read as
     * the answer to the next request; when the pool is freed (before
     * `kmip_async_pool_free` returns); or by `kmip_async_pool_over` itself
     * when it fails after taking the transport. An answer that cannot be
     * read keeps the transport, and so does `kmip_async_reply_fail_unsent`.
     * It is called on the thread of the pool or on the one that frees or
     * makes it, and must not wait for a lock that the thread in
     * `kmip_async_pool_free` holds: that one waits for it. Not called when this structure is
     * refused (a `size` not set, no `exchange`). A reply not given yet is
     * still to be given after it. May be null.
     */
    void (*close)(void *);
    /**
     * As the `encoding` of `kmip_transport`: 0 is TTLV; with JSON or XML
     * the library translates each message. From 1.4.0 on, as every field
     * that follows.
     */
    uint32_t encoding;
    /**
     * As the `tls_version` of `kmip_transport`, for
     * `kmip_async_pool_copy_tls_details`. Null: not TLS, or not said.
     */
    const char *tls_version;
    /**
     * As the `tls_cipher_suite` of `kmip_transport`. May be null.
     */
    const char *tls_cipher_suite;
    /**
     * As the `tls_group` of `kmip_transport`. May be null.
     */
    const char *tls_group;
    /**
     * As the `tls_details` of `kmip_transport`: called each time
     * `kmip_async_pool_copy_tls_details` asks while no request is under way, on
     * its thread, and once when the pool is made. As `close`, it must not wait for a
     * lock that the thread in `kmip_async_pool_free` holds. From 1.5.0 on, as the field
     * that follows.
     */
    void (*tls_details)(void *, kmip_tls_details *);
    /**
     * Told, before the `exchange` of a call that has a time limit of its own
     * (`kmip_call.exchange_timeout_ms`), the milliseconds that exchange may
     * take; negative is no limit. For a transport that passes it on: the pool
     * ends the exchange by itself when the time is over. It is called on the
     * thread of the pool, and must not block. May be null.
     */
    void (*limit_next_exchange)(void *, int64_t);
    /**
     * How long an exchange may take if its call does not say
     * (`kmip_call.exchange_timeout_ms`), in milliseconds. 0: the default, 120
     * seconds. Negative: no limit. From 1.6.0 on.
     */
    int64_t exchange_timeout_ms;
    /**
     * How long a request waits for the transport while another has it, as
     * `kmip_options.pool_wait_ms`: 0, until 30 seconds pass without the end of
     * any; negative, for as long as it takes; `KMIP_NO_WAIT`, not at all. From
     * 2.0.0 on.
     */
    int64_t pool_wait_ms;
} kmip_async_transport;

/** A `kmip_async_transport` with nothing set. */
#ifdef __cplusplus
#define KMIP_ASYNC_TRANSPORT_INIT \
    ([] { kmip_async_transport value = kmip_async_transport(); value.size = sizeof(kmip_async_transport); return value; }())
#else
#define KMIP_ASYNC_TRANSPORT_INIT { .size = sizeof(kmip_async_transport) }
#endif

/**
 * An asynchronous pool of one connection, over a transport of the caller,
 * with its thread. `version` is the version of KMIP to speak
 * (`KMIP_VERSION_*`), or 0 to ask the server which: then `exchange` is
 * called before this returns, and this waits for the answer, which must
 * not need the thread that called this.
 *
 * The functions of `transport` and its `user` must stay valid until its
 * `close` was called. The requests of the pool go one after the other.
 *
 * The pool cannot open the transport again, and repeats nothing: once an
 * exchange has failed and the transport is closed (its `close`), every
 * later request fails with `KMIP_STATUS_CONNECTION` without sending
 * anything. Make a new pool over a new transport then.
 */
kmip_status kmip_async_pool_over(
    const kmip_async_transport *transport,
    uint32_t version_number,
    kmip_async_pool **pool,
    kmip_error **error);

/**
 * Sends the operation `operation` with its request structure without
 * waiting: returns once the request is read, and `completion` is called
 * with `user` on the thread of the pool when the answer arrives. If this
 * call itself fails (a request the library cannot read, no `completion`),
 * nothing is queued nor sent and `completion` is never called. The typed
 * `kmip_async_<operation>` functions of the header call this.
 */
kmip_status kmip_async_send(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_async_send` with what a request is sent with besides its own
 * fields (`kmip_send_with`). `call` null is `kmip_async_send`.
 */
kmip_status kmip_async_send_with(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_send_raw` without waiting: sends a request as
 * `kmip_async_send_with` does, and `completion` receives the payload of
 * the response as the server sent it, without reading it, as its
 * `response`: a `const kmip_item *` (a *Response Payload* item with its
 * fields) that lives only during the call; `kmip_item_clone` keeps it.
 * Nothing is taken out of the payload or rewritten:
 * `KMIP_UNREADABLE_ATTRIBUTES_KEEP` does not set attributes apart here,
 * whether the call, the pool or its profile says it; the settings of JSON
 * and XML still say how the message is written and read. A refusal of the
 * server is an error as always. `call` may be null.
 */
kmip_status kmip_async_send_raw(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_send_operation` without waiting: asks for an operation by its number,
 * of a vendor or, from 1.5.0 on, of KMIP, with the fields of `payload` (a
 * *Request Payload* item, which is copied, or null), and `completion` receives the
 * payload of the response as its `response`: a `const kmip_item *` (a
 * *Response Payload* item) that lives only during the call;
 * `kmip_item_clone` keeps it. `call` may be null.
 */
kmip_status kmip_async_send_operation(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const kmip_item *payload,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_client_exchange` without waiting: sends a message the program encoded
 * itself, the `message_len` bytes of `message`, which are copied, and
 * `completion` receives the answer in TTLV as its `response`: a
 * `const kmip_bytes *` that lives only during the call. The credentials of the
 * pool are not added, and a refusal of the server is an answer as any other.
 * `call` may be null. From 1.5.0 on.
 */
kmip_status kmip_async_exchange(
    const kmip_async_pool *pool_pointer,
    const uint8_t *message,
    size_t message_len,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_request_validate` for a request that would go through the pool,
 * in the version of KMIP the pool speaks. It needs no connection: it
 * neither opens one nor waits for one, sends nothing, and may be called
 * from any thread, a completion function included.
 */
kmip_status kmip_async_request_validate(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_error **error);

/**
 * `kmip_request_preview` for a request that would go through the pool:
 * like `kmip_async_request_validate`, it needs no connection and may be
 * called from any thread, a completion function included.
 */
kmip_status kmip_async_request_preview(
    const kmip_async_pool *pool_pointer,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    char **text,
    kmip_error **error);

/**
 * `kmip_retire` without waiting: revokes the object `unique_identifier`
 * if it is Active, then destroys it, through a connection of the pool. It
 * returns once its arguments are read, and `completion` is called with
 * `user` on the thread of the pool when the last request is answered: if
 * it went well, its `response` is a `const kmip_destroy_response *`, the
 * response to *Destroy*. Retiring is a convenience of this library over
 * standard operations, not an operation of KMIP: it sends the requests
 * `kmip_retire` says, one after the other on one connection, each in a
 * message of its own (so it cannot be a request of a batch). `state` is
 * the object's state as the program knows it (`KMIP_STATE_*`), or 0 to
 * read it from the server. `reason` stays the caller's, and can be freed
 * once this returns.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and
 * `completion` is never called, if `pool`, `unique_identifier`, `reason`
 * or `completion` is null, `unique_identifier` has no text, or `reason` is
 * not a *Revocation Reason*. A place in a batch (`KMIP_ID_PLACEHOLDER`,
 * `KMIP_ID_INDEX`) names no object here, and ends with
 * `KMIP_STATUS_INVALID_REQUEST`, as in `kmip_retire`.
 */
kmip_status kmip_async_retire(
    const kmip_async_pool *pool_pointer,
    const kmip_id *unique_identifier,
    const kmip_item *reason,
    uint32_t state,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_wait_for` without waiting: `value`, `wait` and `call` are its own, and
 * are read before this returns. Each *Poll* takes a connection of the pool, and
 * gives it back before the pause. `completion` is called with `user` on the thread
 * of the pool when the answer comes, or the wait ends: if it went well, its
 * `response` is a `const kmip_poll_response *`.
 *
 * `kmip_async_pool_cancel` stops the wait, and closes the connection of a *Poll*
 * under way: it ends with `KMIP_STATUS_CANCELLED` and the value, and `done` has that
 * *Poll*, not sure, for the answer may be lost with it. The `stop` of `wait` is not
 * asked. From 2.0.0 on.
 */
kmip_status kmip_async_wait_for(
    const kmip_async_pool *pool_pointer,
    const uint8_t *value,
    size_t value_len,
    const kmip_wait *wait,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_encapsulate_aes_key` without blocking, over one connection of the pool. The
 * `response` of `completion` is a `const kmip_shared_key *`, lent for the call. One that is
 * cancelled half way leaves in the server what it had made, whose names begin with
 * `kmipkit-kem-`. From 2.0.0 on.
 */
kmip_status kmip_async_encapsulate_aes_key(
    const kmip_async_pool *pool_pointer,
    const kmip_id *public_key,
    int32_t bits,
    const uint8_t *information,
    size_t information_len,
    uint32_t usage,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_decapsulate_aes_key` without blocking, as `kmip_async_encapsulate_aes_key`. From
 * 2.0.0 on.
 */
kmip_status kmip_async_decapsulate_aes_key(
    const kmip_async_pool *pool_pointer,
    const kmip_id *private_key,
    const uint8_t *encapsulated,
    size_t encapsulated_len,
    int32_t bits,
    const uint8_t *information,
    size_t information_len,
    uint32_t usage,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_parts_new` without blocking, over a client of the pool (`kmip_async_pool_acquire`),
 * so that every part goes through one connection. Nothing is sent yet.
 * `kmip_async_encrypt_parts` and the like are this with the types of each.
 *
 * Each part has its completion: the next is added when the one before has ended, from
 * the completion function itself if that is wanted. The client and the parts are freed
 * in any order, and the connection goes back to its pool when both are. A part that is
 * cancelled (`kmip_async_pool_cancel`), at any moment, closes the parts. From 2.0.0 on.
 *
 * Fails, and sends nothing, if the data cannot go in parts.
 */
kmip_status kmip_async_parts_new(
    const kmip_async_client *client,
    uint32_t operation,
    const void *request,
    const kmip_call *call,
    kmip_async_parts **parts,
    kmip_error **error);

/**
 * `kmip_parts_add` without blocking. The data is copied. The `response` of `completion`
 * is a `const kmip_bytes *` that lives only during the call: what the server gave for
 * the part before, often nothing. A *Decrypt* is refused:
 * `kmip_async_decrypt_parts_add`. From 2.0.0 on.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and `completion` is never called, if the
 * part before has not ended. **Whatever does not go in closes the parts**: this, a failure,
 * and a part that is cancelled, also before it begins.
 */
kmip_status kmip_async_parts_add(
    const kmip_async_parts *parts,
    const uint8_t *data,
    size_t len,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_async_parts_add` of a *Decrypt*. **Nothing says yet that the plaintext is
 * right**, as `kmip_decrypt_parts_add` says. From 2.0.0 on.
 */
kmip_status kmip_async_decrypt_parts_add(
    const kmip_async_parts *parts,
    const uint8_t *data,
    size_t len,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_parts_add_file` without blocking: the file is read on another thread. The
 * `response` of `completion` is a `const kmip_bytes *` with nothing. From 2.0.0 on.
 */
kmip_status kmip_async_parts_add_file(
    const kmip_async_parts *parts,
    const char *path,
    size_t part_size,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_parts_finish` without blocking: the `response` of `completion` is the response
 * structure of the operation, lent for the call. From 2.0.0 on.
 */
kmip_status kmip_async_parts_finish(
    const kmip_async_parts *parts,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_parts_close` of these: from any thread, and also with a part under way, which ends as
 * it would. From 2.0.0 on.
 */
void kmip_async_parts_close(const kmip_async_parts *parts);

/**
 * Frees the parts, finished or not, before or after their client. It does not wait: a
 * part under way ends as it would. Null is accepted. From 2.0.0 on.
 */
void kmip_async_parts_free(kmip_async_parts *parts);

/**
 * `kmip_plan_purge` without waiting: `unique_identifier`, `reason` and `call` are
 * its own, and are read before this returns. `completion` is called with `user` on
 * the thread of the pool: if it went well, its `response` is a
 * `const kmip_purge_plan *`, lent for the call. Copy its `plan` to purge with it. From
 * 2.0.0 on.
 */
kmip_status kmip_async_plan_purge(
    const kmip_async_pool *pool_pointer,
    const kmip_id *unique_identifier,
    const kmip_item *reason,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_purge` without waiting: `plan` and `call` are its own, and are read before
 * this returns. Its requests go one after the other on one connection. `completion`
 * is called with `user` on the thread of the pool: if it went well, its `response` is
 * a `const kmip_purged *`, lent for the call.
 *
 * `kmip_async_pool_cancel` stops it: no other step is sent, and it ends with
 * `KMIP_STATUS_CANCELLED`. If one had been sent the error has `interrupted`, and
 * `done` has what was done, with the one under way not sure. From 2.0.0 on.
 */
kmip_status kmip_async_purge(
    const kmip_async_pool *pool_pointer,
    const kmip_purge_plan *plan,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_rotate_key` without waiting: `key` and `call` are its own, and are read before
 * this returns. Its requests go one after the other on one connection. `completion` is
 * called with `user` on the thread of the pool: if it went well, its `response` is a
 * `const kmip_rotated_key *`, lent for the call.
 *
 * `kmip_async_pool_cancel` stops it: no other request is sent, and it ends with
 * `KMIP_STATUS_CANCELLED`. If the *Re-key* had been sent the error has `interrupted`, and
 * its text says how to know whether there is a new key. From 2.0.0 on.
 */
kmip_status kmip_async_rotate_key(
    const kmip_async_pool *pool_pointer,
    const kmip_id *key,
    const kmip_call *call,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_profile_detect` without waiting: asks the server what it is
 * (*Query* with *Query Server Information*) and which profile there is for
 * it, through a connection of the pool. It returns at once, and
 * `completion` is called with `user` on the thread of the pool when the
 * answer arrives: if it went well, its `response` is a
 * `const kmip_detected *`, lent for the call as a response structure is
 * (the profiles it gives live as long as the program; what else is kept is
 * copied, and it is not freed). Only a suggestion: the pool goes on as it
 * was, and the program decides whether to make another with the profile.
 * A refusal of *Query*, or an answer that cannot be read, is the error the
 * function receives.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and
 * `completion` is never called, if `pool` or `completion` is null.
 */
kmip_status kmip_async_detect_profile(
    const kmip_async_pool *pool_pointer,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * `kmip_post_quantum_readiness` without waiting, through a connection of the pool. It
 * returns at once, and `completion` is called with `user` on the thread of the pool: if
 * it went well, its `response` is a `const kmip_readiness *`, lent for the call as a
 * response structure is, which `kmip_readiness_answer` and
 * `kmip_readiness_explanation` read. From 2.0.0 on.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, nothing is sent and `completion` is never
 * called, if `pool` or `completion` is null.
 */
kmip_status kmip_async_post_quantum_readiness(
    const kmip_async_pool *pool_pointer,
    kmip_completion completion,
    void *user,
    kmip_error **error);

/**
 * An empty batch to send through the pool with `kmip_async_batch_send`,
 * filled like any other. Null if `pool` is null.
 */
kmip_batch *kmip_async_batch_new(const kmip_async_pool *pool_pointer);

/**
 * Sends a batch without waiting; `completion` is called with its results
 * on the thread of the pool. The batch can be freed at once. It is sent once;
 * if the error says that nothing was sent (`kmip_error_nothing_was_sent`), it is
 * as it was when `completion` is called, and can be sent again. Until then it
 * cannot be changed.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, sends nothing and leaves the
 * batch as it was if it was made for a client (`kmip_batch_new`) or for
 * another pool, whose server may be another (a client taken from a pool and the pool
 * are one); and with
 * `KMIP_STATUS_INVALID_REQUEST` if it has no request, or was sent already.
 */
kmip_status kmip_async_batch_send(
    const kmip_async_pool *pool_pointer,
    kmip_batch *batch_pointer,
    kmip_batch_completion completion,
    void *user,
    kmip_error **error);

#endif /* KMIP_NO_ASYNC */

#ifdef __cplusplus
}
#endif

#include "kmipkit_operations.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- serve ---- */

/**
 * Says that the request is accepted: what a 0 needs beside it when the
 * `confirms` of the handler is set. Nothing without it. Null is accepted. From
 * 1.6.0 on.
 */
void kmip_refusal_accept(kmip_refusal *refusal);

/**
 * Sets the *Result Message* of a refusal.
 */
void kmip_refusal_set_message(kmip_refusal *refusal, const char *message);

/**
 * What to do with what a server sends. Each function returns 0 to accept
 * the request or the *Result Reason* (`KMIP_RESULT_REASON_*`) it is refused
 * with; what the structures point to lives only during the call.
 */
typedef struct kmip_handler {
    /**
     * `sizeof` this structure, from its `_INIT` macro: the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * Given to the functions as their first argument.
     */
    void *user;
    /**
     * A *Put*: the server gives an object. Null: refused as not supported.
     */
    uint32_t (*on_put)(void *, const kmip_put_request *, kmip_refusal *);
    /**
     * A *Notify*: the server tells of a change. Null: refused.
     */
    uint32_t (*on_notify)(void *, const kmip_notify_request *, kmip_refusal *);
    /**
     * A *Query*: the server asks what the client supports. The response
     * arrives filled with the library's answer; the function changes what
     * it wants. What it sets is read after it returns: it must live
     * until the request has been answered (`kmip_connection_serve`
     * returns, or the next function of the handler is called). Null: the
     * library's answer.
     */
    uint32_t (*on_query)(void *, const kmip_query_request *, uint32_t, kmip_query_response *, kmip_refusal *);
    /**
     * Called with the version of KMIP (`KMIP_VERSION_*`) of each message
     * the server sends, before the functions above are called for its
     * requests: what they receive is written in that version. Null: not
     * told.
     */
    void (*on_message)(void *, uint32_t);
    /**
     * The *Message Extensions* of a request, what vendors add to it, all at
     * once: called for each request that has any, before any request of the
     * message is performed.
     * It is given the operation of the request (`KMIP_OPERATION_*`), a
     * structure whose items are the extensions, in their order
     * (`kmip_item_count` and `kmip_item_at`, and
     * `kmip_message_extension_from_item` for each), the version of KMIP of the
     * message, and an empty structure for the *Message Extensions* to put in
     * the response, added with `kmip_item_add`. Both structures are the
     * library's.
     *
     * It returns 0 if it understood every one that is critical. It returns
     * `KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION` if it did not, or if it
     * understands none: they are ignored if none is critical, and the whole
     * message is refused if one is, as KMIP asks, with the words of the library
     * if the refusal has no message or an empty one. Any other reason refuses
     * the whole message: nothing of it is performed. Null: none is
     * understood. From 1.5.0 on.
     */
    uint32_t (*on_message_extensions)(void *, uint32_t, const kmip_item *, uint32_t, kmip_item *, kmip_refusal *);
    /**
     * Whether what a function returns counts only if it said it before: a 0
     * with `kmip_refusal_accept`, and a reason with
     * `kmip_refusal_set_message`, whose message may be empty. Without it the
     * request is refused with *General Failure*. It is for a language whose
     * runtime may end a function before its first line and leave anything as
     * what it returned, 0 too, as Python does when a signal arrives: the server
     * is not told that a key was taken by a program that never saw it, nor a
     * reason that nobody gave. False: what it returns is enough. From 1.6.0 on.
     */
    bool confirms;
    /**
     * A *Discover Versions*: the server asks which versions of KMIP the client
     * speaks. As `on_query`; the response arrives with those of the library that
     * the server lists, or all if it lists none, and may have fewer, not others. From
     * 2.0.0 on.
     */
    uint32_t (*on_discover_versions)(void *, const kmip_discover_versions_request *, uint32_t, kmip_discover_versions_response *, kmip_refusal *);
    /**
     * A *Set Endpoint Role*: the server asks this program to take a role on the
     * connection. As `on_query`. The `endpoint_role` of the request and of the
     * response are of this end, not of the server: while it is
     * `KMIP_ENDPOINT_ROLE_SERVER`, the other end sends the requests; once it is
     * `KMIP_ENDPOINT_ROLE_CLIENT`, this one does. A server that is done asks for
     * `KMIP_ENDPOINT_ROLE_CLIENT`; the response arrives with it: return 0, and the next
     * request is yours to send (`KMIP_SERVE_END_ROLES_RESTORED`). Refuse, and the
     * next is still the server's. From 2.0.0 on.
     */
    uint32_t (*on_set_endpoint_role)(void *, const kmip_set_endpoint_role_request *, uint32_t, kmip_set_endpoint_role_response *, kmip_refusal *);
} kmip_handler;

/** A `kmip_handler` with nothing set. */
#ifdef __cplusplus
#define KMIP_HANDLER_INIT \
    ([] { kmip_handler value = kmip_handler(); value.size = sizeof(kmip_handler); return value; }())
#else
#define KMIP_HANDLER_INIT { .size = sizeof(kmip_handler) }
#endif

/**
 * The bytes of the `kmip_handler` that this library knows: less than those of
 * the header, and it does not know the last functions. For a program that may
 * run with a library older than its header: one refuses a `kmip_handler` that sets a
 * function that it does not know. From 2.0.0 on.
 */
size_t kmip_handler_size(void);

/**
 * The server closed the connection.
 */
#define KMIP_SERVE_END_CLOSED 1u

/**
 * The server gave the roles back: the connection is the client's again.
 */
#define KMIP_SERVE_END_ROLES_RESTORED 2u

/**
 * Exchanges roles with the server (*Set Endpoint Role*) and answers what
 * it sends over this same connection until it closes it or gives the
 * roles back; `how` (may be null) receives which, a `KMIP_SERVE_END_*`.
 */
kmip_status kmip_client_serve(
    kmip_client *client,
    const kmip_handler *handler_pointer,
    uint32_t *how,
    kmip_error **error);

/**
 * How a request of a server is answered (`kmip_respond`). A field that is 0 is
 * its default. From 2.0.0 on.
 */
typedef struct kmip_responding {
    /**
     * `sizeof(kmip_responding)`: set by `KMIP_RESPONDING_INIT`.
     */
    size_t size;
    /**
     * The *Time Stamp* of the response, in seconds since 1970. Null: the time of
     * the system.
     */
    const int64_t *time_stamp;
    /**
     * The largest request read, in bytes. 0: 16 MiB. One over a limit is
     * answered with an *Invalid Message* failure.
     */
    size_t max_message_size;
    /**
     * The deepest nesting read. 0: 64 levels.
     */
    size_t max_depth;
    /**
     * The most items read, counting each structure and each field. 0: 262,144,
     * or one for each 64 bytes of `max_message_size` if that is more.
     */
    size_t max_message_items;
} kmip_responding;

/** A `kmip_responding` with nothing set. */
#ifdef __cplusplus
#define KMIP_RESPONDING_INIT \
    ([] { kmip_responding value = kmip_responding(); value.size = sizeof(kmip_responding); return value; }())
#else
#define KMIP_RESPONDING_INIT { .size = sizeof(kmip_responding) }
#endif

/**
 * The answer to one request message of a server, for whoever carries the
 * messages on its own: `request` is the message in TTLV, `how` its time and its
 * limits (null: the defaults), `reply` (from `KMIP_BUFFER_INIT`) receives the
 * response (to free with `kmip_buffer_free`) and `role` (may be null) the role
 * the client has after it, a `KMIP_ENDPOINT_ROLE_*`.
 */
kmip_status kmip_respond(
    const kmip_handler *handler_pointer,
    kmip_bytes request,
    const kmip_responding *how,
    kmip_buffer *reply,
    uint32_t *role,
    kmip_error **error);

/**
 * Where servers connect to: what `kmip_listener_bind` needs to know.
 */
typedef struct kmip_listener_options {
    /**
     * `sizeof(kmip_listener_options)`: set by `KMIP_LISTENER_OPTIONS_INIT`.
     */
    size_t size;
    /**
     * The address to listen at: `"0.0.0.0:5697"`, `"127.0.0.1:0"`...
     */
    const char *address;
    /**
     * The listener's certificate (and its chain), a PEM file.
     */
    const char *certificate_file;
    /**
     * Its private key, a PEM file. If it is encrypted, `key_passphrase` is
     * required.
     */
    const char *key_file;
    /**
     * The certificate, in memory.
     */
    kmip_bytes certificate_pem;
    /**
     * The private key, in memory.
     */
    kmip_bytes key_pem;
    /**
     * Certificate and key as a PKCS #12 archive.
     */
    kmip_bytes pkcs12;
    /**
     * The password of the archive.
     */
    const char *pkcs12_password;
    /**
     * A file with the CAs whose servers are accepted, in PEM. EVERY certificate
     * of those CAs is accepted, also the one of another client of the KMS,
     * unless `server_names` says which. A revocation list in it is refused: it
     * goes in `crl_file`.
     */
    const char *ca_file;
    /**
     * The same, in memory.
     */
    kmip_bytes ca_pem;
    /**
     * Accept whoever connects, with or without a certificate. For tests.
     */
    bool insecure_accept_anyone;
    /**
     * `KMIP_ENCODING_*`. 0: TTLV.
     */
    uint32_t encoding;
    /**
     * Expect the messages in HTTPS POST requests.
     */
    bool https;
    /**
     * The path of those requests: it turns `https` on by itself. Null: `/kmip`.
     */
    const char *https_path;
    /**
     * How long to wait for a server to speak, in milliseconds. 0: the default,
     * 30 seconds; negative: for ever. Its TLS handshake has another limit
     * (`handshake_timeout_ms`).
     */
    int64_t timeout_ms;
    /**
     * The largest message accepted, in bytes. 0: the default, 16 MiB.
     */
    size_t max_message_size;
    /**
     * The deepest nesting accepted. 0: the default, 64 levels. At most
     * 128: more is taken as 128, so that no message can overflow the stack
     * of the thread that reads it.
     */
    size_t max_depth;
    /**
     * The passphrase of the private key of `key_file` or `key_pem`, if it
     * is encrypted. Null, the default: an encrypted key fails with
     * `KMIP_STATUS_CONFIGURATION`; the library never asks for it on the
     * terminal.
     */
    const char *key_passphrase;
    /**
     * How long `kmip_listener_accept` waits for a server to connect, in
     * milliseconds, before it returns `KMIP_STATUS_TIMEOUT`, after which
     * the listener is still usable: accept again. 0: the default, 5
     * minutes; `KMIP_NO_WAIT`, from 1.5.0 on: it does not wait, and takes who
     * has already connected; another negative: for as long as it takes.
     * `kmip_listener_close` interrupts the wait either way.
     */
    int64_t accept_timeout_ms;
    /**
     * How the responses are written in JSON and XML, how strictly the
     * requests are read, and which products' names are understood
     * (`kmip_naming`, from `KMIP_NAMING_INIT`). Null: the forms of the
     * standard, as KMIP's names only.
     */
    const kmip_naming *naming;
    /**
     * How long the whole TLS handshake with a server that connected may
     * take, in milliseconds, however its reads and writes are spread: past
     * it, the handshake fails and the connection is closed. 0: the
     * default, `timeout_ms` and 30 seconds at most; negative: no bound beyond
     * `timeout_ms` for each read and write, and then `kmip_listener_accept`
     * makes one handshake after another: a server that says nothing holds the
     * rest.
     */
    int64_t handshake_timeout_ms;
    /**
     * The TLS 1.2 ciphers accepted, in OpenSSL's syntax. Null: the
     * default, those of Mozilla's "intermediate" configuration for servers
     * (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305). Whoever connects
     * and shares none fails the handshake; a list OpenSSL does not accept
     * fails `kmip_listener_bind` with `KMIP_STATUS_CONFIGURATION`.
     */
    const char *cipher_list;
    /**
     * The TLS 1.3 cipher suites accepted, in OpenSSL's syntax. Null: the
     * default, `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`.
     */
    const char *cipher_suites;
    /**
     * The oldest TLS accepted: `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. 0: TLS
     * 1.2.
     */
    uint32_t minimum_tls_version;
    /**
     * How long a whole message may take on a connection, in milliseconds,
     * however its bytes are spread: a request, from its first byte to its
     * last, and the response to it, until the other end has taken it. Past
     * it, `kmip_connection_serve` returns `KMIP_STATUS_TIMEOUT` and the
     * connection is closed, so that whoever sends a byte now and then
     * cannot hold it. The wait for the next request is not part of it
     * (`timeout_ms`). 0: 120 seconds, or `timeout_ms` if that is longer or
     * for ever; negative: no bound beyond `timeout_ms` for each read and
     * write.
     */
    int64_t message_timeout_ms;
    /**
     * More files with certificate authorities, in PEM: those of all of them, of
     * `ca_file` and of `ca_pem` are accepted. None by default. A null text in the
     * list is refused. From 1.5.0 on.
     */
    kmip_text_list ca_files;
    /**
     * Whether the program is told of a request over HTTPS whose JSON or XML
     * cannot be read. False: it is not, and whoever sent it is answered `400
     * Bad Request`. True: `kmip_connection_receive` fails with
     * `KMIP_STATUS_INVALID_RESPONSE`, as it does without HTTPS, and THE
     * CONNECTION GOES ON: the program answers with `kmip_connection_reply`,
     * which writes in the encoding of the request, and receives again.
     * `kmip_connection_serve` ends with that error, unanswered. From 1.5.0 on.
     */
    bool hand_over_unreadable;
    /**
     * The names of the servers accepted, host names or IP addresses: only one
     * whose certificate is for any of them is, as a client looks for the name of
     * its server (in the *Subject Alternative Name*, unless `allow_common_name`
     * says otherwise). The rest fail the handshake,
     * although a CA of `ca_file` signed their certificate. None by default: every
     * certificate of those CAs is accepted, which is enough only if they sign
     * nothing but the certificates of the servers. A null or empty text in the
     * list is refused. From 1.6.0 on.
     */
    kmip_text_list server_names;
    /**
     * A PEM file with the revocation lists (CRL) that the certificate of whoever
     * connects, and every one of its chain, is looked for in: the list of each
     * CA of the chain, one after another, as the `crl_file` of
     * `kmip_options`. It is read again for each connection, and the CAs with
     * it. WHILE IT CANNOT BE USED, OR ITS *Next Update* HAS PASSED, NOBODY IS
     * ACCEPTED: each handshake fails, and says why. Null: nothing is checked.
     * From 1.6.0 on.
     */
    const char *crl_file;
    /**
     * The same lists, in memory: those of the listener while it lives. With both,
     * every list counts. From 1.6.0 on.
     */
    kmip_bytes crl_pem;
    /**
     * How many servers may be between connecting and the end of their TLS
     * handshake at once: those of `kmip_listener_accept`, and each
     * `kmip_incoming` until its handshake ends or it is freed. Who connects past
     * it is closed at once. 0: the default, 64; `SIZE_MAX`: no limit. From 1.6.0
     * on.
     */
    size_t max_handshakes;
    /**
     * How many of them may come from one address, or from one network of 64 bits
     * of IPv6. Behind a balancer or a NAT every server may come from the same:
     * raise it there. 0: the default, 16; `SIZE_MAX`: no limit. From 1.6.0 on.
     */
    size_t max_handshakes_per_address;
    /**
     * The most items a request may have, counting each structure and each field.
     * 0: the default, 262,144, or one for each 64 bytes of `max_message_size` if
     * that is more. From 1.6.0 on.
     */
    size_t max_message_items;
    /**
     * More files with revocation lists, in PEM, each read again as `crl_file` is:
     * those of all of them, of `crl_file` and of `crl_pem` count. None by default. A
     * null text in the list is refused. From 1.6.0 on.
     */
    kmip_text_list crl_files;
    /**
     * Look for the `server_names` in the *Common Name* too, of a certificate that
     * has no host name in its *Subject Alternative Name*, as `allow_common_name` of
     * `kmip_options`. From 2.0.0 on.
     */
    bool allow_common_name;
} kmip_listener_options;

/** A `kmip_listener_options` with nothing set. */
#ifdef __cplusplus
#define KMIP_LISTENER_OPTIONS_INIT \
    ([] { kmip_listener_options value = kmip_listener_options(); value.size = sizeof(kmip_listener_options); return value; }())
#else
#define KMIP_LISTENER_OPTIONS_INIT { .size = sizeof(kmip_listener_options) }
#endif

/**
 * The socket of the connection, for an option of it that this library has no
 * setting for: a file descriptor or, on Windows, a `SOCKET`. It is the
 * library's: do not close it, read from it or write to it, nor use it once
 * `incoming` is freed or given to `kmip_incoming_handshake`. A time limit set on
 * it is that of the whole connection (`timeout_ms`). -1 if `incoming` is null.
 * From 1.6.0 on.
 */
int64_t kmip_incoming_socket(const kmip_incoming *incoming);

/**
 * Starts listening.
 */
kmip_status kmip_listener_bind(
    const kmip_listener_options *options,
    kmip_listener **listener,
    kmip_error **error);

/**
 * The port it listens at (useful when the address asked for port 0); 0 if
 * it cannot be known.
 */
uint16_t kmip_listener_port(const kmip_listener *listener_pointer);

/**
 * The whole address it listens at, `"127.0.0.1:5697"` (`"[::1]:5697"` for
 * IPv6), with the port the system chose if the options asked for port 0. To
 * free with `kmip_string_free`. Null if it cannot be known.
 */
char *kmip_listener_address(const kmip_listener *listener_pointer);

/**
 * Whether the listener was closed (`kmip_listener_close`): no
 * `kmip_listener_accept` nor `kmip_listener_incoming` gives a server any
 * more. Any thread may ask. True for null, with which none does either.
 */
bool kmip_listener_is_closed(const kmip_listener *listener_pointer);

/**
 * Whether a listener with these options asks whoever connects for a
 * certificate that its authorities sign: true unless
 * `insecure_accept_anyone` is set. True for null, and for options that are
 * not a `kmip_listener_options` (`kmip_listener_bind` refuses those).
 */
bool kmip_listener_options_verifies_clients(const kmip_listener_options *options);

/**
 * Waits for a server to connect, as `kmip_listener_accept` does (its time
 * limit, its statuses, and how closing the listener ends it), and gives it
 * before the TLS handshake: `incoming` receives it. A program that serves
 * many can look at who connected (`kmip_incoming_peer`) and make the
 * handshake (`kmip_incoming_handshake`) in a thread of the connection's
 * own.
 */
kmip_status kmip_listener_incoming(
    const kmip_listener *listener_pointer,
    kmip_incoming **incoming,
    kmip_error **error);

/**
 * The address the server connected from (`"192.0.2.1:40312"`), to free with
 * `kmip_string_free`. Null if it cannot be known.
 */
char *kmip_incoming_peer(const kmip_incoming *incoming);

/**
 * Fills `data` with the next `length` bytes of what comes before the TLS
 * handshake: the header by which a balancer tells who connected (the PROXY
 * protocol). It takes that many from the connection, and none beyond; 0 does
 * nothing. Call it as many times as the header needs, and ask for no byte that
 * is not of it: ONE BYTE TOO MANY AND THE HANDSHAKE FAILS. A length that comes
 * in the header is of whoever sent it: put a bound on it first.
 *
 * The first of these reads starts the time of the handshake
 * (`handshake_timeout_ms` of the listener's options), which is for all of them
 * and the handshake together: past it, this is `KMIP_STATUS_TIMEOUT`. If the
 * other end closes the connection before, it is `KMIP_STATUS_CONNECTION`. After
 * either the connection is of no use: `kmip_incoming_free`. From 1.5.0 on.
 */
kmip_status kmip_incoming_read_exactly(
    kmip_incoming *incoming,
    uint8_t *data,
    size_t length,
    kmip_error **error);

/**
 * Makes the TLS handshake with a server that connected, within the
 * `handshake_timeout_ms` of the listener's options. `connection` receives
 * the connection, to free with `kmip_connection_free`. It takes `incoming`,
 * whether it fails or not: do not use it nor free it after. A server that
 * is not accepted, or not in time, is `KMIP_STATUS_TLS`. The listener may be
 * closed, or freed, meanwhile.
 */
kmip_status kmip_incoming_handshake(
    kmip_incoming *incoming,
    kmip_connection **connection,
    kmip_error **error);

/**
 * Closes the connection of a server whose handshake was not made. Null is
 * accepted.
 */
void kmip_incoming_free(kmip_incoming *incoming);

/**
 * Waits for a server to connect and does the TLS handshake with it.
 * `connection` receives it, to free with `kmip_connection_free`.
 *
 * A server that is not accepted, or whose handshake does not end in time
 * (`handshake_timeout_ms` of the options), is `KMIP_STATUS_TLS`: anybody who
 * reaches the port can cause it, and THE LISTENER IS STILL USABLE: a loop that
 * serves servers calls this again. The handshakes of several servers go on
 * beside each other, and the first that ends is the one given: a server that
 * connects and says nothing holds no other (from 1.6.0 on). Those that did not
 * end wait for the next call.
 *
 * It waits for as long as `accept_timeout_ms` of the options says (5
 * minutes unless told otherwise), and then returns `KMIP_STATUS_TIMEOUT`
 * (no other failure of this function has that status). That is not a
 * failure: the listener is still usable, and a loop that serves servers
 * calls this again. Once the listener is closed (`kmip_listener_close`,
 * or `kmip_listener_free` from another thread), a call that waits returns
 * `KMIP_STATUS_LISTENER_CLOSED` within a few milliseconds, and so does
 * every call after it: the end of accepting. The servers whose handshake was
 * under way are closed.
 */
kmip_status kmip_listener_accept(
    const kmip_listener *listener_pointer,
    kmip_connection **connection,
    kmip_error **error);

/**
 * Closes the listener without freeing it: a `kmip_listener_accept` that
 * waits, in any thread, returns `KMIP_STATUS_LISTENER_CLOSED` within a few
 * milliseconds, and every call after it returns that at once. The
 * connections already accepted are not touched
 * (`kmip_connection_close` ends one). Closing twice does
 * nothing; null is accepted. The port is released by `kmip_listener_free`.
 */
void kmip_listener_close(const kmip_listener *listener_pointer);

/**
 * Stops listening and frees the listener. A thread waiting in
 * `kmip_listener_accept` with it is interrupted first (that call returns
 * `KMIP_STATUS_LISTENER_CLOSED`), and this waits for it to return. No
 * thread may start `kmip_listener_accept` with the listener once this is
 * called: to stop a thread that accepts in a loop, `kmip_listener_close`,
 * then wait for the thread, then free. Null is accepted.
 */
void kmip_listener_free(kmip_listener *listener);

/**
 * Ends the connection from any thread, without freeing it: a
 * `kmip_connection_serve` under way in another thread returns
 * `KMIP_STATUS_CONNECTION` at once, or within a second on Windows, and so
 * does every one after it: `kmip_error_closed_here` is true of its error.
 * A function of the handler
 * that is running is not interrupted: its answer is what is no longer
 * sent. It may call this itself. It is how a server stops within a limit: close the listener, close
 * each connection, wait for the threads that serve them, and free. The
 * connection must not be freed while this runs. Closing twice does
 * nothing; null is accepted.
 */
void kmip_connection_close(const kmip_connection *connection);

/**
 * The address of the server (`"192.0.2.1:40312"`), for the caller to free
 * with `kmip_string_free`; null if it cannot be known.
 */
char *kmip_connection_peer(kmip_connection *connection_pointer);

/**
 * The certificate the server presented, in DER, to tell servers apart;
 * `out` (from `KMIP_BUFFER_INIT`, to free with `kmip_buffer_free`) is left
 * empty if it gave none, and as it was if its `size` is not set or too small.
 */
void kmip_connection_peer_certificate(kmip_connection *connection_pointer, kmip_buffer *out);

/**
 * The encoding (`KMIP_ENCODING_*`) of the last request that was received, or
 * that could not be read: the one its response goes in. Over HTTPS each request
 * chooses it, and it is TTLV before the first; without HTTPS it is that of the
 * listener's options. Any thread may ask, as may a function of the handler. TTLV
 * for null. From 1.5.0 on.
 */
uint32_t kmip_connection_encoding(const kmip_connection *connection_pointer);

/**
 * Answers what the server sends until it closes the connection or gives
 * the roles back; `how` (may be null) receives which, a `KMIP_SERVE_END_*`.
 *
 * With `hand_over_unreadable` in the listener's options, a request over HTTPS
 * that cannot be read ends it with `KMIP_STATUS_INVALID_RESPONSE`, unanswered.
 * The connection goes on: `kmip_connection_reply` answers it, and this can be
 * called again.
 */
kmip_status kmip_connection_serve(
    kmip_connection *connection_pointer,
    const kmip_handler *handler_pointer,
    uint32_t *how,
    kmip_error **error);

/**
 * Waits for the next request of the server, for a program that answers them
 * one by one instead of with `kmip_connection_serve`: with `kmip_respond`
 * and `kmip_connection_reply`. `request` (from `KMIP_BUFFER_INIT`, to free with
 * `kmip_buffer_free`) receives the message, in TTLV whatever the encoding of
 * the connection; its `data` is null if the server closed the connection.
 *
 * The times and the limits are those of the listener's options. After an
 * error the connection is of no more use, but for a request that cannot be read
 * with `hand_over_unreadable`: `kmip_connection_reply` answers that one. Over
 * HTTPS, one whose head cannot be read, or that is too large, is answered `400
 * Bad Request` or `413 Content Too Large` before this fails with
 * `KMIP_STATUS_HTTP`; the next call says that the connection ended. From 1.5.0 on.
 */
kmip_status kmip_connection_receive(
    kmip_connection *connection_pointer,
    kmip_buffer *request,
    kmip_error **error);

/**
 * Sends the response to the request `kmip_connection_receive` gave: `response`
 * is the message in TTLV, written in the encoding of the connection. What
 * `role` of `kmip_respond` says after it is for the program to follow:
 * with `KMIP_ENDPOINT_ROLE_CLIENT` the server sends no more. From 1.5.0 on.
 */
kmip_status kmip_connection_reply(
    kmip_connection *connection_pointer,
    kmip_bytes response,
    kmip_error **error);

/**
 * Closes the connection. Null is accepted.
 */
void kmip_connection_free(kmip_connection *connection);

/* ---- shortcuts ---- */

/**
 * To encrypt and decrypt data. Of a pair, the public key encrypts and the
 * private one decrypts.
 */
#define KMIP_KEY_PURPOSE_ENCRYPT 1u

/**
 * To wrap and unwrap other keys. Of a pair, the public key wraps and the
 * private one unwraps.
 */
#define KMIP_KEY_PURPOSE_WRAP 2u

/**
 * To sign, with the private key, and to verify, with the public one.
 */
#define KMIP_KEY_PURPOSE_SIGN 3u

/**
 * To agree on a secret with the key of another: *Key Agreement*, and *Derive
 * Key*, the operation of KMIP that does it.
 */
#define KMIP_KEY_PURPOSE_KEY_AGREEMENT 4u

/**
 * Fills `request` as Rust's `client.create_aes_key(length, purpose)`: a
 * *Create* of a *Symmetric Key* (`object_type`) of AES, of 128, 192 or 256 bits,
 * whose *Cryptographic Usage Mask* is the least that `purpose` needs,
 * `KMIP_KEY_PURPOSE_ENCRYPT` or `KMIP_KEY_PURPOSE_WRAP`. Its attributes are those
 * of `attributes` with, put first, the algorithm, the length and that mask.
 * `request->attributes` then points to `attributes`, which stays the program's:
 * it adds the rest (`kmip_attributes_add_name`), and frees it after the request
 * is sent. `kmip_attributes_add_usage` puts another mask in the place of that one.
 *
 * ```c
 * kmip_attributes *attributes = kmip_attributes_new();
 * kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
 * kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, &error);
 * kmip_attributes_add_active(attributes);
 * kmip_create(client, &create, &created, &error);
 * kmip_attributes_free(attributes);
 * ```
 *
 * `request` comes from `KMIP_CREATE_REQUEST_INIT`. This and the six below take a
 * null one too, and then fill only the
 * lists. They fail with `KMIP_STATUS_INVALID_ARGUMENT` if a list is null, or an
 * enumeration is not one of KMIP, and with `KMIP_STATUS_INVALID_REQUEST` if no
 * such key is made: another purpose or length. Nothing is then written.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_create_request_set_aes_key(
    kmip_create_request *request,
    kmip_attributes *attributes,
    int32_t length,
    uint32_t purpose,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_symmetric_key(algorithm, length,
 * purpose)`: a *Create* of a key of any symmetric algorithm
 * (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`), `length` bits long, to encrypt or to wrap,
 * for what has no function of its own, as Camellia. Neither the length nor what
 * the algorithm can do is checked: the server says it. The rest is as in
 * `kmip_create_request_set_aes_key`.
 */
kmip_status kmip_create_request_set_symmetric_key(
    kmip_create_request *request,
    kmip_attributes *attributes,
    uint32_t algorithm,
    int32_t length,
    uint32_t purpose,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_hmac_key(hashing_algorithm,
 * length)`: a *Create* of a key of `length` bits, 112 or more in whole bytes,
 * to make and verify HMAC codes with `hashing_algorithm`
 * (`KMIP_HASHING_ALGORITHM_*`). The rest is as in
 * `kmip_create_request_set_aes_key`.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_create_request_set_hmac_key(
    kmip_create_request *request,
    kmip_attributes *attributes,
    uint32_t hashing_algorithm,
    int32_t length,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_rsa_key_pair(length, purpose)`: a
 * *Create Key Pair* of RSA of `length` bits, from 2048 to 16384 in whole bytes,
 * each of whose keys can only do its part of `purpose`:
 * `KMIP_KEY_PURPOSE_SIGN`, `_ENCRYPT` or `_WRAP`. The three lists are of the
 * program, which adds the rest to them and frees them after the request is
 * sent; `request` then points to them. What it adds is first in each.
 *
 * `request` is null or comes from `KMIP_CREATE_KEY_PAIR_REQUEST_INIT`. It fails
 * as `kmip_create_request_set_aes_key` does.
 *
 * The server decides whether the private key may be taken out of it;
 * `kmip_attributes_add_boolean(private_key_attributes, KMIP_TAG_SENSITIVE, true)` lets
 * it out only wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_create_key_pair_request_set_rsa(
    kmip_create_key_pair_request *request,
    kmip_attributes *common_attributes,
    kmip_attributes *private_key_attributes,
    kmip_attributes *public_key_attributes,
    int32_t length,
    uint32_t purpose,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_ec_key_pair(curve, purpose)`: a
 * *Create Key Pair* of `curve` (`KMIP_RECOMMENDED_CURVE_P_256`...), with its
 * length, to sign (`KMIP_KEY_PURPOSE_SIGN`) or to agree on a secret
 * (`KMIP_KEY_PURPOSE_KEY_AGREEMENT`). A curve of less than 224 bits, or whose
 * name does not say its length, is refused: for Curve25519 and Curve448 in KMIP 3.0, see
 * `kmip_create_key_pair_request_set_algorithm_of`; in 2.x a pair of *ECDH* of
 * 256 bits with the curve is the way. The rest is as in
 * `kmip_create_key_pair_request_set_rsa`.
 *
 * The server decides whether the private key may be taken out of it;
 * `kmip_attributes_add_boolean(private_key_attributes, KMIP_TAG_SENSITIVE, true)` lets
 * it out only wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_create_key_pair_request_set_ec(
    kmip_create_key_pair_request *request,
    kmip_attributes *common_attributes,
    kmip_attributes *private_key_attributes,
    kmip_attributes *public_key_attributes,
    uint32_t curve,
    uint32_t purpose,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_key_pair(algorithm, length,
 * purpose)`: a *Create Key Pair* of any algorithm
 * (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`), `length` bits long, each of whose keys can
 * only do its part of `purpose`, for what has no function of its own, as DSA.
 * Neither the length nor what the algorithm can do is checked: the server says
 * it. The rest is as in `kmip_create_key_pair_request_set_rsa`.
 */
kmip_status kmip_create_key_pair_request_set_algorithm(
    kmip_create_key_pair_request *request,
    kmip_attributes *common_attributes,
    kmip_attributes *private_key_attributes,
    kmip_attributes *public_key_attributes,
    uint32_t algorithm,
    int32_t length,
    uint32_t purpose,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.create_key_pair_of(algorithm)`: a *Create
 * Key Pair* of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and
 * SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM,
 * X25519MLKEM768 and SECP256R1MLKEM768, to encapsulate one. KMIP has no usage
 * for the last, whose keys have *Key Agreement*. The post-quantum ones go
 * without a length, as KMIP 3.0 asks. Any other algorithm is refused. The rest
 * is as in `kmip_create_key_pair_request_set_rsa`.
 *
 * The server decides whether the private key may be taken out of it;
 * `kmip_attributes_add_boolean(private_key_attributes, KMIP_TAG_SENSITIVE, true)` lets
 * it out only wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_create_key_pair_request_set_algorithm_of(
    kmip_create_key_pair_request *request,
    kmip_attributes *common_attributes,
    kmip_attributes *private_key_attributes,
    kmip_attributes *public_key_attributes,
    uint32_t algorithm,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.register(object)`: a *Register* of
 * `object` (`kmip_item_symmetric_key`, `kmip_item_certificate`...), whose
 * *Object Type* is that of the object (`kmip_item_object_type`), with the
 * attributes of `attributes` (the name and the usage are added to it with
 * `kmip_attributes_add_name` and `kmip_attributes_add_usage`; null leaves
 * `request->attributes` as it was). The object and the list stay the
 * program's, which frees them after the request is sent.
 *
 * `request` comes from `KMIP_REGISTER_REQUEST_INIT`. Fails with
 * `KMIP_STATUS_INVALID_ARGUMENT` if it does not, or if `object` is null
 * or not a managed object.
 */
kmip_status kmip_register_request_set_object(
    kmip_register_request *request,
    kmip_attributes *attributes,
    const kmip_item *object,
    kmip_error **error);

/**
 * Revokes the object `unique_identifier` if it is Active, then destroys
 * it: Rust's `client.retire(id, reason)`, a convenience of this library
 * over standard operations, not an operation of KMIP. KMIP destroys an
 * object only in the Pre-Active or Deactivated state (KMIP 2.1, section
 * 6.1.15), and a Compromised one becomes Destroyed Compromised (the state
 * model, section 4.57), so an Active object must be revoked first; and a
 * server may refuse to revoke an object that is not Active (Cosmian KMS
 * 5.30.0 refuses it for a Pre-Active one, unless the reason is a
 * compromise). So it sends, in this order, each in a message of its own:
 *
 * 1. *Get Attributes* of the object's *State*, unless `state` gives it
 *    (`KMIP_STATE_*`; 0: read it). Only the state is read: an attribute
 *    of the answer that cannot be read is set aside
 *    (`KMIP_UNREADABLE_ATTRIBUTES_KEEP`) whatever the options say;
 * 2. only if the state is *Active*, *Revoke* with `reason`
 *    (`kmip_item_revocation_reason`); in KMIP 3.0, where *Revoke* always
 *    makes the object Compromised (section 6.1.51), *Deactivate* unless
 *    `reason` is a compromise, with the message of `reason` or the name of
 *    its code;
 * 3. *Destroy*, whose response fills `response`, from
 *    `KMIP_DESTROY_RESPONSE_INIT` and freed with `kmip_response_free`.
 *
 * An object whose state the server does not give is destroyed without
 * revoking it. The first request that fails ends the call with its error,
 * and what was done stays done. `reason` stays the caller's.
 *
 * ```c
 * kmip_item *reason =
 *     kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
 * kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
 * kmip_retire(client, &created.unique_identifier, reason, 0, &destroyed, &error);
 * kmip_response_free(&destroyed);
 * kmip_item_free(reason);
 * ```
 *
 * The object is named to the server as `unique_identifier` says, by its text
 * or, in KMIP 3.0, by a *Reference* or a *Name*. A place in a batch
 * (`KMIP_ID_PLACEHOLDER`, `KMIP_ID_INDEX`) names nothing in a message of its
 * own: it fails with `KMIP_STATUS_INVALID_REQUEST`, and nothing is sent.
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if
 * `client`, `unique_identifier` or `reason` is null, `unique_identifier` has
 * no text, `reason` is not a *Revocation Reason*, or `response` does not come
 * from its `_INIT` macro.
 */
kmip_status kmip_retire(
    kmip_client *client,
    const kmip_id *unique_identifier,
    const kmip_item *reason,
    uint32_t state,
    kmip_destroy_response *response,
    kmip_error **error);

/* ---- encoded ---- */

/**
 * Fills `request` as Rust's `client.register_symmetric_key(algorithm, key,
 * usage)`: a *Register* of the `key_len` bytes of `key`, which are its length,
 * as a key of `algorithm` (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) for `usage`
 * (`KMIP_CRYPTOGRAPHIC_USAGE_MASK_*` joined with `|`).
 *
 * `object` receives the key, which the program frees with `kmip_item_free`
 * after the request is sent. What the shortcut says of it goes first in
 * `attributes` (`kmip_attributes_new`), to which the program adds the rest,
 * and which it frees too. `request` comes from `KMIP_REGISTER_REQUEST_INIT`,
 * or is null: then only `object` and `attributes` are filled.
 *
 * An algorithm that is not AES, Triple DES, Camellia, ARIA, SM4, ChaCha20,
 * ChaCha20-Poly1305 or an HMAC, or that has no key of that length, fails with
 * `KMIP_STATUS_CONFIGURATION`, and no usage with
 * `KMIP_STATUS_INVALID_REQUEST`. Nothing is filled then.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_register_request_set_symmetric_key(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    uint32_t algorithm,
    const uint8_t *key,
    size_t key_len,
    uint32_t usage,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.register_private_key(key, usage,
 * passphrase)`: a *Register* of the private key that the `key_len` bytes of
 * `key` have in PEM or DER (PKCS#8, PKCS#1 or SEC 1), as a file has them. It is
 * sent in PKCS#8, not encrypted, with its algorithm and its length. The rest is
 * as in `kmip_register_request_set_symmetric_key`.
 *
 * `passphrase` opens a key that is encrypted, and is null for none; an empty one opens nothing. Without it an
 * encrypted key is an error, and nothing is asked for on the terminal. Bytes
 * with no private key, or with more than one, and a key whose algorithm is not
 * known here fail with `KMIP_STATUS_CONFIGURATION`.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 */
kmip_status kmip_register_request_set_private_key(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    const uint8_t *key,
    size_t key_len,
    uint32_t usage,
    const char *passphrase,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.register_public_key(key, usage)`: a
 * *Register* of the public key that the `key_len` bytes of `key` have in PEM
 * or DER (a SubjectPublicKeyInfo, or an RSA one of PKCS#1). The rest is as in
 * `kmip_register_request_set_private_key`.
 */
kmip_status kmip_register_request_set_public_key(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    const uint8_t *key,
    size_t key_len,
    uint32_t usage,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.register_certificate(certificate,
 * usage)`: a *Register* of the X.509 certificate that the `certificate_len`
 * bytes of `certificate` have in PEM or DER, whose key is for `usage`, with the
 * attributes that KMIP requires of one, its *Certificate Length* and the
 * algorithm and the length of its key, and its *Certificate Type*. The rest is as in
 * `kmip_register_request_set_private_key`: of a chain, each is registered on
 * its own.
 */
kmip_status kmip_register_request_set_certificate(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    const uint8_t *certificate,
    size_t certificate_len,
    uint32_t usage,
    kmip_error **error);

/**
 * The DER of a managed object, the `object` of a `kmip_get_response` for
 * example, as Rust's `ManagedObject::to_der`: that of an X.509 certificate, of
 * a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or of a private one
 * (PKCS#8, not encrypted), which is read in PKCS#8, PKCS#1, *ECPrivateKey* or
 * *Transparent EC Private Key*. `out` is freed with `kmip_buffer_free`, which
 * erases it.
 *
 * Another object, one that is wrapped, or a format that is not read here fails
 * with `KMIP_STATUS_CONFIGURATION`: a *Get* with the *Key Format Type* PKCS#8 or
 * X.509 may give it.
 */
kmip_status kmip_item_to_der(const kmip_item *object, kmip_buffer *out, kmip_error **error);

/**
 * `kmip_item_to_der` in PEM: the text of a `.pem` file, with no zero at its
 * end.
 */
kmip_status kmip_item_to_pem(const kmip_item *object, kmip_buffer *out, kmip_error **error);

/* ---- daily ---- */

/**
 * Fills `request` as Rust's `client.encrypt_aes_gcm(key, data)`, with `algorithm`
 * `KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`, or `client.encrypt_chacha20_poly1305(key,
 * data)`, with `KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305`: an *Encrypt* of the
 * `data_len` bytes of `data` with `key`, whose nonce the server makes. The
 * `additional_len` bytes of `additional` go with the encrypted data without being
 * encrypted, and are given again to decrypt it; null and 0 for none.
 *
 * `parameters` receives the *Cryptographic Parameters*, which the program frees
 * with `kmip_item_free` after the request is sent. The request points to them, and to
 * `key`, `data` and `additional`, which stay the program's until then. `request` comes
 * from `KMIP_ENCRYPT_REQUEST_INIT`.
 *
 * The answer has all that decrypting needs (`unique_identifier`, `iv_counter_nonce`,
 * `data` and `authenticated_encryption_tag`), and `kmip_encrypted_check` says whether
 * the server gave it all: ask it before the data is thrown away.
 *
 * The data goes to the server, so it is of what fits in a message, and a key is for
 * less than 2^32 of them (NIST SP 800-38D). For more, for files and for what
 * another program opens there is `kmip_envelope_seal`. From 2.0.0 on.
 *
 * ```c
 * kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
 * kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
 * kmip_item *parameters = NULL;
 * kmip_encrypt_request_set_aead(&encrypt, &parameters, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES,
 *                               &key, data, data_len, NULL, 0, &error);
 * kmip_encrypt(client, &encrypt, &encrypted, &error);
 * kmip_encrypted_check(encrypted.iv_counter_nonce.len,
 *                      encrypted.authenticated_encryption_tag.len,
 *                      encrypted.data.len, data_len, &error);
 * kmip_item_free(parameters);
 * ```
 */
kmip_status kmip_encrypt_request_set_aead(
    kmip_encrypt_request *request,
    kmip_item **parameters,
    uint32_t algorithm,
    const kmip_id *key,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *additional,
    size_t additional_len,
    kmip_error **error);

/**
 * Whether the answer to a request of `kmip_encrypt_request_set_aead` has all that
 * decrypting needs, by the bytes of each part: a nonce of 12 (`iv_len`), a tag of 16
 * (`tag_len`) and as many of encrypted data (`encrypted_len`) as were given to encrypt
 * (`data_len`). If not, it fails with `KMIP_STATUS_INVALID_RESPONSE`, and the encrypted
 * data could never be decrypted. From 2.0.0 on.
 */
kmip_status kmip_encrypted_check(
    size_t iv_len,
    size_t tag_len,
    size_t encrypted_len,
    size_t data_len,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.decrypt_aes_gcm(&encrypted)` or
 * `client.decrypt_chacha20_poly1305(&encrypted)`, by the `algorithm`: a *Decrypt* of
 * what a request of `kmip_encrypt_request_set_aead` gave. `encrypted` is the answer to
 * it, or one that the program fills from `KMIP_ENCRYPT_RESPONSE_INIT` with what it
 * kept: `unique_identifier`, `iv_counter_nonce`, `data` and
 * `authenticated_encryption_tag`. `additional` is what was given to encrypt it.
 *
 * If any of them is not the same, the server refuses, and nothing is decrypted.
 * `kmip_decrypted_check` says whether the answer is whole. The rest is as in
 * `kmip_encrypt_request_set_aead`; `encrypted` too stays the program's until the
 * request is sent. A nonce that is not of 12 bytes, or a tag that is not of 16, fails
 * with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
 */
kmip_status kmip_decrypt_request_set_aead(
    kmip_decrypt_request *request,
    kmip_item **parameters,
    uint32_t algorithm,
    const kmip_encrypt_response *encrypted,
    const uint8_t *additional,
    size_t additional_len,
    kmip_error **error);

/**
 * Whether a nonce of `iv_len` bytes and a tag of `tag_len` are whole, 12 and 16, for
 * who fills a *Decrypt* by hand. If not, it fails with
 * `KMIP_STATUS_INVALID_REQUEST`: a server might take a shorter tag, which is easier
 * to guess. `kmip_decrypt_request_set_aead` asks it. From 2.0.0 on.
 */
kmip_status kmip_decrypt_check(size_t iv_len, size_t tag_len, kmip_error **error);

/**
 * Whether a request of `kmip_encrypt_request_set_aead` (`encrypts`) or of
 * `kmip_decrypt_request_set_aead`, with the same `algorithm`, still says what they
 * filled, after the program changed it: the same *Cryptographic Parameters*
 * (`parameters`), all the data in one part (`in_parts`: whether it has an *Init
 * Indicator*, a *Final Indicator* or a *Correlation Value*), and a nonce of `iv_len`
 * bytes and a tag of `tag_len`. To encrypt the server makes the nonce, so `iv_len` is 0,
 * and `tag_len` is not looked at. If not, it fails with `KMIP_STATUS_INVALID_REQUEST`.
 * From 2.0.0 on.
 */
kmip_status kmip_aead_check(
    uint32_t algorithm,
    bool encrypts,
    const kmip_item *parameters,
    bool in_parts,
    size_t iv_len,
    size_t tag_len,
    kmip_error **error);

/**
 * Whether an answer of `data_len` bytes to a request of
 * `kmip_decrypt_request_set_aead` has all of the `encrypted_len` that were encrypted.
 * If not, it fails with `KMIP_STATUS_INVALID_RESPONSE`. From 2.0.0 on.
 */
kmip_status kmip_decrypted_check(size_t data_len, size_t encrypted_len, kmip_error **error);

/**
 * Fills `request` as Rust's `client.find_by_name(name)`: a *Locate* of what is named
 * `name`, of any type, on-line or archived. A certificate, or a key of a pair, may
 * have the same name as a key. The name goes in `attributes`
 * (`kmip_attributes_new`), which stays the program's, and which the request points to.
 * `request` comes from `KMIP_LOCATE_REQUEST_INIT`.
 *
 * How many there are, `kmip_located_one` says. From 2.0.0 on.
 *
 * ```c
 * kmip_locate_request_set_name(&locate, attributes, "backups", &error);
 * kmip_locate(client, &locate, &located, &error);
 * bool one = false;
 * kmip_located_one(located.unique_identifiers.count, located.located_items, &one, &error);
 * if (one) use(&located.unique_identifiers.items[0]);
 * ```
 */
kmip_status kmip_locate_request_set_name(
    kmip_locate_request *request,
    kmip_attributes *attributes,
    const char *name,
    kmip_error **error);

/**
 * Whether the `count` identifiers of an answer to *Locate* are the only object there
 * is: `one` is true only if there is one and the *Located Items* of the answer, or
 * null, do not say that there are more. False with a `count` of 0 is that there is
 * none, and with another that there are several, among which the program chooses. An
 * answer that says that it found some and gives none fails with
 * `KMIP_STATUS_INVALID_RESPONSE`, and `one` is false. From 2.0.0 on.
 */
kmip_status kmip_located_one(
    size_t count,
    const int32_t *located_items,
    bool *one,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.derive_aes_key_hkdf(from, length, purpose, salt,
 * info, hash)`: a *Derive Key* of an AES key of 128, 192 or 256 bits (`length`) for
 * `purpose`, `KMIP_KEY_PURPOSE_ENCRYPT` or `KMIP_KEY_PURPOSE_WRAP`, with HKDF (RFC 5869)
 * from `from`, a key or a secret of the server that is for *Derive Key*. `salt` and
 * `info` may be null and 0; `info` says what this key is for, so that another gives
 * another key. `hash` is a `KMIP_HASHING_ALGORITHM_*`, or 0 for SHA-256.
 *
 * What it says of the key goes first in `attributes` (`kmip_attributes_new`), to which
 * the program adds the rest and which it frees. `parameters` receives the *Derivation
 * Parameters*, which it frees with `kmip_item_free`. The request points to both, and to
 * `from`, until it is sent. It comes from `KMIP_DERIVE_KEY_REQUEST_INIT`, or is null:
 * then only the two are filled, and `from` may be null.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 *
 * Another length or purpose, SHA-1, and a hash that KMIP has no HMAC with fail with
 * `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
 */
kmip_status kmip_derive_key_request_set_aes_hkdf(
    kmip_derive_key_request *request,
    kmip_attributes *attributes,
    kmip_item **parameters,
    const kmip_id *from,
    int32_t length,
    uint32_t purpose,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint32_t hash,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.derive_aes_key_pbkdf2(password, length, purpose,
 * salt, iterations, hash)`: a *Derive Key* of an AES key with PBKDF2 (RFC 8018) from a
 * password that the server has as the *Secret Data* `password`, for *Derive Key*: KMIP
 * takes an object, and not the text. `salt` is of 16 bytes or more, at random, and is
 * kept to derive the same key again. `iterations` is 0 for 600,000, and `hash` 0 for
 * SHA-256. The rest is as in `kmip_derive_key_request_set_aes_hkdf`.
 *
 * WARNING: with fewer iterations than today's advice, 600,000 with SHA-256, a password
 * is guessed sooner. Say another number only for a key that was derived with it.
 *
 * A shorter salt, and less than 1,000 iterations (NIST SP 800-132), fail with
 * `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
 */
kmip_status kmip_derive_key_request_set_aes_pbkdf2(
    kmip_derive_key_request *request,
    kmip_attributes *attributes,
    kmip_item **parameters,
    const kmip_id *password,
    int32_t length,
    uint32_t purpose,
    const uint8_t *salt,
    size_t salt_len,
    int32_t iterations,
    uint32_t hash,
    kmip_error **error);

/**
 * AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what
 * `kmip_create_request_set_aes_key` gives a key to wrap.
 */
#define KMIP_WRAP_MODE_PADDED 0u

/**
 * AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.
 */
#define KMIP_WRAP_MODE_UNPADDED 1u

/**
 * It is not said, and the server takes what the wrapping key says: for a key that is not
 * of AES, or a server that refuses the other two.
 */
#define KMIP_WRAP_MODE_OF_THE_KEY 2u

/**
 * Fills `request` as Rust's `client.get_wrapped_key(key, wrapping_key, how)`: a *Get* of
 * `key` wrapped with `wrapping_key`, both of the server, alone (*No Encoding*). `how` is
 * `KMIP_WRAP_MODE_PADDED`, which is what a key made to wrap has, or another of
 * `KMIP_WRAP_MODE_*`; a server refuses a way that the wrapping key does not say in its
 * *Cryptographic Parameters*.
 *
 * `specification` receives the *Key Wrapping Specification*, which the program frees
 * with `kmip_item_free` after the request is sent. `request` comes from
 * `KMIP_GET_REQUEST_INIT`, or is null: then only that is filled, and `key` may be null.
 *
 * `kmip_object_wrapped_key` reads the answer: use it, since a server may give the key
 * in clear. From 2.0.0 on.
 */
kmip_status kmip_get_request_set_wrapped(
    kmip_get_request *request,
    kmip_item **specification,
    const kmip_id *key,
    const kmip_id *wrapping_key,
    uint32_t how,
    kmip_error **error);

/**
 * The bytes of a key that came wrapped alone with `wrapping_key`, from the `object` of
 * the answer to a request of `kmip_get_request_set_wrapped`, with the same `how`. `out` is freed with
 * `kmip_buffer_free`. If the key is in clear, or if the server says that it wrapped it
 * another way or with another key, it fails with `KMIP_STATUS_INVALID_RESPONSE`. From
 * 2.0.0 on.
 */
kmip_status kmip_object_wrapped_key(
    const kmip_item *object,
    const kmip_id *wrapping_key,
    uint32_t how,
    kmip_buffer *out,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.register_wrapped_key(algorithm, length, wrapped,
 * wrapping_key, usage, how)`: a *Register* of a symmetric key of `algorithm`
 * (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) and `length` bits that came wrapped, alone, with
 * `wrapping_key` of the server: what `kmip_object_wrapped_key` gives, or another
 * program. `how` it was wrapped is one of `KMIP_WRAP_MODE_*`.
 * The rest is as in `kmip_register_request_set_symmetric_key`.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 *
 * Bytes that are not longer than the key, which may be in clear, an algorithm that is
 * not of a symmetric key, and a length that it has not, fail with
 * `KMIP_STATUS_CONFIGURATION`; no usage, with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0
 * on.
 */
kmip_status kmip_register_request_set_wrapped_key(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    uint32_t algorithm,
    int32_t length,
    const uint8_t *wrapped,
    size_t wrapped_len,
    const kmip_id *wrapping_key,
    uint32_t usage,
    uint32_t how,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.import_wrapped_key(id, algorithm, length, wrapped,
 * wrapping_key, usage, how)`: an *Import* of the key of
 * `kmip_register_request_set_wrapped_key`, with the identifier `id`, which the server
 * has to unwrap before it stores it (*Key Wrap Type* *Not Wrapped*). `request` comes from
 * `KMIP_IMPORT_REQUEST_INIT`, and is not null. The rest is as there. From 2.0.0 on.
 */
kmip_status kmip_import_request_set_wrapped_key(
    kmip_import_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    const kmip_id *id,
    uint32_t algorithm,
    int32_t length,
    const uint8_t *wrapped,
    size_t wrapped_len,
    const kmip_id *wrapping_key,
    uint32_t usage,
    uint32_t how,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.certify_csr(csr)`: a *Certify* of the certificate
 * request (CSR, PKCS#10) that the `csr_len` bytes of `csr` have in PEM or DER, as a file
 * has it. It is sent in DER, which `der` receives, to free with `kmip_buffer_free` after
 * the request is sent. `request` comes from `KMIP_CERTIFY_REQUEST_INIT`, or is null: then
 * only `der` is filled, and the request has the *Certificate Request Type*
 * `KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10`.
 *
 * Bytes with no request, or with more than one, fail with `KMIP_STATUS_CONFIGURATION`.
 * The answer has the identifier of the certificate, which `kmip_get` gives and
 * `kmip_item_to_pem` writes. From 2.0.0 on.
 */
kmip_status kmip_certify_request_set_csr(
    kmip_certify_request *request,
    kmip_buffer *der,
    const uint8_t *csr,
    size_t csr_len,
    kmip_error **error);

/**
 * The server does not say it, so it is not known.
 */
#define KMIP_READINESS_NOT_KNOWN 0u

/**
 * It is.
 */
#define KMIP_READINESS_YES 1u

/**
 * It is not.
 */
#define KMIP_READINESS_NO 2u

/**
 * All of the three that follow: no if one is not, and not known if one is not known
 * and none is no.
 */
#define KMIP_READINESS_OF_ALL 0u

/**
 * This connection agreed on its keys with a post-quantum group: what goes through it
 * now is safe from who records it to open it later.
 */
#define KMIP_READINESS_OF_CONNECTION 1u

/**
 * The server says that it is quantum safe: its *Quantum Safe Capability*, or the
 * profile *Quantum Safe Server*.
 */
#define KMIP_READINESS_OF_SERVER 2u

/**
 * It can agree on a secret with ML-KEM and the like: *Encapsulate* and *Decapsulate*,
 * of KMIP 3.0.
 */
#define KMIP_READINESS_OF_ENCAPSULATION 3u

/**
 * Whether the server is ready for post-quantum cryptography, as Rust's
 * `client.post_quantum_readiness()`: what it says in *Query*, and what TLS agreed on for
 * this connection. What it does not say is not known, and the answer says so.
 * `readiness` receives it, to free with `kmip_readiness_free`. A refusal of *Query* is
 * the error of that call. From 2.0.0 on.
 *
 * ```c
 * kmip_readiness *readiness = NULL;
 * if (kmip_post_quantum_readiness(client, &readiness, &error) == KMIP_STATUS_OK) {
 *     printf("%s\n", kmip_readiness_explanation(readiness));
 * }
 * kmip_readiness_free(readiness);
 * ```
 */
kmip_status kmip_post_quantum_readiness(
    kmip_client *client,
    kmip_readiness **readiness,
    kmip_error **error);

/**
 * One of the answers: `KMIP_READINESS_YES`, `_NO` or `_NOT_KNOWN`, for a
 * `KMIP_READINESS_OF_*`. Not known if `readiness` is null or `of` is another number.
 */
uint32_t kmip_readiness_answer(const kmip_readiness *readiness, uint32_t of);

/**
 * The same in plain words, for people. Null if `readiness` is null. It lives as long as
 * `readiness`.
 */
const char *kmip_readiness_explanation(const kmip_readiness *readiness);

/**
 * Frees what `kmip_post_quantum_readiness` gave. Null is accepted.
 */
void kmip_readiness_free(kmip_readiness *readiness);

/* ---- seeds ---- */

/**
 * Fills `request` as Rust's `client.register_private_key_seed(algorithm, seed, usage)`: a
 * *Register* of the private key of ML-DSA or ML-KEM that the `seed_len` bytes of `seed`
 * make, in the format *Seed Private Key*. The seed is of 32
 * bytes for ML-DSA, and of 64 for ML-KEM, *d* and then *z*, and is copied into `object`, which
 * `kmip_item_free` erases. The rest is as in `kmip_register_request_set_symmetric_key`.
 * KMIP 3.0.
 *
 * WARNING: the seed is the private key.
 *
 * The server decides whether the key may be taken out of it;
 * `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
 * wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
 *
 * Another algorithm, a seed of another size, and no usage fail with
 * `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
 */
kmip_status kmip_register_request_set_private_key_seed(
    kmip_register_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    uint32_t algorithm,
    const uint8_t *seed,
    size_t seed_len,
    uint32_t usage,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.import_private_key_seed(id, algorithm, seed, usage)`: an
 * *Import* of the key of `kmip_register_request_set_private_key_seed`, with the identifier
 * `id`, which the request takes as it is. `request` comes from `KMIP_IMPORT_REQUEST_INIT`,
 * and is not null. The rest is as there. From 2.0.0 on.
 */
kmip_status kmip_import_request_set_private_key_seed(
    kmip_import_request *request,
    kmip_attributes *attributes,
    kmip_item **object,
    const kmip_id *id,
    uint32_t algorithm,
    const uint8_t *seed,
    size_t seed_len,
    uint32_t usage,
    kmip_error **error);

/**
 * Fills `request` as Rust's `client.get_private_key_seed(key)`: a *Get* of the private key
 * `key` in the format that has its seed, *Seed Private Key*. `request` comes from
 * `KMIP_GET_REQUEST_INIT`. `kmip_object_private_key_seed` reads the answer. KMIP 3.0.
 *
 * WARNING: the seed is the private key: once it is out, the server protects it no more.
 * From 2.0.0 on.
 */
kmip_status kmip_get_request_set_private_key_seed(
    kmip_get_request *request,
    const kmip_id *key,
    kmip_error **error);

/**
 * The seed of a private key, from the `object` of the answer to a request of
 * `kmip_get_request_set_private_key_seed`: `seed` receives it, to free with
 * `kmip_buffer_free`, which erases it. If the server gave the key without its seed, which
 * KMIP lets it do, it goes well and `seed` stays empty (`data` null). An object in another
 * format fails with `KMIP_STATUS_INVALID_RESPONSE`. From 2.0.0 on.
 */
kmip_status kmip_object_private_key_seed(
    const kmip_item *object,
    kmip_buffer *seed,
    kmip_error **error);

/**
 * Adds what says that a key has to protect for `years`, 1 to 136, and how well (`level`,
 * `KMIP_PROTECTION_LEVEL_*`), also against a quantum computer: the attributes *Protection
 * Period*, *Protection Level* and *Quantum Safe*, as Rust's `.protected_for(years, level)`.
 * Each takes the place of the one that is in the list. A year is of 365.25 days.
 *
 * KMIP does not say what the server does with them: it may refuse an algorithm that does
 * not reach, or only keep them. The *NIST Security Category* of KMIP 3.0 is not among them:
 * it is a fact of the algorithm, which the server may set. A program that has to say it
 * writes `kmip_attributes_add_integer(attributes, KMIP_TAG_NIST_SECURITY_CATEGORY, 5)`.
 *
 * Another number of years fails with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
 */
kmip_status kmip_attributes_add_protection(
    kmip_attributes *attributes,
    int32_t years,
    uint32_t level,
    kmip_error **error);

/* ---- wait ---- */

/**
 * Waits for the answer of a request that the server performs asynchronously:
 * `value` is the one of `kmip_error_correlation_value` of a
 * `KMIP_STATUS_PENDING`, and `wait` says how long, from `KMIP_WAIT_INIT`. A
 * convenience of this library over *Poll*, not an operation of KMIP.
 *
 * It sends *Poll* until the server has the answer, which fills `polled`, from
 * `KMIP_POLL_RESPONSE_INIT` and freed with `kmip_response_free`. `call` says what
 * each *Poll* is sent with, or null; an asynchronous indicator, extensions and
 * `values_as_given` are of one request, and are refused.
 *
 * **Every error has the value** (`kmip_error_correlation_value`), to wait again
 * with. `KMIP_STATUS_PENDING`: the time ended and the server had not done it.
 * `KMIP_STATUS_CANCELLED`: `stop` said true. Any other has `interrupted` in
 * `kmip_error_get_values`: if `done` has a *Poll*, the answer may have been lost
 * with it. A *Poll* is never sent again by `retry_also`.
 *
 * ```c
 * kmip_wait wait = KMIP_WAIT_INIT;
 * wait.up_to_ms = 60000;
 * kmip_poll_response polled = KMIP_POLL_RESPONSE_INIT;
 * if (kmip_error_status(error) == KMIP_STATUS_PENDING) {
 *     kmip_bytes value = kmip_error_correlation_value(error);
 *     kmip_wait_for(client, value.data, value.len, &wait, NULL, &polled, &failure);
 * }
 * ```
 *
 * Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
 * `wait` is null, `up_to_ms` is 0, another of its times is negative, or `polled` does not come from its `_INIT`
 * macro. From 2.0.0 on.
 */
kmip_status kmip_wait_for(
    kmip_client *client,
    const uint8_t *value,
    size_t value_len,
    const kmip_wait *wait,
    const kmip_call *call,
    kmip_poll_response *polled,
    kmip_error **error);

/**
 * `kmip_wait_for` with the clients of a pool: each *Poll* takes one, and gives it
 * back before the pause. From 2.0.0 on.
 */
kmip_status kmip_pool_wait_for(
    const kmip_pool *pool_pointer,
    const uint8_t *value,
    size_t value_len,
    const kmip_wait *wait,
    const kmip_call *call,
    kmip_poll_response *polled,
    kmip_error **error);

/* ---- detect ---- */

/**
 * Asks the server what it is (*Query* with *Query Server Information*) and
 * which profile there is for it, built in or loaded: `detected` receives
 * it, to free with `kmip_detected_free`. Only a suggestion: the connection
 * goes on as it was, and the program decides whether to connect again with
 * the profile (`kmip_options.profile_product`). A refusal of *Query*, or an
 * answer that cannot be read, is the error of that call.
 */
kmip_status kmip_profile_detect(
    kmip_client *client,
    kmip_detected **detected,
    kmip_error **error);

/**
 * Which profile the server that gave `answer` (an answer to `kmip_query`)
 * needs, as `kmip_profile_detect` says it: `detected` receives it, to free
 * with `kmip_detected_free`. Only *Vendor Identification* and *Server
 * Information* are read.
 */
kmip_status kmip_profile_identify(
    const kmip_query_response *answer,
    kmip_detected **detected,
    kmip_error **error);

/**
 * The *Vendor Identification* the server gave, without spaces around it;
 * null if it gave none, or if `detected` is null. Lives as long as
 * `detected`, as every text of it.
 */
const char *kmip_detected_vendor_identification(const kmip_detected *detected);

/**
 * The *Server Name* of the server's *Server Information*; null if it gave
 * none.
 */
const char *kmip_detected_server_name(const kmip_detected *detected);

/**
 * The *Product Name* of the server's *Server Information*; null if it gave
 * none.
 */
const char *kmip_detected_product_name(const kmip_detected *detected);

/**
 * The *Server Version* of the server's *Server Information*, as it wrote
 * it but for the spaces around it; null if it gave none.
 */
const char *kmip_detected_server_version(const kmip_detected *detected);

/**
 * The version of the product (`"5.30.0"`), when its *Server Version* is
 * `major.minor.patch`; null otherwise.
 */
const char *kmip_detected_version(const kmip_detected *detected);

/**
 * The product, as a profile names it (`"Cosmian KMS"`), when a profile
 * identifies the server; null when none does. It lives as long as the
 * program.
 */
const char *kmip_detected_product(const kmip_detected *detected);

/**
 * How many profiles were prepared for this product at this version: those
 * loaded first, then the built-in one. Mostly one, or none.
 */
size_t kmip_detected_profile_count(const kmip_detected *detected);

/**
 * The profile at `index` (from 0 to `kmip_detected_profile_count - 1`), or
 * null beyond. The first is the profile for the server. It lives as long
 * as the program.
 */
const kmip_profile *kmip_detected_profile_at(const kmip_detected *detected, size_t index);

/**
 * When no profile was prepared for this version: the profile of the
 * nearest older version the library knows, or null. Never a profile for
 * this server: it may have fixed what that one works around, or broken
 * something else. Only the program can decide to try it.
 */
const kmip_profile *kmip_detected_nearest(const kmip_detected *detected);

/**
 * The detection in one sentence, for people: `"the server is Cosmian KMS
 * 5.30.0; its profile: Cosmian KMS 5.30.0"`. Null if `detected` is null.
 */
const char *kmip_detected_text(const kmip_detected *detected);

/**
 * Frees a detection. Null is accepted. The profiles it gave stay.
 */
void kmip_detected_free(kmip_detected *detected);

/* ---- envelope ---- */

/**
 * The size of the segments an envelope seals unless
 * `kmip_envelope_set_segment_size` says another: 64 KiB.
 */
#define KMIP_ENVELOPE_SEGMENT_SIZE 65536u

/**
 * The smallest size `kmip_envelope_set_segment_size` takes: 16 bytes.
 */
#define KMIP_ENVELOPE_MIN_SEGMENT_SIZE 16u

/**
 * The largest size `kmip_envelope_set_segment_size` takes: 16 MiB.
 */
#define KMIP_ENVELOPE_MAX_SEGMENT_SIZE 16777216u

/**
 * How many bytes one reused data key seals unless
 * `kmip_envelope_set_reuse_data_key_bytes` says another number: 1 GiB.
 */
#define KMIP_ENVELOPE_REUSE_BYTES 1073741824u

/**
 * The most messages one data key seals, whatever
 * `kmip_envelope_set_reuse_data_key` is told: 2^32.
 */
#define KMIP_ENVELOPE_MAX_REUSE_MESSAGES 4294967296u

/**
 * The most bytes one reused data key seals, whatever
 * `kmip_envelope_set_reuse_data_key_bytes` is told: 2^40 (1 TiB).
 */
#define KMIP_ENVELOPE_MAX_REUSE_BYTES 1099511627776u

/**
 * The function a stream of the caller is read with: it fills `buffer`
 * with up to `capacity` bytes, says how many in `*read` (0 at the end) and
 * returns 0; any other number is a failure, and the call fails with
 * `KMIP_STATUS_CONFIGURATION`. `context` is the one given with it.
 */
typedef int32_t (*kmip_read_function)(void *, uint8_t *, size_t, size_t *);

/**
 * The function a stream of the caller is written with: it takes all of the
 * `length` bytes of `bytes`, lent for the call, and returns 0; any other
 * number is a failure, and the call fails with `KMIP_STATUS_CONFIGURATION`.
 * It cannot say that it took a part: one that writes to a socket or a pipe
 * goes round until it has written them all.
 */
typedef int32_t (*kmip_write_function)(void *, const uint8_t *, size_t);

/**
 * An envelope that seals with the KMS key `key` (its *Unique Identifier*)
 * and opens only what that key sealed. `envelope` receives it. The sealed data
 * keeps the text of the identifier, so a *Name* or a place in a batch does not
 * seal: `kmip_envelope_seal` says so.
 */
kmip_status kmip_envelope_new(const kmip_id *key, kmip_envelope **envelope, kmip_error **error);

/**
 * Frees an envelope, erasing the data keys it kept. Null is accepted.
 */
void kmip_envelope_free(kmip_envelope *envelope);

/**
 * The *Unique Identifier* of the KMS key the envelope seals with, as
 * `kmip_envelope_new` was given it: lent, valid until the envelope is freed.
 * Null for null.
 */
const kmip_id *kmip_envelope_key(const kmip_envelope *envelope);

/**
 * Also opens (and rewraps) data sealed with the KMS key `key`: an older
 * key, after a rotation. The identifier written in sealed data is not
 * trusted: an envelope opens only with the keys it was told.
 */
kmip_status kmip_envelope_accept(
    kmip_envelope *envelope,
    const kmip_id *key,
    kmip_error **error);

/**
 * Opens data sealed with any KMS key the client may use. Off by default:
 * whoever can write sealed data then chooses the key it is opened with.
 */
kmip_status kmip_envelope_accept_any_key(kmip_envelope *envelope, kmip_error **error);

/**
 * The suite of what it seals: 1, the default, which every library since 1.1.0
 * opens, or 2, which needs 1.5.0 to open. In 2 the nonces of AES-GCM are made
 * inside OpenSSL's provider and the keys are derived with SP 800-108: for a
 * program that must use approved services (docs/fips.md). It takes 12 bytes
 * more for each segment. Any other number makes sealing fail. Opening reads
 * the suite from the data, and rewrapping keeps it.
 */
kmip_status kmip_envelope_set_suite(
    kmip_envelope *envelope,
    uint32_t suite,
    kmip_error **error);

/**
 * The size of the segments of what it seals, from 16 bytes to 16 MiB; 64
 * KiB by default. A size out of those bounds makes sealing fail.
 */
kmip_status kmip_envelope_set_segment_size(
    kmip_envelope *envelope,
    uint32_t size,
    kmip_error **error);

/**
 * Seals up to `messages` messages with one data key, for at most
 * `time_ms` milliseconds and up to the bytes of
 * `kmip_envelope_set_reuse_data_key_bytes`. Off by default; zero for either
 * turns it off, and more than 2^32 messages count as 2^32. A KMS key revoked
 * still seals until the time passes, or `kmip_envelope_clear_data_keys`.
 * docs/envelope.md says what it costs in safety.
 */
kmip_status kmip_envelope_set_reuse_data_key(
    kmip_envelope *envelope,
    uint64_t messages,
    uint64_t time_ms,
    kmip_error **error);

/**
 * How many bytes of data a data key reused by
 * `kmip_envelope_set_reuse_data_key` seals: 1 GiB by default, and more than
 * 1 TiB (2^40) counts as 1 TiB. A message that would pass it gets a new data
 * key; the size of a stream counts at its end. Zero turns the reuse off.
 */
kmip_status kmip_envelope_set_reuse_data_key_bytes(
    kmip_envelope *envelope,
    uint64_t bytes,
    kmip_error **error);

/**
 * Keeps up to `entries` data keys the KMS opened, each for at most
 * `time_ms` milliseconds. Off by default; zero for either turns it off. A
 * KMS key revoked, or a permission withdrawn, still opens until the time
 * passes, or `kmip_envelope_clear_data_keys`; and the keys kept open for
 * every client the envelope is used with. docs/envelope.md says what it
 * costs in safety.
 */
kmip_status kmip_envelope_set_cache_data_keys(
    kmip_envelope *envelope,
    size_t entries,
    uint64_t time_ms,
    kmip_error **error);

/**
 * Erases the data keys the envelope kept to seal and to open with, those
 * of calls in course too: the next message of each kind asks the KMS. For
 * when the KMS key was revoked or a permission withdrawn. Unlike a setting,
 * it may be called while other threads use the envelope.
 */
kmip_status kmip_envelope_clear_data_keys(kmip_envelope *envelope_pointer, kmip_error **error);

/**
 * Seals the `data_len` bytes of `data`, bound to the `context_len` bytes
 * of `context` (not stored; the same are needed to open), with one
 * *Encrypt* of `client`. `sealed` receives the sealed data.
 */
kmip_status kmip_envelope_seal(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *context,
    size_t context_len,
    kmip_buffer *sealed,
    kmip_error **error);

/**
 * Opens the `sealed_len` bytes of `sealed`, which must have been sealed
 * with the same context, with one *Decrypt* of `client` (none if the data
 * key is in the cache). `opened` receives the data, erased when it is
 * freed. Data that was changed, or a context or key that is another, fail
 * with `KMIP_STATUS_INTEGRITY`.
 */
kmip_status kmip_envelope_open(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *sealed,
    size_t sealed_len,
    const uint8_t *context,
    size_t context_len,
    kmip_buffer *opened,
    kmip_error **error);

/**
 * The same sealed data for the KMS key `new_key`: only its key part
 * changes, the data is copied. Its key must be one the envelope accepts.
 */
kmip_status kmip_envelope_rewrap(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *sealed,
    size_t sealed_len,
    const kmip_id *new_key,
    kmip_buffer *rewrapped,
    kmip_error **error);

/**
 * Seals what `read` gives until its end, a segment at a time, and gives
 * it to `write`. Each function is called on this thread only, with its
 * context, during this call.
 */
kmip_status kmip_envelope_seal_stream(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    kmip_read_function read,
    void *reader,
    kmip_write_function write,
    void *writer,
    const uint8_t *context,
    size_t context_len,
    kmip_error **error);

/**
 * Opens what `read` gives, a segment at a time, and gives the data to
 * `write`. **Bytes are written before the end is verified**: if this
 * fails, the caller must discard everything `write` was given.
 * `kmip_envelope_open_file` does it for files.
 */
kmip_status kmip_envelope_open_stream(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    kmip_read_function read,
    void *reader,
    kmip_write_function write,
    void *writer,
    const uint8_t *context,
    size_t context_len,
    kmip_error **error);

/**
 * Seals the file `source` into the file `target`, written to a new file
 * beside it and renamed at the end: whole or not at all. If all that fails is
 * to write that rename to the disk (Unix), the error says that `target` was
 * replaced.
 */
kmip_status kmip_envelope_seal_file(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const char *source,
    const char *target,
    const uint8_t *context,
    size_t context_len,
    kmip_error **error);

/**
 * Opens the file `source` into the file `target`. The data is written to
 * a new file beside `target` that only its owner may read (on Unix), and
 * renamed to `target` only once the last segment is verified: a failure
 * leaves `target` as it was and removes what was written, but for the one
 * after the rename, whose error says that `target` was replaced.
 */
kmip_status kmip_envelope_open_file(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const char *source,
    const char *target,
    const uint8_t *context,
    size_t context_len,
    kmip_error **error);

/**
 * `kmip_envelope_rewrap` of the file `source` into the file `target`
 * (which may be `source`), written whole or not at all. An error after the
 * rename says that `target` was replaced. A `target` that is a link to another
 * file is an error, and so is a `source` that is not a regular file.
 */
kmip_status kmip_envelope_rewrap_file(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const char *source,
    const char *target,
    const kmip_id *new_key,
    kmip_error **error);

/**
 * Moves the `count` sealed files of `files` to the envelope's key, in
 * place (`Envelope::rewrap_files` in Rust): a file already under it is
 * left alone, any other is rewrapped, so its key must be one the envelope
 * accepts. The header of each file is read, every time, so a run that was
 * stopped goes on where it was when it is run again. A file that fails is
 * in the report with its error and the others go on; the call itself fails
 * only for its arguments. A path given twice is done, and counted, once.
 * `report` receives the report.
 */
kmip_status kmip_envelope_rewrap_files(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const char *const *files,
    size_t count,
    kmip_rewrap_report **report,
    kmip_error **error);

/**
 * How many files the run rewrapped; 0 for null.
 */
size_t kmip_rewrap_report_rewrapped(const kmip_rewrap_report *report);

/**
 * How many files were already under the envelope's key; 0 for null.
 */
size_t kmip_rewrap_report_already(const kmip_rewrap_report *report);

/**
 * How many files failed; they were left as they were, unless the error says
 * that the file was replaced. 0 for null.
 */
size_t kmip_rewrap_report_failed_count(const kmip_rewrap_report *report);

/**
 * The path of the failed file at `index` (from 0), lent with the report;
 * null beyond the last.
 */
const char *kmip_rewrap_report_failed_path(const kmip_rewrap_report *report, size_t index);

/**
 * The error of the failed file at `index` (from 0), lent with the report:
 * read it with `kmip_error_status`, `kmip_error_message` and the others,
 * never free it. Null beyond the last.
 */
const kmip_error *kmip_rewrap_report_failed_error(
    const kmip_rewrap_report *report,
    size_t index);

/**
 * Frees a report and everything it lent. Null is accepted.
 */
void kmip_rewrap_report_free(kmip_rewrap_report *report);

/**
 * What sealed data says of itself, read without the KMS
 * (`kmip_envelope_info`). Freed with `kmip_sealed_info_free`.
 */
typedef struct kmip_sealed_info {
    /**
     * The *Unique Identifier* of the KMS key it names: not authenticated
     * until the data is opened.
     */
    char *key;
    /**
     * The size of its segments.
     */
    uint32_t segment_size;
    /**
     * The size of its header.
     */
    uint64_t header_size;
    /**
     * Its size, header included.
     */
    uint64_t sealed_size;
    /**
     * The size of the data once opened.
     */
    uint64_t plaintext_size;
} kmip_sealed_info;

/**
 * What the `sealed_len` bytes of `sealed` say of themselves: the KMS key
 * and the sizes, without the KMS. Data that is not sealed data fails with
 * `KMIP_STATUS_INTEGRITY`.
 */
kmip_status kmip_envelope_info(
    const uint8_t *sealed,
    size_t sealed_len,
    kmip_sealed_info **info,
    kmip_error **error);

/**
 * `kmip_envelope_info` of the file `path`.
 */
kmip_status kmip_envelope_info_file(
    const char *path,
    kmip_sealed_info **info,
    kmip_error **error);

/**
 * Frees what `kmip_envelope_info` gave. Null is accepted.
 */
void kmip_sealed_info_free(kmip_sealed_info *info);

/* ---- blind_index ---- */

/**
 * A new random key for the fingerprints that opens for any column, sealed by `envelope`, with one *Encrypt* of `client` (none if a data
 * key is reused): `sealed_key`
 * receives it. For one that several columns share, or that a program older
 * than 1.6.0 reads; for any other, `kmip_blind_index_new_key`. The program
 * keeps it: if it is lost, every fingerprint must be computed again. From 2.0.0 on.
 */
kmip_status kmip_blind_index_new_key_for_any_column(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    kmip_buffer *sealed_key,
    kmip_error **error);

/**
 * A new random key for the fingerprints of the column that `context` names,
 * as `kmip_blind_index_open` is given it, sealed by `envelope`, with one
 * *Encrypt* of `client` (none if a data key is reused): `sealed_key` receives it. It opens for that column
 * alone. The program keeps it, and every program that uses the column needs
 * the same: if it is lost, every fingerprint must be computed again.
 * `kmip_envelope_rewrap` moves it to another KMS key, and the fingerprints do
 * not change. From 1.6.0 on.
 */
kmip_status kmip_blind_index_new_key(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *context,
    size_t context_len,
    kmip_buffer *sealed_key,
    kmip_error **error);

/**
 * The key `sealed_key`, of no column (`kmip_blind_index_new_key_for_any_column`, and every
 * one before 1.6.0) or already of the column that `context` names, sealed
 * again for that column alone, with one *Decrypt* and one *Encrypt* of
 * `client` (none if the data key is in the cache, or one is reused): `bound_key`
 * receives it. The fingerprints do not change. One key
 * that several columns share gives one for each. From 1.6.0 on.
 */
kmip_status kmip_blind_index_bind_key(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *sealed_key,
    size_t sealed_key_len,
    const uint8_t *context,
    size_t context_len,
    kmip_buffer *bound_key,
    kmip_error **error);

/**
 * The index of one column, with the key that `kmip_blind_index_new_key`
 * or `kmip_blind_index_new_key_for_any_column` gave, with one *Decrypt* of `client` (none if
 * the data key is in the cache). `context`
 * names the column, as `customers.iban`: equal values of columns with different
 * contexts have different fingerprints, and the key of another column does not
 * open. `index` receives it. The envelope and the client are not needed after
 * this. What is not such a key fails with `KMIP_STATUS_INTEGRITY`. A key of no
 * column opens for any, and a line of the logs says so
 * (`kmip_blind_index_open_bound` takes none).
 */
kmip_status kmip_blind_index_open(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *sealed_key,
    size_t sealed_key_len,
    const uint8_t *context,
    size_t context_len,
    kmip_blind_index **index,
    kmip_error **error);

/**
 * `kmip_blind_index_open` of a key that is of the column `context` names, and
 * no other: one of no column, as every one before 1.6.0, fails with
 * `KMIP_STATUS_INTEGRITY` until `kmip_blind_index_bind_key` binds it. From
 * 1.6.0 on.
 */
kmip_status kmip_blind_index_open_bound(
    kmip_envelope *envelope_pointer,
    kmip_client *client,
    const uint8_t *sealed_key,
    size_t sealed_key_len,
    const uint8_t *context,
    size_t context_len,
    kmip_blind_index **index,
    kmip_error **error);

/**
 * The fingerprint of the `value_len` bytes of `value`: 64 hexadecimal digits
 * in lower case, always the same for the same bytes. `fingerprint` receives
 * it, to free with `kmip_string_free`. The KMS is not asked. Upper case,
 * accents and spaces are other bytes: the program writes a value in one way
 * before this, when it stores it and when it looks for it.
 */
kmip_status kmip_blind_index_fingerprint(
    const kmip_blind_index *index,
    const uint8_t *value,
    size_t value_len,
    char **fingerprint,
    kmip_error **error);

/**
 * Frees an index, erasing its key. Null is accepted.
 */
void kmip_blind_index_free(kmip_blind_index *index);

/* ---- jws ---- */

/**
 * Reads the public key `public_key` (its *Unique Identifier*) with one *Get*
 * of `client`. `key` receives it.
 *
 * The key says the algorithm: ES256, ES384 or ES512 for P-256, P-384 or
 * P-521; EdDSA for Ed25519 and Ed448; ML-DSA-44, ML-DSA-65 or ML-DSA-87; and
 * RS256 for RSA. `algorithm` is null, or the one wanted of the keys that have
 * several: RS256, RS384, RS512, PS256, PS384 or PS512 for RSA, and the name of
 * the key for Ed25519 and Ed448. It is the program's choice, never what a
 * token says.
 *
 * What is not a public key (a private or a symmetric key never gets here), a
 * key JOSE has no algorithm for, one that is not of `algorithm` and an RSA key
 * of less than 2048 bits fail with `KMIP_STATUS_CONFIGURATION`.
 */
kmip_status kmip_jws_key_read(
    kmip_client *client,
    const kmip_id *public_key,
    const char *algorithm,
    kmip_jws_key **key,
    kmip_error **error);

/**
 * The `alg` of the header of its tokens: `ES256`. Of the key: valid until it
 * is freed.
 */
const char *kmip_jws_key_algorithm(const kmip_jws_key *key);

/**
 * The `kid` of the header of its tokens and of its JWK: the thumbprint of the
 * public key (RFC 7638, SHA-256), which does not say how the KMS names it. Of
 * the key: valid until it is freed.
 */
const char *kmip_jws_key_kid(const kmip_jws_key *key);

/**
 * The public key as a JSON Web Key, with `kid`, `alg` and `"use":"sig"`. Of
 * the key: valid until it is freed.
 */
const char *kmip_jws_key_jwk(const kmip_jws_key *key);

/**
 * Signs the `signing_input_len` bytes of `signing_input` with one *Sign* of
 * the private key `private_key` (its *Unique Identifier*). They are the *JWS
 * Signing Input*: the header and the claims, each in base64url, with a `.`
 * between them. `signature` receives the signature as JWS writes it, before
 * base64url: for ECDSA, R and S, each of the size of the curve, whatever the
 * server answers with.
 *
 * The signature is checked here with the public key before it is given. One
 * that is not right fails with `KMIP_STATUS_INVALID_RESPONSE`: the private key
 * is of another pair, or the server signs in another way.
 */
kmip_status kmip_jws_key_sign(
    const kmip_jws_key *key,
    kmip_client *client,
    const kmip_id *private_key,
    const uint8_t *signing_input,
    size_t signing_input_len,
    kmip_buffer *signature,
    kmip_error **error);

/**
 * The JWK Set of the `count` keys of `keys` (RFC 7517), `{"keys":[...]}`:
 * what a program answers at the address its verifiers read. `jwk_set` receives
 * it, to free with `kmip_string_free`. The same key twice is there once. It
 * has public keys only.
 */
kmip_status kmip_jws_jwk_set(
    const kmip_jws_key *const *keys,
    size_t count,
    char **jwk_set,
    kmip_error **error);

/**
 * Frees a key. Null is accepted.
 */
void kmip_jws_key_free(kmip_jws_key *key);

/* ---- signing ---- */

/**
 * The pair of `private_key` and `public_key` (their *Unique Identifiers*).
 * The public key is read with one *Get* of `client`; nothing is asked of the
 * private one. `key` receives it.
 *
 * What is not a public key, and what is not RSA of 2048 bits or more, P-256,
 * P-384, P-521 or Ed25519 fail with `KMIP_STATUS_CONFIGURATION`.
 */
kmip_status kmip_signing_key_read(
    kmip_client *client,
    const kmip_id *private_key,
    const kmip_id *public_key,
    kmip_signing_key **key,
    kmip_error **error);

/**
 * The *Unique Identifier* of the private key, as `kmip_signing_key_read` was
 * given it. Of the key: valid until it is freed.
 */
const kmip_id *kmip_signing_key_private_key(const kmip_signing_key *key);

/**
 * The public key as a DER SubjectPublicKeyInfo, and in `length` how many
 * bytes it has. Of the key: valid until it is freed.
 */
const uint8_t *kmip_signing_key_public_key(const kmip_signing_key *key, size_t *length);

/**
 * Signs with one *Sign* of `client`. `signature` receives the signature: of
 * RSA, as RFC 8017 says; of ECDSA, in DER, whatever the server answers with;
 * of Ed25519, its 64 bytes.
 *
 * `hashing_algorithm` is `KMIP_HASHING_ALGORITHM_SHA_256`, `..._SHA_384` or
 * `..._SHA_512`, and 0 for Ed25519. `padding_method` is
 * `KMIP_PADDING_METHOD_PKCS1_V1_5` or `KMIP_PADDING_METHOD_PSS` for RSA, and 0
 * for the others. The mask of PSS uses the same hash, and its salt is as long
 * as it. Another value of KMIP fails with `KMIP_STATUS_CONFIGURATION`, and a
 * number that is none with `KMIP_STATUS_INVALID_ARGUMENT`; nothing is sent.
 *
 * With `digested` false, `data` is the message, and the server hashes it; one
 * of more than 1 MiB is hashed here. With `digested` true, `data` is the digest
 * of the message with that hash, sent as *Digested Data*. The message is better
 * when it is at hand: some servers hash the digest again.
 *
 * The signature is checked here with the public key before it is given. One
 * that is not right fails with `KMIP_STATUS_INVALID_RESPONSE`: the private key
 * is of another pair, or the server signs in another way. One that OpenSSL
 * cannot check fails with `KMIP_STATUS_CONFIGURATION`.
 */
kmip_status kmip_signing_key_sign(
    const kmip_signing_key *key,
    kmip_client *client,
    uint32_t hashing_algorithm,
    uint32_t padding_method,
    bool digested,
    const uint8_t *data,
    size_t data_len,
    kmip_buffer *signature,
    kmip_error **error);

/**
 * Decrypts with one *Decrypt* of `client`, with RSA-OAEP, what was encrypted
 * with the public key. `plaintext` receives it: `kmip_buffer_free` erases it. The
 * private key must have *Decrypt* in its *Cryptographic Usage Mask*.
 *
 * `hashing_algorithm` is `KMIP_HASHING_ALGORITHM_SHA_1`, `..._SHA_256`,
 * `..._SHA_384` or `..._SHA_512`; `mask_hashing_algorithm` is that of MGF1, one of
 * the same, and 0 for the same as `hashing_algorithm`. Another value of KMIP, and
 * a key that is not RSA, fail with `KMIP_STATUS_CONFIGURATION`, and a number that
 * is none with `KMIP_STATUS_INVALID_ARGUMENT`; nothing is sent.
 *
 * There is no PKCS#1 v1.5: who can see whether it failed can decrypt what others
 * encrypted. Nor is there a label.
 */
kmip_status kmip_signing_key_decrypt(
    const kmip_signing_key *key,
    kmip_client *client,
    uint32_t hashing_algorithm,
    uint32_t mask_hashing_algorithm,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    kmip_buffer *plaintext,
    kmip_error **error);

/**
 * Frees a key. Null is accepted.
 */
void kmip_signing_key_free(kmip_signing_key *key);

/* ---- byok ---- */

/**
 * AWS KMS: the encrypted key material of `aws kms import-key-material`.
 */
#define KMIP_CLOUD_AWS 1u

/**
 * Azure Key Vault and Managed HSM: the key transfer blob of
 * `az keyvault key import --byok-file`.
 */
#define KMIP_CLOUD_AZURE 2u

/**
 * Google Cloud KMS: the wrapped key of `gcloud kms keys versions import`.
 */
#define KMIP_CLOUD_GOOGLE 3u

/**
 * Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, one of
 * `KMIP_CLOUD_*`, with the public key the cloud gave. `wrapped` receives the
 * bytes of the file the cloud imports. The key is never in clear here.
 *
 * `wrapping_key` is that public key, in PEM or DER (SubjectPublicKeyInfo).
 * `kek_id` is its key identifier in Azure (`kid`), with its version:
 * `https://VAULT.vault.azure.net/keys/NAME/VERSION`; null for the others.
 *
 * AWS and Google get a symmetric key wrapped with RSA-OAEP and SHA-256, and a
 * private key with RSA AES key wrap and SHA-256; Azure, both with RSA AES key
 * wrap and SHA-1. The cloud has to be told the same.
 *
 * A key that the cloud does not import, and a wrapping key that is not one of
 * it, fail with `KMIP_STATUS_CONFIGURATION`, and nothing was made in the KMS.
 * After that it registers the public key and may create an AES key, and
 * destroys both at the end, also after an error; if it cannot, the message of
 * the error names them. What the KMS refuses is `KMIP_STATUS_SERVER`, and the
 * hint says what it lacks. A key that comes without being wrapped is
 * `KMIP_STATUS_INVALID_RESPONSE`, and is not given.
 */
kmip_status kmip_byok_wrap(
    kmip_client *client,
    const kmip_id *key,
    uint32_t cloud,
    const uint8_t *wrapping_key,
    size_t wrapping_key_len,
    const char *kek_id,
    kmip_buffer *wrapped,
    kmip_error **error);

/* ---- tape ---- */

/**
 * `LIBRARY-LTO`: any format. The profile gives it no limits.
 */
#define KMIP_TAPE_FORMAT_LTO 1u

/**
 * `LIBRARY-LTO4`: at most 32 unauthenticated and 12 authenticated bytes.
 */
#define KMIP_TAPE_FORMAT_LTO4 2u

/**
 * `LIBRARY-LTO5`: at most 32 unauthenticated and 60 authenticated bytes.
 */
#define KMIP_TAPE_FORMAT_LTO5 3u

/**
 * `LIBRARY-LTO6`: at most 32 unauthenticated and 60 authenticated bytes.
 */
#define KMIP_TAPE_FORMAT_LTO6 4u

/**
 * `LIBRARY-LTO7`. The profile gives it no limits.
 */
#define KMIP_TAPE_FORMAT_LTO7 5u

/**
 * The key identifier of a tape: its KAD as a text, two hexadecimal digits in
 * upper case for each byte, first those of the unauthenticated KAD and then
 * those of the authenticated one. It is the *Application Data* of the key.
 * `identifier` receives it, to free with `kmip_string_free`. The KMS is not
 * asked.
 *
 * `format` is one of `KMIP_TAPE_FORMAT_*`. Give each KAD with the length it has
 * on the tape, not filled up to its maximum: other bytes are another key. One
 * of the two can be empty. A KAD longer than the format allows, and both
 * empty, fail with `KMIP_STATUS_INVALID_ARGUMENT`.
 */
kmip_status kmip_tape_key_identifier(
    uint32_t format,
    const uint8_t *unauthenticated_kad,
    size_t unauthenticated_kad_len,
    const uint8_t *authenticated_kad,
    size_t authenticated_kad_len,
    char **identifier,
    kmip_error **error);

/**
 * Adds to `attributes`, the list of the *Create* or the *Register* of the key
 * of a tape, those that the profile asks for: the *Alternative Name* with the
 * `barcode`, and the *Application Specific Information* with the namespace of
 * `format` and the key identifier (`kmip_tape_key_identifier`, which says what
 * is refused; an empty `barcode` is too). The algorithm, the length, the usage
 * and a name are for the program to add.
 *
 * If it fails, the list stays as it was: do not make the key without them.
 */
kmip_status kmip_tape_attributes_to_create(
    uint32_t format,
    const uint8_t *unauthenticated_kad,
    size_t unauthenticated_kad_len,
    const uint8_t *authenticated_kad,
    size_t authenticated_kad_len,
    const char *barcode,
    kmip_attributes *attributes,
    kmip_error **error);

/**
 * Adds to `attributes`, the list of the *Locate* that finds the key of a tape,
 * the *Application Specific Information* with the namespace of `format` and the
 * key identifier (`kmip_tape_key_identifier`, which says what is refused).
 * There is no barcode in it: the profile forbids to look for the key by it,
 * since two keys can have the same.
 *
 * If it fails, the list stays as it was: a *Locate* without it finds other keys.
 */
kmip_status kmip_tape_attributes_to_locate(
    uint32_t format,
    const uint8_t *unauthenticated_kad,
    size_t unauthenticated_kad_len,
    const uint8_t *authenticated_kad,
    size_t authenticated_kad_len,
    kmip_attributes *attributes,
    kmip_error **error);

/* ---- transfer ---- */

/**
 * This run put the object in the target, and both servers say the same of it.
 */
#define KMIP_TRANSFER_OUTCOME_MOVED 1u

/**
 * It was there already, by an earlier run, and both servers say the same of it.
 */
#define KMIP_TRANSFER_OUTCOME_ALREADY_THERE 2u

/**
 * Only in a rehearsal: it would be moved.
 */
#define KMIP_TRANSFER_OUTCOME_WOULD_MOVE 3u

/**
 * It is in the target, and the servers do not say the same of it or it could not
 * be compared: the reason says which.
 */
#define KMIP_TRANSFER_OUTCOME_DIFFERS 4u

/**
 * It is not in the target, or it is not known.
 */
#define KMIP_TRANSFER_OUTCOME_NOT_MOVED 5u

/**
 * Made with *Import*, which takes the state, the dates and the identifier.
 */
#define KMIP_TRANSFER_WAY_IMPORT 1u

/**
 * Made with *Register*, and its state rebuilt with other operations.
 */
#define KMIP_TRANSFER_WAY_REGISTER 2u

/**
 * Wrapped by the source with the key both servers have.
 */
#define KMIP_TRANSFER_MATERIAL_WRAPPED 1u

/**
 * Wrapped with another key, as the source keeps it.
 */
#define KMIP_TRANSFER_MATERIAL_AS_STORED 2u

/**
 * Not secret: a certificate, a public key.
 */
#define KMIP_TRANSFER_MATERIAL_PUBLIC 3u

/**
 * In clear through the memory of this process.
 */
#define KMIP_TRANSFER_MATERIAL_CLEAR 4u

/**
 * How a transfer is done (`kmip_transfer`). Give `everything` or `only`; what
 * else is zero or null is the default.
 */
typedef struct kmip_transfer_options {
    /**
     * `sizeof(kmip_transfer_options)`: set by `KMIP_TRANSFER_OPTIONS_INIT`.
     */
    size_t size;
    /**
     * A rehearsal: asks both servers and says what would happen to each
     * object. Nothing is written in either, nor is the journal written.
     */
    bool dry_run;
    /**
     * Let secret material pass in clear through the memory of this process,
     * where it cannot go wrapped. Without it, such an object is not moved.
     */
    bool allow_clear_material;
    /**
     * Use *Register* also if the target has *Import*.
     */
    bool register_only;
    /**
     * Use each key: the target encrypts or signs, and the key of the source
     * decrypts or verifies.
     */
    bool check_use;
    /**
     * The AES key that wraps the others on the way, by its *Unique
     * Identifier* in the source. Null: none. With `wrapping_key_in_target`.
     */
    const char *wrapping_key_in_source;
    /**
     * The same key, by its *Unique Identifier* in the target.
     */
    const char *wrapping_key_in_target;
    /**
     * Only these objects, by their *Unique Identifier* in the source; a list
     * of none, with its `items`, moves none. Null `items`: say `everything`.
     */
    kmip_text_list only;
    /**
     * Every object that the client of the source can see. Either this or
     * `only` has to be given, and not both. From 2.0.0 on.
     */
    bool everything;
} kmip_transfer_options;

/** A `kmip_transfer_options` with nothing set. */
#ifdef __cplusplus
#define KMIP_TRANSFER_OPTIONS_INIT \
    ([] { kmip_transfer_options value = kmip_transfer_options(); value.size = sizeof(kmip_transfer_options); return value; }())
#else
#define KMIP_TRANSFER_OPTIONS_INIT { .size = sizeof(kmip_transfer_options) }
#endif

/**
 * What became of an object of the source. The library makes it and it lives
 * as long as its report; a later release may add fields at its end.
 */
typedef struct kmip_transferred_object {
    /**
     * `sizeof(kmip_transferred_object)` of the library that made it.
     */
    size_t size;
    /**
     * Its *Unique Identifier* in the source; null if it has a zero byte, and
     * `reason` says so.
     */
    const char *source_id;
    /**
     * That in the target; null if it is not there, or if it has a zero byte,
     * and `reason` says so.
     */
    const char *target_id;
    /**
     * Its *Object Type*, by its name in KMIP; null if the source did not say.
     */
    const char *object_type;
    /**
     * Its first *Name*; null if it has none.
     */
    const char *name;
    /**
     * `KMIP_TRANSFER_OUTCOME_*`.
     */
    uint32_t outcome;
    /**
     * `KMIP_TRANSFER_WAY_*`; 0 if it was not reached.
     */
    uint32_t way;
    /**
     * `KMIP_TRANSFER_MATERIAL_*`; 0 if it was not reached.
     */
    uint32_t material;
    /**
     * Why it was not moved, or differs, or why one of its identifiers is null;
     * null otherwise.
     */
    const char *reason;
    /**
     * What the target does not have of it, each with its reason.
     */
    kmip_text_list lost;
    /**
     * What both servers say the same of. Only `Digest` and `Use` say that it is
     * the same key.
     */
    kmip_text_list compared;
    /**
     * What could not be compared, and why.
     */
    kmip_text_list not_compared;
} kmip_transferred_object;

/**
 * Moves the objects of the server of `source` to that of `target`, which are
 * two clients, each with its own version of KMIP and profile. The source is
 * only read. `options` says what to move, and how.
 *
 * `source_name` is a name for the source, that you choose and keep: 1 to 64
 * letters, digits, `-`, `_` or `.`. Every object that is made has it, in an
 * *Alternative Name*, `kmipkit-transfer:NAME:OLD-IDENTIFIER`, by which a
 * later run knows it. `journal` is a file with what was done, by identifiers
 * and with no key: give the same one to run it again after a stop. It is
 * made if it does not exist.
 *
 * `report` receives what became of each object. An object that cannot be
 * moved is there with its reason, and the others go on; so is a connection
 * that is lost once it has begun (`kmip_transfer_report_stopped`). The call
 * fails if none can be moved: `KMIP_STATUS_CONFIGURATION` for a name, a
 * journal or a wrapping key that cannot be used, and for a target with
 * neither *Import* nor *Register*; or the error of listing the source.
 */
kmip_status kmip_transfer(
    kmip_client *source,
    kmip_client *target,
    const char *source_name,
    const char *journal,
    const kmip_transfer_options *options,
    kmip_transfer_report **report,
    kmip_error **error);

/**
 * Whether the run got to its end, every object is in the target (or would be,
 * in a rehearsal) and the servers say nothing different of any. What was lost on
 * the way, and what could not be compared, is in each object. False for null.
 */
bool kmip_transfer_report_complete(const kmip_transfer_report *report);

/**
 * Whether it was a rehearsal. False for null.
 */
bool kmip_transfer_report_dry_run(const kmip_transfer_report *report);

/**
 * The name the source was given.
 */
const char *kmip_transfer_report_source(const kmip_transfer_report *report);

/**
 * Why the run stopped before its end: a connection that was lost or a journal
 * that could not be written, and then run it again; a source that gave in clear a
 * key it was asked for wrapped, or that does not list all of its objects. Null if
 * it did not stop.
 */
const char *kmip_transfer_report_stopped(const kmip_transfer_report *report);

/**
 * How many notes there are of the run as a whole; 0 for null.
 */
size_t kmip_transfer_report_note_count(const kmip_transfer_report *report);

/**
 * The note at `index` (from 0); null beyond the last.
 */
const char *kmip_transfer_report_note(const kmip_transfer_report *report, size_t index);

/**
 * How many objects the report has; 0 for null.
 */
size_t kmip_transfer_report_object_count(const kmip_transfer_report *report);

/**
 * The object at `index` (from 0), in the order they were moved; null beyond
 * the last.
 */
const kmip_transferred_object *kmip_transfer_report_object(
    const kmip_transfer_report *report,
    size_t index);

/**
 * The report for people.
 */
const char *kmip_transfer_report_text(const kmip_transfer_report *report);

/**
 * The report as one JSON document.
 */
const char *kmip_transfer_report_json(const kmip_transfer_report *report);

/**
 * The table of identifiers as CSV, `source_id,target_id,object_type,name,outcome`,
 * with a line for each object that is in the target, but for one with a zero
 * byte in an identifier. What a spreadsheet would run as a formula has a `'`
 * before it.
 */
const char *kmip_transfer_report_csv(const kmip_transfer_report *report);

/**
 * Frees a report and everything it lent. Null is accepted.
 */
void kmip_transfer_report_free(kmip_transfer_report *report);

/* ---- probe ---- */

/* Not in a library built without its feature `probe`. */
#ifndef KMIP_NO_PROBE

/**
 * KMIP over TLS, in TTLV.
 */
#define KMIP_PROBE_TRANSPORT_TTLV_TLS 1u

/**
 * KMIP over HTTPS, in TTLV.
 */
#define KMIP_PROBE_TRANSPORT_TTLV_HTTPS 2u

/**
 * KMIP over HTTPS, in JSON.
 */
#define KMIP_PROBE_TRANSPORT_JSON_HTTPS 3u

/**
 * KMIP over HTTPS, in XML.
 */
#define KMIP_PROBE_TRANSPORT_XML_HTTPS 4u

/**
 * Every setting was decided, and nothing of the probe's own that can be
 * used is left on the server.
 */
#define KMIP_PROBE_EXIT_DONE 0u

/**
 * The run could not be done or was stopped, or it may have left an object
 * that can still be used: `kmip_probe_result_problem_at` says which.
 */
#define KMIP_PROBE_EXIT_FAILED 1u

/**
 * Something needs a person: no value of a setting works, two ways of
 * talking to the server need different values, or the profile could not be
 * written.
 */
#define KMIP_PROBE_EXIT_NEEDS_PERSON 2u

/**
 * The value of the standard worked everywhere it was tried.
 */
#define KMIP_PROBE_OUTCOME_STANDARD_WORKS 1u

/**
 * The server needs `value`, which worked everywhere it was tried.
 */
#define KMIP_PROBE_OUTCOME_NEEDS 2u

/**
 * No value of the setting worked somewhere: for a person.
 */
#define KMIP_PROBE_OUTCOME_NO_VALUE_WORKS 3u

/**
 * A setting of reading: no answer needed anything but the standard.
 */
#define KMIP_PROBE_OUTCOME_NOT_OBSERVED 4u

/**
 * Not measured: `why` says the reason.
 */
#define KMIP_PROBE_OUTCOME_NOT_PROBED 5u

/**
 * One way of talking to the server needs a value that another refuses, as
 * `why` says: for a person.
 */
#define KMIP_PROBE_OUTCOME_CONFLICT 6u

/**
 * The server knows nothing of the object.
 */
#define KMIP_PROBE_REMAINS_NOTHING 1u

/**
 * The server keeps a record of it in the state *Destroyed*, which KMIP
 * allows, and gives nothing that can be used.
 */
#define KMIP_PROBE_REMAINS_RECORD 2u

/**
 * *Get* gives nothing, and the server does not say whether it keeps a
 * record.
 */
#define KMIP_PROBE_REMAINS_UNUSABLE 3u

/**
 * The object can still be used, or the server did not say that it cannot:
 * `kmip_probe_cleanup` tries again.
 */
#define KMIP_PROBE_REMAINS_LEFT 4u

/**
 * What was seen is as KMIP says.
 */
#define KMIP_PROBE_VERDICT_AS_STANDARD 1u

/**
 * It departs from KMIP, and no setting changes it.
 */
#define KMIP_PROBE_VERDICT_DEVIATES 2u

/**
 * The server does not have it and says so, as KMIP allows.
 */
#define KMIP_PROBE_VERDICT_NOT_SUPPORTED 3u

/**
 * The answer does not tell: a permission that is missing, a connection
 * that failed.
 */
#define KMIP_PROBE_VERDICT_UNCLEAR 4u

/**
 * Told of each request of the measuring before it is sent: the `user` of
 * the options, the number of the request and what it asks in a few words,
 * text that lives only during the call. Called by the thread that called
 * `kmip_probe_run`, and the request waits until it returns. Not called for
 * the cleanup, which nothing stops.
 */
typedef void (*kmip_probe_progress)(void *, uint64_t, const char *);

/**
 * What a run of the probe is told. Only `connection` is required: what is
 * zero or null is the default.
 */
typedef struct kmip_probe_options {
    /**
     * `sizeof(kmip_probe_options)`: set by `KMIP_PROBE_OPTIONS_INIT`.
     */
    size_t size;
    /**
     * The server and how to reach it, as for `kmip_connect`: `host`, TLS
     * (`ca_*`, `certificate_*`, `key_*`, `pkcs12*`, `server_name`,
     * `insecure_skip_verification`, `cipher_*`, `groups`,
     * `signature_algorithms`, `crl_*`, `minimum_tls_version`, `maximum_tls_version`), the waiting (`timeout_ms`,
     * `connect_timeout_ms`, `exchange_timeout_ms`), `username`,
     * `password` and `credentials`, `https_path`, `max_message_size`, `max_depth`,
     * `max_message_items`, `connection` (from 1.6.0 on: `KMIP_CONNECTION_PER_REQUEST`
     * for a server that closes the connection after its answer), and in
     * `versions` the versions of KMIP to measure (none: every one the server answers in), or
     * in `version` the only one, whatever `versions` says. The probe opens
     * every connection and tries every setting itself, so any other field
     * that is set is refused
     * (`KMIP_STATUS_INVALID_ARGUMENT`).
     */
    const kmip_options *connection;
    /**
     * The port of KMIP over TLS. 0: 5696.
     */
    uint16_t tls_port;
    /**
     * The port of KMIP over HTTPS. 0: 5696.
     */
    uint16_t https_port;
    /**
     * The ways of talking to the server to measure (`KMIP_PROBE_TRANSPORT_TTLV_TLS`
     * and the three after it). None: the four. One the server does not
     * answer on is said in the report, and is not an error.
     */
    kmip_u32_list transports;
    /**
     * The vendor tables of the product (`"cosmian"`): its items are read by
     * name, `extension_names` is measured with them, which makes a key pair
     * and certificates of the probe's own, and the profile says `vendor`.
     * Null: none.
     */
    const char *vendor;
    /**
     * The product's name in the profile. Null: what the server says in its
     * answer to *Query*; if it says none, the run measures nothing and ends
     * with `KMIP_PROBE_EXIT_FAILED`.
     */
    const char *product;
    /**
     * The product's version in the profile, `"5.30.0"`. Null: what the
     * server says, and required in the same way if it says none.
     */
    const char *product_version;
    /**
     * The identifier of the run, in the names of its objects
     * (`kmipkit-probe-<run>-<n>`): letters and digits, at most 32. Null: a
     * new one, which `kmip_probe_result_run` gives. `kmip_probe_cleanup`
     * takes the identifier of the run to clean up.
     */
    const char *run;
    /**
     * The date of the notes of the profile, `YYYY-MM-DD`. Null: today, in
     * UTC.
     */
    const char *date;
    /**
     * A file, which must not be there, where the run writes the name of
     * each object before it asks for it and its identifier when the server
     * gives it: the only file the library writes. `kmip_probe_cleanup`
     * reads it. Null: none, and then a process that is killed, or that
     * ends while the probe runs, leaves behind what it had made with nothing
     * that lists it; only `run`, if the program kept it, finds it again by
     * its names, on a server that looks objects up by name.
     */
    const char *ledger;
    /**
     * Send nothing that creates or changes anything: the settings that need
     * an object (`unreadable_attributes`, `extension_names`) are not
     * probed, and no ledger is written.
     */
    bool read_only;
    /**
     * Keep every exchange, without credentials or key material:
     * `kmip_probe_result_transcript`.
     */
    bool record;
    /**
     * Play this transcript back instead of talking to a server, with the
     * `run` and the `date` of the run it records. Null: no.
     */
    const char *replay;
    /**
     * Told of each request before it is sent. Null: nobody.
     */
    kmip_probe_progress progress;
    /**
     * What that function is given as its first argument.
     */
    void *progress_user;
    /**
     * What stops the run. Null: nothing but its end. It may be freed once
     * the run has started, which the first call of `progress` shows, and by
     * the thread that called `kmip_probe_run` once it has returned.
     */
    const kmip_probe_stop *stop;
    /**
     * Who makes the product. Null: the *Vendor Identification* of the
     * server's answer to *Query*, and required in the same way if it gives
     * none. It is not `vendor`, which names tables of the library.
     */
    const char *product_vendor;
} kmip_probe_options;

/** A `kmip_probe_options` with nothing set. */
#ifdef __cplusplus
#define KMIP_PROBE_OPTIONS_INIT \
    ([] { kmip_probe_options value = kmip_probe_options(); value.size = sizeof(kmip_probe_options); return value; }())
#else
#define KMIP_PROBE_OPTIONS_INIT { .size = sizeof(kmip_probe_options) }
#endif

/**
 * What was found for one setting. The library makes it and it lives as
 * long as its result; a later release may add fields at its end.
 */
typedef struct kmip_probe_finding {
    /**
     * `sizeof(kmip_probe_finding)` of the library that made it.
     */
    size_t size;
    /**
     * The setting, by its name in a profile: `mask_names`.
     */
    const char *setting;
    /**
     * What was found: `KMIP_PROBE_OUTCOME_STANDARD_WORKS` and those after it.
     */
    uint32_t outcome;
    /**
     * The value the server needs, by its name in a profile
     * (`KMIP_PROBE_OUTCOME_NEEDS`); null otherwise.
     */
    const char *value;
    /**
     * Why (`KMIP_PROBE_OUTCOME_NOT_PROBED`, `KMIP_PROBE_OUTCOME_CONFLICT`); null otherwise.
     */
    const char *why;
    /**
     * The outcome in the words of the report.
     */
    const char *text;
    /**
     * The numbers of the requests that show it, as the report lists them.
     */
    kmip_u32_list evidence;
    /**
     * What was found on each way of talking to the server and version.
     */
    kmip_text_list details;
} kmip_probe_finding;

/**
 * Something seen of the server that no setting changes: what it answers to
 * a *Query Function*, whether it has an operation it lists, which
 * attributes it sends otherwise than KMIP defines them. The library makes it
 * and it lives as long as its result; a later release may add fields at its
 * end.
 */
typedef struct kmip_probe_observation {
    /**
     * `sizeof(kmip_probe_observation)` of the library that made it.
     */
    size_t size;
    /**
     * What was looked at, by its name in KMIP: `Query Extension Map`.
     */
    const char *subject;
    /**
     * The way of talking to the server: `KMIP_PROBE_TRANSPORT_TTLV_TLS` and
     * those after it.
     */
    uint32_t transport;
    /**
     * The version of KMIP of the messages (`KMIP_VERSION_*`).
     */
    uint32_t version;
    /**
     * What KMIP says of it: `KMIP_PROBE_VERDICT_AS_STANDARD` and those after
     * it.
     */
    uint32_t verdict;
    /**
     * What was seen, in one line.
     */
    const char *text;
    /**
     * The numbers of the requests that show it, as the report lists them.
     */
    kmip_u32_list evidence;
} kmip_probe_observation;

/**
 * An object the probe made, and what remains of it. The library makes it
 * and it lives as long as its result; a later release may add fields at its
 * end.
 */
typedef struct kmip_probe_object {
    /**
     * `sizeof(kmip_probe_object)` of the library that made it.
     */
    size_t size;
    /**
     * Its *Unique Identifier*; empty if it has a zero byte, which C text
     * cannot hold.
     */
    const char *unique_identifier;
    /**
     * Its name, `kmipkit-probe-<run>-<n>`.
     */
    const char *name;
    /**
     * What it is, in a few words.
     */
    const char *kind;
    /**
     * What the server answered to *Destroy*.
     */
    const char *destroyed;
    /**
     * What remains: `KMIP_PROBE_REMAINS_NOTHING` and those after it.
     */
    uint32_t remains;
    /**
     * The same in words, with what the server said.
     */
    const char *remains_text;
} kmip_probe_object;

/**
 * Objects that may be on the server although the probe cannot say so: the
 * answer to the request that made them was lost, and the server does not
 * tell them from others. The library makes it and it lives as long as its
 * result; a later release may add fields at its end.
 */
typedef struct kmip_probe_lost {
    /**
     * `sizeof(kmip_probe_lost)` of the library that made it.
     */
    size_t size;
    /**
     * The names they would have.
     */
    kmip_text_list names;
    /**
     * Why it is not known.
     */
    const char *why;
} kmip_probe_lost;

/**
 * A new stop, for `kmip_probe_options.stop` or `kmip_probe_command`.
 */
kmip_probe_stop *kmip_probe_stop_new(void);

/**
 * Tells the runs that have this stop to end: the connection or the request
 * under way is waited for, no other is sent but those of the cleanup, and
 * the run returns once that has ended, with `kmip_probe_result_stopped`,
 * `KMIP_PROBE_EXIT_FAILED` and no profile. At any moment, before the run
 * starts included; from any thread, as many times as wanted, and from a
 * signal handler: it only writes one flag. Null is accepted.
 */
void kmip_probe_stop_now(const kmip_probe_stop *stop);

/**
 * Frees a stop. Null is accepted. The runs that have started with it go on.
 */
void kmip_probe_stop_free(kmip_probe_stop *stop);

/**
 * Measures what the server of `options` needs beyond the standard:
 * `result` receives what was found, the profile and the report, to free
 * with `kmip_probe_result_free`. It takes from some seconds to minutes, and
 * opens its own connections.
 *
 * Whatever was found is a result, not an error: so is a run that could not
 * be done (`kmip_probe_result_exit`). The error is for options that cannot
 * be, before anything is sent.
 *
 * Every object the probe made is destroyed before this returns, whether the
 * run ends, fails or is stopped. The library catches no signal: a program
 * that wants Ctrl-C to end the run through its cleanup calls
 * `kmip_probe_stop_now` from its handler.
 */
kmip_status kmip_probe_run(
    const kmip_probe_options *options,
    kmip_probe_result **result,
    kmip_error **error);

/**
 * Destroys what a run that was killed left, and nothing else: the objects
 * `ledger` lists, and those with the names of `run`. One of the two is
 * needed. Of the other options it reads `connection`, the ports and
 * `transports`, which are those of the run, and `read_only`, which it
 * refuses; whatever the rest point at may have been freed. `result`
 * receives what it did, with a report and without a profile, to free with
 * `kmip_probe_result_free`. Nothing stops it, and it can be repeated: a
 * ledger whose run left nothing says so from then on.
 */
kmip_status kmip_probe_cleanup(
    const kmip_probe_options *options,
    kmip_probe_result **result,
    kmip_error **error);

/**
 * The command `kmipkit-probe`, whole, with the `count` texts of `arguments`
 * (the options of `docs/probe.md`, without the name of the program) and the
 * variables `KMIPKIT_PROBE_*` of the process, where the passwords go: it
 * writes on the standard output and error of the process, and the profile,
 * the report and the ledger in files. `exit_code` receives the code the
 * process should end with, also when the arguments are wrong.
 *
 * `stop` may be null. The program catches the signals, not this function:
 * what `kmipkit-probe` installs calls `kmip_probe_stop_now` at each Ctrl-C
 * or SIGTERM, and this returns once its cleanup has ended.
 */
kmip_status kmip_probe_command(
    const char *const *arguments,
    size_t count,
    const kmip_probe_stop *stop,
    int32_t *exit_code,
    kmip_error **error);

/**
 * How it ended: `KMIP_PROBE_EXIT_DONE`, `KMIP_PROBE_EXIT_FAILED` or
 * `KMIP_PROBE_EXIT_NEEDS_PERSON`, the exit codes of the command.
 * `KMIP_PROBE_EXIT_FAILED` if `result` is null.
 */
uint32_t kmip_probe_result_exit(const kmip_probe_result *result);

/**
 * Whether the run was told to stop (`kmip_probe_stop_now`) before it had
 * measured everything: it destroyed its objects all the same, and has no
 * profile. False for a cleanup, which nothing stops, and for null.
 */
bool kmip_probe_result_stopped(const kmip_probe_result *result);

/**
 * The identifier of the run, in the names of its objects. Null if `result`
 * is null.
 */
const char *kmip_probe_result_run(const kmip_probe_result *result);

/**
 * How many reasons there are for it not to have ended with
 * `KMIP_PROBE_EXIT_DONE`.
 */
size_t kmip_probe_result_problem_count(const kmip_probe_result *result);

/**
 * The reason at `index` (from 0), for people; null beyond the last.
 */
const char *kmip_probe_result_problem_at(const kmip_probe_result *result, size_t index);

/**
 * The *Vendor Identification* the server gave in its answer to *Query*;
 * null if it gave none, and after a cleanup.
 */
const char *kmip_probe_result_vendor_identification(const kmip_probe_result *result);

/**
 * The *Server Name* it gave; null if none, and after a cleanup.
 */
const char *kmip_probe_result_server_name(const kmip_probe_result *result);

/**
 * The *Product Name* it gave; null if none, and after a cleanup.
 */
const char *kmip_probe_result_product_name(const kmip_probe_result *result);

/**
 * The *Server Version* it gave; null if none, and after a cleanup.
 */
const char *kmip_probe_result_server_version(const kmip_probe_result *result);

/**
 * How many settings the result has something to say of: every one after a
 * run, none after a cleanup.
 */
size_t kmip_probe_result_finding_count(const kmip_probe_result *result);

/**
 * What was found for the setting at `index` (from 0), in the order of the
 * format of a profile; null beyond the last.
 */
const kmip_probe_finding *kmip_probe_result_finding_at(
    const kmip_probe_result *result,
    size_t index);

/**
 * How many things were seen of the server that no setting changes: none
 * after a cleanup.
 */
size_t kmip_probe_result_observation_count(const kmip_probe_result *result);

/**
 * What was seen at `index` (from 0); null beyond the last.
 */
const kmip_probe_observation *kmip_probe_result_observation_at(
    const kmip_probe_result *result,
    size_t index);

/**
 * How many objects of the probe's own the run made.
 */
size_t kmip_probe_result_object_count(const kmip_probe_result *result);

/**
 * The object at `index` (from 0) and what remains of it; null beyond the
 * last.
 */
const kmip_probe_object *kmip_probe_result_object_at(
    const kmip_probe_result *result,
    size_t index);

/**
 * How many times the probe cannot say whether an object is there.
 */
size_t kmip_probe_result_lost_count(const kmip_probe_result *result);

/**
 * The names at `index` (from 0) that may be on the server, and why it is
 * not known; null beyond the last.
 */
const kmip_probe_lost *kmip_probe_result_lost_at(const kmip_probe_result *result, size_t index);

/**
 * The profile, in the format of `docs/profiles/format.md`, which
 * `kmip_profile_load_text` reads. Null when it could not be written (the
 * run did not finish, nothing answered, nothing says which product it is), and
 * after a cleanup.
 */
const char *kmip_probe_result_profile(const kmip_probe_result *result);

/**
 * The report, in Markdown: every request and what it showed. Null if
 * `result` is null.
 */
const char *kmip_probe_result_report(const kmip_probe_result *result);

/**
 * Every exchange of the run, if `record` asked for it, to play it back
 * (`replay`); null otherwise.
 */
const char *kmip_probe_result_transcript(const kmip_probe_result *result);

/**
 * Where a run played back (`replay`) differed from its transcript; null if
 * it did not.
 */
const char *kmip_probe_result_replay_mismatch(const kmip_probe_result *result);

/**
 * Frees a result and everything it gave. Null is accepted.
 */
void kmip_probe_result_free(kmip_probe_result *result);

#endif /* KMIP_NO_PROBE */

/* ---- relay ---- */

/**
 * What a `kmip_relay_give` is given is a message, in TTLV.
 */
#define KMIP_RELAY_MESSAGE 1u

/**
 * It is nothing: the server closed the connection.
 */
#define KMIP_RELAY_CLOSED 2u

/**
 * It is why there is no message, in UTF-8.
 */
#define KMIP_RELAY_FAILED 3u

/**
 * Receives what a function of a `kmip_relay` gives, with the `to` given to
 * that function: `what`, a `KMIP_RELAY_*`, and its bytes, lent for the call.
 */
typedef void (*kmip_relay_give)(void *, uint32_t, const uint8_t *, size_t);

/**
 * What another library of KMIPKit needs to use a client of this one: filled by
 * `kmip_client_relay` and given to `kmip_agility_connecting_relay`
 * (`kmipkit_agility.h`). A program calls none of its functions.
 */
typedef struct kmip_relay {
    /**
     * `sizeof` this structure, from its `_INIT` macro: the library reads
     * no more of it than that, and takes the rest as not given.
     */
    size_t size;
    /**
     * The client: what `exchange`, `receive` and `reply` are called with.
     */
    void *client;
    /**
     * The version of KMIP it speaks, `KMIP_VERSION_*`.
     */
    uint32_t version;
    /**
     * What it does with the attributes it cannot read,
     * `KMIP_UNREADABLE_ATTRIBUTES_*`.
     */
    uint32_t unreadable_attributes;
    /**
     * Whether an answer must be about the object asked for,
     * `KMIP_IDENTIFIER_CHECK_*`.
     */
    uint32_t identifier_check;
    /**
     * Sends a request of another client as one of this client, and gives the
     * message of the server. A request answered with nothing gives nothing.
     */
    void (*exchange)(void *, const uint8_t *, size_t, kmip_relay_give, void *);
    /**
     * Waits for the next request of the server and gives it.
     */
    void (*receive)(void *, kmip_relay_give, void *);
    /**
     * Sends the answer to it; gives only why it could not.
     */
    void (*reply)(void *, const uint8_t *, size_t, kmip_relay_give, void *);
    /**
     * Called once, with `close_user`, when the client is not used any more:
     * it frees the client. A program that has something to free after it, as
     * what its trace is called with, puts here a function of its own that frees
     * the client with `kmip_client_free` first. It may be called on any thread.
     */
    void (*close)(void *);
    /**
     * What `close` is called with: the client.
     */
    void *close_user;
} kmip_relay;

/** A `kmip_relay` with nothing set. */
#ifdef __cplusplus
#define KMIP_RELAY_INIT \
    ([] { kmip_relay value = kmip_relay(); value.size = sizeof(kmip_relay); return value; }())
#else
#define KMIP_RELAY_INIT { .size = sizeof(kmip_relay) }
#endif

/**
 * What a `kmip_loaded_function` is given is a server profile.
 */
#define KMIP_LOADED_PROFILE 1u

/**
 * It is the file of a vendor.
 */
#define KMIP_LOADED_VENDOR 2u

/**
 * Receives the text of a file that this library loaded: `kind`, a
 * `KMIP_LOADED_*`, and the text, lent for the call.
 */
typedef void (*kmip_loaded_function)(uint32_t, const char *);

/**
 * Gives `function` each server profile and each file of a vendor that the program
 * has loaded into this library, and from now on each that it loads
 * (`kmip_profile_load_file`, `kmip_vendor_load_file` and those from a text).
 * With `kmip_agility_loaded`, of the library of crypto-agility, a program loads
 * a file once for both: `kmip_loaded_also(kmip_agility_loaded)`. The function is
 * called on the thread that loads, and for as long as the program runs. To give it
 * again changes nothing: it is given all of them once more.
 * `KMIP_STATUS_INVALID_ARGUMENT` if it is null. From 1.6.0 on.
 */
kmip_status kmip_loaded_also(kmip_loaded_function function);

/**
 * Fills `relay`, from `KMIP_RELAY_INIT`, with what another library of KMIPKit
 * needs to use `client`: any client, with its trace, its request hook and its
 * transport, or one of a pool. The client is that library's from the moment
 * the relay is given to it: the program neither uses nor frees it. From 1.6.0 on.
 */
kmip_status kmip_client_relay(kmip_client *client, kmip_relay *relay, kmip_error **error);

#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_H */
