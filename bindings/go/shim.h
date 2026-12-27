/*
 * The C side of the functions the library calls back (a trace, a
 * transport, a handler, the completion of an asynchronous request). Each
 * receives as its `user` a cgo.Handle of the Go value it is for: no Go
 * pointer is ever given to C. The functions are in shim.c; they call the Go
 * functions of callbacks.go.
 *
 * On the Go side a handle is always an integer (uintptr_t), never a
 * pointer: a small integer in a pointer-typed Go variable or structure is
 * what Go's runtime stops the program for ("invalid pointer found on
 * stack") when it copies a stack or collects. So the handle becomes the
 * `void *user` of the library only here, in C: the functions below take it
 * as an integer and make the call, or fill the structure, that holds it.
 */

#ifndef KMIPKIT_GO_SHIM_H
#define KMIPKIT_GO_SHIM_H

#include <stddef.h>
#include <stdint.h>

#include "kmipkit.h"

/*
 * Overwrites the size bytes at pointer with zeros, then frees them: the
 * blocks of an arena (memory.go) may hold a key or a password. The zeros
 * are written through a volatile pointer, so the compiler cannot leave
 * them out because nothing reads the memory before it is freed, as it may
 * a plain memset.
 */
void kmipkit_go_wipe_free(void *pointer, size_t size);

/* options->trace and options->trace_user: the trace of handle. */
void kmipkit_go_options_trace(kmip_options *options, uintptr_t handle);

/* kmip_client_set_trace with the trace of handle; 0: no trace. */
kmip_status kmipkit_go_set_trace(kmip_client *client, uintptr_t handle, kmip_error **error);

/* options->request_hook and options->request_hook_user: the hook of handle. */
void kmipkit_go_options_request_hook(kmip_options *options, uintptr_t handle);

/* kmip_client_set_request_hook with the hook of handle; 0: no hook. */
kmip_status kmipkit_go_set_request_hook(kmip_client *client, uintptr_t handle, kmip_error **error);

/* What the transport of a handle says of itself: the fields of kmip_transport
 * and kmip_async_transport, and whether it has the methods of the others. */
typedef struct kmipkit_go_carried {
    uint32_t encoding;
    int limits;
    int responds;
    int tells_tls;
    size_t max_message_size;
    size_t max_depth;
} kmipkit_go_carried;

/* kmip_client_over with the transport of handle. */
kmip_status kmipkit_go_client_over(uintptr_t handle, const kmipkit_go_carried *carried,
                                   uint32_t version, kmip_client **client, kmip_error **error);

/* Fills handler with the handler of handle, with the functions asked for. */
void kmipkit_go_handler(kmip_handler *handler, uintptr_t handle, int on_put, int on_notify,
                        int on_query, int on_message, int on_message_extensions);

/* kmip_log_set with the function that gives each line to Go's goLog; with
 * KMIP_LOG_OFF, no function. */
void kmipkit_go_log_set(uint32_t level, uintptr_t handle);

/* A number that only the calling thread has, while it lives; never 0. */
uintptr_t kmipkit_go_thread(void);

/* Whether the calling thread is in the middle of giving a line to Go. */
int kmipkit_go_in_a_line(void);

void kmipkit_go_log(void *context, uint32_t level, const char *target, const char *text);

void kmipkit_go_trace(void *user, const kmip_event *event);

void kmipkit_go_request_hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict);

void kmipkit_go_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply);
void kmipkit_go_tls_details(void *user, kmip_tls_details *details);
bool kmipkit_go_limit_next_exchange(void *user, int64_t timeout_ms);
void kmipkit_go_receive(void *user, kmip_reply *reply);
void kmipkit_go_reply(void *user, const uint8_t *response, size_t len, kmip_reply *failure);
void kmipkit_go_close(void *user);

uint32_t kmipkit_go_on_put(void *user, const kmip_put_request *request, kmip_refusal *refusal);
uint32_t kmipkit_go_on_notify(void *user, const kmip_notify_request *request,
                              kmip_refusal *refusal);
uint32_t kmipkit_go_on_query(void *user, const kmip_query_request *request, uint32_t version,
                             kmip_query_response *response, kmip_refusal *refusal);
void kmipkit_go_on_message(void *user, uint32_t version);
uint32_t kmipkit_go_on_message_extensions(void *user, uint32_t operation,
                                          const kmip_item *extensions, uint32_t version,
                                          kmip_item *answers, kmip_refusal *refusal);

#ifndef KMIP_NO_ASYNC
/* The same as the functions without async_, for an asynchronous pool: while
 * the library calls the trace, the hook or the close,
 * kmipkit_go_on_a_pool_thread is not 0 on that thread. The first changes the
 * trace and the hook the options have to those of an asynchronous pool. */
void kmipkit_go_async_options(kmip_options *options);
kmip_status kmipkit_go_async_set_trace(const kmip_async_pool *pool, uintptr_t handle,
                                       kmip_error **error);
kmip_status kmipkit_go_async_set_request_hook(const kmip_async_pool *pool, uintptr_t handle,
                                              kmip_error **error);
kmip_status kmipkit_go_async_pool_over(uintptr_t handle, const kmipkit_go_carried *carried,
                                       uint32_t version, kmip_async_pool **pool,
                                       kmip_error **error);
int kmipkit_go_on_a_pool_thread(void);
/* kmip_async_request_validate and kmip_async_request_preview, for the pool
 * numbered of: whether this thread is in one of them, in the hook it asks, is
 * kmipkit_go_judged_here. */
kmip_status kmipkit_go_async_validate(uintptr_t of, const kmip_async_pool *pool,
                                      uint32_t operation, const void *request,
                                      const kmip_call *call, kmip_error **error);
kmip_status kmipkit_go_async_preview(uintptr_t of, const kmip_async_pool *pool, uint32_t operation,
                                     const void *request, const kmip_call *call, char **text,
                                     kmip_error **error);
int kmipkit_go_judged_here(uintptr_t of);

void kmipkit_go_async_trace(void *user, const kmip_event *event);
void kmipkit_go_async_request_hook(void *user, const uint8_t *message, size_t len,
                                   kmip_verdict *verdict);
void kmipkit_go_async_exchange(void *user, const uint8_t *request, size_t len,
                               kmip_async_reply *reply);
void kmipkit_go_async_close(void *user);
void kmipkit_go_async_tls_details(void *user, kmip_tls_details *details);
void kmipkit_go_async_limit_next_exchange(void *user, int64_t timeout_ms);
/* kmip_async_reply_fail with a library older than 1.5.0. */
void kmipkit_go_async_reply_fail_unsent(kmip_async_reply *reply, const char *why);

/* kmip_async_send_with, kmip_async_send_raw, kmip_async_batch_send and kmip_async_retire,
 * answered to handle. */
kmip_status kmipkit_go_async_send(const kmip_async_pool *pool, uint32_t operation,
                                  const void *request, const kmip_call *call, uintptr_t handle,
                                  kmip_error **error);
kmip_status kmipkit_go_async_send_raw(const kmip_async_pool *pool, uint32_t operation,
                                      const void *request, const kmip_call *call,
                                      uintptr_t handle, kmip_error **error);
kmip_status kmipkit_go_async_batch_send(const kmip_async_pool *pool, kmip_batch *batch,
                                        uintptr_t handle, kmip_error **error);
kmip_status kmipkit_go_async_retire(const kmip_async_pool *pool, const kmip_id *unique_identifier,
                                    const kmip_item *reason, uint32_t state, uintptr_t handle,
                                    kmip_error **error);
kmip_status kmipkit_go_async_detect_profile(const kmip_async_pool *pool, uintptr_t handle,
                                            kmip_error **error);

void kmipkit_go_completion(void *user, kmip_status status, const void *response,
                           const kmip_error *error);
void kmipkit_go_batch_completion(void *user, kmip_status status,
                                 const kmip_batch_results *results, const kmip_error *error);
void kmipkit_go_client_completion(void *user, kmip_status status, kmip_async_client *client,
                                  const kmip_error *error);
#endif

#ifndef KMIP_NO_PROBE
/* options->progress and options->progress_user: the run of handle. */
void kmipkit_go_probe_progress_of(kmip_probe_options *options, uintptr_t handle);

void kmipkit_go_probe_progress(void *user, uint64_t number, const char *what);
#endif

/*
 * Envelope encryption (envelope.go). Its functions came with kmipkit_c
 * 1.1.0: they are not linked as the others are, so that the binding still
 * loads an older library. On Unix they are weak references (absent: null),
 * on Windows looked up in kmipkit_c.dll. kmipkit_go_envelope_present says
 * whether the library has them; the others may be called only then.
 */
int kmipkit_go_envelope_present(void);
kmip_status kmipkit_go_envelope_new(const kmip_id *key, kmip_envelope **envelope, kmip_error **error);
void kmipkit_go_envelope_free(kmip_envelope *envelope);
kmip_status kmipkit_go_envelope_accept(kmip_envelope *envelope, const kmip_id *key, kmip_error **error);
kmip_status kmipkit_go_envelope_accept_any_key(kmip_envelope *envelope, kmip_error **error);
kmip_status kmipkit_go_envelope_set_segment_size(kmip_envelope *envelope, uint32_t bytes,
                                                 kmip_error **error);
int kmipkit_go_envelope_suite_present(void);
kmip_status kmipkit_go_envelope_set_suite(kmip_envelope *envelope, uint32_t suite,
                                          kmip_error **error);
kmip_status kmipkit_go_envelope_set_reuse_data_key(kmip_envelope *envelope, uint64_t messages,
                                                   uint64_t time_ms, kmip_error **error);
int kmipkit_go_data_keys_present(void);
kmip_status kmipkit_go_envelope_set_reuse_data_key_bytes(kmip_envelope *envelope, uint64_t bytes,
                                                         kmip_error **error);
kmip_status kmipkit_go_envelope_clear_data_keys(kmip_envelope *envelope, kmip_error **error);
int kmipkit_go_blind_index_present(void);
kmip_status kmipkit_go_blind_index_new_key(kmip_envelope *envelope, kmip_client *client,
                                           kmip_buffer *sealed_key, kmip_error **error);
kmip_status kmipkit_go_blind_index_open(kmip_envelope *envelope, kmip_client *client,
                                        const uint8_t *sealed_key, size_t sealed_key_len,
                                        const uint8_t *context, size_t context_len,
                                        kmip_blind_index **index, kmip_error **error);
kmip_status kmipkit_go_blind_index_fingerprint(const kmip_blind_index *index, const uint8_t *value,
                                               size_t value_len, char **fingerprint,
                                               kmip_error **error);
void kmipkit_go_blind_index_free(kmip_blind_index *index);
int kmipkit_go_jws_present(void);
kmip_status kmipkit_go_jws_key_read(kmip_client *client, const kmip_id *public_key,
                                    const char *algorithm, kmip_jws_key **key, kmip_error **error);
const char *kmipkit_go_jws_key_algorithm(const kmip_jws_key *key);
const char *kmipkit_go_jws_key_kid(const kmip_jws_key *key);
const char *kmipkit_go_jws_key_jwk(const kmip_jws_key *key);
kmip_status kmipkit_go_jws_key_sign(const kmip_jws_key *key, kmip_client *client,
                                    const kmip_id *private_key, const uint8_t *signing_input,
                                    size_t signing_input_len, kmip_buffer *signature,
                                    kmip_error **error);
kmip_status kmipkit_go_jws_jwk_set(const kmip_jws_key *const *keys, size_t count, char **jwk_set,
                                   kmip_error **error);
void kmipkit_go_jws_key_free(kmip_jws_key *key);
int kmipkit_go_byok_present(void);
kmip_status kmipkit_go_byok_wrap(kmip_client *client, const kmip_id *key, uint32_t cloud,
                                 const uint8_t *wrapping_key, size_t wrapping_key_len,
                                 const char *kek_id, kmip_buffer *wrapped, kmip_error **error);
int kmipkit_go_transfer_present(void);
kmip_status kmipkit_go_transfer(kmip_client *source, kmip_client *target, const char *source_name,
                                const char *journal, const kmip_transfer_options *options,
                                kmip_transfer_report **report, kmip_error **error);
bool kmipkit_go_transfer_report_complete(const kmip_transfer_report *report);
bool kmipkit_go_transfer_report_dry_run(const kmip_transfer_report *report);
const char *kmipkit_go_transfer_report_source(const kmip_transfer_report *report);
const char *kmipkit_go_transfer_report_stopped(const kmip_transfer_report *report);
size_t kmipkit_go_transfer_report_note_count(const kmip_transfer_report *report);
const char *kmipkit_go_transfer_report_note(const kmip_transfer_report *report, size_t index);
size_t kmipkit_go_transfer_report_object_count(const kmip_transfer_report *report);
const kmip_transferred_object *kmipkit_go_transfer_report_object(const kmip_transfer_report *report,
    size_t index);
const char *kmipkit_go_transfer_report_text(const kmip_transfer_report *report);
const char *kmipkit_go_transfer_report_json(const kmip_transfer_report *report);
const char *kmipkit_go_transfer_report_csv(const kmip_transfer_report *report);
void kmipkit_go_transfer_report_free(kmip_transfer_report *report);
int kmipkit_go_signing_key_present(void);
kmip_status kmipkit_go_signing_key_read(kmip_client *client, const kmip_id *private_key,
                                        const kmip_id *public_key, kmip_signing_key **key,
                                        kmip_error **error);
const uint8_t *kmipkit_go_signing_key_public_key(const kmip_signing_key *key, size_t *length);
kmip_status kmipkit_go_signing_key_sign(const kmip_signing_key *key, kmip_client *client,
                                        uint32_t hashing_algorithm, uint32_t padding_method,
                                        bool digested, const uint8_t *data, size_t data_len,
                                        kmip_buffer *signature, kmip_error **error);
void kmipkit_go_signing_key_free(kmip_signing_key *key);
kmip_status kmipkit_go_envelope_set_cache_data_keys(kmip_envelope *envelope, size_t entries,
                                                    uint64_t time_ms, kmip_error **error);
kmip_status kmipkit_go_envelope_seal(kmip_envelope *envelope, kmip_client *client,
                                     const uint8_t *data, size_t data_len, const uint8_t *context,
                                     size_t context_len, kmip_buffer *sealed, kmip_error **error);
kmip_status kmipkit_go_envelope_open(kmip_envelope *envelope, kmip_client *client,
                                     const uint8_t *sealed, size_t sealed_len,
                                     const uint8_t *context, size_t context_len,
                                     kmip_buffer *opened, kmip_error **error);
kmip_status kmipkit_go_envelope_rewrap(kmip_envelope *envelope, kmip_client *client,
                                       const uint8_t *sealed, size_t sealed_len,
                                       const kmip_id *new_key, kmip_buffer *rewrapped,
                                       kmip_error **error);
/* kmip_envelope_seal_stream (seal) or kmip_envelope_open_stream, reading and
 * writing through the streams of handle (goEnvelopeRead, goEnvelopeWrite). */
kmip_status kmipkit_go_envelope_stream(int seal, kmip_envelope *envelope,
                                       kmip_client *client, uintptr_t handle,
                                       const uint8_t *context, size_t context_len,
                                       kmip_error **error);
kmip_status kmipkit_go_envelope_file(int seal, kmip_envelope *envelope, kmip_client *client,
                                     const char *source, const char *target,
                                     const uint8_t *context, size_t context_len,
                                     kmip_error **error);
kmip_status kmipkit_go_envelope_rewrap_file(kmip_envelope *envelope, kmip_client *client,
                                            const char *source, const char *target,
                                            const kmip_id *new_key, kmip_error **error);
kmip_status kmipkit_go_envelope_info(const uint8_t *sealed, size_t sealed_len,
                                     kmip_sealed_info **info, kmip_error **error);
kmip_status kmipkit_go_envelope_info_file(const char *path, kmip_sealed_info **info,
                                          kmip_error **error);
void kmipkit_go_sealed_info_free(kmip_sealed_info *info);
/* How many connections a pool has lent; -1 if the library is older than
 * 1.2.0 and cannot say. */
int64_t kmipkit_go_pool_in_use(const kmip_pool *pool);
/* 0 or NULL, if the library is older than 1.4.0. */
const kmip_error_values *kmipkit_go_error_get_values(const kmip_error *error);
/* Whether the library is 1.4.0 or newer. */
int kmipkit_go_since_1_4(void);
/* Whether the library is 1.5.0 or newer, and so has the three that follow and
 * kmipkit_go_incoming_read_exactly. */
int kmipkit_go_since_1_5(void);
uint32_t kmipkit_go_connection_encoding(const kmip_connection *connection);
kmip_status kmipkit_go_connection_receive(kmip_connection *connection, kmip_buffer *request,
                                          kmip_error **error);
kmip_status kmipkit_go_connection_reply(kmip_connection *connection, kmip_bytes response,
                                        kmip_error **error);
kmip_status kmipkit_go_respond_with(const kmip_handler *handler, kmip_bytes request,
                                    const int64_t *time_stamp, size_t max_message_size,
                                    size_t max_depth, kmip_buffer *reply, uint32_t *role,
                                    kmip_error **error);
/* With an older library: kmip_reply_fail, false, and nothing. */
void kmipkit_go_reply_fail_unsent(kmip_reply *reply, const char *why);
int kmipkit_go_error_closed_here(const kmip_error *error);
void kmipkit_go_tls_details_set(kmip_tls_details *details, const char *version,
                                const char *cipher_suite, const char *group);
size_t kmipkit_go_vendor_tag_count(const char *product);
const kmip_vendor_entry *kmipkit_go_vendor_tag_at(const char *product, size_t index);
size_t kmipkit_go_vendor_value_count(const char *product);
const kmip_vendor_entry *kmipkit_go_vendor_value_at(const char *product, size_t index);
/* NULL, if the library is older than 1.4.0. */
char *kmipkit_go_listener_address(const kmip_listener *listener);
/* Whether the library has each (1.4.0), and the function itself. */
int kmipkit_go_item_decode_with_present(void);
kmip_status kmipkit_go_item_decode_with(uint32_t encoding, const uint8_t *data, size_t len,
                                        const kmip_naming *names, size_t max_message_size,
                                        size_t max_depth, kmip_item **out, kmip_error **error);
int kmipkit_go_item_describe_naming_present(void);
char *kmipkit_go_item_describe_naming(const kmip_item *item, const kmip_naming *names);
/* Only with a library 1.4.0 or newer. */
kmip_item *kmipkit_go_item_text_of(uint32_t tag, uint32_t item_type, const char *text, size_t len);
/* Whether the library has it, and so those that follow. */
kmip_status kmipkit_go_message_length(const uint8_t *header, size_t len, size_t max_message_size,
                                      size_t *out, kmip_error **error);
int kmipkit_go_listener_incoming_present(void);
kmip_status kmipkit_go_listener_incoming(const kmip_listener *listener, kmip_incoming **incoming,
                                         kmip_error **error);
char *kmipkit_go_incoming_peer(const kmip_incoming *incoming);
kmip_status kmipkit_go_incoming_handshake(kmip_incoming *incoming, kmip_connection **connection,
                                          kmip_error **error);
void kmipkit_go_incoming_free(kmip_incoming *incoming);
kmip_status kmipkit_go_incoming_read_exactly(kmip_incoming *incoming, uint8_t *data, size_t length,
                                             kmip_error **error);
/* Nothing, if the library is older than 1.2.0. */
void kmipkit_go_connection_close(const kmip_connection *connection);
/* Whether the library has it, and so the options of a listener of 1.2.0. */
int kmipkit_go_connection_close_present(void);
#ifndef KMIP_NO_ASYNC
int64_t kmipkit_go_async_pool_in_use(const kmip_async_pool *pool);
/* NULL, if the library is older than 1.4.0. */
void kmipkit_go_async_pool_copy_tls_details(const kmip_async_pool *pool, char **version, char **cipher_suite,
                                            char **group);
/* 0, if the library is older than 1.4.0. */
size_t kmipkit_go_async_pool_cancel(const kmip_async_pool *pool, uintptr_t user);
#endif
/* -1, if the library is older than 1.5.0; else whether the FIPS module is in use. */
int kmipkit_go_copy_fips_state(bool *fips_by_default, bool *provider_loaded, char **provider_name,
                               char **provider_version);
/* Whether the library has it, and so those that follow (1.4.0). */
int kmipkit_go_send_operation_present(void);
kmip_status kmipkit_go_pool_request_validate(const kmip_pool *pool, uint32_t operation,
                                             const void *request, const kmip_call *call,
                                             kmip_error **error);
kmip_status kmipkit_go_pool_request_preview(const kmip_pool *pool, uint32_t operation,
                                            const void *request, const kmip_call *call, char **text,
                                            kmip_error **error);
kmip_status kmipkit_go_send_operation(kmip_client *client, uint32_t operation,
                                      const kmip_item *payload, const kmip_call *call,
                                      kmip_item **response_payload, kmip_error **error);
kmip_status kmipkit_go_batch_add_operation(kmip_batch *batch, uint32_t operation,
                                           const kmip_item *payload, size_t *receipt,
                                           kmip_error **error);
kmip_status kmipkit_go_batch_get_payload(const kmip_batch_results *results, size_t receipt,
                                         kmip_item **payload, kmip_error **error);
kmip_status kmipkit_go_batch_set_any_order(kmip_batch *batch, bool any_order, kmip_error **error);
kmip_status kmipkit_go_batch_set_extensions(kmip_batch *batch, size_t receipt,
                                            const kmip_item *const *extensions, size_t count,
                                            kmip_error **error);
#ifndef KMIP_NO_ASYNC
kmip_status kmipkit_go_async_send_operation(const kmip_async_pool *pool, uint32_t operation,
                                            const kmip_item *payload, const kmip_call *call,
                                            uintptr_t handle, kmip_error **error);
#endif
/* Whether the library has it, and so those that follow (1.5.0). */
int kmipkit_go_client_exchange_present(void);
kmip_status kmipkit_go_options_check_tls(const kmip_options *options, kmip_error **error);
kmip_status kmipkit_go_client_exchange(kmip_client *client, const uint8_t *message, size_t len,
                                const kmip_call *call, kmip_buffer *answer, kmip_error **error);
#ifndef KMIP_NO_ASYNC
kmip_status kmipkit_go_async_exchange_message(const kmip_async_pool *pool, const uint8_t *message,
                                              size_t len, const kmip_call *call, uintptr_t handle,
                                              kmip_error **error);
kmip_status kmipkit_go_async_pool_get(const kmip_async_pool *pool, uintptr_t handle,
                                      kmip_error **error);
const kmip_async_pool *kmipkit_go_async_client_pool(const kmip_async_client *client);
void kmipkit_go_async_client_free(kmip_async_client *client);
#endif
int kmipkit_go_rewrap_files_present(void);
kmip_status kmipkit_go_envelope_rewrap_files(kmip_envelope *envelope, kmip_client *client,
                                             const char *const *files, size_t count,
                                             kmip_rewrap_report **report, kmip_error **error);
size_t kmipkit_go_rewrap_report_rewrapped(const kmip_rewrap_report *report);
size_t kmipkit_go_rewrap_report_already(const kmip_rewrap_report *report);
size_t kmipkit_go_rewrap_report_failed_count(const kmip_rewrap_report *report);
const char *kmipkit_go_rewrap_report_failed_path(const kmip_rewrap_report *report, size_t index);
const kmip_error *kmipkit_go_rewrap_report_failed_error(const kmip_rewrap_report *report,
                                                         size_t index);
void kmipkit_go_rewrap_report_free(kmip_rewrap_report *report);

/* The structures of KMIP (types.go), of 1.4.0. */
int kmipkit_go_from_poll_version_present(void);
kmip_status kmipkit_go_from_poll(const void *polled, uint32_t operation, uint32_t version,
                                 void *response, kmip_error **error);
int kmipkit_go_types_present(void);
kmip_status kmipkit_go_type_to_item(uint32_t type, const void *value, kmip_item **item,
                                    kmip_error **error);
kmip_status kmipkit_go_type_from_item(uint32_t type, const kmip_item *item, void *value,
                                      kmip_error **error);
void kmipkit_go_type_free(uint32_t type, void *value);

#endif /* KMIPKIT_GO_SHIM_H */
