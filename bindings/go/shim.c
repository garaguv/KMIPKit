/*
 * The functions the library calls back, which call the Go functions of
 * callbacks.go with the handle they were given, and the functions that give
 * the library a handle as its `user` pointer (shim.h says why that happens
 * here and not in Go). They only cast: what the library lends lives during
 * the call, and the Go side copies what it keeps.
 */

#include "shim.h"

#include <stdlib.h>

#include "_cgo_export.h"

void kmipkit_go_wipe_free(void *pointer, size_t size)
{
    volatile unsigned char *bytes = pointer;
    for (size_t i = 0; i < size; i++) {
        bytes[i] = 0;
    }
    free(pointer);
}

void kmipkit_go_options_trace(kmip_options *options, uintptr_t handle)
{
    options->trace = kmipkit_go_trace;
    options->trace_user = (void *)handle;
}

kmip_status kmipkit_go_set_trace(kmip_client *client, uintptr_t handle, kmip_error **error)
{
    if (handle == 0) {
        return kmip_client_set_trace(client, NULL, NULL, error);
    }
    return kmip_client_set_trace(client, kmipkit_go_trace, (void *)handle, error);
}

void kmipkit_go_options_request_hook(kmip_options *options, uintptr_t handle)
{
    options->request_hook = kmipkit_go_request_hook;
    options->request_hook_user = (void *)handle;
}

kmip_status kmipkit_go_set_request_hook(kmip_client *client, uintptr_t handle, kmip_error **error)
{
    if (handle == 0) {
        return kmip_client_set_request_hook(client, NULL, NULL, error);
    }
    return kmip_client_set_request_hook(client, kmipkit_go_request_hook, (void *)handle, error);
}

kmip_status kmipkit_go_client_over(uintptr_t handle, const kmipkit_go_carried *carried,
                                   uint32_t version, kmip_client **client, kmip_error **error)
{
    kmip_transport transport = KMIP_TRANSPORT_INIT;
    transport.user = (void *)handle;
    transport.exchange = kmipkit_go_exchange;
    transport.close = kmipkit_go_close;
    transport.encoding = carried->encoding;
    transport.tls_details = carried->tells_tls ? kmipkit_go_tls_details : NULL;
    transport.max_message_size = carried->max_message_size;
    transport.max_depth = carried->max_depth;
    transport.limit_next_exchange = carried->limits ? kmipkit_go_limit_next_exchange : NULL;
    transport.receive = carried->responds ? kmipkit_go_receive : NULL;
    transport.reply = carried->responds ? kmipkit_go_reply : NULL;
    return kmip_client_over(&transport, version, client, error);
}

void kmipkit_go_handler(kmip_handler *handler, uintptr_t handle, int on_put, int on_notify,
                        int on_query, int on_message, int on_message_extensions)
{
    handler->size = sizeof *handler;
    handler->user = (void *)handle;
    handler->on_put = on_put ? kmipkit_go_on_put : NULL;
    handler->on_notify = on_notify ? kmipkit_go_on_notify : NULL;
    handler->on_query = on_query ? kmipkit_go_on_query : NULL;
    handler->on_message = on_message ? kmipkit_go_on_message : NULL;
    handler->on_message_extensions =
        on_message_extensions ? kmipkit_go_on_message_extensions : NULL;
}

uintptr_t kmipkit_go_thread(void)
{
    static _Thread_local char here;
    return (uintptr_t)&here;
}

/* How many lines this thread is giving to Go: a handler that calls the
 * package back does it on the same thread. */
static _Thread_local int giving_lines;

int kmipkit_go_in_a_line(void)
{
    return giving_lines > 0;
}

void kmipkit_go_log_set(uint32_t level, uintptr_t handle)
{
    kmip_log_set(level, level == KMIP_LOG_OFF ? NULL : kmipkit_go_log, (void *)handle);
}

void kmipkit_go_log(void *context, uint32_t level, const char *target, const char *text)
{
    giving_lines++;
    goLog((uintptr_t)context, level, (char *)target, (char *)text);
    giving_lines--;
}

/* What the request of an asynchronous pool that event is of was given with; 0
 * if a library older than 1.4.0 does not say it. Not left for Go to read: it is
 * a handle, which Go must not see as a pointer. */
static uintptr_t request_of(const kmip_event *event)
{
    return event->size >= offsetof(kmip_event, call_user) + sizeof event->call_user
               ? (uintptr_t)event->call_user
               : 0;
}

void kmipkit_go_trace(void *user, const kmip_event *event)
{
    goTrace((uintptr_t)user, (kmip_event *)event, request_of(event));
}

void kmipkit_go_request_hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    /* Go only reads the message: cgo has no const. */
    goRequestHook((uintptr_t)user, (uint8_t *)message, len, verdict);
}

void kmipkit_go_exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    goExchange((uintptr_t)user, (uint8_t *)request, len, reply);
}

void kmipkit_go_tls_details(void *user, kmip_tls_details *details)
{
    goTLSDetails((uintptr_t)user, details);
}

bool kmipkit_go_limit_next_exchange(void *user, int64_t timeout_ms)
{
    return goLimitNextExchange((uintptr_t)user, timeout_ms) != 0;
}

void kmipkit_go_receive(void *user, kmip_reply *reply)
{
    goReceive((uintptr_t)user, reply);
}

void kmipkit_go_reply(void *user, const uint8_t *response, size_t len, kmip_reply *failure)
{
    goReply((uintptr_t)user, (uint8_t *)response, len, failure);
}

void kmipkit_go_close(void *user)
{
    goClose((uintptr_t)user);
}

uint32_t kmipkit_go_on_put(void *user, const kmip_put_request *request, kmip_refusal *refusal)
{
    return goOnPut((uintptr_t)user, (kmip_put_request *)request, refusal);
}

uint32_t kmipkit_go_on_notify(void *user, const kmip_notify_request *request,
                              kmip_refusal *refusal)
{
    return goOnNotify((uintptr_t)user, (kmip_notify_request *)request, refusal);
}

uint32_t kmipkit_go_on_query(void *user, const kmip_query_request *request, uint32_t version,
                             kmip_query_response *response, kmip_refusal *refusal)
{
    return goOnQuery((uintptr_t)user, (kmip_query_request *)request, version, response, refusal);
}

uint32_t kmipkit_go_on_message_extensions(void *user, uint32_t operation,
                                          const kmip_item *extensions, uint32_t version,
                                          kmip_item *answers, kmip_refusal *refusal)
{
    return goOnMessageExtensions((uintptr_t)user, operation, (kmip_item *)extensions, version,
                                 answers, refusal);
}

void kmipkit_go_on_message(void *user, uint32_t version)
{
    goOnMessage((uintptr_t)user, version);
}

#ifndef KMIP_NO_ASYNC
/* How many functions of Go a pool is calling on this thread. */
static _Thread_local int on_a_pool_thread;

int kmipkit_go_on_a_pool_thread(void)
{
    return on_a_pool_thread;
}

/* The pools whose hook this thread is in, asked by validate or preview. */
static _Thread_local const struct judging {
    uintptr_t of;
    const struct judging *outer;
} *judging;

int kmipkit_go_judged_here(uintptr_t of)
{
    const struct judging *each = judging;
    while (each != NULL && each->of != of) {
        each = each->outer;
    }
    return each != NULL;
}

kmip_status kmipkit_go_async_validate(uintptr_t of, const kmip_async_pool *pool,
                                      uint32_t operation, const void *request,
                                      const kmip_call *call, kmip_error **error)
{
    const struct judging this = {of, judging};
    judging = &this;
    kmip_status status = kmip_async_request_validate(pool, operation, request, call, error);
    judging = this.outer;
    return status;
}

kmip_status kmipkit_go_async_preview(uintptr_t of, const kmip_async_pool *pool, uint32_t operation,
                                     const void *request, const kmip_call *call, char **text,
                                     kmip_error **error)
{
    const struct judging this = {of, judging};
    judging = &this;
    kmip_status status = kmip_async_request_preview(pool, operation, request, call, text, error);
    judging = this.outer;
    return status;
}

void kmipkit_go_async_trace(void *user, const kmip_event *event)
{
    on_a_pool_thread++;
    goTrace((uintptr_t)user, (kmip_event *)event, request_of(event));
    on_a_pool_thread--;
}

void kmipkit_go_async_request_hook(void *user, const uint8_t *message, size_t len,
                                   kmip_verdict *verdict)
{
    on_a_pool_thread++;
    goRequestHook((uintptr_t)user, (uint8_t *)message, len, verdict);
    on_a_pool_thread--;
}

void kmipkit_go_async_exchange(void *user, const uint8_t *request, size_t len,
                               kmip_async_reply *reply)
{
    goAsyncExchange((uintptr_t)user, (uint8_t *)request, len, reply);
}

void kmipkit_go_async_close(void *user)
{
    on_a_pool_thread++;
    goClose((uintptr_t)user);
    on_a_pool_thread--;
}

void kmipkit_go_async_tls_details(void *user, kmip_tls_details *details)
{
    on_a_pool_thread++;
    goTLSDetails((uintptr_t)user, details);
    on_a_pool_thread--;
}

void kmipkit_go_async_limit_next_exchange(void *user, int64_t timeout_ms)
{
    on_a_pool_thread++;
    goLimitNextExchange((uintptr_t)user, timeout_ms);
    on_a_pool_thread--;
}

void kmipkit_go_async_options(kmip_options *options)
{
    if (options->trace != NULL) {
        options->trace = kmipkit_go_async_trace;
    }
    if (options->request_hook != NULL) {
        options->request_hook = kmipkit_go_async_request_hook;
    }
}

kmip_status kmipkit_go_async_set_trace(const kmip_async_pool *pool, uintptr_t handle,
                                       kmip_error **error)
{
    return kmip_async_pool_set_trace(pool, handle == 0 ? NULL : kmipkit_go_async_trace,
                                     (void *)handle, error);
}

kmip_status kmipkit_go_async_set_request_hook(const kmip_async_pool *pool, uintptr_t handle,
                                              kmip_error **error)
{
    return kmip_async_pool_set_request_hook(
        pool, handle == 0 ? NULL : kmipkit_go_async_request_hook, (void *)handle, error);
}

kmip_status kmipkit_go_async_pool_over(uintptr_t handle, const kmipkit_go_carried *carried,
                                       uint32_t version, kmip_async_pool **pool,
                                       kmip_error **error)
{
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = (void *)handle;
    transport.exchange = kmipkit_go_async_exchange;
    transport.close = kmipkit_go_async_close;
    transport.encoding = carried->encoding;
    transport.tls_details = carried->tells_tls ? kmipkit_go_async_tls_details : NULL;
    transport.limit_next_exchange =
        carried->limits ? kmipkit_go_async_limit_next_exchange : NULL;
    return kmip_async_pool_over(&transport, version, pool, error);
}

kmip_status kmipkit_go_async_send(const kmip_async_pool *pool, uint32_t operation,
                                  const void *request, const kmip_call *call, uintptr_t handle,
                                  kmip_error **error)
{
    return kmip_async_send_with(pool, operation, request, call, kmipkit_go_completion,
                                (void *)handle, error);
}

kmip_status kmipkit_go_async_send_raw(const kmip_async_pool *pool, uint32_t operation,
                                      const void *request, const kmip_call *call,
                                      uintptr_t handle, kmip_error **error)
{
    return kmip_async_send_raw(pool, operation, request, call, kmipkit_go_completion,
                               (void *)handle, error);
}

kmip_status kmipkit_go_async_batch_send(const kmip_async_pool *pool, kmip_batch *batch,
                                        uintptr_t handle, kmip_error **error)
{
    return kmip_async_batch_send(pool, batch, kmipkit_go_batch_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_retire(const kmip_async_pool *pool, const kmip_id *unique_identifier,
                                    const kmip_item *reason, uint32_t state, uintptr_t handle,
                                    kmip_error **error)
{
    return kmip_async_retire(pool, unique_identifier, reason, state, kmipkit_go_completion,
                             (void *)handle, error);
}

kmip_status kmipkit_go_async_detect_profile(const kmip_async_pool *pool, uintptr_t handle,
                                            kmip_error **error)
{
    return kmip_async_detect_profile(pool, kmipkit_go_completion, (void *)handle, error);
}

void kmipkit_go_completion(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    goCompletion((uintptr_t)user, status, (void *)response, (kmip_error *)error);
}

void kmipkit_go_batch_completion(void *user, kmip_status status,
                                 const kmip_batch_results *results, const kmip_error *error)
{
    goBatchCompletion((uintptr_t)user, status, (kmip_batch_results *)results,
                      (kmip_error *)error);
}

void kmipkit_go_client_completion(void *user, kmip_status status, kmip_async_client *client,
                                  const kmip_error *error)
{
    goClientCompletion((uintptr_t)user, status, client, (kmip_error *)error);
}
#endif

#ifndef KMIP_NO_PROBE
void kmipkit_go_probe_progress_of(kmip_probe_options *options, uintptr_t handle)
{
    options->progress = kmipkit_go_probe_progress;
    options->progress_user = (void *)handle;
}

void kmipkit_go_probe_progress(void *user, uint64_t number, const char *what)
{
    goProbeProgress((uintptr_t)user, number, (char *)what);
}
#endif

/* Envelope encryption, and what came after it: shim.h says why these
 * functions are not linked. */
#ifdef _WIN32
#include <windows.h>
static void *kmipkit_go_symbol(const char *name)
{
    HMODULE library = GetModuleHandleA("kmipkit_c.dll");
    return library ? (void *)GetProcAddress(library, name) : NULL;
}
#define KMIPKIT_GO_C(name) ((__typeof__(&name))kmipkit_go_symbol(#name))
#else
#pragma weak kmip_envelope_new
#pragma weak kmip_envelope_free
#pragma weak kmip_envelope_accept
#pragma weak kmip_envelope_accept_any_key
#pragma weak kmip_envelope_set_segment_size
#pragma weak kmip_envelope_set_suite
#pragma weak kmip_envelope_set_reuse_data_key
#pragma weak kmip_envelope_set_reuse_data_key_bytes
#pragma weak kmip_envelope_set_cache_data_keys
#pragma weak kmip_envelope_clear_data_keys
#pragma weak kmip_envelope_seal
#pragma weak kmip_envelope_open
#pragma weak kmip_envelope_rewrap
#pragma weak kmip_envelope_seal_stream
#pragma weak kmip_envelope_open_stream
#pragma weak kmip_envelope_seal_file
#pragma weak kmip_envelope_open_file
#pragma weak kmip_envelope_rewrap_file
#pragma weak kmip_envelope_info
#pragma weak kmip_envelope_info_file
#pragma weak kmip_sealed_info_free
#pragma weak kmip_envelope_rewrap_files
#pragma weak kmip_rewrap_report_rewrapped
#pragma weak kmip_rewrap_report_already
#pragma weak kmip_rewrap_report_failed_count
#pragma weak kmip_rewrap_report_failed_path
#pragma weak kmip_rewrap_report_failed_error
#pragma weak kmip_rewrap_report_free
#pragma weak kmip_blind_index_new_key
#pragma weak kmip_blind_index_open
#pragma weak kmip_blind_index_fingerprint
#pragma weak kmip_blind_index_free
#pragma weak kmip_jws_key_read
#pragma weak kmip_jws_key_algorithm
#pragma weak kmip_jws_key_kid
#pragma weak kmip_jws_key_jwk
#pragma weak kmip_jws_key_sign
#pragma weak kmip_jws_jwk_set
#pragma weak kmip_jws_key_free
#pragma weak kmip_byok_wrap
#pragma weak kmip_transfer
#pragma weak kmip_transfer_report_complete
#pragma weak kmip_transfer_report_dry_run
#pragma weak kmip_transfer_report_source
#pragma weak kmip_transfer_report_stopped
#pragma weak kmip_transfer_report_note_count
#pragma weak kmip_transfer_report_note
#pragma weak kmip_transfer_report_object_count
#pragma weak kmip_transfer_report_object
#pragma weak kmip_transfer_report_text
#pragma weak kmip_transfer_report_json
#pragma weak kmip_transfer_report_csv
#pragma weak kmip_transfer_report_free
#pragma weak kmip_signing_key_read
#pragma weak kmip_signing_key_public_key
#pragma weak kmip_signing_key_sign
#pragma weak kmip_signing_key_free
#pragma weak kmip_pool_in_use
#pragma weak kmip_error_get_values
#pragma weak kmip_copy_fips_state
#pragma weak kmip_vendor_tag_count
#pragma weak kmip_vendor_tag_at
#pragma weak kmip_vendor_value_count
#pragma weak kmip_vendor_value_at
#pragma weak kmip_connection_close
#pragma weak kmip_connection_encoding
#pragma weak kmip_connection_receive
#pragma weak kmip_connection_reply
#pragma weak kmip_respond_with
#pragma weak kmip_reply_fail_unsent
#pragma weak kmip_error_closed_here
#pragma weak kmip_tls_details_set
#ifndef KMIP_NO_ASYNC
#pragma weak kmip_async_reply_fail_unsent
#endif
#pragma weak kmip_from_poll
#pragma weak kmip_type_to_item
#pragma weak kmip_type_from_item
#pragma weak kmip_type_free
#pragma weak kmip_listener_address
#pragma weak kmip_item_decode_with
#pragma weak kmip_item_describe_naming
#pragma weak kmip_item_text_of
#pragma weak kmip_listener_incoming
#pragma weak kmip_message_length
#pragma weak kmip_incoming_peer
#pragma weak kmip_incoming_read_exactly
#pragma weak kmip_incoming_handshake
#pragma weak kmip_incoming_free
#pragma weak kmip_send_operation
#pragma weak kmip_pool_request_validate
#pragma weak kmip_pool_request_preview
#pragma weak kmip_batch_add_operation
#pragma weak kmip_batch_get_payload
#pragma weak kmip_batch_set_any_order
#pragma weak kmip_batch_set_extensions
#pragma weak kmip_client_exchange
#pragma weak kmip_options_check_tls
#ifndef KMIP_NO_ASYNC
#pragma weak kmip_async_exchange
#pragma weak kmip_async_pool_get
#pragma weak kmip_async_client_pool
#pragma weak kmip_async_client_free
#pragma weak kmip_async_send_operation
#pragma weak kmip_async_pool_in_use
#pragma weak kmip_async_pool_copy_tls_details
#pragma weak kmip_async_pool_cancel
#endif
#define KMIPKIT_GO_C(name) (&name)
#endif

int kmipkit_go_envelope_present(void)
{
    return KMIPKIT_GO_C(kmip_envelope_new) != NULL && KMIPKIT_GO_C(kmip_sealed_info_free) != NULL;
}

kmip_status kmipkit_go_envelope_new(const kmip_id *key, kmip_envelope **envelope, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_new)(key, envelope, error);
}

void kmipkit_go_envelope_free(kmip_envelope *envelope)
{
    KMIPKIT_GO_C(kmip_envelope_free)(envelope);
}

kmip_status kmipkit_go_envelope_accept(kmip_envelope *envelope, const kmip_id *key, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_accept)(envelope, key, error);
}

kmip_status kmipkit_go_envelope_accept_any_key(kmip_envelope *envelope, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_accept_any_key)(envelope, error);
}

kmip_status kmipkit_go_envelope_set_segment_size(kmip_envelope *envelope, uint32_t bytes,
                                                 kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_set_segment_size)(envelope, bytes, error);
}

/* The suite came with 1.5.0. */
int kmipkit_go_envelope_suite_present(void)
{
    return KMIPKIT_GO_C(kmip_envelope_set_suite) != NULL;
}

kmip_status kmipkit_go_envelope_set_suite(kmip_envelope *envelope, uint32_t suite,
                                          kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_set_suite)(envelope, suite, error);
}

kmip_status kmipkit_go_envelope_set_reuse_data_key(kmip_envelope *envelope, uint64_t messages,
                                                   uint64_t time_ms, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_set_reuse_data_key)(envelope, messages, time_ms, error);
}

/* The bytes of a reused data key and clearing them came with 1.3.0. */
int kmipkit_go_data_keys_present(void)
{
    return KMIPKIT_GO_C(kmip_envelope_set_reuse_data_key_bytes) != NULL &&
           KMIPKIT_GO_C(kmip_envelope_clear_data_keys) != NULL;
}

kmip_status kmipkit_go_envelope_set_reuse_data_key_bytes(kmip_envelope *envelope, uint64_t bytes,
                                                         kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_set_reuse_data_key_bytes)(envelope, bytes, error);
}

kmip_status kmipkit_go_envelope_clear_data_keys(kmip_envelope *envelope, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_clear_data_keys)(envelope, error);
}

/* The blind index came with 1.3.0 too. */
int kmipkit_go_blind_index_present(void)
{
    return KMIPKIT_GO_C(kmip_blind_index_open) != NULL;
}

kmip_status kmipkit_go_blind_index_new_key(kmip_envelope *envelope, kmip_client *client,
                                           kmip_buffer *sealed_key, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_blind_index_new_key)(envelope, client, sealed_key, error);
}

kmip_status kmipkit_go_blind_index_open(kmip_envelope *envelope, kmip_client *client,
                                        const uint8_t *sealed_key, size_t sealed_key_len,
                                        const uint8_t *context, size_t context_len,
                                        kmip_blind_index **index, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_blind_index_open)(envelope, client, sealed_key, sealed_key_len,
                                               context, context_len, index, error);
}

kmip_status kmipkit_go_blind_index_fingerprint(const kmip_blind_index *index, const uint8_t *value,
                                               size_t value_len, char **fingerprint,
                                               kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_blind_index_fingerprint)(index, value, value_len, fingerprint, error);
}

void kmipkit_go_blind_index_free(kmip_blind_index *index)
{
    KMIPKIT_GO_C(kmip_blind_index_free)(index);
}

/* And the signing of tokens. */
int kmipkit_go_jws_present(void)
{
    return KMIPKIT_GO_C(kmip_jws_key_read) != NULL;
}

kmip_status kmipkit_go_jws_key_read(kmip_client *client, const kmip_id *public_key,
                                    const char *algorithm, kmip_jws_key **key, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_jws_key_read)(client, public_key, algorithm, key, error);
}

const char *kmipkit_go_jws_key_algorithm(const kmip_jws_key *key)
{
    return KMIPKIT_GO_C(kmip_jws_key_algorithm)(key);
}

const char *kmipkit_go_jws_key_kid(const kmip_jws_key *key)
{
    return KMIPKIT_GO_C(kmip_jws_key_kid)(key);
}

const char *kmipkit_go_jws_key_jwk(const kmip_jws_key *key)
{
    return KMIPKIT_GO_C(kmip_jws_key_jwk)(key);
}

kmip_status kmipkit_go_jws_key_sign(const kmip_jws_key *key, kmip_client *client,
                                    const kmip_id *private_key, const uint8_t *signing_input,
                                    size_t signing_input_len, kmip_buffer *signature,
                                    kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_jws_key_sign)(key, client, private_key, signing_input,
                                           signing_input_len, signature, error);
}

kmip_status kmipkit_go_jws_jwk_set(const kmip_jws_key *const *keys, size_t count, char **jwk_set,
                                   kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_jws_jwk_set)(keys, count, jwk_set, error);
}

void kmipkit_go_jws_key_free(kmip_jws_key *key)
{
    KMIPKIT_GO_C(kmip_jws_key_free)(key);
}

/* And a key wrapped for a cloud. */
int kmipkit_go_byok_present(void)
{
    return KMIPKIT_GO_C(kmip_byok_wrap) != NULL;
}

kmip_status kmipkit_go_byok_wrap(kmip_client *client, const kmip_id *key, uint32_t cloud,
                                 const uint8_t *wrapping_key, size_t wrapping_key_len,
                                 const char *kek_id, kmip_buffer *wrapped, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_byok_wrap)(client, key, cloud, wrapping_key, wrapping_key_len, kek_id,
                                        wrapped, error);
}

/* And the objects of a server moved to another. */
int kmipkit_go_transfer_present(void)
{
    return KMIPKIT_GO_C(kmip_transfer) != NULL && KMIPKIT_GO_C(kmip_transfer_report_free) != NULL;
}

kmip_status kmipkit_go_transfer(kmip_client *source, kmip_client *target, const char *source_name,
                                const char *journal, const kmip_transfer_options *options,
                                kmip_transfer_report **report, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_transfer)(source, target, source_name, journal, options, report,
                                       error);
}

bool kmipkit_go_transfer_report_complete(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_complete)(report);
}

bool kmipkit_go_transfer_report_dry_run(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_dry_run)(report);
}

const char *kmipkit_go_transfer_report_source(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_source)(report);
}

const char *kmipkit_go_transfer_report_stopped(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_stopped)(report);
}

size_t kmipkit_go_transfer_report_note_count(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_note_count)(report);
}

const char *kmipkit_go_transfer_report_note(const kmip_transfer_report *report, size_t index)
{
    return KMIPKIT_GO_C(kmip_transfer_report_note)(report, index);
}

size_t kmipkit_go_transfer_report_object_count(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_object_count)(report);
}

const kmip_transferred_object *kmipkit_go_transfer_report_object(const kmip_transfer_report *report,
    size_t index)
{
    return KMIPKIT_GO_C(kmip_transfer_report_object)(report, index);
}

const char *kmipkit_go_transfer_report_text(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_text)(report);
}

const char *kmipkit_go_transfer_report_json(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_json)(report);
}

const char *kmipkit_go_transfer_report_csv(const kmip_transfer_report *report)
{
    return KMIPKIT_GO_C(kmip_transfer_report_csv)(report);
}

void kmipkit_go_transfer_report_free(kmip_transfer_report *report)
{
    KMIPKIT_GO_C(kmip_transfer_report_free)(report);
}

/* And the keys that sign for other packages. */
int kmipkit_go_signing_key_present(void)
{
    return KMIPKIT_GO_C(kmip_signing_key_read) != NULL;
}

kmip_status kmipkit_go_signing_key_read(kmip_client *client, const kmip_id *private_key,
                                        const kmip_id *public_key, kmip_signing_key **key,
                                        kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_signing_key_read)(client, private_key, public_key, key, error);
}

const uint8_t *kmipkit_go_signing_key_public_key(const kmip_signing_key *key, size_t *length)
{
    return KMIPKIT_GO_C(kmip_signing_key_public_key)(key, length);
}

kmip_status kmipkit_go_signing_key_sign(const kmip_signing_key *key, kmip_client *client,
                                        uint32_t hashing_algorithm, uint32_t padding_method,
                                        bool digested, const uint8_t *data, size_t data_len,
                                        kmip_buffer *signature, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_signing_key_sign)(key, client, hashing_algorithm, padding_method,
                                               digested, data, data_len, signature, error);
}

void kmipkit_go_signing_key_free(kmip_signing_key *key)
{
    KMIPKIT_GO_C(kmip_signing_key_free)(key);
}

kmip_status kmipkit_go_envelope_set_cache_data_keys(kmip_envelope *envelope, size_t entries,
                                                    uint64_t time_ms, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_set_cache_data_keys)(envelope, entries, time_ms, error);
}

kmip_status kmipkit_go_envelope_seal(kmip_envelope *envelope, kmip_client *client,
                                     const uint8_t *data, size_t data_len, const uint8_t *context,
                                     size_t context_len, kmip_buffer *sealed, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_seal)(envelope, client, data, data_len, context, context_len,
                                            sealed, error);
}

kmip_status kmipkit_go_envelope_open(kmip_envelope *envelope, kmip_client *client,
                                     const uint8_t *sealed, size_t sealed_len,
                                     const uint8_t *context, size_t context_len,
                                     kmip_buffer *opened, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_open)(envelope, client, sealed, sealed_len, context,
                                            context_len, opened, error);
}

kmip_status kmipkit_go_envelope_rewrap(kmip_envelope *envelope, kmip_client *client,
                                       const uint8_t *sealed, size_t sealed_len,
                                       const kmip_id *new_key, kmip_buffer *rewrapped,
                                       kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_rewrap)(envelope, client, sealed, sealed_len, new_key,
                                              rewrapped, error);
}

static int32_t kmipkit_go_envelope_read(void *user, uint8_t *buffer, size_t capacity,
                                        size_t *read)
{
    return goEnvelopeRead((uintptr_t)user, buffer, capacity, read);
}

static int32_t kmipkit_go_envelope_write(void *user, const uint8_t *bytes, size_t length)
{
    return goEnvelopeWrite((uintptr_t)user, (uint8_t *)bytes, length);
}

kmip_status kmipkit_go_envelope_stream(int seal, kmip_envelope *envelope, kmip_client *client,
                                       uintptr_t handle, const uint8_t *context,
                                       size_t context_len, kmip_error **error)
{
    if (seal) {
        return KMIPKIT_GO_C(kmip_envelope_seal_stream)(envelope, client, kmipkit_go_envelope_read,
                                                       (void *)handle, kmipkit_go_envelope_write,
                                                       (void *)handle, context, context_len, error);
    }
    return KMIPKIT_GO_C(kmip_envelope_open_stream)(envelope, client, kmipkit_go_envelope_read,
                                                   (void *)handle, kmipkit_go_envelope_write,
                                                   (void *)handle, context, context_len, error);
}

kmip_status kmipkit_go_envelope_file(int seal, kmip_envelope *envelope, kmip_client *client,
                                     const char *source, const char *target,
                                     const uint8_t *context, size_t context_len,
                                     kmip_error **error)
{
    if (seal) {
        return KMIPKIT_GO_C(kmip_envelope_seal_file)(envelope, client, source, target, context,
                                                     context_len, error);
    }
    return KMIPKIT_GO_C(kmip_envelope_open_file)(envelope, client, source, target, context,
                                                 context_len, error);
}

kmip_status kmipkit_go_envelope_rewrap_file(kmip_envelope *envelope, kmip_client *client,
                                            const char *source, const char *target,
                                            const kmip_id *new_key, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_rewrap_file)(envelope, client, source, target, new_key,
                                                   error);
}

kmip_status kmipkit_go_envelope_info(const uint8_t *sealed, size_t sealed_len,
                                     kmip_sealed_info **info, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_info)(sealed, sealed_len, info, error);
}

kmip_status kmipkit_go_envelope_info_file(const char *path, kmip_sealed_info **info,
                                          kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_info_file)(path, info, error);
}

void kmipkit_go_sealed_info_free(kmip_sealed_info *info)
{
    KMIPKIT_GO_C(kmip_sealed_info_free)(info);
}

/* These came with 1.4.0. All but the first two are given what the third gave. */
char *kmipkit_go_listener_address(const kmip_listener *listener)
{
    __typeof__(&kmip_listener_address) address = KMIPKIT_GO_C(kmip_listener_address);
    return address != NULL ? address(listener) : NULL;
}

int kmipkit_go_item_decode_with_present(void)
{
    return KMIPKIT_GO_C(kmip_item_decode_with) != NULL;
}

kmip_status kmipkit_go_item_decode_with(uint32_t encoding, const uint8_t *data, size_t len,
                                        const kmip_naming *names, size_t max_message_size,
                                        size_t max_depth, kmip_item **out, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_item_decode_with)(encoding, data, len, names, max_message_size,
                                               max_depth, out, error);
}

int kmipkit_go_item_describe_naming_present(void)
{
    return KMIPKIT_GO_C(kmip_item_describe_naming) != NULL;
}

char *kmipkit_go_item_describe_naming(const kmip_item *item, const kmip_naming *names)
{
    return KMIPKIT_GO_C(kmip_item_describe_naming)(item, names);
}

kmip_item *kmipkit_go_item_text_of(uint32_t tag, uint32_t item_type, const char *text, size_t len)
{
    return KMIPKIT_GO_C(kmip_item_text_of)(tag, item_type, text, len);
}

int kmipkit_go_listener_incoming_present(void)
{
    return KMIPKIT_GO_C(kmip_listener_incoming) != NULL;
}

kmip_status kmipkit_go_listener_incoming(const kmip_listener *listener, kmip_incoming **incoming,
                                         kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_listener_incoming)(listener, incoming, error);
}

kmip_status kmipkit_go_message_length(const uint8_t *header, size_t len, size_t max_message_size,
                                      size_t *out, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_message_length)(header, len, max_message_size, out, error);
}

char *kmipkit_go_incoming_peer(const kmip_incoming *incoming)
{
    return KMIPKIT_GO_C(kmip_incoming_peer)(incoming);
}

kmip_status kmipkit_go_incoming_handshake(kmip_incoming *incoming, kmip_connection **connection,
                                          kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_incoming_handshake)(incoming, connection, error);
}

void kmipkit_go_incoming_free(kmip_incoming *incoming)
{
    KMIPKIT_GO_C(kmip_incoming_free)(incoming);
}

/* These came with 1.2.0. */
int kmipkit_go_connection_close_present(void)
{
    return KMIPKIT_GO_C(kmip_connection_close) != NULL;
}

void kmipkit_go_connection_close(const kmip_connection *connection)
{
    __typeof__(&kmip_connection_close) close = KMIPKIT_GO_C(kmip_connection_close);
    if (close != NULL) {
        close(connection);
    }
}

/* These came with 1.5.0. */
int kmipkit_go_since_1_5(void)
{
    return KMIPKIT_GO_C(kmip_connection_receive) != NULL;
}

kmip_status kmipkit_go_incoming_read_exactly(kmip_incoming *incoming, uint8_t *data, size_t length,
                                             kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_incoming_read_exactly)(incoming, data, length, error);
}

uint32_t kmipkit_go_connection_encoding(const kmip_connection *connection)
{
    return KMIPKIT_GO_C(kmip_connection_encoding)(connection);
}

kmip_status kmipkit_go_connection_receive(kmip_connection *connection, kmip_buffer *request,
                                          kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_connection_receive)(connection, request, error);
}

kmip_status kmipkit_go_connection_reply(kmip_connection *connection, kmip_bytes response,
                                        kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_connection_reply)(connection, response, error);
}

kmip_status kmipkit_go_respond_with(const kmip_handler *handler, kmip_bytes request,
                                    const int64_t *time_stamp, size_t max_message_size,
                                    size_t max_depth, kmip_buffer *reply, uint32_t *role,
                                    kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_respond_with)(handler, request, time_stamp, max_message_size,
                                           max_depth, reply, role, error);
}

void kmipkit_go_reply_fail_unsent(kmip_reply *reply, const char *why)
{
    __typeof__(&kmip_reply_fail_unsent) unsent = KMIPKIT_GO_C(kmip_reply_fail_unsent);
    (unsent != NULL ? unsent : kmip_reply_fail)(reply, why);
}

int kmipkit_go_error_closed_here(const kmip_error *error)
{
    __typeof__(&kmip_error_closed_here) closed = KMIPKIT_GO_C(kmip_error_closed_here);
    return closed != NULL && closed(error);
}

void kmipkit_go_tls_details_set(kmip_tls_details *details, const char *version,
                                const char *cipher_suite, const char *group)
{
    KMIPKIT_GO_C(kmip_tls_details_set)(details, version, cipher_suite, group);
}

#ifndef KMIP_NO_ASYNC
void kmipkit_go_async_reply_fail_unsent(kmip_async_reply *reply, const char *why)
{
    __typeof__(&kmip_async_reply_fail_unsent) unsent = KMIPKIT_GO_C(kmip_async_reply_fail_unsent);
    (unsent != NULL ? unsent : kmip_async_reply_fail)(reply, why);
}
#endif

int kmipkit_go_since_1_4(void)
{
    return KMIPKIT_GO_C(kmip_error_get_values) != NULL;
}

const kmip_error_values *kmipkit_go_error_get_values(const kmip_error *error)
{
    __typeof__(&kmip_error_get_values) get = KMIPKIT_GO_C(kmip_error_get_values);
    return get != NULL ? get(error) : NULL;
}

size_t kmipkit_go_vendor_tag_count(const char *product)
{
    __typeof__(&kmip_vendor_tag_count) count = KMIPKIT_GO_C(kmip_vendor_tag_count);
    return count != NULL ? count(product) : 0;
}

const kmip_vendor_entry *kmipkit_go_vendor_tag_at(const char *product, size_t index)
{
    __typeof__(&kmip_vendor_tag_at) at = KMIPKIT_GO_C(kmip_vendor_tag_at);
    return at != NULL ? at(product, index) : NULL;
}

size_t kmipkit_go_vendor_value_count(const char *product)
{
    __typeof__(&kmip_vendor_value_count) count = KMIPKIT_GO_C(kmip_vendor_value_count);
    return count != NULL ? count(product) : 0;
}

const kmip_vendor_entry *kmipkit_go_vendor_value_at(const char *product, size_t index)
{
    __typeof__(&kmip_vendor_value_at) at = KMIPKIT_GO_C(kmip_vendor_value_at);
    return at != NULL ? at(product, index) : NULL;
}

int64_t kmipkit_go_pool_in_use(const kmip_pool *pool)
{
    __typeof__(&kmip_pool_in_use) in_use = KMIPKIT_GO_C(kmip_pool_in_use);
    return in_use != NULL ? (int64_t)in_use(pool) : -1;
}

#ifndef KMIP_NO_ASYNC
int64_t kmipkit_go_async_pool_in_use(const kmip_async_pool *pool)
{
    __typeof__(&kmip_async_pool_in_use) in_use = KMIPKIT_GO_C(kmip_async_pool_in_use);
    return in_use != NULL ? (int64_t)in_use(pool) : -1;
}

void kmipkit_go_async_pool_copy_tls_details(const kmip_async_pool *pool, char **version, char **cipher_suite,
                                            char **group)
{
    __typeof__(&kmip_async_pool_copy_tls_details) copy =
        KMIPKIT_GO_C(kmip_async_pool_copy_tls_details);
    if (copy != NULL) copy(pool, version, cipher_suite, group);
}

size_t kmipkit_go_async_pool_cancel(const kmip_async_pool *pool, uintptr_t user)
{
    __typeof__(&kmip_async_pool_cancel) cancel = KMIPKIT_GO_C(kmip_async_pool_cancel);
    return cancel != NULL ? cancel(pool, (const void *)user) : 0;
}
#endif

int kmipkit_go_copy_fips_state(bool *fips_by_default, bool *provider_loaded, char **provider_name,
                               char **provider_version)
{
    __typeof__(&kmip_copy_fips_state) copy = KMIPKIT_GO_C(kmip_copy_fips_state);
    return copy != NULL ? (int)copy(fips_by_default, provider_loaded, provider_name, provider_version) : -1;
}

/* These came together with 1.4.0. */
int kmipkit_go_send_operation_present(void)
{
    return KMIPKIT_GO_C(kmip_send_operation) != NULL;
}

kmip_status kmipkit_go_pool_request_validate(const kmip_pool *pool, uint32_t operation,
                                             const void *request, const kmip_call *call,
                                             kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_pool_request_validate)(pool, operation, request, call, error);
}

kmip_status kmipkit_go_pool_request_preview(const kmip_pool *pool, uint32_t operation,
                                            const void *request, const kmip_call *call, char **text,
                                            kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_pool_request_preview)(pool, operation, request, call, text, error);
}

kmip_status kmipkit_go_send_operation(kmip_client *client, uint32_t operation,
                                      const kmip_item *payload, const kmip_call *call,
                                      kmip_item **response_payload, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_send_operation)(client, operation, payload, call, response_payload,
                                             error);
}

kmip_status kmipkit_go_batch_add_operation(kmip_batch *batch, uint32_t operation,
                                           const kmip_item *payload, size_t *receipt,
                                           kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_batch_add_operation)(batch, operation, payload, receipt, error);
}

kmip_status kmipkit_go_batch_get_payload(const kmip_batch_results *results, size_t receipt,
                                         kmip_item **payload, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_batch_get_payload)(results, receipt, payload, error);
}

kmip_status kmipkit_go_batch_set_any_order(kmip_batch *batch, bool any_order, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_batch_set_any_order)(batch, any_order, error);
}

kmip_status kmipkit_go_batch_set_extensions(kmip_batch *batch, size_t receipt,
                                            const kmip_item *const *extensions, size_t count,
                                            kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_batch_set_extensions)(batch, receipt, extensions, count, error);
}

#ifndef KMIP_NO_ASYNC
kmip_status kmipkit_go_async_send_operation(const kmip_async_pool *pool, uint32_t operation,
                                            const kmip_item *payload, const kmip_call *call,
                                            uintptr_t handle, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_async_send_operation)(pool, operation, payload, call,
                                                   kmipkit_go_completion, (void *)handle, error);
}
#endif

/* These came together with 1.5.0. */
int kmipkit_go_client_exchange_present(void)
{
    return KMIPKIT_GO_C(kmip_client_exchange) != NULL;
}

kmip_status kmipkit_go_options_check_tls(const kmip_options *options, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_options_check_tls)(options, error);
}

kmip_status kmipkit_go_client_exchange(kmip_client *client, const uint8_t *message, size_t len,
                                const kmip_call *call, kmip_buffer *answer, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_client_exchange)(client, message, len, call, answer, error);
}

#ifndef KMIP_NO_ASYNC
kmip_status kmipkit_go_async_exchange_message(const kmip_async_pool *pool, const uint8_t *message,
                                              size_t len, const kmip_call *call, uintptr_t handle,
                                              kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_async_exchange)(pool, message, len, call, kmipkit_go_completion,
                                             (void *)handle, error);
}

kmip_status kmipkit_go_async_pool_get(const kmip_async_pool *pool, uintptr_t handle,
                                      kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_async_pool_get)(pool, kmipkit_go_client_completion, (void *)handle,
                                             error);
}

const kmip_async_pool *kmipkit_go_async_client_pool(const kmip_async_client *client)
{
    return KMIPKIT_GO_C(kmip_async_client_pool)(client);
}

void kmipkit_go_async_client_free(kmip_async_client *client)
{
    KMIPKIT_GO_C(kmip_async_client_free)(client);
}
#endif

int kmipkit_go_rewrap_files_present(void)
{
    return KMIPKIT_GO_C(kmip_envelope_rewrap_files) != NULL &&
           KMIPKIT_GO_C(kmip_rewrap_report_free) != NULL;
}

kmip_status kmipkit_go_envelope_rewrap_files(kmip_envelope *envelope, kmip_client *client,
                                             const char *const *files, size_t count,
                                             kmip_rewrap_report **report, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_envelope_rewrap_files)(envelope, client, files, count, report,
                                                    error);
}

size_t kmipkit_go_rewrap_report_rewrapped(const kmip_rewrap_report *report)
{
    return KMIPKIT_GO_C(kmip_rewrap_report_rewrapped)(report);
}

size_t kmipkit_go_rewrap_report_already(const kmip_rewrap_report *report)
{
    return KMIPKIT_GO_C(kmip_rewrap_report_already)(report);
}

size_t kmipkit_go_rewrap_report_failed_count(const kmip_rewrap_report *report)
{
    return KMIPKIT_GO_C(kmip_rewrap_report_failed_count)(report);
}

const char *kmipkit_go_rewrap_report_failed_path(const kmip_rewrap_report *report, size_t index)
{
    return KMIPKIT_GO_C(kmip_rewrap_report_failed_path)(report, index);
}

const kmip_error *kmipkit_go_rewrap_report_failed_error(const kmip_rewrap_report *report,
                                                         size_t index)
{
    return KMIPKIT_GO_C(kmip_rewrap_report_failed_error)(report, index);
}

void kmipkit_go_rewrap_report_free(kmip_rewrap_report *report)
{
    KMIPKIT_GO_C(kmip_rewrap_report_free)(report);
}

int kmipkit_go_from_poll_version_present(void)
{
    return KMIPKIT_GO_C(kmip_from_poll) != NULL;
}

kmip_status kmipkit_go_from_poll(const void *polled, uint32_t operation, uint32_t version,
                                 void *response, kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_from_poll)(polled, operation, version, response, error);
}

int kmipkit_go_types_present(void)
{
    return KMIPKIT_GO_C(kmip_type_to_item) != NULL && KMIPKIT_GO_C(kmip_type_from_item) != NULL
        && KMIPKIT_GO_C(kmip_type_free) != NULL;
}

kmip_status kmipkit_go_type_to_item(uint32_t type, const void *value, kmip_item **item,
                                    kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_type_to_item)(type, value, item, error);
}

kmip_status kmipkit_go_type_from_item(uint32_t type, const kmip_item *item, void *value,
                                      kmip_error **error)
{
    return KMIPKIT_GO_C(kmip_type_from_item)(type, item, value, error);
}

void kmipkit_go_type_free(uint32_t type, void *value)
{
    KMIPKIT_GO_C(kmip_type_free)(type, value);
}
