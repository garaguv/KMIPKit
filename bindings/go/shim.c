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
    transport.max_message_items = carried->max_message_items;
    transport.limit_next_exchange = carried->limits ? kmipkit_go_limit_next_exchange : NULL;
    transport.receive = carried->responds ? kmipkit_go_receive : NULL;
    transport.reply = carried->responds ? kmipkit_go_reply : NULL;
    return kmip_client_over(&transport, version, client, error);
}

void kmipkit_go_handler(kmip_handler *handler, uintptr_t handle, int on_put, int on_notify,
                        int on_query, int on_discover_versions, int on_set_endpoint_role,
                        int on_message, int on_message_extensions)
{
    handler->size = sizeof *handler;
    handler->user = (void *)handle;
    handler->on_put = on_put ? kmipkit_go_on_put : NULL;
    handler->on_notify = on_notify ? kmipkit_go_on_notify : NULL;
    handler->on_query = on_query ? kmipkit_go_on_query : NULL;
    handler->on_discover_versions =
        on_discover_versions ? kmipkit_go_on_discover_versions : NULL;
    handler->on_set_endpoint_role =
        on_set_endpoint_role ? kmipkit_go_on_set_endpoint_role : NULL;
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

void kmipkit_go_log_set_of(void *set, uint32_t level, uintptr_t handle)
{
    ((kmip_status (*)(uint32_t, kmip_log_function, void *))set)(
        level, level == KMIP_LOG_OFF ? NULL : kmipkit_go_log, (void *)handle);
}

static void relay_closed(void *user)
{
    goRelayClosed((uintptr_t)user);
}

void kmipkit_go_relay_close(kmip_relay *relay, uintptr_t handle)
{
    relay->close = relay_closed;
    relay->close_user = (void *)handle;
}

void kmipkit_go_log(void *context, uint32_t level, const char *target, const char *text)
{
    giving_lines++;
    goLog((uintptr_t)context, level, (char *)target, (char *)text);
    giving_lines--;
}

/* What the request of an asynchronous pool that event is of was given with. Not
 * left for Go to read: it is a handle, which Go must not see as a pointer. */
static uintptr_t request_of(const kmip_event *event)
{
    return (uintptr_t)event->call_user;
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

uint32_t kmipkit_go_on_discover_versions(void *user,
                                         const kmip_discover_versions_request *request,
                                         uint32_t version,
                                         kmip_discover_versions_response *response,
                                         kmip_refusal *refusal)
{
    return goOnDiscoverVersions((uintptr_t)user, (kmip_discover_versions_request *)request,
                                version, response, refusal);
}

uint32_t kmipkit_go_on_set_endpoint_role(void *user,
                                         const kmip_set_endpoint_role_request *request,
                                         uint32_t version,
                                         kmip_set_endpoint_role_response *response,
                                         kmip_refusal *refusal)
{
    return goOnSetEndpointRole((uintptr_t)user, (kmip_set_endpoint_role_request *)request,
                               version, response, refusal);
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

static bool wait_stop(void *user)
{
    return goWaitStop((uintptr_t)user) != 0;
}

void kmipkit_go_wait_stop(kmip_wait *wait, uintptr_t handle)
{
    wait->stop = wait_stop;
    wait->stop_user = (void *)handle;
}

#ifndef KMIP_NO_ASYNC
/* How many functions of Go a pool is calling on this thread. */
static _Thread_local int on_a_pool_thread;

int kmipkit_go_on_a_pool_thread(void)
{
    return on_a_pool_thread;
}

/* The pools with a call of this thread that may call a hook or a transport. */
static _Thread_local const struct calling {
    uintptr_t of;
    const struct calling *outer;
} *calling;

int kmipkit_go_calling_here(uintptr_t of)
{
    const struct calling *each = calling;
    while (each != NULL && each->of != of) {
        each = each->outer;
    }
    return each != NULL;
}

kmip_status kmipkit_go_async_validate(uintptr_t of, const kmip_async_pool *pool,
                                      uint32_t operation, const void *request,
                                      const kmip_call *call, kmip_error **error)
{
    const struct calling this = {of, calling};
    calling = &this;
    kmip_status status = kmip_async_request_validate(pool, operation, request, call, error);
    calling = this.outer;
    return status;
}

kmip_status kmipkit_go_async_preview(uintptr_t of, const kmip_async_pool *pool, uint32_t operation,
                                     const void *request, const kmip_call *call, char **text,
                                     kmip_error **error)
{
    const struct calling this = {of, calling};
    calling = &this;
    kmip_status status = kmip_async_request_preview(pool, operation, request, call, text, error);
    calling = this.outer;
    return status;
}

void kmipkit_go_async_copy_tls_details(uintptr_t of, const kmip_async_pool *pool, char **version,
                                       char **cipher_suite, char **group)
{
    const struct calling this = {of, calling};
    calling = &this;
    kmip_async_pool_copy_tls_details(pool, version, cipher_suite, group);
    calling = this.outer;
}

void kmipkit_go_async_client_free(uintptr_t of, kmip_async_client *client)
{
    const struct calling this = {of, calling};
    calling = &this;
    kmip_async_client_free(client);
    calling = this.outer;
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
    transport.exchange_timeout_ms = carried->exchange_timeout_ms;
    transport.pool_wait_ms = carried->pool_wait_ms;
    return kmip_async_pool_over(&transport, version, pool, error);
}

kmip_status kmipkit_go_async_send(const kmip_async_pool *pool, uint32_t operation,
                                  const void *request, const kmip_call *call, uintptr_t handle,
                                  kmip_error **error)
{
    return kmip_async_send_with(pool, operation, request, call, kmipkit_go_completion,
                                (void *)handle, error);
}

kmip_status kmipkit_go_async_shared_key(const kmip_async_pool *pool, bool receives,
                                        const kmip_id *kem_key, kmip_bytes encapsulated, int32_t bits,
                                        kmip_bytes information, uint32_t usage, const kmip_call *call,
                                        uintptr_t handle, kmip_error **error)
{
    if (receives) {
        return kmip_async_decapsulate_aes_key(pool, kem_key, encapsulated.data, encapsulated.len, bits,
                                              information.data, information.len, usage, call,
                                              kmipkit_go_completion, (void *)handle, error);
    }
    return kmip_async_encapsulate_aes_key(pool, kem_key, bits, information.data, information.len, usage,
                                          call, kmipkit_go_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_wait_for(const kmip_async_pool *pool, const uint8_t *value, size_t len,
                                      const kmip_wait *wait, const kmip_call *call, uintptr_t handle,
                                      kmip_error **error)
{
    return kmip_async_wait_for(pool, value, len, wait, call, kmipkit_go_completion, (void *)handle,
                               error);
}

kmip_status kmipkit_go_async_parts_add(const kmip_async_parts *parts, const uint8_t *data,
                                       size_t len, bool unverified, uintptr_t handle,
                                       kmip_error **error)
{
    if (unverified) {
        return kmip_async_decrypt_parts_add(parts, data, len, kmipkit_go_completion,
                                            (void *)handle, error);
    }
    return kmip_async_parts_add(parts, data, len, kmipkit_go_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_parts_add_file(const kmip_async_parts *parts, const char *path,
                                            size_t part_size, uintptr_t handle, kmip_error **error)
{
    return kmip_async_parts_add_file(parts, path, part_size, kmipkit_go_completion, (void *)handle,
                                     error);
}

kmip_status kmipkit_go_async_parts_finish(const kmip_async_parts *parts, uintptr_t handle,
                                          kmip_error **error)
{
    return kmip_async_parts_finish(parts, kmipkit_go_completion, (void *)handle, error);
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

kmip_status kmipkit_go_async_plan_purge(const kmip_async_pool *pool,
                                        const kmip_id *unique_identifier, const kmip_item *reason,
                                        const kmip_call *call, uintptr_t handle,
                                        kmip_error **error)
{
    return kmip_async_plan_purge(pool, unique_identifier, reason, call, kmipkit_go_completion,
                                 (void *)handle, error);
}

kmip_status kmipkit_go_async_purge(const kmip_async_pool *pool, const kmip_purge_plan *plan,
                                   const kmip_call *call, uintptr_t handle, kmip_error **error)
{
    return kmip_async_purge(pool, plan, call, kmipkit_go_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_rotate_key(const kmip_async_pool *pool, const kmip_id *key,
                                        const kmip_call *call, uintptr_t handle,
                                        kmip_error **error)
{
    return kmip_async_rotate_key(pool, key, call, kmipkit_go_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_detect_profile(const kmip_async_pool *pool, uintptr_t handle,
                                            kmip_error **error)
{
    return kmip_async_detect_profile(pool, kmipkit_go_completion, (void *)handle, error);
}

kmip_status kmipkit_go_async_post_quantum_readiness(const kmip_async_pool *pool, uintptr_t handle,
                                                    kmip_error **error)
{
    return kmip_async_post_quantum_readiness(pool, kmipkit_go_completion, (void *)handle, error);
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
        return kmip_envelope_seal_stream(envelope, client, kmipkit_go_envelope_read, (void *)handle,
                                         kmipkit_go_envelope_write, (void *)handle, context,
                                         context_len, error);
    }
    return kmip_envelope_open_stream(envelope, client, kmipkit_go_envelope_read, (void *)handle,
                                     kmipkit_go_envelope_write, (void *)handle, context,
                                     context_len, error);
}

kmip_status kmipkit_go_envelope_file(int seal, kmip_envelope *envelope, kmip_client *client,
                                     const char *source, const char *target,
                                     const uint8_t *context, size_t context_len,
                                     kmip_error **error)
{
    if (seal) {
        return kmip_envelope_seal_file(envelope, client, source, target, context, context_len,
                                       error);
    }
    return kmip_envelope_open_file(envelope, client, source, target, context, context_len, error);
}

#ifndef KMIP_NO_ASYNC
size_t kmipkit_go_async_pool_cancel(const kmip_async_pool *pool, uintptr_t user)
{
    return kmip_async_pool_cancel(pool, (const void *)user);
}
kmip_status kmipkit_go_async_send_operation(const kmip_async_pool *pool, uint32_t operation,
                                            const kmip_item *payload, const kmip_call *call,
                                            uintptr_t handle, kmip_error **error)
{
    return kmip_async_send_operation(pool, operation, payload, call, kmipkit_go_completion,
                                     (void *)handle, error);
}
kmip_status kmipkit_go_async_exchange_message(const kmip_async_pool *pool, const uint8_t *message,
                                              size_t len, const kmip_call *call, uintptr_t handle,
                                              kmip_error **error)
{
    return kmip_async_exchange(pool, message, len, call, kmipkit_go_completion, (void *)handle,
                               error);
}

kmip_status kmipkit_go_async_pool_get(const kmip_async_pool *pool, uintptr_t handle,
                                      kmip_error **error)
{
    return kmip_async_pool_acquire(pool, kmipkit_go_client_completion, (void *)handle, error);
}
#endif
