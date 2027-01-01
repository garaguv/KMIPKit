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
    size_t max_message_items;
    int64_t exchange_timeout_ms;
    int64_t pool_wait_ms;
} kmipkit_go_carried;

/* wait->stop and wait->stop_user: the function of handle, asked whether to stop. */
void kmipkit_go_wait_stop(kmip_wait *wait, uintptr_t handle);

/* kmip_client_over with the transport of handle. */
kmip_status kmipkit_go_client_over(uintptr_t handle, const kmipkit_go_carried *carried,
                                   uint32_t version, kmip_client **client, kmip_error **error);

/* Fills handler with the handler of handle, with the functions asked for. */
void kmipkit_go_handler(kmip_handler *handler, uintptr_t handle, int on_put, int on_notify,
                        int on_query, int on_discover_versions, int on_set_endpoint_role,
                        int on_message, int on_message_extensions);

/* kmip_log_set with the function that gives each line to Go's goLog; with
 * KMIP_LOG_OFF, no function. */
void kmipkit_go_log_set(uint32_t level, uintptr_t handle);
/* The same with the kmip_log_set of another library of KMIPKit. */
void kmipkit_go_log_set_of(void *set, uint32_t level, uintptr_t handle);
/* Has relay call goRelayClosed with handle once its client is not used any more. */
void kmipkit_go_relay_close(kmip_relay *relay, uintptr_t handle);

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
uint32_t kmipkit_go_on_discover_versions(void *user,
                                         const kmip_discover_versions_request *request,
                                         uint32_t version,
                                         kmip_discover_versions_response *response,
                                         kmip_refusal *refusal);
uint32_t kmipkit_go_on_set_endpoint_role(void *user,
                                         const kmip_set_endpoint_role_request *request,
                                         uint32_t version,
                                         kmip_set_endpoint_role_response *response,
                                         kmip_refusal *refusal);
void kmipkit_go_on_message(void *user, uint32_t version);
uint32_t kmipkit_go_on_message_extensions(void *user, uint32_t operation,
                                          const kmip_item *extensions, uint32_t version,
                                          kmip_item *answers, kmip_refusal *refusal);

#ifndef KMIP_NO_ASYNC
/* kmip_async_parts_add (or that of a Decrypt), kmip_async_parts_add_file and
 * kmip_async_parts_finish, answered to handle. */
kmip_status kmipkit_go_async_parts_add(const kmip_async_parts *parts, const uint8_t *data,
                                       size_t len, bool unverified, uintptr_t handle,
                                       kmip_error **error);
kmip_status kmipkit_go_async_parts_add_file(const kmip_async_parts *parts, const char *path,
                                            size_t part_size, uintptr_t handle, kmip_error **error);
kmip_status kmipkit_go_async_parts_finish(const kmip_async_parts *parts, uintptr_t handle,
                                          kmip_error **error);

/* kmip_async_encapsulate_aes_key or, if it receives, kmip_async_decapsulate_aes_key,
 * answered to handle. */
kmip_status kmipkit_go_async_shared_key(const kmip_async_pool *pool, bool receives,
                                        const kmip_id *kem_key, kmip_bytes encapsulated, int32_t bits,
                                        kmip_bytes information, uint32_t usage, const kmip_call *call,
                                        uintptr_t handle, kmip_error **error);

/* kmip_async_wait_for, answered to handle. */
kmip_status kmipkit_go_async_wait_for(const kmip_async_pool *pool, const uint8_t *value, size_t len,
                                      const kmip_wait *wait, const kmip_call *call, uintptr_t handle,
                                      kmip_error **error);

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
/* kmip_async_request_validate, kmip_async_request_preview,
 * kmip_async_pool_copy_tls_details and kmip_async_client_free, for the pool
 * numbered of: whether this thread is in one of them, in the hook or the transport
 * it calls, is kmipkit_go_calling_here. */
kmip_status kmipkit_go_async_validate(uintptr_t of, const kmip_async_pool *pool,
                                      uint32_t operation, const void *request,
                                      const kmip_call *call, kmip_error **error);
kmip_status kmipkit_go_async_preview(uintptr_t of, const kmip_async_pool *pool, uint32_t operation,
                                     const void *request, const kmip_call *call, char **text,
                                     kmip_error **error);
void kmipkit_go_async_copy_tls_details(uintptr_t of, const kmip_async_pool *pool, char **version,
                                       char **cipher_suite, char **group);
void kmipkit_go_async_client_free(uintptr_t of, kmip_async_client *client);
int kmipkit_go_calling_here(uintptr_t of);

void kmipkit_go_async_trace(void *user, const kmip_event *event);
void kmipkit_go_async_request_hook(void *user, const uint8_t *message, size_t len,
                                   kmip_verdict *verdict);
void kmipkit_go_async_exchange(void *user, const uint8_t *request, size_t len,
                               kmip_async_reply *reply);
void kmipkit_go_async_close(void *user);
void kmipkit_go_async_tls_details(void *user, kmip_tls_details *details);
void kmipkit_go_async_limit_next_exchange(void *user, int64_t timeout_ms);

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
kmip_status kmipkit_go_async_plan_purge(const kmip_async_pool *pool,
                                        const kmip_id *unique_identifier, const kmip_item *reason,
                                        const kmip_call *call, uintptr_t handle,
                                        kmip_error **error);
kmip_status kmipkit_go_async_rotate_key(const kmip_async_pool *pool, const kmip_id *key,
                                        const kmip_call *call, uintptr_t handle,
                                        kmip_error **error);

kmip_status kmipkit_go_async_purge(const kmip_async_pool *pool, const kmip_purge_plan *plan,
                                   const kmip_call *call, uintptr_t handle, kmip_error **error);
kmip_status kmipkit_go_async_detect_profile(const kmip_async_pool *pool, uintptr_t handle,
                                            kmip_error **error);
kmip_status kmipkit_go_async_post_quantum_readiness(const kmip_async_pool *pool, uintptr_t handle,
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
#ifndef KMIP_NO_ASYNC
/* kmip_async_pool_cancel, kmip_async_send_operation, kmip_async_exchange and
 * kmip_async_pool_acquire, of a handle. */
size_t kmipkit_go_async_pool_cancel(const kmip_async_pool *pool, uintptr_t user);
kmip_status kmipkit_go_async_send_operation(const kmip_async_pool *pool, uint32_t operation,
                                            const kmip_item *payload, const kmip_call *call,
                                            uintptr_t handle, kmip_error **error);
kmip_status kmipkit_go_async_exchange_message(const kmip_async_pool *pool, const uint8_t *message,
                                              size_t len, const kmip_call *call, uintptr_t handle,
                                              kmip_error **error);
kmip_status kmipkit_go_async_pool_get(const kmip_async_pool *pool, uintptr_t handle,
                                      kmip_error **error);
#endif

#endif /* KMIPKIT_GO_SHIM_H */
