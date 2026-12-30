/*
 * The bridge between Node.js and the C library, over Node-API.
 *
 * It knows nothing of KMIP: it opens a library, finds its functions by name
 * and calls each one through the function `calls.h` has for its signature
 * (generated from the headers by `cargo xtask node`), on the thread of
 * JavaScript or on one of its own, with a promise. What the library calls
 * back is asked of JavaScript on its thread. Everything else is in
 * TypeScript (docs/decisions/0063-the-node-binding.md).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* dladdr, RTLD_DEEPBIND, RTLD_NODELETE */
#endif
#define NAPI_VERSION 8
#include <node_api.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"
#include "kmipkit_agility.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef SRWLOCK mutex;
typedef CONDITION_VARIABLE condition;
#define MUTEX_INIT SRWLOCK_INIT
#define CONDITION_INIT CONDITION_VARIABLE_INIT
#define lock(m) AcquireSRWLockExclusive(m)
#define unlock(m) ReleaseSRWLockExclusive(m)
#define wait_for(c, m) SleepConditionVariableSRW(c, m, INFINITE, 0)
#define wake_one(c) WakeConditionVariable(c)
#define wake_all(c) WakeAllConditionVariable(c)
#else
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/auxv.h>
#endif
typedef pthread_mutex_t mutex;
typedef pthread_cond_t condition;
#define MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
#define CONDITION_INIT PTHREAD_COND_INITIALIZER
#define lock(m) pthread_mutex_lock(m)
#define unlock(m) pthread_mutex_unlock(m)
#define wait_for(c, m) pthread_cond_wait(c, m)
#define wake_one(c) pthread_cond_signal(c)
#define wake_all(c) pthread_cond_broadcast(c)
#endif

#ifdef _WIN32
/* The functions of Node-API are found in the program that runs, whatever
 * its name (node.exe, electron.exe): no import library to link. */
#define NODE_API(X)                                                          \
    X(napi_add_env_cleanup_hook) X(napi_adjust_external_memory)              \
    X(napi_call_function)                                                    \
    X(napi_call_threadsafe_function) X(napi_create_array_with_length)        \
    X(napi_create_bigint_int64) X(napi_create_bigint_uint64)                 \
    X(napi_create_buffer_copy) X(napi_create_double)                         \
    X(napi_create_external_arraybuffer) X(napi_create_function)              \
    X(napi_create_promise) X(napi_create_reference)                          \
    X(napi_create_string_utf8) X(napi_create_threadsafe_function)            \
    X(napi_delete_reference) X(napi_fatal_exception)                         \
    X(napi_get_and_clear_last_exception) X(napi_get_array_length)            \
    X(napi_get_arraybuffer_info) X(napi_get_boolean) X(napi_get_cb_info)     \
    X(napi_get_element) X(napi_get_null) X(napi_get_reference_value)         \
    X(napi_get_typedarray_info) X(napi_get_undefined)                        \
    X(napi_get_value_bigint_int64) X(napi_get_value_bigint_uint64)           \
    X(napi_get_value_bool) X(napi_get_value_double)                          \
    X(napi_get_value_string_utf8) X(napi_get_value_uint32)                   \
    X(napi_is_arraybuffer) X(napi_is_exception_pending)                      \
    X(napi_is_typedarray) X(napi_ref_threadsafe_function)                    \
    X(napi_resolve_deferred) X(napi_set_element) X(napi_set_named_property)  \
    X(napi_throw_error) X(napi_typeof) X(napi_unref_threadsafe_function)
#define DECLARE(name) static __typeof__(&name) p_##name;
NODE_API(DECLARE)
static bool find_node_api(void) {
    HMODULE program = GetModuleHandleW(NULL);
    bool found = true;
#define FIND(name)                                                           \
    p_##name = (__typeof__(p_##name))(void *)GetProcAddress(program, #name); \
    found = found && p_##name != NULL;
    NODE_API(FIND)
    return found;
}
#define napi_add_env_cleanup_hook p_napi_add_env_cleanup_hook
#define napi_adjust_external_memory p_napi_adjust_external_memory
#define napi_call_function p_napi_call_function
#define napi_call_threadsafe_function p_napi_call_threadsafe_function
#define napi_create_array_with_length p_napi_create_array_with_length
#define napi_create_bigint_int64 p_napi_create_bigint_int64
#define napi_create_bigint_uint64 p_napi_create_bigint_uint64
#define napi_create_buffer_copy p_napi_create_buffer_copy
#define napi_create_double p_napi_create_double
#define napi_create_external_arraybuffer p_napi_create_external_arraybuffer
#define napi_create_function p_napi_create_function
#define napi_create_promise p_napi_create_promise
#define napi_create_reference p_napi_create_reference
#define napi_create_string_utf8 p_napi_create_string_utf8
#define napi_create_threadsafe_function p_napi_create_threadsafe_function
#define napi_delete_reference p_napi_delete_reference
#define napi_fatal_exception p_napi_fatal_exception
#define napi_get_and_clear_last_exception p_napi_get_and_clear_last_exception
#define napi_get_array_length p_napi_get_array_length
#define napi_get_arraybuffer_info p_napi_get_arraybuffer_info
#define napi_get_boolean p_napi_get_boolean
#define napi_get_cb_info p_napi_get_cb_info
#define napi_get_element p_napi_get_element
#define napi_get_null p_napi_get_null
#define napi_get_reference_value p_napi_get_reference_value
#define napi_get_typedarray_info p_napi_get_typedarray_info
#define napi_get_undefined p_napi_get_undefined
#define napi_get_value_bigint_int64 p_napi_get_value_bigint_int64
#define napi_get_value_bigint_uint64 p_napi_get_value_bigint_uint64
#define napi_get_value_bool p_napi_get_value_bool
#define napi_get_value_double p_napi_get_value_double
#define napi_get_value_string_utf8 p_napi_get_value_string_utf8
#define napi_get_value_uint32 p_napi_get_value_uint32
#define napi_is_arraybuffer p_napi_is_arraybuffer
#define napi_is_exception_pending p_napi_is_exception_pending
#define napi_is_typedarray p_napi_is_typedarray
#define napi_ref_threadsafe_function p_napi_ref_threadsafe_function
#define napi_resolve_deferred p_napi_resolve_deferred
#define napi_set_element p_napi_set_element
#define napi_set_named_property p_napi_set_named_property
#define napi_throw_error p_napi_throw_error
#define napi_typeof p_napi_typeof
#define napi_unref_threadsafe_function p_napi_unref_threadsafe_function
#endif

/* ---- values ---- */

/* An argument or a result, whatever its type. `calls.h` says which of these
 * each one is, by a letter:
 *   p a pointer, or null        b bool
 *   u uint32_t, h uint16_t, i int32_t, z size_t: a number
 *   l int64_t, U uint64_t: a bigint
 *   s a kmip_bytes by value     v nothing */
typedef union value {
    void *p;
    const void *c;
    int64_t i;
    uint64_t u;
    bool b;
    kmip_bytes s;
} value;

#define MAX_ARGUMENTS 12

struct function {
    const char *name;
    void (*call)(void *function, const value *arguments, value *result);
    const char *parameters;
    char result;
};

/* A function of JavaScript, given to the library as its `user`. */
struct callback {
    struct environment *owner;
    uint32_t id;
    /* For a request hook: kmip_verdict_refuse, called when JavaScript is
     * gone, so that no request leaves without having been judged. For the
     * transport of a pool: kmip_async_reply_fail, for the answers it owes. */
    void *refuse;
};

/* A structure that has only numbers and texts, which a notice copies. */
struct flat {
    size_t size;
    const size_t *texts; /* The offsets of its texts, ended by 0. */
};

/* The kind of the last message of a callback: no more follow. */
#define RELEASED (-1)

static void notice(struct callback *callback, int kind, const char *types, int count,
                   const value *arguments, const struct flat *flat);
static int64_t ask(struct callback *callback, int kind, const char *types, int count,
                   const value *arguments, int64_t failure);
static bool owe(struct callback *callback, void *reply);

#include "calls.h"

/* ---- the environment: one for each thread of JavaScript ---- */

struct message;

/* The memory of a call that runs on another thread: its arguments and what it
 * fills. It is not JavaScript's, which frees its own when it ends (a worker
 * that is terminated) without waiting for the call. */
struct block {
    struct environment *owner;
    struct block *next;
    size_t size;
    bool done; /* The call ended. Only the thread of JavaScript. */
    _Alignas(16) unsigned char bytes[];
};

/* An answer that JavaScript was asked for without a thread that waits: if it
 * ends without having given it, the library is told that there is none. */
struct owed {
    void *reply;
    void *fail;
    struct owed *next;
};

struct environment {
    mutex lock;
    /* Every answer to a thread that waits, and the end. */
    condition answered;
    bool closed;
    /* This thread of JavaScript, and each call and callback in it. */
    int references;
    /* The calls on other threads, and the memory that JavaScript, which is
     * gone, left them: the last one that ends frees it. */
    int running;
    struct block *left;
    /* What the library runs for it, to be freed after those calls. */
    struct slot *slots;
    struct owed *owed;
    napi_threadsafe_function queue;
    napi_ref dispatcher;
    /* What keeps the event loop alive. Only the thread of JavaScript. */
    uint32_t held;
};

/* A handle of what goes on by itself, as a server, and what ends it: the
 * library puts the handle here, and it is ended with the JavaScript that has
 * it, which may end (a worker, at any moment) without having closed it. */
struct slot {
    void *handle;
    void (*free)(void *);
    /* The call that was given the slot ended: until then the library may be
     * writing the handle, without the lock. */
    bool filled;
    int running; /* The calls on other threads that use it. */
    struct slot *next;
};

/* The one that a call uses, with the lock: it is given its handle, or the slot
 * for the library to fill. */
static struct slot *slot_of(struct environment *owner, const struct function *function,
                            const value *arguments) {
    for (struct slot *slot = owner->slots; slot != NULL; slot = slot->next)
        for (size_t i = 0; function->parameters[i] != 0; i++)
            if (function->parameters[i] == 'p' && arguments[i].p != NULL &&
                (arguments[i].p == (void *)&slot->handle ||
                 (slot->filled && arguments[i].p == slot->handle)))
                return slot;
    return NULL;
}

/* Those to free now, with the lock: none until JavaScript has gone, and then
 * each that no call uses. */
static struct slot *orphans(struct environment *owner) {
    struct slot *first = NULL;
    if (!owner->closed) return NULL;
    struct slot **at = &owner->slots;
    while (*at != NULL) {
        struct slot *slot = *at;
        if (slot->running > 0) {
            at = &slot->next;
        } else {
            *at = slot->next;
            slot->next = first;
            first = slot;
        }
    }
    return first;
}

static void free_slots(struct slot *slot) {
    while (slot != NULL) {
        struct slot *next = slot->next;
        if (slot->handle != NULL) slot->free(slot->handle);
        free(slot);
        slot = next;
    }
}

static void release_environment(struct environment *environment) {
    lock(&environment->lock);
    bool last = --environment->references == 0;
    unlock(&environment->lock);
    if (last) free(environment);
}

static void erase(void *memory, size_t size) {
    volatile unsigned char *bytes = memory;
    for (size_t at = 0; at < size; at++) bytes[at] = 0;
}

static void free_block(struct block *block) {
    struct environment *owner = block->owner;
    erase(block->bytes, block->size);
    free(block);
    release_environment(owner);
}

/* JavaScript no longer has `data`: it was collected, or its thread ends. */
static void drop_block(napi_env env, void *data, void *hint) {
    (void)env;
    (void)data;
    struct block *block = hint;
    struct environment *owner = block->owner;
    lock(&owner->lock);
    bool used = !block->done && owner->running > 0;
    if (used) {
        block->next = owner->left;
        owner->left = block;
    }
    unlock(&owner->lock);
    if (!used) free_block(block);
}

/* ---- threads ---- */

/* A call on a thread of its own: not one of libuv's four, which the files,
 * the names and the streams of the program use, and which slow calls (or a
 * listener that waits) would take from them. */
struct job {
    struct environment *owner;
    const struct function *function;
    void *address;
    value arguments[MAX_ARGUMENTS];
    value result;
    napi_deferred deferred;
    napi_ref kept; /* The arguments, whose memory the call uses. */
    double number; /* What JavaScript calls it: given to what it calls back. */
    struct message *message; /* What says that it ended. */
    struct slot *slot; /* The one it uses, or null. */
    struct job *next;
};

/* What crosses to the thread of JavaScript. */
struct message {
    struct job *job; /* A call that ended; null: a callback. */
    uint32_t id;
    int kind; /* Which callback, by its index in CALLBACKS. */
    const char *types;
    int count;
    value arguments[MAX_ARGUMENTS];
    bool waits;
    bool answered;
    /* Who still uses it, of the thread that asks and the queue: the last one
     * frees it. */
    int users;
    int64_t result;
    double number; /* Of the call on whose thread this is, or 0. */
    void *copies[MAX_ARGUMENTS]; /* What a notice copied, */
    size_t sizes[MAX_ARGUMENTS]; /* and how much of it to erase. */
};

/* The number of the call this thread is in. */
#ifdef _WIN32
static __declspec(thread) double current;
static __declspec(thread) bool on_javascript;
#else
static _Thread_local double current;
static _Thread_local bool on_javascript;
#endif

static mutex jobs_lock = MUTEX_INIT;
static condition jobs_ready = CONDITION_INIT;
static struct job *jobs_first, *jobs_last;
static int jobs_waiting, threads_idle;

#define IDLE_SECONDS 10
/* More than any call needs (docs/evaluating/stack.md), in every system. */
#define STACK_SIZE (2 * 1024 * 1024)

static void run_job(struct job *job) {
    struct environment *owner = job->owner;
    current = job->number;
    job->function->call(job->address, job->arguments, &job->result);
    current = 0;
    struct message *message = job->message;
    job->message = NULL;
    struct block *left = NULL;
    lock(&owner->lock);
    if (job->slot != NULL) {
        job->slot->running--;
        job->slot->filled = true;
    }
    if (--owner->running == 0) {
        left = owner->left;
        owner->left = NULL;
    }
    struct slot *slots = orphans(owner);
    if (!owner->closed) {
        message->job = job;
        if (napi_call_threadsafe_function(owner->queue, message, napi_tsfn_nonblocking) ==
            napi_ok) {
            job = NULL;
            message = NULL;
        }
    }
    unlock(&owner->lock);
    free(message);
    free(job);
    free_slots(slots);
    while (left != NULL) {
        struct block *next = left->next;
        free_block(left);
        left = next;
    }
    release_environment(owner);
}

#ifdef _WIN32
static bool wait_idle(void) {
    return SleepConditionVariableSRW(&jobs_ready, &jobs_lock, IDLE_SECONDS * 1000, 0) != 0;
}
static DWORD WINAPI worker(void *unused) {
#else
static bool wait_idle(void) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += IDLE_SECONDS;
    return pthread_cond_timedwait(&jobs_ready, &jobs_lock, &until) == 0;
}
static void *worker(void *unused) {
#endif
    (void)unused;
    for (;;) {
        lock(&jobs_lock);
        while (jobs_first == NULL) {
            threads_idle++;
            bool woken = wait_idle();
            threads_idle--;
            if (!woken && jobs_first == NULL) {
                unlock(&jobs_lock);
                return 0;
            }
        }
        struct job *job = jobs_first;
        jobs_first = job->next;
        if (jobs_first == NULL) jobs_last = NULL;
        jobs_waiting--;
        unlock(&jobs_lock);
        run_job(job);
    }
}

static bool start_worker(void) {
#ifdef _WIN32
    HANDLE thread =
        CreateThread(NULL, STACK_SIZE, worker, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (thread == NULL) return false;
    CloseHandle(thread);
    return true;
#else
    pthread_t thread;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) return false;
    pthread_attr_setstacksize(&attributes, STACK_SIZE);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    bool started = pthread_create(&thread, &attributes, worker, NULL) == 0;
    pthread_attr_destroy(&attributes);
    return started;
#endif
}

/* Gives `job` to a thread; false if there is none and none can be made. */
static bool start_job(struct job *job) {
    lock(&jobs_lock);
    bool started = jobs_waiting < threads_idle || start_worker();
    if (started) {
        job->next = NULL;
        if (jobs_last == NULL) jobs_first = job;
        else jobs_last->next = job;
        jobs_last = job;
        jobs_waiting++;
        wake_one(&jobs_ready);
    }
    unlock(&jobs_lock);
    return started;
}

/* ---- between C and JavaScript ---- */

static napi_value fail(napi_env env, const char *text) {
    bool pending = false;
    napi_is_exception_pending(env, &pending);
    if (!pending) napi_throw_error(env, NULL, text);
    return NULL;
}

static napi_value pointer_to_js(napi_env env, const void *pointer) {
    napi_value out = NULL;
    if (pointer == NULL) napi_get_null(env, &out);
    else napi_create_bigint_uint64(env, (uint64_t)(uintptr_t)pointer, &out);
    return out;
}

static napi_value to_js(napi_env env, char type, const value *from) {
    napi_value out = NULL;
    switch (type) {
    case 'p': return pointer_to_js(env, from->c);
    case 'b': napi_get_boolean(env, from->b, &out); break;
    case 'i': napi_create_double(env, (double)from->i, &out); break;
    case 'u': case 'h': case 'z': napi_create_double(env, (double)from->u, &out); break;
    case 'l': napi_create_bigint_int64(env, from->i, &out); break;
    case 'U': napi_create_bigint_uint64(env, from->u, &out); break;
    case 's': {
        napi_value length = NULL;
        napi_create_array_with_length(env, 2, &out);
        napi_create_double(env, (double)from->s.len, &length);
        napi_set_element(env, out, 0, pointer_to_js(env, from->s.data));
        napi_set_element(env, out, 1, length);
        break;
    }
    default: napi_get_undefined(env, &out);
    }
    return out;
}

/* The address of the memory of a Buffer, another typed array or an
 * ArrayBuffer. */
static bool memory_of(napi_env env, napi_value from, void **data, size_t *length) {
    bool is = false;
    if (napi_is_typedarray(env, from, &is) == napi_ok && is) {
        napi_typedarray_type type;
        size_t count = 0;
        if (napi_get_typedarray_info(env, from, &type, &count, data, NULL, NULL) != napi_ok ||
            type != napi_uint8_array)
            return false;
        *length = count;
        return true;
    }
    if (napi_is_arraybuffer(env, from, &is) == napi_ok && is)
        return napi_get_arraybuffer_info(env, from, data, length) == napi_ok;
    return false;
}

static bool pointer_from_js(napi_env env, napi_value from, void **out) {
    napi_valuetype type;
    if (napi_typeof(env, from, &type) != napi_ok) return false;
    if (type == napi_null || type == napi_undefined) {
        *out = NULL;
        return true;
    }
    if (type == napi_bigint) {
        uint64_t address = 0;
        bool exact = false;
        if (napi_get_value_bigint_uint64(env, from, &address, &exact) != napi_ok || !exact)
            return false;
        *out = (void *)(uintptr_t)address;
        return true;
    }
    size_t length = 0;
    return type == napi_object && memory_of(env, from, out, &length);
}

static bool from_js(napi_env env, char type, napi_value from, value *out) {
    double number = 0;
    bool exact = false;
    memset(out, 0, sizeof *out);
    switch (type) {
    case 'p': return pointer_from_js(env, from, &out->p);
    case 's': {
        void *structure = NULL;
        if (!pointer_from_js(env, from, &structure) || structure == NULL) return false;
        memcpy(&out->s, structure, sizeof out->s);
        return true;
    }
    case 'b': return napi_get_value_bool(env, from, &out->b) == napi_ok;
    case 'l':
        return napi_get_value_bigint_int64(env, from, &out->i, &exact) == napi_ok && exact;
    case 'U':
        return napi_get_value_bigint_uint64(env, from, &out->u, &exact) == napi_ok && exact;
    default:
        /* The receipt of a batch may be above 2^53. */
        if (type == 'z' && napi_get_value_bigint_uint64(env, from, &out->u, &exact) == napi_ok)
            return exact;
        if (napi_get_value_double(env, from, &number) != napi_ok) return false;
        if (type == 'i') {
            if (!(number >= INT32_MIN && number <= INT32_MAX)) return false;
            out->i = (int64_t)number;
        } else {
            double most = type == 'z' ? 9007199254740991.0 : type == 'h' ? UINT16_MAX : UINT32_MAX;
            if (!(number >= 0 && number <= most)) return false;
            out->u = (uint64_t)number;
        }
        return true;
    }
}

/* ---- callbacks: the library calls, JavaScript answers ---- */

static void free_message(struct message *message) {
    for (int i = 0; i < MAX_ARGUMENTS; i++) {
        /* A message for a transport holds keys. */
        erase(message->copies[i], message->sizes[i]);
        free(message->copies[i]);
    }
    free(message);
}

/* One of its users has finished with a message: whether it was the last. */
static bool leave_message(struct message *message) {
    lock(&jobs_lock);
    bool last = --message->users == 0;
    unlock(&jobs_lock);
    return last;
}

/* Tells JavaScript and does not wait: what is lent for the call is copied. */
static void notice(struct callback *callback, int kind, const char *types, int count,
                   const value *arguments, const struct flat *flat) {
    struct environment *owner = callback->owner;
    struct message *message = calloc(1, sizeof *message);
    if (message == NULL) return;
    message->id = callback->id;
    message->kind = kind;
    message->types = types;
    message->count = count;
    message->number = current;
    bool copied = true;
    for (int i = 0; i < count && copied; i++) {
        message->arguments[i] = arguments[i];
        const void *from = arguments[i].c;
        if (from == NULL || (types[i] != 't' && types[i] != 'd' && types[i] != 'f')) continue;
        char *copy = NULL;
        if (types[i] == 't') {
            size_t size = strlen(from) + 1;
            if ((copy = malloc(size)) != NULL) memcpy(copy, from, size);
        } else if (types[i] == 'd') {
            /* Bytes: how many is the next argument. */
            size_t size = (size_t)arguments[i + 1].u;
            if ((copy = malloc(size + 1)) != NULL) {
                memcpy(copy, from, size);
                message->sizes[i] = size;
            }
        } else {
            /* A structure: as much of it as both sides know, with its texts
             * after it. What the library does not give stays zero. */
            size_t given = *(const size_t *)from;
            size_t known = given < flat->size ? given : flat->size;
            size_t size = flat->size;
            const char *source = from;
            for (const size_t *text = flat->texts; *text != 0; text++) {
                if (*text + sizeof(char *) > known) continue;
                const char *value = *(const char *const *)(source + *text);
                if (value != NULL) size += strlen(value) + 1;
            }
            if ((copy = calloc(1, size)) != NULL) {
                memcpy(copy, source, known);
                char *end = copy + flat->size;
                for (const size_t *text = flat->texts; *text != 0; text++) {
                    const char **field = (const char **)(copy + *text);
                    if (*field == NULL) continue;
                    size_t length = strlen(*field) + 1;
                    memcpy(end, *field, length);
                    *field = end;
                    end += length;
                }
            }
        }
        copied = copy != NULL;
        message->copies[i] = copy;
        message->arguments[i].p = copy;
    }
    lock(&owner->lock);
    if (copied && !owner->closed &&
        napi_call_threadsafe_function(owner->queue, message, napi_tsfn_nonblocking) == napi_ok)
        message = NULL;
    unlock(&owner->lock);
    if (message != NULL) free_message(message);
}

/* Fails the answers of `owed`, which it frees. */
static void fail_owed(struct owed *owed) {
    while (owed != NULL) {
        struct owed *next = owed->next;
        ((void (*)(kmip_async_reply *, const char *))owed->fail)(
            owed->reply, "the program that carries the messages has ended");
        free(owed);
        owed = next;
    }
}

/* Whether JavaScript, which is about to be told of `reply`, will answer it or
 * have it failed when it ends. If not, it has failed already. */
static bool owe(struct callback *callback, void *reply) {
    struct environment *owner = callback->owner;
    struct owed *owed = calloc(1, sizeof *owed);
    /* Told all the same: it fails when its time passes, as without this. */
    if (owed == NULL) return true;
    owed->reply = reply;
    owed->fail = callback->refuse;
    lock(&owner->lock);
    bool closed = owner->closed;
    if (!closed) {
        owed->next = owner->owed;
        owner->owed = owed;
    }
    unlock(&owner->lock);
    if (closed) fail_owed(owed);
    return !closed;
}

/* JavaScript answers `reply`. */
static void settle(struct environment *owner, const void *reply) {
    lock(&owner->lock);
    struct owed **at = &owner->owed;
    while (*at != NULL && (*at)->reply != reply) at = &(*at)->next;
    struct owed *found = *at;
    if (found != NULL) *at = found->next;
    unlock(&owner->lock);
    free(found);
}

/* Asks JavaScript and waits for its answer, during which the arguments are
 * lent. `failure` if JavaScript ended, or if this is its own thread, which
 * would wait for itself: whatever may call back is called on another. */
static int64_t ask(struct callback *callback, int kind, const char *types, int count,
                   const value *arguments, int64_t failure) {
    struct environment *owner = callback->owner;
    struct message *message = on_javascript ? NULL : calloc(1, sizeof *message);
    if (message == NULL) return failure;
    message->id = callback->id;
    message->kind = kind;
    message->types = types;
    message->count = count;
    message->number = current;
    message->waits = true;
    message->users = 1;
    for (int i = 0; i < count; i++) message->arguments[i] = arguments[i];
    int64_t result = failure;
    lock(&owner->lock);
    /* Its own: once it has the answer, JavaScript may free the callback, and
     * end. */
    owner->references++;
    if (!owner->closed) {
        message->users++;
        if (napi_call_threadsafe_function(owner->queue, message, napi_tsfn_nonblocking) ==
            napi_ok) {
            while (!message->answered && !owner->closed) wait_for(&owner->answered, &owner->lock);
            if (message->answered) result = message->result;
        } else {
            message->users--;
        }
    }
    unlock(&owner->lock);
    if (leave_message(message)) free_message(message);
    release_environment(owner);
    return result;
}

/* Runs on the thread of JavaScript, for each message; without `env` when
 * that is ending. */
static void deliver(napi_env env, napi_value unused, void *context, void *data) {
    (void)unused;
    struct environment *owner = context;
    struct message *message = data;
    struct job *job = message->job;
    /* A thread that waits uses it until it has the answer, or until `closed`,
     * which only this thread sets. */
    bool last = !message->waits || leave_message(message);
    if (env == NULL) {
        free(job);
        if (last) free_message(message);
        return;
    }
    if (job != NULL) {
        napi_resolve_deferred(env, job->deferred, to_js(env, job->function->result, &job->result));
        napi_delete_reference(env, job->kept);
        if (--owner->held == 0) napi_unref_threadsafe_function(env, owner->queue);
        free(job);
        free_message(message);
        return;
    }
    napi_value arguments[MAX_ARGUMENTS + 4];
    napi_value dispatcher = NULL, global = NULL, result = NULL;
    napi_create_double(env, message->id, &arguments[0]);
    arguments[1] = pointer_to_js(env, message->waits ? message : NULL);
    napi_create_double(env, message->number, &arguments[2]);
    napi_create_double(env, message->kind, &arguments[3]);
    for (int i = 0; i < message->count; i++) {
        char type = message->types[i];
        arguments[i + 4] = to_js(env, type == 't' || type == 'd' || type == 'f' ? 'p' : type,
                                 &message->arguments[i]);
    }
    napi_get_reference_value(env, owner->dispatcher, &dispatcher);
    napi_get_undefined(env, &global);
    if (napi_call_function(env, global, dispatcher, (size_t)message->count + 4, arguments,
                           &result) == napi_pending_exception) {
        napi_value error = NULL;
        napi_get_and_clear_last_exception(env, &error);
        napi_fatal_exception(env, error);
    }
    if (last) free_message(message);
}

/* ---- what JavaScript calls ---- */

/* One more than it takes: C has no array of none. */
#define ARGUMENTS(count)                                                          \
    napi_value given[count + 1];                                                  \
    size_t given_count = count;                                                   \
    struct environment *owner = NULL;                                             \
    if (napi_get_cb_info(env, info, &given_count, given, NULL, (void **)&owner) != napi_ok || \
        given_count != count)                                                     \
        return fail(env, "wrong arguments")

/* functions(): the name of each function, by its index. */
static napi_value js_functions(napi_env env, napi_callback_info info) {
    ARGUMENTS(0);
    napi_value out = NULL;
    size_t count = sizeof FUNCTIONS / sizeof *FUNCTIONS;
    napi_create_array_with_length(env, count, &out);
    for (size_t i = 0; i < count; i++) {
        napi_value name = NULL;
        napi_create_string_utf8(env, FUNCTIONS[i].name, NAPI_AUTO_LENGTH, &name);
        napi_set_element(env, out, (uint32_t)i, name);
    }
    return out;
}

/* The arguments of a call: (index, address, [arguments]). */
static const struct function *read_call(napi_env env, const napi_value *given, void **address,
                                        value *arguments) {
    uint32_t index = 0, count = 0;
    if (napi_get_value_uint32(env, given[0], &index) != napi_ok ||
        index >= sizeof FUNCTIONS / sizeof *FUNCTIONS ||
        !pointer_from_js(env, given[1], address) || *address == NULL ||
        napi_get_array_length(env, given[2], &count) != napi_ok) {
        fail(env, "not a call");
        return NULL;
    }
    const struct function *function = &FUNCTIONS[index];
    char text[160];
    if (count != strlen(function->parameters)) {
        snprintf(text, sizeof text, "%s takes %u arguments, not %u", function->name,
                 (unsigned)strlen(function->parameters), (unsigned)count);
        fail(env, text);
        return NULL;
    }
    for (uint32_t i = 0; i < count; i++) {
        napi_value each = NULL;
        if (napi_get_element(env, given[2], i, &each) != napi_ok ||
            !from_js(env, function->parameters[i], each, &arguments[i])) {
            snprintf(text, sizeof text, "%s: argument %u is not what it takes", function->name,
                     (unsigned)i + 1);
            fail(env, text);
            return NULL;
        }
    }
    return function;
}

/* call(index, address, arguments): on this thread. */
static napi_value js_call(napi_env env, napi_callback_info info) {
    ARGUMENTS(3);
    void *address = NULL;
    value arguments[MAX_ARGUMENTS], result;
    memset(&result, 0, sizeof result);
    const struct function *function = read_call(env, given, &address, arguments);
    if (function == NULL) return NULL;
    /* In the same call: a worker may be terminated between two. */
    if (function->call == call_kmip_async_reply_set ||
        function->call == call_kmip_async_reply_fail ||
        function->call == call_kmip_async_reply_fail_with ||
        function->call == call_kmip_async_reply_fail_unsent)
        settle(owner, arguments[0].p);
    on_javascript = true;
    function->call(address, arguments, &result);
    on_javascript = false;
    return to_js(env, function->result, &result);
}

static void hold(napi_env env, struct environment *owner) {
    if (owner->held++ == 0) napi_ref_threadsafe_function(env, owner->queue);
}

/* start(index, address, arguments, number): on another thread; a promise. */
static napi_value js_start(napi_env env, napi_callback_info info) {
    ARGUMENTS(4);
    struct job *job = calloc(1, sizeof *job);
    if (job == NULL) return fail(env, "out of memory");
    /* What says that it ended: had now, for afterwards there would be no way to
     * say that there is no memory. */
    job->message = calloc(1, sizeof *job->message);
    if (job->message == NULL) {
        free(job);
        return fail(env, "out of memory");
    }
    napi_value promise = NULL;
    job->function = read_call(env, given, &job->address, job->arguments);
    if (job->function == NULL || napi_create_reference(env, given[2], 1, &job->kept) != napi_ok ||
        napi_get_value_double(env, given[3], &job->number) != napi_ok ||
        napi_create_promise(env, &job->deferred, &promise) != napi_ok) {
        free(job->message);
        free(job);
        return fail(env, "the call could not start");
    }
    job->owner = owner;
    lock(&owner->lock);
    owner->references++;
    owner->running++;
    job->slot = slot_of(owner, job->function, job->arguments);
    if (job->slot != NULL) job->slot->running++;
    unlock(&owner->lock);
    if (!start_job(job)) {
        lock(&owner->lock);
        if (job->slot != NULL) job->slot->running--;
        owner->running--;
        unlock(&owner->lock);
        napi_delete_reference(env, job->kept);
        free(job->message);
        free(job);
        release_environment(owner);
        return fail(env, "the system gives no more threads: the call did not start");
    }
    hold(env, owner);
    return promise;
}

/* kept(bytes): the library keeps so many more for an object of JavaScript,
 * or fewer if negative: the collector, which sees only a small object, runs in
 * time. Gives how many it knows of. */
static napi_value js_kept(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    double bytes = 0;
    int64_t all = 0;
    if (napi_get_value_double(env, given[0], &bytes) != napi_ok ||
        napi_adjust_external_memory(env, (int64_t)bytes, &all) != napi_ok)
        return fail(env, "not a number of bytes");
    napi_value out = NULL;
    napi_create_double(env, (double)all, &out);
    return out;
}

/* hold(): the event loop goes on until drop(). */
static napi_value js_hold(napi_env env, napi_callback_info info) {
    ARGUMENTS(0);
    hold(env, owner);
    return NULL;
}

static napi_value js_drop(napi_env env, napi_callback_info info) {
    ARGUMENTS(0);
    if (owner->held > 0 && --owner->held == 0) napi_unref_threadsafe_function(env, owner->queue);
    return NULL;
}

/* slot(free): where the library puts a handle that `free` ends, which this
 * does if JavaScript ends before unslot(slot). */
static napi_value js_slot(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *ends = NULL;
    if (!pointer_from_js(env, given[0], &ends) || ends == NULL)
        return fail(env, "not a function");
    struct slot *slot = calloc(1, sizeof *slot);
    if (slot == NULL) return fail(env, "out of memory");
    memcpy(&slot->free, &ends, sizeof ends);
    lock(&owner->lock);
    slot->next = owner->slots;
    owner->slots = slot;
    unlock(&owner->lock);
    return pointer_to_js(env, &slot->handle);
}

/* unslot(slot): JavaScript ends what it has, or there is nothing in it. */
static napi_value js_unslot(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *pointer = NULL;
    if (!pointer_from_js(env, given[0], &pointer)) return fail(env, "not a slot");
    lock(&owner->lock);
    struct slot **at = &owner->slots;
    while (*at != NULL && (void *)&(*at)->handle != pointer) at = &(*at)->next;
    struct slot *found = *at;
    if (found != NULL) *at = found->next;
    unlock(&owner->lock);
    free(found);
    return NULL;
}

/* callbacks(): [name, function of C] of each, by its index. */
static napi_value js_callbacks(napi_env env, napi_callback_info info) {
    ARGUMENTS(0);
    napi_value out = NULL;
    size_t count = sizeof CALLBACKS / sizeof *CALLBACKS;
    napi_create_array_with_length(env, count, &out);
    for (size_t i = 0; i < count; i++) {
        napi_value each = NULL, name = NULL;
        napi_create_array_with_length(env, 2, &each);
        napi_create_string_utf8(env, CALLBACKS[i].name, NAPI_AUTO_LENGTH, &name);
        napi_set_element(env, each, 0, name);
        napi_set_element(env, each, 1, pointer_to_js(env, CALLBACKS[i].function));
        napi_set_element(env, out, (uint32_t)i, each);
    }
    return out;
}

/* callback(id, refuse): the `user` to give with the functions of C. */
static napi_value js_callback(napi_env env, napi_callback_info info) {
    ARGUMENTS(2);
    uint32_t id = 0;
    void *refuse = NULL;
    if (napi_get_value_uint32(env, given[0], &id) != napi_ok ||
        !pointer_from_js(env, given[1], &refuse))
        return fail(env, "not a callback");
    struct callback *callback = calloc(1, sizeof *callback);
    if (callback == NULL) return fail(env, "out of memory");
    callback->owner = owner;
    callback->id = id;
    callback->refuse = refuse;
    lock(&owner->lock);
    owner->references++;
    unlock(&owner->lock);
    return pointer_to_js(env, callback);
}

/* release(user): the library no longer calls it. */
static napi_value js_release(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *pointer = NULL;
    if (!pointer_from_js(env, given[0], &pointer) || pointer == NULL)
        return fail(env, "not a callback");
    struct callback *callback = pointer;
    struct environment *of = callback->owner;
    /* After what it was told and JavaScript has not heard yet. */
    notice(callback, RELEASED, "", 0, NULL, NULL);
    free(callback);
    release_environment(of);
    return NULL;
}

/* answer(token, result): lets the thread that asked go on. */
static napi_value js_answer(napi_env env, napi_callback_info info) {
    ARGUMENTS(2);
    void *pointer = NULL;
    double result = 0;
    if (!pointer_from_js(env, given[0], &pointer) || pointer == NULL ||
        napi_get_value_double(env, given[1], &result) != napi_ok)
        return fail(env, "not an answer");
    struct message *message = pointer;
    lock(&owner->lock);
    message->result = (int64_t)result;
    message->answered = true;
    wake_all(&owner->answered);
    unlock(&owner->lock);
    return NULL;
}

/* memory(size): zeros for a call on another thread, as an ArrayBuffer, until
 * done(memory); null where memory of C cannot be one (Electron). */
static napi_value js_memory(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    double size = 0;
    if (napi_get_value_double(env, given[0], &size) != napi_ok || !(size > 0 && size < 1e15))
        return fail(env, "not a size");
    struct block *block = calloc(1, sizeof *block + (size_t)size);
    if (block == NULL) return fail(env, "out of memory");
    block->owner = owner;
    block->size = (size_t)size;
    lock(&owner->lock);
    owner->references++;
    unlock(&owner->lock);
    napi_value out = NULL;
    if (napi_create_external_arraybuffer(env, block->bytes, block->size, drop_block, block,
                                         &out) != napi_ok) {
        free_block(block);
        return pointer_to_js(env, NULL);
    }
    return out;
}

/* done(memory): the call ended; it is erased, and freed when it is collected. */
static napi_value js_done(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *data = NULL;
    size_t length = 0;
    if (!memory_of(env, given[0], &data, &length) || length == 0) return fail(env, "not memory");
    struct block *block = (void *)((unsigned char *)data - offsetof(struct block, bytes));
    erase(block->bytes, block->size);
    block->done = true;
    return NULL;
}

/* address(memory): of a Uint8Array or an ArrayBuffer. */
static napi_value js_address(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *data = NULL;
    size_t length = 0;
    if (!memory_of(env, given[0], &data, &length)) return fail(env, "not memory");
    return pointer_to_js(env, data);
}

/* read(address, length): a copy, as a Buffer. */
static napi_value js_read(napi_env env, napi_callback_info info) {
    ARGUMENTS(2);
    void *from = NULL, *copy = NULL;
    double length = 0;
    napi_value out = NULL;
    if (!pointer_from_js(env, given[0], &from) ||
        napi_get_value_double(env, given[1], &length) != napi_ok || !(length >= 0) ||
        (from == NULL && length > 0))
        return fail(env, "not memory to read");
    if (napi_create_buffer_copy(env, (size_t)length, length > 0 ? from : "", &copy, &out) !=
        napi_ok)
        return fail(env, "the bytes do not fit in a Buffer");
    return out;
}

/* write(address, memory): copies all of it there. */
static napi_value js_write(napi_env env, napi_callback_info info) {
    ARGUMENTS(2);
    void *to = NULL, *data = NULL;
    size_t length = 0;
    if (!pointer_from_js(env, given[0], &to) || to == NULL ||
        !memory_of(env, given[1], &data, &length))
        return fail(env, "not memory to write");
    if (length > 0) memcpy(to, data, length);
    return NULL;
}

/* text(address): what is there up to its zero byte, or null. */
static napi_value js_text(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    void *from = NULL;
    napi_value out = NULL;
    if (!pointer_from_js(env, given[0], &from)) return fail(env, "not a text");
    if (from == NULL) return pointer_to_js(env, NULL);
    if (napi_create_string_utf8(env, from, NAPI_AUTO_LENGTH, &out) != napi_ok)
        return fail(env, "the text does not fit in a string");
    return out;
}

/* open(path): the library, which is never closed; an Error says why not. */
static napi_value js_open(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    size_t length = 0;
    if (napi_get_value_string_utf8(env, given[0], NULL, 0, &length) != napi_ok)
        return fail(env, "not a path");
    char *path = malloc(length + 1);
    if (path == NULL) return fail(env, "out of memory");
    napi_get_value_string_utf8(env, given[0], path, length + 1, &length);
    void *library = NULL;
    char problem[512] = "";
#ifdef _WIN32
    int wide = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    wchar_t *name = malloc(sizeof(wchar_t) * (size_t)wide);
    if (name != NULL) {
        MultiByteToWideChar(CP_UTF8, 0, path, -1, name, wide);
        /* Never in the working folder nor in PATH, where anybody may have put
         * one: in those of the program and of the system. With a folder, what
         * it needs is looked for there too. */
        bool folder = strchr(path, '\\') != NULL || strchr(path, '/') != NULL;
        library = (void *)LoadLibraryExW(name, NULL,
                                         LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                             (folder ? LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR : 0));
        if (library == NULL)
            snprintf(problem, sizeof problem, "error %lu of Windows", GetLastError());
        free(name);
    }
#else
    /* The program `node` has an OpenSSL of its own and exports its functions,
     * which a library linked to the system's OpenSSL would be given: with
     * RTLD_DEEPBIND it uses the one it was linked to. macOS does so always. */
#ifdef RTLD_DEEPBIND
    library = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_DEEPBIND);
#else
    library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
    if (library == NULL) {
        const char *said = dlerror();
        snprintf(problem, sizeof problem, "%s", said != NULL ? said : "it cannot be opened");
    }
#endif
    free(path);
    return library != NULL ? pointer_to_js(env, library) : fail(env, problem);
}

/* symbol(library, name): its address, or null. */
static napi_value js_symbol(napi_env env, napi_callback_info info) {
    ARGUMENTS(2);
    void *library = NULL;
    char name[128];
    size_t length = 0;
    if (!pointer_from_js(env, given[0], &library) || library == NULL ||
        napi_get_value_string_utf8(env, given[1], name, sizeof name, &length) != napi_ok)
        return fail(env, "not a symbol");
#ifdef _WIN32
    return pointer_to_js(env, (void *)GetProcAddress((HMODULE)library, name));
#else
    return pointer_to_js(env, dlsym(library, name));
#endif
}

/* privileged(): whether the program is setuid or setgid, or has capabilities
 * of its own: then who started it, who wrote its environment, has fewer
 * rights. Windows has no such programs. */
static napi_value js_privileged(napi_env env, napi_callback_info info) {
    (void)info;
    bool privileged = false;
#if defined(__linux__)
    privileged = getauxval(AT_SECURE) != 0;
#elif !defined(_WIN32)
    privileged = issetugid() != 0;
#endif
    napi_value out = NULL;
    if (napi_get_boolean(env, privileged, &out) != napi_ok) return fail(env, "no answer");
    return out;
}

/* JavaScript ends: before the queue does, because this was added after it. */
static void close_environment(void *data) {
    struct environment *owner = data;
    lock(&owner->lock);
    owner->closed = true;
    struct owed *owed = owner->owed;
    owner->owed = NULL;
    struct slot *slots = orphans(owner);
    wake_all(&owner->answered);
    unlock(&owner->lock);
    fail_owed(owed);
    free_slots(slots);
    release_environment(owner);
}

/* listen(dispatcher): called once, with what every callback is given to. */
static napi_value js_listen(napi_env env, napi_callback_info info) {
    ARGUMENTS(1);
    napi_value name = NULL;
    napi_create_string_utf8(env, "kmipkit", NAPI_AUTO_LENGTH, &name);
    if (owner->queue != NULL ||
        napi_create_reference(env, given[0], 1, &owner->dispatcher) != napi_ok ||
        napi_create_threadsafe_function(env, NULL, NULL, name, 0, 1, NULL, NULL, owner, deliver,
                                        &owner->queue) != napi_ok ||
        napi_unref_threadsafe_function(env, owner->queue) != napi_ok ||
        napi_add_env_cleanup_hook(env, close_environment, owner) != napi_ok)
        return fail(env, "the addon could not start");
    return NULL;
}

/* A thread of JavaScript that ends closes its addons, and the threads of
 * this one go on for a while: its code stays. */
static void stay_loaded(void) {
#ifdef _WIN32
    HMODULE self;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                       (LPCWSTR)(void *)&jobs_lock, &self);
#else
    Dl_info self;
    if (dladdr((void *)&jobs_lock, &self) != 0)
        dlopen(self.dli_fname, RTLD_NOW | RTLD_NODELETE | RTLD_NOLOAD);
#endif
}

NAPI_MODULE_INIT(/* napi_env env, napi_value exports */) {
#ifdef _WIN32
    if (!find_node_api()) return NULL;
#endif
    stay_loaded();
    struct environment *owner = calloc(1, sizeof *owner);
    if (owner == NULL) return fail(env, "out of memory");
#ifdef _WIN32
    InitializeSRWLock(&owner->lock);
    InitializeConditionVariable(&owner->answered);
#else
    pthread_mutex_init(&owner->lock, NULL);
    pthread_cond_init(&owner->answered, NULL);
#endif
    owner->references = 1;
    const struct {
        const char *name;
        napi_callback function;
    } functions[] = {
        {"functions", js_functions}, {"listen", js_listen},     {"open", js_open},
        {"symbol", js_symbol},       {"privileged", js_privileged},
        {"call", js_call},           {"start", js_start},
        {"hold", js_hold},           {"drop", js_drop},         {"callback", js_callback},
        {"callbacks", js_callbacks}, {"slot", js_slot},         {"unslot", js_unslot},
        {"release", js_release},     {"answer", js_answer},     {"address", js_address},
        {"memory", js_memory},       {"done", js_done},         {"read", js_read},           {"write", js_write},       {"text", js_text},
        {"kept", js_kept},
    };
    for (size_t i = 0; i < sizeof functions / sizeof *functions; i++) {
        napi_value function = NULL;
        if (napi_create_function(env, functions[i].name, NAPI_AUTO_LENGTH, functions[i].function,
                                 owner, &function) != napi_ok ||
            napi_set_named_property(env, exports, functions[i].name, function) != napi_ok)
            return fail(env, "the addon could not start");
    }
    return exports;
}
