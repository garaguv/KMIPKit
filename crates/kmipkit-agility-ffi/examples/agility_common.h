/*
 * What the examples of crypto-agility share, besides common.h: the files of
 * the policies, and a central server with a program that listens to it. Not
 * an example itself.
 */

#ifndef KMIPKIT_EXAMPLES_AGILITY_COMMON_H
#define KMIPKIT_EXAMPLES_AGILITY_COMMON_H

#include "common.h"

#include "kmipkit_agility.h"

/* The policy of the examples: they run from the root of the repository. */
#define AGILITY_SAMPLE "docs/agility/samples/payments.yaml"

/* The text of a file, for the caller to free; null if it cannot be read or
 * is of 64 KiB or more. */
static inline char *agility_read(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    char *text = calloc(1, 65537);
    if (text != NULL) {
        size_t read = fread(text, 1, 65536, file);
        if (read == 65536 || ferror(file)) {
            free(text);
            text = NULL;
        }
    }
    fclose(file);
    return text;
}

/*
 * Puts `text` in `file` of the folder as a whole: written apart, then
 * renamed over the old one, so that a store never reads half a policy.
 * Windows refuses that while someone reads the old one: it is tried again
 * for a second. If it cannot, says so and gives false. A null text, which
 * agility_read or agility_replaced could not give, is false too.
 */
static inline bool agility_write(const char *folder, const char *file, const char *text)
{
    if (text == NULL) {
        return false;
    }
    char temporary[4096];
    char path[4096];
    int length = snprintf(temporary, sizeof temporary, "%s/.%s.new", folder, file);
    snprintf(path, sizeof path, "%s/%s", folder, file);
    FILE *opened = length > 0 && (size_t)length < sizeof temporary ? fopen(temporary, "wb") : NULL;
    bool written = opened != NULL && fputs(text, opened) >= 0;
    written = opened != NULL && fclose(opened) == 0 && written;
    bool renamed = written && portable_replace(temporary, path) == 0;
    for (int tries = 0; written && !renamed && tries < 100; tries++) {
        portable_sleep(10);
        renamed = portable_replace(temporary, path) == 0;
    }
    if (!renamed) {
        fprintf(stderr, "error: %s/%s cannot be written\n", folder, file);
        if (opened != NULL) {
            remove(temporary);
        }
        return false;
    }
    return true;
}

/* `text` with `from` replaced by `to`, once, for the caller to free; null
 * if `text` is null or, which it says, does not have it. */
static inline char *agility_replaced(const char *text, const char *from, const char *to)
{
    const char *at = text != NULL ? strstr(text, from) : NULL;
    if (at == NULL) {
        if (text != NULL) {
            fprintf(stderr, "error: the policy does not say %s\n", from);
        }
        return NULL;
    }
    size_t before = (size_t)(at - text);
    size_t after = strlen(at + strlen(from));
    char *result = calloc(1, before + strlen(to) + after + 1);
    if (result != NULL) {
        memcpy(result, text, before);
        memcpy(result + before, to, strlen(to));
        memcpy(result + before + strlen(to), at + strlen(from), after);
    }
    return result;
}

/* Says what went wrong in this library, and frees it. */
static inline int agility_failed(kmip_agility_error *problem)
{
    const char *why = kmip_agility_error_message(problem);
    fprintf(stderr, "error: %s\n", why != NULL ? why : "no details");
    kmip_agility_error_free(problem);
    return EXIT_FAILURE;
}

/* A variable of the environment that must be set; the program ends if not. */
static inline const char *agility_required(const char *name)
{
    const char *value = common_variable(name);
    if (value == NULL) {
        fprintf(stderr, "error: %s is not set\n", name);
        exit(EXIT_FAILURE);
    }
    return value;
}

/* The client of the KMS, whose every request goes through the guard. */
static inline kmip_status agility_connect(kmip_agility_guard *guard, kmip_client **client,
                                          kmip_error **error)
{
    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    return kmip_connect(&options, client, error);
}

/* The kind of a change, in a word. */
static inline const char *agility_change_name(uint32_t kind)
{
    switch (kind) {
    case KMIP_AGILITY_CHANGE_APPLIED:
        return "Applied";
    case KMIP_AGILITY_CHANGE_INVALID:
        return "Invalid";
    case KMIP_AGILITY_CHANGE_UNAVAILABLE:
        return "Unavailable";
    case KMIP_AGILITY_CHANGE_AVAILABLE:
        return "Available";
    case KMIP_AGILITY_CHANGE_DEPRECATED:
        return "Deprecated";
    case KMIP_AGILITY_CHANGE_WITHDRAWN:
        return "Withdrawn";
    case KMIP_AGILITY_CHANGE_KEPT:
        return "Kept";
    default:
        return "a kind of a later library";
    }
}

/* A change a store told, copied: what the listener is given is lent. */
struct agility_told_change {
    uint32_t kind;
    char policy[96];
    char message[512];
};

/* The changes a store told, in order, from its thread to the program's. */
struct agility_told {
    pthread_mutex_t lock;
    size_t count;
    size_t taken;
    struct agility_told_change changes[16];
};

/* The listener that keeps them: `user` is the struct agility_told. */
static inline void agility_tell(void *user, const kmip_agility_change *change)
{
    struct agility_told *told = user;
    pthread_mutex_lock(&told->lock);
    /* shortcut: 16 changes, more than any example sees; a real program
     * needs a queue that grows. */
    if (told->count < sizeof told->changes / sizeof told->changes[0]) {
        struct agility_told_change *kept = &told->changes[told->count++];
        kept->kind = change->kind;
        snprintf(kept->policy, sizeof kept->policy, "%s", change->policy);
        snprintf(kept->message, sizeof kept->message, "%s", change->message);
    }
    pthread_mutex_unlock(&told->lock);
}

/* Waits for the next change, 10 seconds at most; false if none came. */
static inline bool agility_next_change(struct agility_told *told, struct agility_told_change *change)
{
    for (int tries = 0; tries < 200; tries++) {
        pthread_mutex_lock(&told->lock);
        bool came = told->taken < told->count;
        if (came) {
            *change = told->changes[told->taken++];
        }
        pthread_mutex_unlock(&told->lock);
        if (came) {
            return true;
        }
        portable_sleep(50);
    }
    fprintf(stderr, "error: the store told nothing in 10 seconds\n");
    return false;
}

/* A central server, and the program that listens to it. */
struct agility_service {
    kmip_agility_central *central;
    kmip_agility_store *store;
    kmip_agility_guard *guard;
    struct agility_told told;
};

/* Ends it; also one that did not start whole. */
static inline void agility_service_stop(struct agility_service *service)
{
    kmip_agility_guard_free(service->guard);
    kmip_agility_store_free(service->store);
    kmip_agility_central_free(service->central);
    pthread_mutex_destroy(&service->told.lock);
}

/*
 * Starts a central server of `folder` on a free port, which reads it five
 * times a second, and a store that reads from it and listens to it, with a
 * guard that enforces: central.c does it step by step. Whether it started;
 * ended with agility_service_stop anyway.
 */
static inline bool agility_service_start(struct agility_service *service, const char *folder)
{
    memset(service, 0, sizeof *service);
    pthread_mutex_init(&service->told.lock, NULL);

    kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    options.folder = folder;
    options.certificate_file = agility_required("CENTRAL_CERT");
    options.key_file = agility_required("CENTRAL_KEY");
    options.ca_file = agility_required("KMIP_CA");
    options.address = "127.0.0.1:0";
    options.every_ms = 200;
    kmip_agility_error *problem = NULL;
    kmip_status status = kmip_agility_central_start(&options, &service->central, &problem);

    kmip_agility_source *source = NULL;
    if (status == KMIP_STATUS_OK) {
        kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
        connection.host = "localhost";
        connection.port = kmip_agility_central_port(service->central);
        connection.ca_file = agility_required("KMIP_CA");
        connection.certificate_file = agility_required("KMIP_CERT");
        connection.key_file = agility_required("KMIP_KEY");
        status = kmip_agility_source_central(&connection, &source, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, NULL, &service->store, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(service->store, KMIP_AGILITY_MODE_ENFORCE,
                                          &service->guard, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_on_change(service->store, agility_tell, &service->told, &problem);
    }
    if (status != KMIP_STATUS_OK) {
        agility_failed(problem);
        return false;
    }
    /* The program listens once the server says it is connected. */
    for (int tries = 0; tries < 100; tries++) {
        char *json = NULL;
        bool connected = kmip_agility_central_status(service->central, &json, NULL) == KMIP_STATUS_OK
                         && strstr(json, "\"connected\": true") != NULL;
        kmip_agility_string_free(json);
        if (connected) {
            return true;
        }
        portable_sleep(100);
    }
    fprintf(stderr, "error: the program does not listen\n");
    return false;
}

#endif /* KMIPKIT_EXAMPLES_AGILITY_COMMON_H */
