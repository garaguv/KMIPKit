/*
 * One guard for an asynchronous pool: the hook is in the options of the
 * pool, so every request goes through the same policy on whatever
 * connection it leaves, and a key is made by recipe without blocking the
 * thread that asks. The policy is docs/agility/samples/payments.yaml. The
 * server is named as for every example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_async
 */

#include "agility_common.h"

/* What the main thread waits on: an answer, which arrives on the thread of
 * the pool. */
struct answer {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    bool arrived;
    kmip_status status;
    /* Copies: what a completion function is given lives only during it. */
    kmip_error *error;
    kmip_id id;
};

static void arrived(struct answer *answer, kmip_status status, kmip_id id, const kmip_error *error)
{
    pthread_mutex_lock(&answer->lock);
    answer->arrived = true;
    answer->status = status;
    answer->id = id.text != NULL ? common_copy_id(id) : id;
    answer->error = error != NULL ? kmip_error_clone(error) : NULL;
    pthread_cond_signal(&answer->changed);
    pthread_mutex_unlock(&answer->lock);
}

static void on_created(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    const kmip_create_response *created = response;
    arrived(user, status, status == KMIP_STATUS_OK ? created->unique_identifier : (kmip_id){0},
            error);
}

/* Of what has nothing to give: that it was done, or why not. */
static void on_done(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    (void)response;
    arrived(user, status, (kmip_id){0}, error);
}

/* Waits for the answer to what was sent, if `sent` says it was: the
 * identifier of the object made, if one was, and the error, are the
 * caller's to free. */
static kmip_status wait_for(struct answer *answer, kmip_status sent, kmip_id *id,
                            kmip_error **error)
{
    if (sent != KMIP_STATUS_OK) {
        return sent; /* the completion function is never called */
    }
    pthread_mutex_lock(&answer->lock);
    while (!answer->arrived) {
        pthread_cond_wait(&answer->changed, &answer->lock);
    }
    answer->arrived = false;
    *id = answer->id;
    *error = answer->error;
    kmip_status status = answer->status;
    pthread_mutex_unlock(&answer->lock);
    return status;
}

/* [create] */
/* Asks the pool for the key the recipe says, which the guard writes: the
 * request kmip_agility_create_key sends on a client, here without waiting. */
static kmip_status create_by_recipe(const kmip_async_pool *pool, const kmip_agility_guard *guard,
                                    const char *recipe, const char *name, struct answer *answer,
                                    kmip_error **error)
{
    kmip_agility_key_request made = KMIP_AGILITY_KEY_REQUEST_INIT;
    kmip_agility_error *problem = NULL;
    kmip_status status = kmip_agility_guard_key_request(
        guard, recipe, name, kmip_async_pool_version(pool), &made, &problem);
    if (status != KMIP_STATUS_OK) {
        agility_failed(problem);
        return status;
    }
    /* The recipe is of one object, so `attributes` is the whole list: an
     * Attributes structure in TTLV. */
    kmip_item *structure = NULL;
    status = kmip_item_decode(KMIP_ENCODING_TTLV, made.attributes, made.attributes_len, NULL,
                              &structure, error);
    kmip_attributes *attributes = kmip_attributes_new();
    for (size_t index = 0; index < kmip_item_count(structure); index++) {
        if (!kmip_attributes_add_item(attributes, kmip_item_clone(kmip_item_at(structure, index)))) {
            status = KMIP_STATUS_INTERNAL; /* never a key without all the recipe says */
        }
    }
    if (status == KMIP_STATUS_OK) {
        kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
        request.object_type = made.object_type;
        request.attributes = attributes;
        /* Read before the call returns: all of it can go. */
        status = kmip_async_create(pool, &request, on_created, answer, error);
    }
    kmip_attributes_free(attributes);
    kmip_item_free(structure);
    kmip_agility_key_request_free(&made);
    return status;
}
/* [/create] */

/* [rotated] */
/* The end of the rotation, on the thread of the pool: the new key, or why there is none. */
static void on_rotated(void *user, kmip_status status, kmip_agility_step *done,
                       const kmip_agility_error *agility_error, const kmip_error *error)
{
    if (agility_error != NULL) {
        fprintf(stderr, "%s\n", kmip_agility_error_message(agility_error));
    }
    if (done->problems != 0) {
        fprintf(stderr, "the new key has problems: %s\n", done->json);
    }
    arrived(user, status, done->unique_identifier, error);
}
/* [/rotated] */

static kmip_status example(const kmip_async_pool *pool, const kmip_agility_guard *guard,
                           struct answer *answer, kmip_error **error)
{
    /* [async] */
    char name[96];
    common_unique_name(name, sizeof name, "async-dek");
    kmip_id key = {0};
    kmip_status status = create_by_recipe(pool, guard, "payments-dek", name, answer, error);
    status = wait_for(answer, status, &key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    printf("made %s as the recipe payments-dek says\n", key.text);

    /* Another request, on any connection of the pool: the same policy
     * refuses a DES key, and nothing is sent. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request legacy = KMIP_CREATE_REQUEST_INIT;
    status = kmip_create_request_set_symmetric_key(&legacy, attributes,
                                                   KMIP_CRYPTOGRAPHIC_ALGORITHM_DES, 64, KMIP_KEY_PURPOSE_ENCRYPT, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_async_create(pool, &legacy, on_created, answer, error);
    }
    kmip_id made = {0};
    status = wait_for(answer, status, &made, error);
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused: %s\n", kmip_error_message(*error));
        kmip_error_free(*error);
        *error = NULL;
        status = KMIP_STATUS_OK;
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the policy did not refuse %s\n", made.text);
        status = KMIP_STATUS_INTERNAL;
    }
    /* [/async] */
    kmip_attributes_free(attributes);

    kmip_id newer = {0};
    if (status == KMIP_STATUS_OK) {
        kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
        activate.unique_identifier = key;
        status = kmip_async_activate(pool, &activate, on_done, answer, error);
        status = wait_for(answer, status, &newer, error);
    }
    if (status == KMIP_STATUS_OK) {
        /* [rotate] */
        /* The key gets new material, and the new one its name: several
         * requests, and none of them has this thread waiting. */
        kmip_agility_task task = KMIP_AGILITY_TASK_INIT;
        task.kind = KMIP_AGILITY_TASK_ROTATE;
        task.recipe = "payments-dek";
        task.name = name;
        /* It stays where it is until on_rotated is called. */
        kmip_agility_async rotation = {.completion = on_rotated, .user = answer};
        kmip_agility_error *problem = NULL;
        status = kmip_agility_run_async(pool, guard, &task, &rotation, &problem);
        if (problem != NULL) {
            agility_failed(problem);
        }
        status = wait_for(answer, status, &newer, error);
        /* [/rotate] */
        if (status == KMIP_STATUS_OK) {
            printf("the name leads to another key: %s\n",
                   strcmp(newer.text, key.text) != 0 ? "yes" : "no");
        }
    }

    /* All are removed, whatever happened. */
    kmip_item *reason = common_revocation_reason(NULL);
    const kmip_id left[] = {key, made, newer};
    for (size_t index = 0; index < sizeof left / sizeof left[0]; index++) {
        if (left[index].text != NULL) {
            kmip_id none = {0};
            kmip_error *failure = NULL;
            kmip_status retired =
                kmip_async_retire(pool, &left[index], reason, 0, on_done, answer, &failure);
            retired = wait_for(answer, retired, &none, &failure);
            if (retired != KMIP_STATUS_OK) {
                common_print_error(retired, failure);
                kmip_error_free(failure);
            }
            common_free_id(left[index]);
        }
    }
    kmip_item_free(reason);
    return status;
}

int main(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_policy_from_file(AGILITY_SAMPLE, &policy, &problem) != KMIP_STATUS_OK) {
        return agility_failed(problem);
    }
    kmip_agility_guard *guard = NULL;
    kmip_status made = kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    kmip_agility_policy_free(policy); /* the guard has its own copy */
    if (made != KMIP_STATUS_OK) {
        return agility_failed(problem);
    }

    struct answer answer = {.arrived = false};
    pthread_mutex_init(&answer.lock, NULL);
    pthread_cond_init(&answer.changed, NULL);
    /* [pool] */
    /* Every connection the pool opens asks this guard. */
    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_async_pool *pool = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_async_pool_new(&options, 2, NULL, &pool, &error);
    /* [/pool] */
    if (status == KMIP_STATUS_OK) {
        status = example(pool, guard, &answer, &error);
    }
    /* The pool first: its thread asks the guard. */
    kmip_async_pool_free(pool);
    kmip_agility_guard_free(guard);
    pthread_cond_destroy(&answer.changed);
    pthread_mutex_destroy(&answer.lock);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
