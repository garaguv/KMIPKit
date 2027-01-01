/*
 * The common tests (common_cases.c) of rotating a key or a pair in one call, with a
 * client and with an asynchronous pool. tests/c.rs says the environment: that of
 * common_purge.c.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cases.h"
#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

#define ID 128

/* What a rotation ended in: what is kept of what it did, or of its error. */
struct ended {
    _Atomic int done;
    kmip_status status;
    bool is_pair, messages;
    char key[ID], public_key[ID], old[ID], old_public[ID], kinds[64];
    uint32_t state, public_state, old_state, old_public_state;
    char text[4096], steps[64], of[ID];
    bool interrupted, may_repeat;
    uint32_t during;
    size_t left;
    struct {
        bool sure, known;
        uint32_t type;
        char name[ID];
    } each[2];
};

/* The server of one way, and what reaches it. */
struct way {
    kmip_client *client;
    kmip_async_pool *pool; /* null: with the client */
};

static void keep_id(char kept[ID], const kmip_id *id)
{
    snprintf(kept, ID, "%s", id->text == NULL ? "" : id->text);
}

static void ended_in(void *user, kmip_status status, const void *response,
                     const kmip_error *error)
{
    struct ended *ended = user;
    if (status == KMIP_STATUS_OK) {
        const kmip_rotated_key *rotated = response;
        ended->is_pair = rotated->is_pair;
        keep_id(ended->key, &rotated->unique_identifier);
        keep_id(ended->public_key, &rotated->public_key);
        keep_id(ended->old, &rotated->replaced);
        keep_id(ended->old_public, &rotated->replaced_public_key);
        ended->state = rotated->state;
        ended->public_state = rotated->public_state;
        ended->old_state = rotated->replaced_state;
        ended->old_public_state = rotated->replaced_public_state;
        ended->messages = true;
        for (size_t each = 0; each < rotated->problems.count; each++) {
            const kmip_key_problem *problem = &rotated->problems.items[each];
            const size_t at = strlen(ended->kinds);
            snprintf(ended->kinds + at, sizeof ended->kinds - at, "%s%u", at == 0 ? "" : ",",
                     (unsigned)problem->kind);
            ended->messages = ended->messages && problem->size == sizeof *problem &&
                              (strstr(problem->message, ended->key) != NULL ||
                               strstr(problem->message, ended->old) != NULL);
        }
    } else {
        snprintf(ended->text, sizeof ended->text, "%s", kmip_error_message(error));
        const kmip_error_values *values = kmip_error_get_values(error);
        if (values != NULL) {
            ended->interrupted = values->interrupted;
            ended->may_repeat = values->may_repeat;
            ended->during = values->during;
            ended->left = values->left.count;
            if (values->done.count == 1) {
                const kmip_done *done = values->done.items;
                snprintf(ended->steps, sizeof ended->steps, "%u:%s", (unsigned)done->operation,
                         done->sure ? "yes" : "no");
                keep_id(ended->of, &done->object);
            }
            for (size_t at = 0; at < values->left.count && at < 2; at++) {
                const kmip_left *left = &values->left.items[at];
                ended->each[at].sure = left->sure;
                ended->each[at].known = left->has_object;
                ended->each[at].type = left->object_type;
                snprintf(ended->each[at].name, ID, "%s", left->name == NULL ? "" : left->name);
            }
        }
    }
    ended->status = status;
    ended->done = 1;
}

static void wait_for_it(struct ended *ended)
{
    for (int left = 1000; !ended->done && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    CHECK(ended->done);
}

static struct ended rotate(const struct way *way, const kmip_id *key)
{
    struct ended ended = {0};
    if (way->pool != NULL) {
        CHECK(kmip_async_rotate_key(way->pool, key, NULL, ended_in, &ended, NULL) ==
              KMIP_STATUS_OK);
        wait_for_it(&ended);
        return ended;
    }
    kmip_rotated_key rotated = KMIP_ROTATED_KEY_INIT;
    kmip_error *error = NULL;
    const kmip_status status = kmip_rotate_key(way->client, key, NULL, &rotated, &error);
    ended_in(&ended, status, &rotated, error);
    kmip_error_free(error);
    kmip_response_free(&rotated);
    return ended;
}

/* The port of the next server of `script`. */
static uint16_t script(const char *script)
{
    static char all[8192];
    if (all[0] == '\0') {
        snprintf(all, sizeof all, " %s", getenv("KMIP_TEST_SCRIPTS"));
    }
    char wanted[128];
    snprintf(wanted, sizeof wanted, " %s=", script);
    char *found = strstr(all, wanted);
    if (found == NULL) {
        fprintf(stderr, "no more servers of %s\n", script);
        exit(2);
    }
    found[1] = '.'; /* taken */
    return (uint16_t)atoi(found + strlen(wanted));
}

static struct way open_way(const char *of, bool asynchronous)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = script(of);
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version =
        strncmp(of, "rotates-3.0", 11) == 0 ? KMIP_VERSION_3_0 : KMIP_VERSION_2_1;
    struct way way = {0};
    if (asynchronous) {
        CHECK(kmip_async_pool_new(&options, 1, NULL, &way.pool, NULL) == KMIP_STATUS_OK);
        options.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP; /* of who looks */
    }
    CHECK(kmip_connect(&options, &way.client, NULL) == KMIP_STATUS_OK);
    return way;
}

static void close_way(struct way *way)
{
    kmip_async_pool_free(way->pool);
    kmip_client_free(way->client);
}

/* An hour ago: what has it is *Active*. */
static void active(kmip_attributes *attributes)
{
    kmip_attributes_add_item(attributes, kmip_item_date_time(KMIP_TAG_ACTIVATION_DATE,
                                                             (int64_t)time(NULL) - 3600));
}

static kmip_id make_key(const struct way *way, char id[ID], bool is_active, bool stopped)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT);
    kmip_attributes_add_item(attributes, kmip_item_name("rotated"));
    if (is_active) {
        active(attributes);
    }
    if (stopped) {
        kmip_attributes_add_item(attributes, kmip_item_date_time(KMIP_TAG_PROTECT_STOP_DATE, 1));
    }
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    kmip_create_response key = KMIP_CREATE_RESPONSE_INIT;
    CHECK(kmip_create(way->client, &create, &key, NULL) == KMIP_STATUS_OK);
    keep_id(id, &key.unique_identifier);
    kmip_response_free(&key);
    kmip_attributes_free(attributes);
    return (kmip_id){.text = id};
}

static void make_pair(const struct way *way, char private_id[ID], char public_id[ID])
{
    kmip_attributes *common = kmip_attributes_new();
    kmip_attributes *private_key = kmip_attributes_new();
    kmip_attributes *public_key = kmip_attributes_new();
    active(common);
    kmip_attributes_add_item(private_key, kmip_item_name("rotated"));
    kmip_attributes_add_item(public_key, kmip_item_name("rotated-public"));
    kmip_create_key_pair_request create = KMIP_CREATE_KEY_PAIR_REQUEST_INIT;
    CHECK(kmip_create_key_pair_request_set_ec(&create, common, private_key, public_key,
                                              KMIP_RECOMMENDED_CURVE_P_256, KMIP_KEY_PURPOSE_SIGN,
                                              NULL) == KMIP_STATUS_OK);
    kmip_create_key_pair_response pair = KMIP_CREATE_KEY_PAIR_RESPONSE_INIT;
    CHECK(kmip_create_key_pair(way->client, &create, &pair, NULL) == KMIP_STATUS_OK);
    keep_id(private_id, &pair.private_key_unique_identifier);
    keep_id(public_id, &pair.public_key_unique_identifier);
    kmip_response_free(&pair);
    kmip_attributes_free(common);
    kmip_attributes_free(private_key);
    kmip_attributes_free(public_key);
}

/* The key that a line rotates, or the private one of its pair. */
static kmip_id old_of(const struct way *way, const char *script, char id[ID])
{
    char public_id[ID];
    if (strstr(script, "ReKeyKeyPair") == NULL) {
        return make_key(way, id, true, false);
    }
    make_pair(way, id, public_id);
    return (kmip_id){.text = id};
}

/* What is left is the new key, or both of a pair, with the names of the old ones. */
static void are_left(const struct ended *ended, const char *script)
{
    const bool pair = strstr(script, "ReKeyKeyPair") != NULL;
    CHECK(ended->left == (pair ? 2 : 1));
    CHECK(ended->each[0].type ==
          (pair ? KMIP_OBJECT_TYPE_PRIVATE_KEY : KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
    CHECK(strcmp(ended->each[0].name, "rotated") == 0);
    if (pair) {
        CHECK(ended->each[1].type == KMIP_OBJECT_TYPE_PUBLIC_KEY);
        CHECK(strcmp(ended->each[1].name, "rotated-public") == 0);
    }
}

static void takes_the_place(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        char id[ID];
        const kmip_id old = make_key(&way, id, true, false);
        const struct ended first = rotate(&way, &old);
        const kmip_id name = {.kind = KMIP_ID_NAME, .text = "rotated"};
        const struct ended second = rotate(&way, &name);
        CHECK(strcmp(first.old, id) == 0 && strcmp(first.key, id) != 0);
        CHECK(first.key[0] != '\0' && strcmp(second.old, first.key) == 0);
        for (int each = 0; each < 2; each++) {
            const struct ended *rotated = each == 0 ? &first : &second;
            CHECK(rotated->status == KMIP_STATUS_OK && rotated->kinds[0] == '\0');
            CHECK(rotated->state == KMIP_STATE_ACTIVE && rotated->old_state == KMIP_STATE_ACTIVE);
            CHECK(!rotated->is_pair && rotated->public_state == 0);
        }
        close_way(&way);
    }
}

static void of_a_pair(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        char private_id[ID], public_id[ID];
        make_pair(&way, private_id, public_id);
        const struct ended rotated = rotate(&way, &(kmip_id){.text = private_id});
        CHECK(rotated.status == KMIP_STATUS_OK && rotated.kinds[0] == '\0' && rotated.is_pair);
        CHECK(strcmp(rotated.old, private_id) == 0 && strcmp(rotated.old_public, public_id) == 0);
        CHECK(strcmp(rotated.key, private_id) != 0 && strcmp(rotated.key, public_id) != 0);
        CHECK(strcmp(rotated.public_key, public_id) != 0);
        CHECK(strcmp(rotated.public_key, rotated.key) != 0);
        CHECK(rotated.state == KMIP_STATE_ACTIVE && rotated.public_state == KMIP_STATE_ACTIVE);
        CHECK(rotated.old_state == KMIP_STATE_ACTIVE);
        CHECK(rotated.old_public_state == KMIP_STATE_ACTIVE);
        close_way(&way);
    }
}

static void problems(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        char id[ID];
        const kmip_id old = make_key(&way, id, true, false);
        const struct ended rotated = rotate(&way, &old);
        CHECK(rotated.status == KMIP_STATUS_OK && rotated.messages);
        CHECK(strcmp(rotated.kinds[0] == '\0' ? "-" : rotated.kinds, row->field[1]) == 0);
        CHECK(rotated.state == (uint32_t)atoi(row->field[2])); /* `-` is 0 */
        close_way(&way);
    }
}

static void refused(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way("rotates", asynchronous);
        const char *what = row->field[0];
        char id[ID], other[ID];
        kmip_id key = {.kind = KMIP_ID_NAME, .text = "nothing"};
        if (strcmp(what, "pre-active") == 0) {
            key = make_key(&way, id, false, false);
        } else if (strcmp(what, "stopped") == 0) {
            key = make_key(&way, id, true, true);
        } else if (strcmp(what, "public") == 0) {
            make_pair(&way, other, id);
            key = (kmip_id){.text = id};
        } else if (strcmp(what, "several") == 0) {
            make_key(&way, id, true, false);
            make_key(&way, other, true, false);
            key.text = "rotated";
        }
        char words[2 * ID];
        snprintf(words, sizeof words, "%.*s", ID - 1, row->field[1]);
        for (char *each = words; *each != '\0'; each++) {
            *each = *each == '_' ? ' ' : *each;
        }
        if (strcmp(what, "replaced") == 0) {
            key = make_key(&way, id, true, false);
            const size_t at = strlen(words);
            snprintf(words + at, sizeof words - at, " %s", rotate(&way, &key).key);
        }
        const struct ended ended = rotate(&way, &key);
        CHECK(ended.status == KMIP_STATUS_REFUSED && !ended.interrupted);
        CHECK(strstr(ended.text, words) != NULL);
        close_way(&way);
    }
}

static void without_an_answer(const row *row)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way(row->field[0], asynchronous);
        char id[ID];
        const kmip_id old = old_of(&way, row->field[0], id);
        const struct ended ended = rotate(&way, &old);
        CHECK(ended.status != KMIP_STATUS_OK && ended.interrupted && !ended.may_repeat);
        CHECK(ended.during == (uint32_t)atoi(row->field[1]));
        CHECK(strcmp(ended.steps, row->field[2]) == 0 && strcmp(ended.of, id) == 0);
        are_left(&ended, row->field[0]);
        for (size_t at = 0; at < ended.left && at < 2; at++) {
            CHECK(strcmp(ended.each[at].sure ? "yes" : "no", row->field[3]) == 0);
            CHECK(strcmp(ended.each[at].known ? "yes" : "no", row->field[4]) == 0);
        }
        close_way(&way);
    }
}

/* Whether the key has no name: the new one took it. */
static bool has_no_name(const struct way *way, const kmip_id *key)
{
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier = *key;
    kmip_item *name = kmip_item_attribute_reference(KMIP_TAG_NAME);
    const kmip_item *references[] = {name};
    request.attribute_references = (kmip_item_list){references, 1};
    kmip_get_attributes_response response = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    CHECK(kmip_get_attributes(way->client, &request, &response, NULL) == KMIP_STATUS_OK);
    const bool none = kmip_attributes_get(response.attributes, KMIP_TAG_NAME) == NULL;
    kmip_response_free(&response);
    kmip_item_free(name);
    return none;
}

static void cancelled(const row *row)
{
    struct way way = open_way(row->field[0], true);
    char id[ID];
    const kmip_id old = old_of(&way, row->field[0], id);
    struct ended ended = {0};
    CHECK(kmip_async_rotate_key(way.pool, &old, NULL, ended_in, &ended, NULL) == KMIP_STATUS_OK);
    for (int left = 1000; !has_no_name(&way, &old) && left > 0; left--) {
        nanosleep(&(struct timespec){.tv_nsec = 5000000}, NULL);
    }
    CHECK(kmip_async_pool_cancel(way.pool, &ended) == 1);
    wait_for_it(&ended);
    CHECK(ended.status == KMIP_STATUS_CANCELLED && ended.interrupted);
    CHECK(strcmp(ended.steps, row->field[1]) == 0);
    are_left(&ended, row->field[0]);
    CHECK(!ended.each[0].sure && !ended.each[1].sure);
    CHECK(strstr(ended.text, "before it was sent") == NULL);
    close_way(&way);
}

static void common_rotate_key_takes_the_place_of_the_old(void)
{
    rows("rotate_key_takes_the_place_of_the_old", takes_the_place);
}

static void common_rotate_key_of_a_pair(void)
{
    rows("rotate_key_of_a_pair", of_a_pair);
}

static void common_rotate_key_says_the_problems(void)
{
    rows("rotate_key_says_the_problems", problems);
}

static void common_rotate_key_refused_before(void)
{
    rows("rotate_key_refused_before", refused);
}

static void common_rotate_key_without_an_answer(void)
{
    rows("rotate_key_without_an_answer", without_an_answer);
}

static void common_rotate_key_cancelled_says_what_was_done(void)
{
    rows("rotate_key_cancelled_says_what_was_done", cancelled);
}

/* The rotation was done, and C cannot hold an identifier of its answer: what was done is
 * said all the same, with the identifier that it can. */
static void what_c_cannot_hold_is_told(void)
{
    for (int asynchronous = 0; asynchronous < 2; asynchronous++) {
        struct way way = open_way("rotates,ZeroByte", asynchronous);
        char private_id[ID], public_id[ID];
        make_pair(&way, private_id, public_id);
        const struct ended ended = rotate(&way, &(kmip_id){.text = private_id});
        CHECK(ended.status == KMIP_STATUS_INVALID_RESPONSE);
        CHECK(ended.interrupted && !ended.may_repeat);
        CHECK(strcmp(ended.steps, "29:yes") == 0 && strcmp(ended.of, private_id) == 0);
        CHECK(ended.left == 2);
        CHECK(ended.each[0].sure && ended.each[0].known);
        CHECK(ended.each[1].sure && !ended.each[1].known);
        CHECK(ended.each[1].type == KMIP_OBJECT_TYPE_PUBLIC_KEY);
        CHECK(strstr(ended.text, "public\\0key") != NULL);
        CHECK(strstr(ended.text, "do not rotate again") != NULL);
        close_way(&way);
    }
}

static void what_is_wrong_is_refused(void)
{
    struct way way = open_way("rotates", true);
    const kmip_id key = {.text = "none"};
    kmip_rotated_key rotated = KMIP_ROTATED_KEY_INIT, small = {0};
    CHECK(kmip_rotate_key(NULL, &key, NULL, &rotated, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_rotate_key(way.client, NULL, NULL, &rotated, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_rotate_key(way.client, &key, NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_rotate_key(way.client, &key, NULL, &small, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_rotate_key(way.client, &key, NULL, &rotated, NULL) == KMIP_STATUS_SERVER);
    CHECK(kmip_async_rotate_key(way.pool, &key, NULL, NULL, NULL, NULL) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_response_free(&rotated);
    close_way(&way);
}

int main(void)
{
    (void)unhex; /* of cases.h: no line here has bytes */
    common_rotate_key_takes_the_place_of_the_old();
    common_rotate_key_of_a_pair();
    common_rotate_key_says_the_problems();
    common_rotate_key_refused_before();
    common_rotate_key_without_an_answer();
    common_rotate_key_cancelled_says_what_was_done();
    what_c_cannot_hold_is_told();
    what_is_wrong_is_refused();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    puts("ok");
    return 0;
}
