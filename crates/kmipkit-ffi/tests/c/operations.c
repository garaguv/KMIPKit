/*
 * Every operation, with every field: each request is built from
 * tests/operations.txt, sent to a server that compares it with the bytes that
 * Rust writes (`serve_operations`), and its answer read field by field.
 * tests/c.rs says the environment: KMIP_TEST_LISTS is where the list is,
 * KMIP_TEST_PORT the server and KMIP_TEST_CA, _CERT and _KEY the certificates.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static _Atomic int failures = 0;

/* ---- the operations of the library ---- */

/* A field of a structure: its name, the type C gives it and its place. */
struct field {
    const char *name;
    const char *type;
    size_t offset;
};

/* An operation: its name in Rust, its structures and its functions. */
struct operation {
    const char *name;
    size_t request_size;
    const struct field *request;
    size_t response_size;
    const struct field *response;
    size_t extensions;
    kmip_status (*send)(kmip_client *, const void *, void *, kmip_error **);
    kmip_status (*add)(kmip_batch *, const void *, size_t *, kmip_error **);
    kmip_status (*get)(const kmip_batch_results *, size_t, void *, kmip_error **);
    kmip_status (*from_poll)(const kmip_poll_response *, uint32_t, void *, kmip_error **);
#ifndef KMIP_NO_ASYNC
    kmip_status (*start)(const kmip_async_pool *, const void *, kmip_completion, void *,
                         kmip_error **);
#endif
    uint32_t number;
};

#ifndef KMIP_NO_ASYNC
#define ASYNC_FUNCTION(snake)                                                 \
    static kmip_status start_##snake(const kmip_async_pool *pool,             \
        const void *request, kmip_completion done, void *user, kmip_error **error) \
    {                                                                         \
        return kmip_async_##snake(pool, request, done, user, error);          \
    }
#define START(snake) start_##snake,
#else
#define ASYNC_FUNCTION(snake)
#define START(snake)
#endif

/* That of Poll itself does not exist, and is not called. */
#define kmip_poll_from_poll(polled, version, response, error)                 \
    ((void)(polled), (void)(version), (void)(response), (void)(error),        \
     KMIP_STATUS_INVALID_ARGUMENT)

#define FUNCTIONS(snake)                                                      \
    static kmip_status send_##snake(kmip_client *client, const void *request, \
        void *response, kmip_error **error)                                   \
    {                                                                         \
        return kmip_##snake(client, request, response, error);                \
    }                                                                         \
    static kmip_status add_##snake(kmip_batch *batch, const void *request,    \
        size_t *receipt, kmip_error **error)                                  \
    {                                                                         \
        return kmip_batch_add_##snake(batch, request, receipt, error);        \
    }                                                                         \
    static kmip_status get_##snake(const kmip_batch_results *results,         \
        size_t receipt, void *response, kmip_error **error)                   \
    {                                                                         \
        return kmip_batch_get_##snake(results, receipt, response, error);     \
    }                                                                         \
    static kmip_status poll_##snake(const kmip_poll_response *polled,         \
        uint32_t version, void *response, kmip_error **error)                 \
    {                                                                         \
        return kmip_##snake##_from_poll(polled, version, response, error);    \
    }                                                                         \
    ASYNC_FUNCTION(snake)

#define OPERATION(name, snake, number)                                        \
    {#name, sizeof(kmip_##snake##_request), snake##_request,                  \
     sizeof(kmip_##snake##_response), snake##_response,                       \
     offsetof(kmip_##snake##_response, extensions), send_##snake,             \
     add_##snake, get_##snake, poll_##snake, START(snake) number}

#include "operations.inc"

/* ---- the list ---- */

/* `field` has the first word after it that is not of it. */
static char *next_word(char **rest)
{
    char *word = *rest;
    char *end = strchr(word, ' ');
    if (end == NULL) {
        *rest = word + strlen(word);
    } else {
        *end = '\0';
        *rest = end + 1;
    }
    return word;
}

#define LINES 32

/* A field with its value, as the list says it. */
struct line {
    const char *name;
    const char *value;
    const char *refused; /* if the version refuses it, what the error says */
};

/* What the list says of a request or of a response in some versions. */
struct sample {
    const char *operation;
    bool is_request;
    const char *versions;
    struct line lines[LINES];
    size_t count;
    const char *refused; /* the whole of it */
    const char *payload;
};

static struct sample *samples = NULL;
static size_t sample_count = 0;

/* The samples point into `text`, which is cut in words. */
static void read_list(char *text)
{
    struct sample *last = NULL;
    bool without = false;
    char *rest = NULL;
    for (char *line = strtok_r(text, "\r\n", &rest); line != NULL;
         line = strtok_r(NULL, "\r\n", &rest)) {
        if (line[0] == '#') {
            continue;
        }
        if (line[0] == '=') {
            last->payload = line + 2;
            continue;
        }
        if (line[0] == '[') {
            samples = realloc(samples, (sample_count + 1) * sizeof *samples);
            last = &samples[sample_count++];
            memset(last, 0, sizeof *last);
            line[strcspn(line, "]")] = '\0';
            line++;
            last->operation = next_word(&line);
            last->is_request = strcmp(next_word(&line), "request") == 0;
            last->versions = line;
        } else if (strncmp(line, "refused: ", 9) == 0) {
            if (without) {
                last->lines[last->count - 1].refused = line + 9;
            } else {
                last->refused = line + 9;
            }
            without = false;
        } else {
            without = strncmp(line, "without ", 8) == 0;
            line += without ? 8 : 0;
            if (last->count == LINES) {
                fprintf(stderr, "LINES is too small\n");
                exit(2);
            }
            struct line *field = &last->lines[last->count++];
            field->name = next_word(&line);
            (void)next_word(&line);
            field->value = line;
        }
    }
}

static const struct sample *sample_of(const char *operation, bool is_request, const char *version)
{
    for (size_t at = 0; at < sample_count; at++) {
        const struct sample *each = &samples[at];
        if (each->is_request == is_request && strcmp(each->operation, operation) == 0 &&
            strstr(each->versions, version) != NULL) {
            return each;
        }
    }
    return NULL;
}

/* ---- values ---- */

/* What a structure points to, freed at once. */
struct kept {
    void *memory[256];
    size_t memories;
    kmip_item *items[32];
    size_t item_count;
    kmip_attributes *attributes[8];
    size_t attribute_count;
};

static void *keep(struct kept *kept, size_t size)
{
    void *memory = calloc(1, size + 1);
    if (memory == NULL || kept->memories == 256) {
        abort();
    }
    return kept->memory[kept->memories++] = memory;
}

static void let_go(struct kept *kept)
{
    for (size_t at = 0; at < kept->memories; at++) {
        free(kept->memory[at]);
    }
    for (size_t at = 0; at < kept->item_count; at++) {
        kmip_item_free(kept->items[at]);
    }
    for (size_t at = 0; at < kept->attribute_count; at++) {
        kmip_attributes_free(kept->attributes[at]);
    }
    memset(kept, 0, sizeof *kept);
}

static kmip_bytes bytes_of(struct kept *kept, const char *hex)
{
    size_t len = strlen(hex) / 2;
    uint8_t *bytes = keep(kept, len);
    for (size_t at = 0; at < len; at++) {
        const char two[3] = {hex[at * 2], hex[at * 2 + 1], '\0'};
        bytes[at] = (uint8_t)strtoul(two, NULL, 16);
    }
    return (kmip_bytes){bytes, len};
}

static kmip_item *decoded(struct kept *kept, const char *hex)
{
    kmip_bytes bytes = bytes_of(kept, hex);
    kmip_item *item = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, bytes.data, bytes.len, &item, NULL) !=
        KMIP_STATUS_OK) {
        fprintf(stderr, "not an item: %s\n", hex);
        exit(2);
    }
    return item;
}

static const kmip_item *item_of(struct kept *kept, const char *hex)
{
    if (kept->item_count == 32) {
        abort();
    }
    return kept->items[kept->item_count++] = decoded(kept, hex);
}

/* Cuts a copy of `text` at each `|`. */
static size_t split(struct kept *kept, const char *text, char *parts[4])
{
    char *copy = keep(kept, strlen(text));
    memcpy(copy, text, strlen(text));
    size_t count = 0;
    for (char *rest = NULL, *part = strtok_r(copy, "|", &rest); part != NULL && count < 4;
         part = strtok_r(NULL, "|", &rest)) {
        parts[count++] = part;
    }
    return count;
}

#define IS(text) (strcmp(field->type, #text) == 0)

/* Whether the field is of this type of number and, if so, puts it. */
#define NUMBER(number_type, number)                                           \
    if (strcmp(field->type, #number_type) == 0) {                             \
        *(number_type *)place = (number_type)(number);                        \
        return;                                                               \
    }                                                                         \
    if (strcmp(field->type, "const " #number_type " *") == 0) {               \
        number_type *value = keep(kept, sizeof(number_type));                 \
        *value = (number_type)(number);                                       \
        *(const number_type **)place = value;                                 \
        return;                                                               \
    }

/* A list of `each`, made from the parts of the text. */
#define LIST(list, item, each)                                                \
    if (IS(list)) {                                                           \
        char *parts[4];                                                       \
        size_t count = split(kept, text, parts);                              \
        item *values = keep(kept, count * sizeof(item));                      \
        for (size_t at = 0; at < count; at++) {                               \
            const char *part = parts[at];                                     \
            values[at] = each;                                                \
        }                                                                     \
        *(list *)place = (list){values, count};                               \
        return;                                                               \
    }

static void put(struct kept *kept, const struct field *field, void *place, const char *text)
{
    NUMBER(bool, strcmp(text, "true") == 0)
    NUMBER(int32_t, strtol(text, NULL, 10))
    NUMBER(int64_t, strtoll(text, NULL, 10))
    NUMBER(uint32_t, strtoul(text, NULL, 10))
    if (IS(const char *)) {
        *(const char **)place = text;
        return;
    }
    if (IS(kmip_id)) {
        *(kmip_id *)place = (kmip_id){.text = text, .kind = KMIP_ID_TEXT};
        return;
    }
    if (IS(kmip_bytes)) {
        *(kmip_bytes *)place = bytes_of(kept, text);
        return;
    }
    if (IS(kmip_data)) {
        kmip_bytes bytes = bytes_of(kept, text);
        *(kmip_data *)place =
            (kmip_data){.data = bytes.data, .len = bytes.len, .kind = KMIP_DATA_BYTES};
        return;
    }
    if (IS(const kmip_item *)) {
        *(const kmip_item **)place = item_of(kept, text);
        return;
    }
    if (IS(const kmip_attributes *)) {
        char *parts[4];
        size_t count = split(kept, text, parts);
        kmip_attributes *all = kmip_attributes_new();
        kept->attributes[kept->attribute_count++] = all;
        for (size_t at = 0; at < count; at++) {
            kmip_attributes_add_item(all, decoded(kept, parts[at]));
        }
        *(const kmip_attributes **)place = all;
        return;
    }
    LIST(kmip_id_list, kmip_id, ((kmip_id){.text = part, .kind = KMIP_ID_TEXT}))
    LIST(kmip_text_list, const char *, part)
    LIST(kmip_bytes_list, kmip_bytes, bytes_of(kept, part))
    LIST(kmip_u32_list, uint32_t, (uint32_t)strtoul(part, NULL, 10))
    LIST(kmip_item_list, const kmip_item *, item_of(kept, part))
    fprintf(stderr, "no value of a %s\n", field->type);
    exit(2);
}

static bool same_text(const char *one, const char *other)
{
    return one != NULL && other != NULL ? strcmp(one, other) == 0 : one == other;
}

static bool same_bytes(kmip_bytes one, kmip_bytes other)
{
    return one.len == other.len && (one.data == NULL) == (other.data == NULL) &&
           (one.len == 0 || memcmp(one.data, other.data, one.len) == 0);
}

static bool same_id(kmip_id one, kmip_id other)
{
    return one.kind == other.kind && same_text(one.text, other.text);
}

static bool same_item(const kmip_item *one, const kmip_item *other)
{
    return one != NULL && other != NULL ? kmip_item_equal(one, other) : one == other;
}

#define SAME_NUMBER(number_type)                                              \
    if (strcmp(field->type, #number_type) == 0) {                             \
        return *(const number_type *)one == *(const number_type *)other;      \
    }                                                                         \
    if (strcmp(field->type, "const " #number_type " *") == 0) {               \
        const number_type *a = *(const number_type *const *)one, *b = *(const number_type *const *)other; \
        return a != NULL && b != NULL ? *a == *b : a == b;                    \
    }

#define SAME_LIST(list, same)                                                 \
    if (IS(list)) {                                                           \
        const list *a = one, *b = other;                                      \
        bool equal = a->count == b->count;                                    \
        for (size_t at = 0; equal && at < a->count; at++) {                   \
            equal = same(a->items[at], b->items[at]);                         \
        }                                                                     \
        return equal;                                                         \
    }

#define SAME_VALUE(a, b) ((a) == (b))

static bool same(const struct field *field, const void *one, const void *other)
{
    SAME_NUMBER(bool)
    SAME_NUMBER(int32_t)
    SAME_NUMBER(int64_t)
    SAME_NUMBER(uint32_t)
    if (IS(const char *)) {
        return same_text(*(const char *const *)one, *(const char *const *)other);
    }
    if (IS(kmip_id)) {
        return same_id(*(const kmip_id *)one, *(const kmip_id *)other);
    }
    if (IS(kmip_bytes)) {
        return same_bytes(*(const kmip_bytes *)one, *(const kmip_bytes *)other);
    }
    if (IS(kmip_data)) {
        const kmip_data *a = one, *b = other;
        return a->kind == b->kind &&
               same_bytes((kmip_bytes){a->data, a->len}, (kmip_bytes){b->data, b->len});
    }
    if (IS(const kmip_item *)) {
        return same_item(*(const kmip_item *const *)one, *(const kmip_item *const *)other);
    }
    if (IS(const kmip_attributes *)) {
        const kmip_attributes *a = *(const kmip_attributes *const *)one;
        const kmip_attributes *b = *(const kmip_attributes *const *)other;
        bool equal = (a == NULL) == (b == NULL) &&
                     (a == NULL || kmip_attributes_count(a) == kmip_attributes_count(b));
        for (size_t at = 0; equal && a != NULL && at < kmip_attributes_count(a); at++) {
            equal = same_item(kmip_attributes_at(a, at), kmip_attributes_at(b, at));
        }
        return equal;
    }
    SAME_LIST(kmip_id_list, same_id)
    SAME_LIST(kmip_text_list, same_text)
    SAME_LIST(kmip_bytes_list, same_bytes)
    SAME_LIST(kmip_u32_list, SAME_VALUE)
    SAME_LIST(kmip_item_list, same_item)
    fprintf(stderr, "no comparison of a %s\n", field->type);
    exit(2);
}

/* Fills a structure with the lines of the sample: those of the version, and
 * the one at `refused` too. */
static void fill(struct kept *kept, void *structure, size_t size, const struct field *fields,
                 const struct sample *sample, size_t refused)
{
    memset(structure, 0, size);
    *(size_t *)structure = size;
    for (size_t at = 0; at < sample->count; at++) {
        const struct line *line = &sample->lines[at];
        if (line->refused != NULL && at != refused) {
            continue;
        }
        const struct field *field = fields;
        while (field->name != NULL && strcmp(field->name, line->name) != 0) {
            field++;
        }
        if (field->name == NULL) {
            fprintf(stderr, "%s has no %s\n", sample->operation, line->name);
            exit(2);
        }
        put(kept, field, (char *)structure + field->offset, line->value);
    }
}

#define NONE ((size_t)-1)
/* Room for the largest structure. */
typedef union room {
    max_align_t align;
    char bytes[1024];
} room;

/* ---- the forms of a call ---- */

static void failed(const char *what, const struct operation *operation, const char *version,
                   const kmip_error *error)
{
    fprintf(stderr, "%s, KMIP %s, %s: %s\n", operation->name, version, what,
            error == NULL ? "" : kmip_error_message(error));
    failures++;
}

/* Looks at every field of an answer. */
static void check(const struct operation *operation, const char *version, const char *form,
                  const void *response)
{
    const struct sample *sample = sample_of(operation->name, false, version);
    struct kept kept = {0};
    room expected;
    fill(&kept, &expected, operation->response_size, operation->response, sample, NONE);
    size_t count = 0;
    for (const struct field *field = operation->response; field->name != NULL; field++, count++) {
        if (!same(field, expected.bytes + field->offset, (const char *)response + field->offset)) {
            fprintf(stderr, "%s: ", field->name);
            failed(form, operation, version, NULL);
        }
    }
    const kmip_item_list *extensions =
        (const void *)((const char *)response + operation->extensions);
    if (count != sample->count || extensions->count != 1 ||
        kmip_item_tag(extensions->items[0]) != 0x540001) {
        failed("the fields or the extensions", operation, version, NULL);
    }
    let_go(&kept);
}

/* Checks the answer of a call that ended with `status`, and frees it. */
static void ended(const struct operation *operation, const char *version, const char *form,
                  kmip_status status, void *response, kmip_error *error)
{
    if (status == KMIP_STATUS_OK) {
        check(operation, version, form, response);
    } else {
        failed(form, operation, version, error);
    }
    kmip_response_free(response);
    kmip_error_free(error);
}

static void *empty(const struct operation *operation, room *response)
{
    memset(response, 0, sizeof *response);
    *(size_t *)(void *)response = operation->response_size;
    return response;
}

#ifndef KMIP_NO_ASYNC
struct waiting {
    pthread_mutex_t lock;
    pthread_cond_t answered;
    bool done;
    const struct operation *operation;
    const char *version;
};

static void completed(void *user, kmip_status status, const void *response, const kmip_error *error)
{
    struct waiting *on = user;
    if (status == KMIP_STATUS_OK) {
        check(on->operation, on->version, "asynchronous", response);
    } else {
        failed("asynchronous", on->operation, on->version, error);
    }
    pthread_mutex_lock(&on->lock);
    on->done = true;
    pthread_cond_signal(&on->answered);
    pthread_mutex_unlock(&on->lock);
}

static void without_waiting(const kmip_async_pool *pool, const struct operation *operation,
                            const char *version, const void *request)
{
    struct waiting on = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, false, operation,
                         version};
    kmip_error *error = NULL;
    if (operation->start(pool, request, completed, &on, &error) != KMIP_STATUS_OK) {
        failed("starting it", operation, version, error);
        kmip_error_free(error);
        return;
    }
    pthread_mutex_lock(&on.lock);
    while (!on.done) {
        pthread_cond_wait(&on.answered, &on.lock);
    }
    pthread_mutex_unlock(&on.lock);
}
#endif

static void in_a_batch(kmip_client *client, const struct operation *operation, const char *version,
                       const void *request)
{
    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    kmip_error *error = NULL;
    size_t receipts[2] = {0, 0};
    kmip_status status = operation->add(batch, request, &receipts[0], &error);
    if (status == KMIP_STATUS_OK) {
        status = operation->add(batch, request, &receipts[1], &error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, &error);
    }
    if (status != KMIP_STATUS_OK) {
        failed("a batch", operation, version, error);
        kmip_error_free(error);
    } else {
        for (int at = 0; at < 2; at++) {
            room response;
            error = NULL;
            status = operation->get(results, receipts[at], empty(operation, &response), &error);
            ended(operation, version, "a batch", status, &response, error);
        }
    }
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
}

static kmip_options options_of(uint32_t version, uint32_t encoding)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = version;
    options.encoding = encoding;
    return options;
}

#define OPEN(call)                                                            \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        if ((call) != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s: %s\n", #call, kmip_error_message(error));    \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

#define OPERATIONS (sizeof operations / sizeof operations[0])
static const struct {
    uint32_t number;
    const char *name;
} VERSIONS[] = {{KMIP_VERSION_2_0, "2.0"}, {KMIP_VERSION_2_1, "2.1"}, {KMIP_VERSION_3_0, "3.0"}};

/* Calls `each` with every operation that the version has, and its request. */
static void with_requests(const char *version, void *user,
                          void (*each)(void *user, const struct operation *operation,
                                       const void *request))
{
    size_t seen = 0;
    for (size_t at = 0; at < OPERATIONS; at++) {
        if (sample_of(operations[at].name, false, version) == NULL) {
            continue;
        }
        const struct sample *sample = sample_of(operations[at].name, true, version);
        struct kept kept = {0};
        room request;
        fill(&kept, &request, operations[at].request_size, operations[at].request, sample, NONE);
        each(user, &operations[at], &request);
        let_go(&kept);
        seen++;
    }
    if (seen < 50) {
        fprintf(stderr, "%zu operations of KMIP %s\n", seen, version);
        failures++;
    }
}

struct forms {
    const char *version;
    uint32_t number;
    kmip_client *client;
    kmip_pool *pool;
#ifndef KMIP_NO_ASYNC
    kmip_async_pool *async;
#endif
};

static void with_the_client(void *user, const struct operation *operation, const void *request)
{
    struct forms *forms = user;
    room response;
    kmip_error *error = NULL;
    kmip_status status =
        operation->send(forms->client, request, empty(operation, &response), &error);
    ended(operation, forms->version, "the client", status, &response, error);
}

static void in_every_form(void *user, const struct operation *operation, const void *request)
{
    struct forms *forms = user;
    with_the_client(user, operation, request);
    room response;
    kmip_error *error = NULL;
    kmip_status status = kmip_pool_send_with(forms->pool, operation->number, request, NULL,
                                             empty(operation, &response), &error);
    ended(operation, forms->version, "the pool", status, &response, error);
#ifndef KMIP_NO_ASYNC
    without_waiting(forms->async, operation, forms->version, request);
#endif
    in_a_batch(forms->client, operation, forms->version, request);
}

static void common_operations_in_every_form(void)
{
    for (int at = 0; at < 3; at++) {
        kmip_options options = options_of(VERSIONS[at].number, KMIP_ENCODING_TTLV);
        struct forms forms = {.version = VERSIONS[at].name};
        OPEN(kmip_connect(&options, &forms.client, &error));
        OPEN(kmip_pool_new(&options, 1, &forms.pool, &error));
#ifndef KMIP_NO_ASYNC
        OPEN(kmip_async_pool_new(&options, 1, &forms.async, &error));
#endif
        with_requests(forms.version, &forms, in_every_form);
#ifndef KMIP_NO_ASYNC
        kmip_async_pool_free(forms.async);
#endif
        kmip_pool_free(forms.pool);
        kmip_client_free(forms.client);
    }
}

static void common_operations_in_json_and_xml(void)
{
    const uint32_t encodings[] = {KMIP_ENCODING_JSON, KMIP_ENCODING_XML};
    for (int at = 0; at < 6; at++) {
        kmip_options options = options_of(VERSIONS[at / 2].number, encodings[at % 2]);
        struct forms forms = {.version = VERSIONS[at / 2].name};
        OPEN(kmip_connect(&options, &forms.client, &error));
        with_requests(forms.version, &forms, with_the_client);
        kmip_client_free(forms.client);
    }
}

static void polled(void *user, const struct operation *operation, const void *request)
{
    (void)request;
    struct forms *forms = user;
    if (strcmp(operation->name, "Poll") == 0) {
        return;
    }
    kmip_poll_request poll = KMIP_POLL_REQUEST_INIT;
    poll.asynchronous_correlation_value =
        (kmip_bytes){(const uint8_t *)operation->name, strlen(operation->name)};
    kmip_poll_response answer = KMIP_POLL_RESPONSE_INIT;
    OPEN(kmip_poll(forms->client, &poll, &answer, &error));
    room response;
    kmip_error *error = NULL;
    kmip_status status =
        operation->from_poll(&answer, forms->number, empty(operation, &response), &error);
    ended(operation, forms->version, "polled", status, &response, error);
    kmip_response_free(&answer);
}

static void common_operations_polled(void)
{
    for (int at = 0; at < 3; at++) {
        kmip_options options = options_of(VERSIONS[at].number, KMIP_ENCODING_TTLV);
        struct forms forms = {.version = VERSIONS[at].name, .number = VERSIONS[at].number};
        OPEN(kmip_connect(&options, &forms.client, &error));
        with_requests(forms.version, &forms, polled);
        kmip_client_free(forms.client);
    }
}

/* That the request with the field at `at` is refused with those words. */
static void is_refused(kmip_client *client, const struct operation *operation, const char *version,
                       const struct sample *sample, size_t at, const char *why)
{
    struct kept kept = {0};
    room request, response;
    fill(&kept, &request, operation->request_size, operation->request, sample, at);
    kmip_error *error = NULL;
    kmip_status status = operation->send(client, &request, empty(operation, &response), &error);
    if (status != KMIP_STATUS_INVALID_REQUEST || strstr(kmip_error_message(error), why) == NULL) {
        fprintf(stderr, "not `%s`: ", why);
        failed("refused", operation, version, error);
    }
    kmip_error_free(error);
    kmip_response_free(&response);
    let_go(&kept);
}

static void common_operations_refused_by_a_version(void)
{
    int refused = 0;
    for (int number = 0; number < 3; number++) {
        kmip_options options = options_of(VERSIONS[number].number, KMIP_ENCODING_TTLV);
        kmip_client *client = NULL;
        OPEN(kmip_connect(&options, &client, &error));
        for (size_t at = 0; at < OPERATIONS; at++) {
            const char *version = VERSIONS[number].name;
            const struct sample *sample = sample_of(operations[at].name, true, version);
            if (sample->refused != NULL) {
                is_refused(client, &operations[at], version, sample, NONE, sample->refused);
                refused++;
                continue;
            }
            for (size_t line = 0; line < sample->count; line++) {
                const char *why = sample->lines[line].refused;
                if (why != NULL) {
                    is_refused(client, &operations[at], version, sample, line, why);
                    refused++;
                }
            }
        }
        kmip_client_free(client);
    }
    if (refused < 20) {
        fprintf(stderr, "%d refused\n", refused);
        failures++;
    }
}

/* That a payload has become an item, with the bytes of the list. */
static void is_the_payload(const struct operation *operation, const char *version, const char *what,
                           kmip_status status, kmip_item *made, const kmip_item *listed,
                           kmip_error *error)
{
    if (status != KMIP_STATUS_OK || !kmip_item_equal(made, listed)) {
        failed(what, operation, version, error);
    }
    kmip_error_free(error);
    kmip_item_free(made);
}

static void as_items(void *user, const struct operation *operation, const void *request)
{
    const struct forms *forms = user;
    const uint32_t number = operation->number;
    struct kept kept = {0};
    kmip_item *made = NULL;
    kmip_error *error = NULL;
    const kmip_item *listed =
        item_of(&kept, sample_of(operation->name, true, forms->version)->payload);
    kmip_status status = kmip_request_to_item(number, request, forms->number, &made, &error);
    is_the_payload(operation, forms->version, "the request", status, made, listed, error);

    room read;
    memset(&read, 0, sizeof read);
    *(size_t *)(void *)&read = operation->request_size;
    kmip_owner *owner = NULL;
    made = NULL;
    error = NULL;
    status = kmip_request_from_item(number, listed, forms->number, &read, &owner, &error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_request_to_item(number, &read, forms->number, &made, &error);
    }
    is_the_payload(operation, forms->version, "the request read", status, made, listed, error);
    kmip_owner_free(owner);

    listed = item_of(&kept, sample_of(operation->name, false, forms->version)->payload);
    made = NULL;
    error = NULL;
    status = kmip_response_from_item(number, listed, forms->number, empty(operation, &read), &error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_response_to_item(number, &read, forms->number, &made, &error);
    }
    is_the_payload(operation, forms->version, "the response read", status, made, listed, error);
    kmip_response_free(&read);
    let_go(&kept);
}

static void common_operations_as_items(void)
{
    for (int at = 0; at < 3; at++) {
        struct forms forms = {.version = VERSIONS[at].name, .number = VERSIONS[at].number};
        with_requests(forms.version, &forms, as_items);
    }
}

int main(void)
{
    char path[1024];
    snprintf(path, sizeof path, "%s%s", getenv("KMIP_TEST_LISTS"), "/operations.txt");
    FILE *list = fopen(path, "rb");
    if (list == NULL || fseek(list, 0, SEEK_END) != 0) {
        fprintf(stderr, "no list\n");
        return 2;
    }
    size_t size = (size_t)ftell(list);
    rewind(list);
    char *text = calloc(1, size + 1);
    if (text == NULL || fread(text, 1, size, list) != size) {
        return 2;
    }
    fclose(list);
    read_list(text);
    common_operations_in_every_form();
    common_operations_refused_by_a_version();
    common_operations_in_json_and_xml();
    common_operations_polled();
    common_operations_as_items();
    free(samples);
    free(text);
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
