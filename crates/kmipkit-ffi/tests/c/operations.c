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
#include "cases.h"
#include "values.h"

static _Atomic int failures = 0;

/* ---- the operations of the library ---- */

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
        OPEN(kmip_async_pool_new(&options, 1, NULL, &forms.async, &error));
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

/* A transport of the program, which keeps the last message and answers as a server in
 * memory, which has none of these operations. */
struct in_memory {
    int sent;
    kmip_item *last;
};

static void exchange(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    struct in_memory *on = user;
    const kmip_handler handler = KMIP_HANDLER_INIT;
    kmip_buffer answer = KMIP_BUFFER_INIT;
    uint32_t role = 0;
    on->sent++;
    OPEN(kmip_item_decode(KMIP_ENCODING_TTLV, request, len, NULL, &on->last, &error));
    OPEN(kmip_respond(&handler, (kmip_bytes){request, len}, NULL, &answer, &role, &error));
    kmip_reply_set(reply, answer.data, answer.len);
    kmip_buffer_free(&answer);
}

static void without_an_identifier(const row *row)
{
    const struct operation *operation = operations;
    while (strcmp(operation->name, row->field[0]) != 0) {
        operation++;
    }
    for (int at = 0; at < 3; at++) {
        const char *version = VERSIONS[at].name;
        struct sample sample = *sample_of(operation->name, true, version);
        size_t left = 0;
        for (size_t line = 0; line < sample.count; line++) {
            if (strcmp(sample.lines[line].name, "unique_identifier") != 0) {
                sample.lines[left++] = sample.lines[line];
            }
        }
        const bool had_one = left + 1 == sample.count;
        sample.count = left;

        struct in_memory on = {0};
        kmip_transport transport = KMIP_TRANSPORT_INIT;
        transport.user = &on;
        transport.exchange = exchange;
        kmip_client *client = NULL;
        OPEN(kmip_client_over(&transport, VERSIONS[at].number, &client, &error));
        struct kept kept = {0};
        room request, response;
        fill(&kept, &request, operation->request_size, operation->request, &sample, NONE);
        kmip_error *error = NULL;
        const kmip_status status = operation->send(client, &request, empty(operation, &response), &error);
        bool right;
        if (VERSIONS[at].number == KMIP_VERSION_3_0) {
            right = status == KMIP_STATUS_INVALID_REQUEST && on.sent == 0 &&
                    strstr(kmip_error_message(error), "Unique Identifier") != NULL;
        } else {
            const kmip_item *payload = kmip_item_child(
                kmip_item_child(on.last, KMIP_TAG_BATCH_ITEM), KMIP_TAG_REQUEST_PAYLOAD);
            right = status == KMIP_STATUS_SERVER && on.sent == 1 && payload != NULL &&
                    kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER) == NULL;
        }
        if (!had_one || !right) {
            failed("without an identifier", operation, version, error);
        }
        kmip_error_free(error);
        kmip_response_free(&response);
        kmip_item_free(on.last);
        kmip_client_free(client);
        let_go(&kept);
    }
}

static void common_operations_without_an_identifier(void)
{
    rows("operations_without_an_identifier", without_an_identifier);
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
    char *text = list_of("operations.txt");
    read_list(text);
    common_operations_in_every_form();
    common_operations_refused_by_a_version();
    common_operations_without_an_identifier();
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
