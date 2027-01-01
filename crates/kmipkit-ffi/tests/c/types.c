/*
 * Every structure of KMIP that is a structure of C: each is filled field by
 * field with what tests/types.txt says, becomes an item with the bytes that
 * Rust writes, and is read back from it. And a wrapped key, registered in a
 * server and asked for. types.inc, which `cargo xtask ffi` writes, has the
 * structures. tests/c.rs says the environment: KMIP_TEST_LISTS is where the
 * list is, KMIP_TEST_PORT the server and KMIP_TEST_CA, _CERT and _KEY the
 * certificates.
 */

#define _POSIX_C_SOURCE 200809L
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv and fopen, for the C library of Windows */
#endif

#include "values.h"

static int failures = 0;

/* ---- the structures of the library ---- */

struct type {
    const char *name; /* in Rust, as the list says it */
    const char *c_name;
    size_t size;
    const struct field *fields;
    void (*start)(void *);
    kmip_status (*to_item)(const void *, kmip_item **, kmip_error **);
    kmip_status (*from_item)(const kmip_item *, void *, kmip_error **);
    void (*free)(void *);
};

/* It does not compile if the field is of another type than the one it says. */
#define FIELD(name, structure, member, type)                                  \
    {name, #type,                                                             \
     offsetof(structure, member) +                                            \
         0 * sizeof(_Generic(&((structure *)0)->member, type *: 1))}

#define FUNCTIONS(snake, screaming)                                           \
    static void start_##snake(void *value)                                    \
    {                                                                         \
        const kmip_##snake empty = KMIP_##screaming##_INIT;                   \
        *(kmip_##snake *)value = empty;                                       \
    }                                                                         \
    static kmip_status to_##snake(const void *value, kmip_item **item, kmip_error **error) \
    {                                                                         \
        return kmip_##snake##_to_item(value, item, error);                    \
    }                                                                         \
    static kmip_status from_##snake(const kmip_item *item, void *value, kmip_error **error) \
    {                                                                         \
        return kmip_##snake##_from_item(item, value, error);                  \
    }                                                                         \
    static void free_##snake(void *value)                                     \
    {                                                                         \
        kmip_##snake##_free(value);                                           \
    }

#define TYPE(name, snake)                                                     \
    {#name, "kmip_" #snake, sizeof(kmip_##snake), snake##_fields,             \
     start_##snake, to_##snake, from_##snake, free_##snake}

#include "types.inc"

#define TYPES (sizeof types / sizeof types[0])

static const struct type *type_of(const char *name)
{
    for (size_t at = 0; at < TYPES; at++) {
        if (strcmp(types[at].name, name) == 0) {
            return &types[at];
        }
    }
    fprintf(stderr, "types.inc has no %s\n", name);
    exit(2);
}

static const struct field *field_of(const struct type *type, const char *name)
{
    const struct field *field = type->fields;
    while (field->name != NULL && strcmp(field->name, name) != 0) {
        field++;
    }
    if (field->name == NULL) {
        fprintf(stderr, "%s has no %s\n", type->name, name);
        exit(2);
    }
    return field;
}

/* ---- the list ---- */

#define LINES 32

/* `[UsageLimits full]`, its fields and its bytes. */
struct sample {
    const char *type;
    const char *variant;
    struct {
        const char *name;
        const char *kind;
        const char *value;
    } lines[LINES];
    size_t count;
    const char *ttlv;
};

static struct sample *samples = NULL;
static size_t sample_count = 0;

/* The samples point into `text`, which is cut in words. */
static void read_list(char *text)
{
    struct sample *last = NULL;
    char *rest = NULL;
    for (char *line = strtok_r(text, "\r\n", &rest); line != NULL;
         line = strtok_r(NULL, "\r\n", &rest)) {
        if (line[0] == '#') {
            continue;
        }
        if (line[0] == '[') {
            struct sample *more = realloc(samples, (sample_count + 1) * sizeof *samples);
            if (more == NULL) {
                abort();
            }
            samples = more;
            last = &samples[sample_count++];
            memset(last, 0, sizeof *last);
            line[strcspn(line, "]")] = '\0';
            line++;
            last->type = next_word(&line);
            last->variant = line;
        } else if (last == NULL || last->count == LINES) {
            fprintf(stderr, "a line of no structure, or LINES is too small\n");
            exit(2);
        } else if (line[0] == '=') {
            last->ttlv = line + 2;
        } else {
            size_t at = last->count++;
            last->lines[at].name = next_word(&line);
            last->lines[at].kind = next_word(&line);
            last->lines[at].value = line;
        }
    }
}

static const struct sample *sample_of(const char *type, const char *variant)
{
    for (size_t at = 0; at < sample_count; at++) {
        if (strcmp(samples[at].type, type) == 0 && strcmp(samples[at].variant, variant) == 0) {
            return &samples[at];
        }
    }
    fprintf(stderr, "types.txt has no [%s %s]\n", type, variant);
    exit(2);
}

/* ---- one structure inside another ---- */

/* The list of any structure (`kmip_right_list`): each is given by its address. */
struct addresses {
    const void *const *items;
    size_t count;
};

static void fill(struct kept *kept, void *structure, const struct sample *sample);

/* The structure that `text`, as `KeyInformation full`, names. */
static const void *nested_of(struct kept *kept, const char *text)
{
    char *variant = keep(kept, strlen(text));
    memcpy(variant, text, strlen(text));
    const char *name = next_word(&variant);
    void *structure = keep(kept, type_of(name)->size);
    fill(kept, structure, sample_of(name, variant));
    return structure;
}

/* Fills a structure with the lines of the sample. */
static void fill(struct kept *kept, void *structure, const struct sample *sample)
{
    const struct type *type = type_of(sample->type);
    type->start(structure);
    for (size_t at = 0; at < sample->count; at++) {
        const char *kind = sample->lines[at].kind, *value = sample->lines[at].value;
        const struct field *field = field_of(type, sample->lines[at].name);
        void *place = (char *)structure + field->offset;
        if (strcmp(kind, "nested") == 0) {
            const void *nested = nested_of(kept, value);
            memcpy(place, &nested, sizeof nested);
        } else if (strcmp(kind, "nested_list") == 0) {
            char *parts[4];
            struct addresses list = {NULL, split(kept, value, parts)};
            const void **items = keep(kept, list.count * sizeof *items);
            for (size_t part = 0; part < list.count; part++) {
                items[part] = nested_of(kept, parts[part]);
            }
            list.items = items;
            memcpy(place, &list, sizeof list);
        } else {
            put(kept, field, place, value);
        }
    }
}

/* The type that a field has inside, by its type in C: `const kmip_right *` or
 * `kmip_right_list`. Null if it is of no structure. */
static const struct type *inside(const struct field *field, bool *is_list)
{
    for (size_t at = 0; at < TYPES; at++) {
        char pointer[96], list[96];
        snprintf(pointer, sizeof pointer, "const %s *", types[at].c_name);
        snprintf(list, sizeof list, "%s_list", types[at].c_name);
        *is_list = strcmp(field->type, list) == 0;
        if (*is_list || strcmp(field->type, pointer) == 0) {
            return &types[at];
        }
    }
    return NULL;
}

/* The first field in which two structures differ, or null. */
static const char *different(const struct type *type, const void *one, const void *other)
{
    for (const struct field *field = type->fields; field->name != NULL; field++) {
        const void *a = (const char *)one + field->offset, *b = (const char *)other + field->offset;
        bool is_list = false;
        const struct type *of = inside(field, &is_list);
        if (of == NULL) {
            if (!same(field, a, b)) {
                return field->name;
            }
            continue;
        }
        /* A structure on its own is a list of one, or of none. */
        const void *alone[2];
        struct addresses lists[2];
        for (int side = 0; side < 2; side++) {
            const void *place = side == 0 ? a : b;
            if (is_list) {
                memcpy(&lists[side], place, sizeof lists[side]);
            } else {
                memcpy(&alone[side], place, sizeof alone[side]);
                lists[side] = (struct addresses){&alone[side], alone[side] != NULL};
            }
        }
        if (lists[0].count != lists[1].count) {
            return field->name;
        }
        for (size_t at = 0; at < lists[0].count; at++) {
            if (different(of, lists[0].items[at], lists[1].items[at]) != NULL) {
                return field->name;
            }
        }
    }
    return NULL;
}

/* ---- the tests ---- */

static void failed(const struct sample *sample, const char *what, const char *why)
{
    fprintf(stderr, "%s %s, %s: %s\n", sample->type, sample->variant, what, why);
    failures++;
}

/* Whether the item has the bytes that the sample says. */
static bool has_the_bytes(const kmip_item *item, const struct sample *sample)
{
    struct kept kept = {0};
    kmip_buffer made = KMIP_BUFFER_INIT;
    const bool equal =
        kmip_item_encode(item, KMIP_ENCODING_TTLV, NULL, &made, NULL) == KMIP_STATUS_OK &&
        same_bytes(bytes_of(&kept, sample->ttlv), (kmip_bytes){made.data, made.len});
    kmip_buffer_free(&made);
    let_go(&kept);
    return equal;
}

static void written_and_read(const struct sample *sample)
{
    const struct type *type = type_of(sample->type);
    struct kept kept = {0};
    room given, read;
    if (type->size > sizeof given) {
        fprintf(stderr, "`room` is too small\n");
        exit(2);
    }
    fill(&kept, &given, sample);
    kmip_item *item = NULL;
    kmip_error *error = NULL;
    if (type->to_item(&given, &item, &error) != KMIP_STATUS_OK) {
        failed(sample, "written", kmip_error_message(error));
    } else if (!has_the_bytes(item, sample)) {
        failed(sample, "written", "not the bytes of Rust");
    } else {
        type->start(&read);
        const kmip_status status = type->from_item(item, &read, &error);
        /* What was read is its own. */
        kmip_item_free(item);
        item = NULL;
        if (status != KMIP_STATUS_OK) {
            failed(sample, "read", kmip_error_message(error));
        } else {
            const char *field = different(type, &given, &read);
            if (field != NULL) {
                failed(sample, "read otherwise", field);
            }
            type->free(&read);
        }
    }
    kmip_error_free(error);
    kmip_item_free(item);
    let_go(&kept);
}

/* Every line of the list, and in the list every structure with every field. */
static void every_structure(void)
{
    for (size_t at = 0; at < sample_count; at++) {
        written_and_read(&samples[at]);
    }
    for (size_t at = 0; at < TYPES; at++) {
        (void)sample_of(types[at].name, "full");
        (void)sample_of(types[at].name, "minimal");
        for (const struct field *field = types[at].fields; field->name != NULL; field++) {
            bool given = false;
            for (size_t each = 0; each < sample_count; each++) {
                for (size_t line = 0; line < samples[each].count; line++) {
                    given |= strcmp(samples[each].type, types[at].name) == 0 &&
                             strcmp(samples[each].lines[line].name, field->name) == 0;
                }
            }
            if (!given) {
                fprintf(stderr, "types.txt never gives %s of %s\n", field->name, types[at].name);
                failures++;
            }
        }
    }
}

#define OK(call)                                                              \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        if ((call) != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s: %s\n", #call, kmip_error_message(error));    \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);   \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* A call that has to fail, with the error that names `field`, and gives no item. */
#define REFUSED(call, field)                                                  \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        CHECK((call) != KMIP_STATUS_OK && item == NULL);                      \
        CHECK(strstr(kmip_error_message(error), field) != NULL);              \
        kmip_error_free(error);                                               \
    } while (0)

/* The parts of a message that are not there, or are of another kind, or are right up
 * to the last one: an error, and nothing is read that is not there, nor left behind. */
static void a_message_with_a_wrong_part(void)
{
    kmip_credential_username_and_password ana = KMIP_CREDENTIAL_USERNAME_AND_PASSWORD_INIT;
    ana.username = "ana";
    ana.password = "a-word";
    kmip_item *credential = NULL, *item = NULL;
    OK(kmip_credential_username_and_password_to_item(&ana, &credential, &error));
    kmip_item *number = kmip_item_integer(KMIP_TAG_BATCH_COUNT, 1);
    const kmip_item *half[] = {credential, number}, *none[] = {credential, NULL};

    kmip_request_header header = KMIP_REQUEST_HEADER_INIT;
    REFUSED(kmip_request_header_to_item(&header, &item, &error), "version");
    header.version = KMIP_VERSION_2_1;
    header.credentials = (kmip_item_list){NULL, 1};
    REFUSED(kmip_request_header_to_item(&header, &item, &error), "credentials");
    header.credentials = (kmip_item_list){none, 2};
    REFUSED(kmip_request_header_to_item(&header, &item, &error), "credentials");
    header.credentials = (kmip_item_list){half, 2};
    REFUSED(kmip_request_header_to_item(&header, &item, &error), "Credential");
    header.credentials = (kmip_item_list){half, 1};

    kmip_request_batch_item one = KMIP_REQUEST_BATCH_ITEM_INIT;
    REFUSED(kmip_request_batch_item_to_item(&one, &item, &error), "operation");
    one.operation = KMIP_OPERATION_DESTROY;
    one.ephemeral = number;
    REFUSED(kmip_request_batch_item_to_item(&one, &item, &error), "ephemeral");
    one.ephemeral = NULL;
    one.payload = (kmip_item_list){NULL, 1};
    REFUSED(kmip_request_batch_item_to_item(&one, &item, &error), "payload");
    one.payload = (kmip_item_list){NULL, 0};

    const kmip_request_batch_item *items[] = {&one, NULL};
    kmip_request_message message = KMIP_REQUEST_MESSAGE_INIT;
    message.batch_items = (kmip_request_batch_item_list){items, 1};
    REFUSED(kmip_request_message_to_item(&message, &item, &error), "header");
    message.header = &header;
    message.batch_items = (kmip_request_batch_item_list){items, 2};
    REFUSED(kmip_request_message_to_item(&message, &item, &error), "batch_items");
    message.batch_items = (kmip_request_batch_item_list){NULL, 1};
    REFUSED(kmip_request_message_to_item(&message, &item, &error), "batch_items");

    kmip_response_batch_item result = KMIP_RESPONSE_BATCH_ITEM_INIT;
    result.payload = number;
    REFUSED(kmip_response_batch_item_to_item(&result, &item, &error), "payload");

    /* One that is read up to its last part, which is another thing. */
    message.batch_items = (kmip_request_batch_item_list){items, 1};
    OK(kmip_request_message_to_item(&message, &item, &error));
    CHECK(kmip_item_add(item, number));
    kmip_request_message read = KMIP_REQUEST_MESSAGE_INIT;
    kmip_error *error = NULL;
    CHECK(kmip_request_message_from_item(item, &read, &error) != KMIP_STATUS_OK);
    CHECK(read.header == NULL && read.batch_items.count == 0);
    kmip_request_message_free(&read);
    kmip_error_free(error);
    kmip_item_free(item);
    kmip_item_free(credential);
}

/* A key that another wraps: its Key Value is bytes, and Key Wrapping Data says
 * how they were made. Registered as it is, and asked for. */
static void a_wrapped_key(uint32_t version)
{
    static const uint8_t wrapped[] = {0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
                                      0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
                                      0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5};
    static const int32_t length = 128;
    kmip_cryptographic_parameters mode = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    mode.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_NISTKEYWRAP;
    kmip_key_information with = KMIP_KEY_INFORMATION_INIT;
    with.unique_identifier.text = "wrapping-key";
    with.cryptographic_parameters = &mode;
    kmip_key_wrapping_data how = KMIP_KEY_WRAPPING_DATA_INIT;
    how.wrapping_method = KMIP_WRAPPING_METHOD_ENCRYPT;
    how.encryption_key_information = &with;
    how.encoding_option = KMIP_ENCODING_OPTION_NO_ENCODING;
    kmip_key_block block = KMIP_KEY_BLOCK_INIT;
    block.key_format_type = KMIP_KEY_FORMAT_TYPE_RAW;
    block.wrapped_key_value = (kmip_bytes){wrapped, sizeof wrapped};
    block.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES;
    block.cryptographic_length = &length;
    block.key_wrapping_data = &how;
    kmip_symmetric_key key = KMIP_SYMMETRIC_KEY_INIT;
    key.key_block = &block;

    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    const char *port = getenv("KMIP_TEST_PORT");
    options.port = (uint16_t)atoi(port == NULL ? "0" : port);
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    options.version = version;
    kmip_client *client = NULL;
    OK(kmip_connect(&options, &client, &error));

    kmip_item *object = NULL;
    OK(kmip_symmetric_key_to_item(&key, &object, &error));
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT));
    kmip_register_request request = KMIP_REGISTER_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.object = object;
    request.attributes = attributes;
    kmip_register_response made = KMIP_REGISTER_RESPONSE_INIT;
    OK(kmip_register(client, &request, &made, &error));
    kmip_attributes_free(attributes);
    kmip_item_free(object);

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = made.unique_identifier;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    OK(kmip_get(client, &get, &got, &error));
    kmip_symmetric_key read = KMIP_SYMMETRIC_KEY_INIT;
    OK(kmip_symmetric_key_from_item(got.object, &read, &error));
    kmip_response_free(&got);
    const kmip_key_block *its = read.key_block;
    CHECK(its->key_format_type == KMIP_KEY_FORMAT_TYPE_RAW);
    CHECK(its->key_material.data == NULL && its->key_material_structure == NULL);
    CHECK(same_bytes(its->wrapped_key_value, block.wrapped_key_value));
    CHECK(its->key_wrapping_data != NULL &&
          its->key_wrapping_data->wrapping_method == KMIP_WRAPPING_METHOD_ENCRYPT &&
          its->key_wrapping_data->encoding_option == KMIP_ENCODING_OPTION_NO_ENCODING);
    /* And every other field, those of the structures inside too. */
    const char *field = different(type_of("SymmetricKey"), &key, &read);
    if (field != NULL) {
        fprintf(stderr, "a wrapped key: %s is another\n", field);
        failures++;
    }
    kmip_symmetric_key_free(&read);

    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = made.unique_identifier;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    kmip_response_free(&destroyed);
    kmip_response_free(&made);
    kmip_client_free(client);
}

int main(void)
{
    char *text = list_of("types.txt");
    read_list(text);
    every_structure();
    free(samples);
    free(text);
    a_message_with_a_wrong_part();
    a_wrapped_key(KMIP_VERSION_2_0);
    a_wrapped_key(KMIP_VERSION_2_1);
    a_wrapped_key(KMIP_VERSION_3_0);
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
