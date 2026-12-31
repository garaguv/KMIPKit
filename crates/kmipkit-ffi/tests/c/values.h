/*
 * What the tests of C that read a list (operations.c, types.c) share: a value
 * of the list put in the field of a structure, and two values compared.
 */
#ifndef VALUES_H
#define VALUES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

#ifdef _WIN32
#define strtok_r strtok_s
#endif

/* A field of a structure: its name, the type C gives it and its place. */
struct field {
    const char *name;
    const char *type;
    size_t offset;
};

/* The text of `name`, a list in the directory KMIP_TEST_LISTS, to be freed. */
static char *list_of(const char *name)
{
    char path[1024];
    const char *directory = getenv("KMIP_TEST_LISTS");
    snprintf(path, sizeof path, "%s/%s", directory == NULL ? "." : directory, name);
    FILE *list = fopen(path, "rb");
    if (list == NULL || fseek(list, 0, SEEK_END) != 0) {
        fprintf(stderr, "no list %s\n", path);
        exit(2);
    }
    size_t size = (size_t)ftell(list);
    rewind(list);
    char *text = calloc(1, size + 1);
    if (text == NULL || fread(text, 1, size, list) != size) {
        exit(2);
    }
    fclose(list);
    return text;
}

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
    if (kmip_item_decode(KMIP_ENCODING_TTLV, bytes.data, bytes.len, NULL, &item, NULL) !=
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

/* Room for the largest structure. */
typedef union room {
    /* `max_align_t` is not in the C of MSVC. */
    int64_t number;
    double real;
    void *pointer;
    char bytes[1024];
} room;

#endif
