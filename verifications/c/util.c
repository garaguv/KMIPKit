/*
 * Text and lists of text: the little the C library does not have.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "verify.h"

void *allocate(size_t size)
{
    void *pointer = calloc(1, size == 0 ? 1 : size);
    if (pointer == NULL) {
        fprintf(stderr, VERIFY_PROGRAM ": out of memory\n");
        exit(1);
    }
    return pointer;
}

void *reallocate(void *pointer, size_t size)
{
    void *grown = realloc(pointer, size == 0 ? 1 : size);
    if (grown == NULL) {
        fprintf(stderr, VERIFY_PROGRAM ": out of memory\n");
        exit(1);
    }
    return grown;
}

char *copy_text(const char *source)
{
    size_t length = strlen(source);
    char *copy = allocate(length + 1);
    memcpy(copy, source, length + 1);
    return copy;
}

void text_add_bytes(text *out, const char *more, size_t length)
{
    if (out->length + length + 1 > out->capacity) {
        size_t capacity = out->capacity == 0 ? 256 : out->capacity;
        while (capacity < out->length + length + 1) {
            capacity *= 2;
        }
        out->data = reallocate(out->data, capacity);
        out->capacity = capacity;
    }
    if (length > 0) {
        memcpy(out->data + out->length, more, length);
    }
    out->length += length;
    out->data[out->length] = '\0';
}

void text_add(text *out, const char *more)
{
    text_add_bytes(out, more, strlen(more));
}

char *format_text_v(const char *format, va_list arguments)
{
    /* Written once to learn the length, and again where it fits. */
    char small[128];
    va_list again;
    va_copy(again, arguments);
    int length = vsnprintf(small, sizeof small, format, again);
    va_end(again);
    if (length < 0) {
        return copy_text("");
    }
    char *result = allocate((size_t)length + 1);
    if ((size_t)length < sizeof small) {
        memcpy(result, small, (size_t)length + 1);
    } else {
        vsnprintf(result, (size_t)length + 1, format, arguments);
    }
    return result;
}

char *format_text(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    char *result = format_text_v(format, arguments);
    va_end(arguments);
    return result;
}

void text_addf(text *out, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    char *more = format_text_v(format, arguments);
    va_end(arguments);
    text_add(out, more);
    free(more);
}

void strings_add(strings *list, const char *item)
{
    list->items = reallocate(list->items, (list->count + 1) * sizeof *list->items);
    list->items[list->count++] = copy_text(item);
}

bool strings_contain(const strings *list, const char *item)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i], item) == 0) {
            return true;
        }
    }
    return false;
}

char *strings_join(const strings *list, const char *separator)
{
    text joined = {0};
    text_add(&joined, "");
    for (size_t i = 0; i < list->count; i++) {
        if (i > 0) {
            text_add(&joined, separator);
        }
        text_add(&joined, list->items[i]);
    }
    return joined.data;
}

void strings_free(strings *list)
{
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

const uint32_t ALL_VERSIONS[VERSION_COUNT] = {KMIP_VERSION_2_0, KMIP_VERSION_2_1,
                                              KMIP_VERSION_3_0};

const char *version_label(uint32_t version)
{
    switch (version) {
    case KMIP_VERSION_2_0:
        return "2.0";
    case KMIP_VERSION_2_1:
        return "2.1";
    case KMIP_VERSION_3_0:
        return "3.0";
    default:
        return "?";
    }
}

uint32_t version_from_label(const char *label)
{
    for (size_t i = 0; i < VERSION_COUNT; i++) {
        if (strcmp(version_label(ALL_VERSIONS[i]), label) == 0) {
            return ALL_VERSIONS[i];
        }
    }
    return 0;
}

strings common_data(const char *name)
{
    strings found = {NULL, 0};
    size_t length = 0;
    char *list = (char *)read_file(VERIFY_CASES, &length);
    bool inside = false;
    for (char *line = list, *next; line != NULL && line < list + length; line = next) {
        char *end = memchr(line, '\n', length - (size_t)(line - list));
        next = end != NULL ? end + 1 : list + length;
        *(end != NULL ? end : next) = '\0'; /* read_file() leaves a byte for it. */
        line[strcspn(line, "\r")] = '\0';
        if (strncmp(line, "case ", 5) == 0) {
            inside = strcmp(line + 5, name) == 0;
        } else if (inside && strncmp(line, "data ", 5) == 0) {
            strings_add(&found, line + 5);
        }
    }
    free(list);
    return found;
}
