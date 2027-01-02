/*
 * What a server's documentation says it supports, read from a file, so that
 * the report can compare it with what the checks measure. The format is
 * described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it
 * is the same file the Rust verifier reads.
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "verify.h"

/* The claims about one row. */
struct claim_row {
    area area;
    char *name;
    claim claims[VERSION_COUNT]; /* by version, in the order of `versions` */
    char *remark;
};

/* Where the claims of one table were read. */
struct table_source {
    area area;
    char *source;
};

struct claims {
    char *product; /* the product and version the claims are about */
    char *source;  /* where they were read */
    uint32_t versions[VERSION_COUNT]; /* the KMIP versions they tell apart */
    size_t version_count;
    struct table_source *sources;
    size_t source_count;
    bool covered[AREA_COUNT]; /* the tables the file has a section for */
    struct claim_row *rows;
    size_t row_count;
};

/* A copy of `length` bytes of `start` without the white space around them. */
static char *trimmed(const char *start, size_t length)
{
    while (length > 0 && isspace((unsigned char)start[0])) {
        start++;
        length--;
    }
    while (length > 0 && isspace((unsigned char)start[length - 1])) {
        length--;
    }
    char *copy = allocate(length + 1);
    memcpy(copy, start, length);
    return copy;
}

static void replace(char **field, char *value)
{
    free(*field);
    *field = value;
}

static struct claim_row *find_row(const claims *c, area a, const char *row)
{
    for (size_t i = 0; i < c->row_count; i++) {
        if (c->rows[i].area == a && strcmp(c->rows[i].name, row) == 0) {
            return &c->rows[i];
        }
    }
    return NULL;
}

/* Reads "Name = claim claim | remark" (already split at " = "). Returns
 * NULL, or what is wrong. */
static char *read_row(claims *c, const table *t, const char *name, const char *rest)
{
    if (!table_has_row(t, name)) {
        return format_text("the table %s has no row %s", t->key, name);
    }
    const char *bar = strstr(rest, " | ");
    size_t values_length = bar != NULL ? (size_t)(bar - rest) : strlen(rest);
    char *values = trimmed(rest, values_length);
    claim read[VERSION_COUNT + 1];
    size_t count = 0;
    char *problem = NULL;
    for (char *word = strtok(values, " \t"); word != NULL; word = strtok(NULL, " \t")) {
        claim value;
        if (strcmp(word, "yes") == 0) {
            value = CLAIM_YES;
        } else if (strcmp(word, "no") == 0) {
            value = CLAIM_NO;
        } else if (strcmp(word, "n/a") == 0) {
            value = CLAIM_NOT_APPLICABLE;
        } else if (strcmp(word, "-") == 0) {
            value = CLAIM_UNLISTED;
        } else {
            problem = format_text("%s is not yes, no, n/a or -", word);
            break;
        }
        if (count < VERSION_COUNT + 1) {
            read[count] = value;
        }
        count++;
    }
    free(values);
    if (problem != NULL) {
        return problem;
    }
    /* One claim counts for every version. */
    if (count == 1) {
        for (size_t i = 1; i < c->version_count; i++) {
            read[i] = read[0];
        }
        count = c->version_count;
    }
    if (count != c->version_count) {
        return format_text("%zu claims for %zu versions", count, c->version_count);
    }
    struct claim_row *row = find_row(c, t->area, name);
    if (row == NULL) {
        c->rows = reallocate(c->rows, (c->row_count + 1) * sizeof *c->rows);
        row = &c->rows[c->row_count++];
        memset(row, 0, sizeof *row);
        row->area = t->area;
        row->name = copy_text(name);
    }
    for (size_t i = 0; i < count; i++) {
        row->claims[i] = read[i];
    }
    replace(&row->remark, bar != NULL ? trimmed(bar + 3, strlen(bar + 3)) : copy_text(""));
    return NULL;
}

/* Reads one line that is not empty nor a comment. Returns NULL, or what is
 * wrong. */
static char *read_line(claims *c, const table **current, const char *line)
{
    size_t length = strlen(line);
    if (line[0] == '[' && line[length - 1] == ']') {
        char *key = trimmed(line + 1, length - 2);
        const table *found = NULL;
        for (size_t i = 0; i < TABLE_COUNT; i++) {
            if (strcmp(TABLES[i].key, key) == 0) {
                found = &TABLES[i];
            }
        }
        char *problem = found == NULL ? format_text("no table is called %s", key) : NULL;
        free(key);
        *current = found;
        if (found != NULL) {
            c->covered[found->area] = true;
        }
        return problem;
    }
    const char *equals = strstr(line, " = ");
    if (equals != NULL) {
        if (*current == NULL) {
            return copy_text("a row before any [table]");
        }
        char *name = allocate((size_t)(equals - line) + 1);
        memcpy(name, line, (size_t)(equals - line));
        char *problem = read_row(c, *current, name, equals + 3);
        free(name);
        return problem;
    }
    const char *colon = strchr(line, ':');
    size_t key_length = colon != NULL ? (size_t)(colon - line) : 0;
    const char *value = colon != NULL ? colon + 1 : "";
    if (key_length == 6 && strncmp(line, "source", 6) == 0) {
        if (*current == NULL) {
            replace(&c->source, trimmed(value, strlen(value)));
            return NULL;
        }
        for (size_t i = 0; i < c->source_count; i++) {
            if (c->sources[i].area == (*current)->area) {
                replace(&c->sources[i].source, trimmed(value, strlen(value)));
                return NULL;
            }
        }
        c->sources = reallocate(c->sources, (c->source_count + 1) * sizeof *c->sources);
        c->sources[c->source_count].area = (*current)->area;
        c->sources[c->source_count].source = trimmed(value, strlen(value));
        c->source_count++;
        return NULL;
    }
    if (key_length == 7 && strncmp(line, "product", 7) == 0 && *current == NULL) {
        replace(&c->product, trimmed(value, strlen(value)));
        return NULL;
    }
    if (key_length == 8 && strncmp(line, "versions", 8) == 0 && *current == NULL) {
        char *labels = copy_text(value);
        char *problem = NULL;
        for (char *label = strtok(labels, " \t"); label != NULL; label = strtok(NULL, " \t")) {
            uint32_t version = version_from_label(label);
            if (version == 0) {
                problem = format_text("%s is not a KMIP version", label);
                break;
            }
            if (c->version_count == VERSION_COUNT) {
                problem = copy_text("more versions than KMIPKit speaks");
                break;
            }
            c->versions[c->version_count++] = version;
        }
        free(labels);
        return problem;
    }
    return format_text("cannot read \"%s\"", line);
}

claims *claims_parse(const char *file_text, char **problem)
{
    claims *c = allocate(sizeof *c);
    c->product = copy_text("");
    c->source = copy_text("");
    const table *current = NULL;
    size_t number = 0;
    *problem = NULL;
    for (const char *start = file_text; *start != '\0' && *problem == NULL;) {
        const char *end = strchr(start, '\n');
        size_t length = end != NULL ? (size_t)(end - start) : strlen(start);
        char *line = trimmed(start, length);
        number++;
        if (line[0] != '\0' && line[0] != '#') {
            char *wrong = read_line(c, &current, line);
            if (wrong != NULL) {
                *problem = format_text("line %zu: %s", number, wrong);
                free(wrong);
            }
        }
        free(line);
        start += length + (end != NULL ? 1 : 0);
    }
    if (*problem == NULL && c->version_count == 0) {
        *problem = copy_text("no \"versions:\" line");
    }
    if (*problem != NULL) {
        claims_free(c);
        return NULL;
    }
    return c;
}

void claims_free(claims *c)
{
    if (c == NULL) {
        return;
    }
    for (size_t i = 0; i < c->row_count; i++) {
        free(c->rows[i].name);
        free(c->rows[i].remark);
    }
    for (size_t i = 0; i < c->source_count; i++) {
        free(c->sources[i].source);
    }
    free(c->rows);
    free(c->sources);
    free(c->product);
    free(c->source);
    free(c);
}

const char *claims_product(const claims *c)
{
    return c->product;
}

const char *claims_source(const claims *c)
{
    return c->source;
}

claim claims_claim(const claims *c, area a, const char *row, uint32_t version)
{
    size_t column = c->version_count;
    for (size_t i = 0; i < c->version_count; i++) {
        if (c->versions[i] == version) {
            column = i;
        }
    }
    if (column == c->version_count || !c->covered[a]) {
        return CLAIM_NOT_COVERED;
    }
    const struct claim_row *found = find_row(c, a, row);
    return found == NULL ? CLAIM_UNLISTED : found->claims[column];
}

const char *claims_remark(const claims *c, area a, const char *row)
{
    const struct claim_row *found = find_row(c, a, row);
    return found != NULL ? found->remark : "";
}

const char *claims_source_of(const claims *c, area a)
{
    for (size_t i = 0; i < c->source_count; i++) {
        if (c->sources[i].area == a) {
            return c->sources[i].source;
        }
    }
    return NULL;
}
