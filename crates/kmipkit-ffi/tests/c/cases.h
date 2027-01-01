/*
 * The data of the common tests (tests/common/cases.txt), for those of this
 * library and of kmipkit_agility_c. KMIP_TEST_CASES names the list.
 */
#ifndef CASES_H
#define CASES_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The most fields of a line, and the most characters of one. */
#define FIELDS 7
#define FIELD 4096

typedef struct row {
    char field[FIELDS][FIELD];
} row;

/* The bytes that a line has in hexadecimal, and a zero after them; `-` is
 * none. Gives how many. */
static inline size_t unhex(const char *digits, uint8_t bytes[FIELD])
{
    size_t len = 0;
    for (; digits[0] != '-' && digits[0] != '\0'; digits += 2) {
        const char two[3] = {digits[0], digits[1], '\0'};
        bytes[len++] = (uint8_t)strtoul(two, NULL, 16);
    }
    bytes[len] = 0;
    return len;
}

/* Calls `with` with each `data` line of the case `name`. */
static void rows(const char *name, void (*with)(const row *row))
{
    const char *path = getenv("KMIP_TEST_CASES");
    FILE *list = path == NULL ? NULL : fopen(path, "r");
    char line[FIELD + 256];
    int inside = 0, found = 0;
    while (list != NULL && fgets(line, sizeof line, list) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strncmp(line, "case ", 5) == 0) {
            inside = strcmp(line + 5, name) == 0;
        } else if (inside && strncmp(line, "data ", 5) == 0) {
            row row = {{""}};
            char *next = strtok(line + 5, " ");
            for (int field = 0; field < FIELDS && next != NULL; field++) {
                snprintf(row.field[field], FIELD, "%s", next);
                next = strtok(NULL, " ");
            }
            with(&row);
            found++;
        }
    }
    if (list != NULL) {
        fclose(list);
    }
    if (found == 0) {
        fprintf(stderr, "no data of %s\n", name);
        exit(2);
    }
}

#endif
