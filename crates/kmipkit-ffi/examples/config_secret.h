/*
 * A setting of a program that comes from the KMS: the configuration has the
 * name of the secret (name=database-password) and the program reads its value
 * once, when it starts.
 *
 * Copy this file. config_secret.c uses it, and docs/config-secrets.md says what
 * to look after.
 */

#ifndef CONFIG_SECRET_H
#define CONFIG_SECRET_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

/* Clears a secret, and frees it. Null is accepted. */
static inline void config_secret_free(char *secret)
{
    /* volatile: the compiler may not leave out writing what nobody reads again. */
    for (volatile char *at = secret; at != NULL && *at != '\0'; at++) {
        *at = '\0';
    }
    free(secret);
}

/*
 * The text of the secret that `reference` names: name=NAME, or a Unique
 * Identifier. It is for the caller to free with config_secret_free. Null, with
 * the reason in `why`, if there is not exactly one, if it was revoked, if its
 * state cannot be read, if it is empty or if it is not text; no reason has the
 * value. The program must not start without it.
 */
static inline char *config_secret(kmip_client *client, const char *reference, char *why,
                                  size_t why_size)
{
    const char *problem = NULL;
    char counted[64];
    kmip_error *error = NULL;
    kmip_status status = KMIP_STATUS_OK;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_buffer value = KMIP_BUFFER_INIT;
    kmip_item *state = kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE);
    char *secret = NULL;

    kmip_id id = {.text = reference};
    if (strncmp(reference, "name=", 5) == 0) {
        kmip_attributes *named = kmip_attributes_new();
        kmip_attributes_add_name(named, reference + 5, 0);
        kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
        locate.attributes = named;
        status = kmip_locate(client, &locate, &found, &error);
        kmip_attributes_free(named);
        size_t count = found.unique_identifiers.count;
        /* A server may give the first alone, and say how many there are. */
        if (count == 1 && found.located_items != NULL && *found.located_items > 1) {
            count = (size_t)*found.located_items;
        }
        if (status == KMIP_STATUS_OK && count != 1) {
            snprintf(counted, sizeof counted, "the KMS has %zu objects with that name", count);
            problem = counted;
        } else if (status == KMIP_STATUS_OK) {
            id = found.unique_identifiers.items[0];
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        const kmip_item *wanted[] = {state};
        kmip_get_attributes_request ask = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
        ask.unique_identifier = id;
        ask.attribute_references.items = wanted;
        ask.attribute_references.count = 1;
        status = kmip_get_attributes(client, &ask, &read, &error);
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        /* Set apart, and not an error, with KMIP_UNREADABLE_ATTRIBUTES_KEEP or a
         * profile that has it. */
        for (size_t i = 0; i < read.unread_attributes.count; i++) {
            if (kmip_item_tag(read.unread_attributes.items[i]) == KMIP_TAG_STATE) {
                problem = "its state cannot be read";
            }
        }
        for (size_t i = 0; i < kmip_attributes_count(read.attributes); i++) {
            const kmip_item *attribute = kmip_attributes_at(read.attributes, i);
            uint32_t is = 0;
            if (kmip_item_tag(attribute) == KMIP_TAG_STATE &&
                kmip_item_get_enumeration(attribute, &is) && is != KMIP_STATE_PRE_ACTIVE &&
                is != KMIP_STATE_ACTIVE) {
                problem = "it was revoked or destroyed";
            }
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier = id;
        status = kmip_get(client, &get, &got, &error);
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        if (got.object_type != KMIP_OBJECT_TYPE_SECRET_DATA) {
            problem = "it is not a Secret Data";
        } else {
            status = kmip_object_key_bytes(got.object, kmip_client_version(client), &value, &error);
        }
    }
    if (status == KMIP_STATUS_OK && problem == NULL) {
        secret = calloc(value.len + 1, 1);
        if (secret == NULL) {
            problem = "there is no memory";
        } else if (value.len == 0) {
            problem = "it is empty";
        } else {
            memcpy(secret, value.data, value.len);
            kmip_item *text = kmip_item_text(KMIP_TAG_COMMENT, secret); /* it takes UTF-8 only */
            if (text == NULL || memchr(value.data, '\0', value.len) != NULL) {
                problem = "it is not text in UTF-8";
            }
            kmip_item_free(text);
        }
    }

    if (status != KMIP_STATUS_OK) {
        problem = kmip_error_message(error);
    }
    if (status != KMIP_STATUS_OK || problem != NULL) {
        snprintf(why, why_size, "%s: %s", reference, problem != NULL ? problem : "no details");
        config_secret_free(secret);
        secret = NULL;
    }
    /* The library clears what it frees. */
    kmip_buffer_free(&value);
    kmip_response_free(&got);
    kmip_response_free(&read);
    kmip_response_free(&found);
    kmip_item_free(state);
    kmip_error_free(error);
    return secret;
}

#endif /* CONFIG_SECRET_H */
