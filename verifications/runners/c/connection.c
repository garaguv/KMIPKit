/*
 * The connection to the server: opening it, what the run itself asks over it
 * (who the server is, and to destroy what a check made), and what a failed
 * call means. This is the part of the machinery of the suite that uses the
 * library: verifications/runners/cpp has its own, on the C++ binding.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include <string.h>

#include "checks.h"

const char *error_message(kmip_status status, const kmip_error *error)
{
    const char *message = kmip_error_message(error);
    if (message == NULL) {
        message = kmip_status_name(status);
    }
    return message != NULL ? message : "no details";
}

/* The text of an error, for the caller to free; NULL if there is none. */
static char *copy_or_null(const char *said)
{
    return said != NULL ? copy_text(said) : NULL;
}

void how_to_connect(connecting *how, transport t, uint32_t version, way w, const reach *r)
{
    static const reach unchanged = {0};
    if (r == NULL) {
        r = &unchanged;
    }
    *how = (connecting){.options = KMIP_OPTIONS_INIT, .version = version, .vendor = KMIP_VENDOR_INIT};
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = option("host");
    options.minimum_tls_version = r->minimum_tls;
    options.maximum_tls_version = r->maximum_tls;
    options.ca_file = option("ca");
    if (option("cert") != NULL && option("key") != NULL) {
        options.certificate_file = option("cert");
        options.key_file = option("key");
    }
    if (option("pkcs12") != NULL) {
        size_t length = 0;
        how->archive = read_file(option("pkcs12"), &length);
        if (how->archive == NULL) {
            fprintf(stderr, VERIFY_PROGRAM ": %s cannot be read\n", option("pkcs12"));
            exit(1);
        }
        options.pkcs12.data = how->archive;
        options.pkcs12.len = length;
        const char *password = option("pkcs12-password");
        options.pkcs12_password = password != NULL ? password : "";
    }
    options.server_name = option("server-name");
    if (r->address != NULL) {
        if (options.server_name == NULL) {
            /* The certificate is still checked against the name of --host. */
            options.server_name = options.host;
        }
        options.host = r->address;
    }
    options.cipher_list = option("cipher-list");
    options.groups = r->groups;
    options.insecure_skip_verification = option("insecure") != NULL;
    options.allow_common_name = option("allow-common-name") != NULL;
    options.timeout_ms = timeout_option();
    options.connection = connection_option();
    if (version != 0) {
        options.version = how->version;
    }
    options.port = r->port != 0 ? r->port : transport_port(t);
    if (t != TRANSPORT_TTLV_TLS) {
        options.https = true;
        options.https_path = https_path();
    }
    if (t == TRANSPORT_JSON_HTTPS) {
        options.encoding = KMIP_ENCODING_JSON;
    } else if (t == TRANSPORT_XML_HTTPS) {
        options.encoding = KMIP_ENCODING_XML;
    }
    const kmip_profile *profile = w == WAY_FLEXIBLE ? options_profile() : NULL;
    if (profile != NULL) {
        options.profile_product = kmip_profile_product(profile);
        options.profile_version = kmip_profile_version(profile);
        if (option("vendor") != NULL) {
            how->vendor.product = option("vendor");
            options.vendors.items = &how->vendor;
            options.vendors.count = 1;
        }
    } else if (w == WAY_FLEXIBLE) {
        options.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
        options.mask_names = KMIP_MASK_NAMES_NUMBER;
        options.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
        if (option("vendor") != NULL) {
            how->vendor.product = option("vendor");
            options.vendors.items = &how->vendor;
            options.vendors.count = 1;
            options.extension_names = KMIP_EXTENSION_NAMES_BY_NAME;
        }
    }
    if (option("username") != NULL && !r->no_credential) {
        options.username = option("username");
        options.password = option("password");
    }
    how->options = options;
}

bool connection_open(transport t, uint32_t version, way w, const reach *r, void **client,
                     char **problem, char **hint)
{
    connecting how;
    how_to_connect(&how, t, version, w, r);
    kmip_client *opened = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&how.options, &opened, &error);
    free(how.archive);
    *client = opened;
    if (status != KMIP_STATUS_OK) {
        *problem = copy_or_null(kmip_error_message(error));
        if (hint != NULL) {
            *hint = copy_or_null(kmip_error_hint(error));
        }
        kmip_error_free(error);
    }
    return status == KMIP_STATUS_OK;
}

void connection_close(void *client)
{
    kmip_client_free(client);
}

void connection_identify(void *client, server_identity *server)
{
    kmip_discover_versions_request discover = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
    kmip_discover_versions_response discovered = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
    if (kmip_discover_versions(client, &discover, &discovered, NULL) == KMIP_STATUS_OK) {
        text listed = {0};
        text_add(&listed, "");
        for (size_t i = 0; i < discovered.protocol_versions.count; i++) {
            const kmip_item *item = discovered.protocol_versions.items[i];
            int32_t major = 0, minor = 0;
            kmip_item_get_integer(kmip_item_child(item, KMIP_TAG_PROTOCOL_VERSION_MAJOR), &major);
            kmip_item_get_integer(kmip_item_child(item, KMIP_TAG_PROTOCOL_VERSION_MINOR), &minor);
            text_addf(&listed, "%s%d.%d", i > 0 ? ", " : "", (int)major, (int)minor);
        }
        free(server->versions);
        server->versions = listed.data;
        kmip_response_free(&discovered);
    }

    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (kmip_query(client, &query, &answer, NULL) == KMIP_STATUS_OK) {
        if (answer.vendor_identification != NULL) {
            free(server->vendor);
            server->vendor = copy_text(answer.vendor_identification);
        }
        char *name = kmip_item_copy_text(
            kmip_item_child(answer.server_information, KMIP_TAG_SERVER_NAME));
        char *version_text = kmip_item_copy_text(
            kmip_item_child(answer.server_information, KMIP_TAG_SERVER_VERSION));
        if (name != NULL) {
            free(server->name);
            server->name = copy_text(name);
        }
        if (version_text != NULL) {
            free(server->version);
            server->version = copy_text(version_text);
        }
        kmip_string_free(name);
        kmip_string_free(version_text);
        kmip_response_free(&answer);
    }
}

void connection_operations(void *client, strings *listed)
{
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    if (kmip_query(client, &query, &answer, NULL) != KMIP_STATUS_OK) {
        return; /* it does not say */
    }
    for (size_t i = 0; i < answer.operations.count; i++) {
        const char *name = kmip_value_name(KMIP_TAG_OPERATION, answer.operations.items[i]);
        if (name != NULL) {
            strings_add(listed, name);
        }
    }
    kmip_response_free(&answer);
}

/* ---- The Constraints and the defaults of the server ------------------------- */

kmip_status read_setting(void *client, setting what, kmip_item **had, bool *whole,
                         kmip_error **error)
{
    *had = NULL;
    kmip_status status;
    const kmip_item *found = NULL;
    if (what == SETTING_CONSTRAINTS) {
        kmip_get_constraints_request request = KMIP_GET_CONSTRAINTS_REQUEST_INIT;
        kmip_get_constraints_response answer = KMIP_GET_CONSTRAINTS_RESPONSE_INIT;
        status = kmip_get_constraints(client, &request, &answer, error);
        if (status == KMIP_STATUS_OK) {
            found = answer.constraints;
            *whole = answer.unread_attributes.count == 0;
            *had = kmip_item_count(found) > 0 ? kmip_item_clone(found) : NULL;
            kmip_response_free(&answer);
        }
        return status;
    }
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_DEFAULTS_INFORMATION};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 1;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    status = kmip_query(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        found = answer.defaults_information;
        *whole = answer.unread_attributes.count == 0;
        *had = kmip_item_count(found) > 0 ? kmip_item_clone(found) : NULL;
        kmip_response_free(&answer);
    }
    return status;
}

static kmip_status write_constraints(void *client, const kmip_item *constraints,
                                     kmip_error **error)
{
    kmip_set_constraints_request request = KMIP_SET_CONSTRAINTS_REQUEST_INIT;
    request.constraints = constraints;
    kmip_set_constraints_response answer = KMIP_SET_CONSTRAINTS_RESPONSE_INIT;
    kmip_status status = kmip_set_constraints(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        kmip_response_free(&answer);
    }
    return status;
}

kmip_status write_setting(void *client, setting what, const kmip_item *had, kmip_error **error)
{
    if (what == SETTING_DEFAULTS) {
        kmip_set_defaults_request request = KMIP_SET_DEFAULTS_REQUEST_INIT;
        request.defaults_information = had;
        kmip_set_defaults_response answer = KMIP_SET_DEFAULTS_RESPONSE_INIT;
        kmip_status status = kmip_set_defaults(client, &request, &answer, error);
        if (status == KMIP_STATUS_OK) {
            kmip_response_free(&answer);
        }
        return status;
    }
    kmip_status status = write_constraints(client, had, error);
    if (status != KMIP_STATUS_OK && had == NULL) {
        kmip_error_free(*error);
        *error = NULL;
        kmip_item *none = kmip_item_structure(KMIP_TAG_CONSTRAINTS);
        status = write_constraints(client, none, error);
        kmip_item_free(none);
    }
    return status;
}

/* Adds a value of an enumeration by its name, after `before`. */
static void add_value(text *words, const char *before, uint32_t tag, uint32_t value)
{
    const char *name = kmip_value_name(tag, value);
    if (name != NULL) {
        text_addf(words, "%s%s", before, name);
    } else {
        text_addf(words, "%s0x%08" PRIX32, before, value);
    }
}

/* An attribute, with its value only if it says nothing of anybody. */
static void add_attribute(text *words, const kmip_item *attribute)
{
    uint32_t tag = kmip_item_tag(attribute), value = 0;
    int32_t length = 0;
    bool yes = false;
    if (kmip_tag_name(tag) != NULL) {
        text_add(words, kmip_tag_name(tag));
    } else {
        text_addf(words, "0x%06" PRIX32, tag);
    }
    if (tag == KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM && kmip_item_get_enumeration(attribute, &value)) {
        add_value(words, " ", tag, value);
    } else if (tag == KMIP_TAG_CRYPTOGRAPHIC_LENGTH && kmip_item_get_integer(attribute, &length)) {
        text_addf(words, " %" PRId32, length);
    } else if ((tag == KMIP_TAG_SENSITIVE || tag == KMIP_TAG_EXTRACTABLE) &&
               kmip_item_get_boolean(attribute, &yes)) {
        text_add(words, yes ? " true" : " false");
    } else {
        text_add(words, ", whose value is not shown");
    }
}

/* A constraint, or a default, in words: the types of object and the
 * attributes. The names of the groups, and the values that may say something
 * of somebody, are not in them. */
static void add_in_words(text *words, const kmip_item *one)
{
    uint32_t type = 0;
    const char *before = "";
    if (kmip_item_get_enumeration(kmip_item_child(one, KMIP_TAG_OBJECT_TYPE), &type)) {
        add_value(words, before, KMIP_TAG_OBJECT_TYPE, type);
        before = ", ";
    }
    const kmip_item *types = kmip_item_child(one, KMIP_TAG_OBJECT_TYPES);
    for (size_t i = 0; i < kmip_item_count(types); i++) {
        if (kmip_item_get_enumeration(kmip_item_at(types, i), &type)) {
            add_value(words, before, KMIP_TAG_OBJECT_TYPE, type);
            before = ", ";
        }
    }
    if (before[0] == '\0') {
        text_add(words, "every type of object");
    }
    const kmip_item *groups = kmip_item_child(one, KMIP_TAG_OBJECT_GROUPS);
    if (groups != NULL) {
        text_addf(words, " in %zu object groups", kmip_item_count(groups));
    }
    const kmip_item *attributes = kmip_item_child(one, KMIP_TAG_ATTRIBUTES);
    for (size_t i = 0; i < kmip_item_count(attributes); i++) {
        text_add(words, i == 0 ? " (" : ", ");
        add_attribute(words, kmip_item_at(attributes, i));
    }
    if (kmip_item_count(attributes) > 0) {
        text_add(words, ")");
    }
}

found connection_look(void *client, setting what)
{
    kmip_item *had = NULL;
    bool whole = true;
    kmip_error *error = NULL;
    kmip_status status = read_setting(client, what, &had, &whole, &error);
    found seen = {FOUND_NONE, NULL, NULL};
    if (status != KMIP_STATUS_OK) {
        uint32_t reason = kmip_error_result_reason(error);
        if (kmip_error_is_not_in_version(error)) {
            seen.kind = FOUND_NOT_IN_VERSION;
        } else if (reason == KMIP_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
                   reason == KMIP_RESULT_REASON_FEATURE_NOT_SUPPORTED) {
            seen.kind = FOUND_NO_FUNCTION;
        } else {
            seen.kind = FOUND_UNREADABLE;
            seen.words = copy_text(error_message(status, error));
        }
        kmip_error_free(error);
    } else if (!whole) {
        seen = (found){FOUND_UNREADABLE, copy_text(NOT_WHOLE), NULL};
    } else if (had != NULL) {
        text words = {0};
        text_add(&words, "");
        for (size_t i = 0; i < kmip_item_count(had); i++) {
            text_add(&words, i > 0 ? "; " : "");
            add_in_words(&words, kmip_item_at(had, i));
        }
        char *described = kmip_item_describe(had, NULL);
        seen = (found){FOUND_SOME, words.data, copy_text(described)};
        kmip_string_free(described);
    }
    kmip_item_free(had);
    return seen;
}

/* Whether a server says with this error that it does not have the object. */
static bool is_not_there(kmip_status status, const kmip_error *error)
{
    uint32_t reason = kmip_error_result_reason(error);
    return status == KMIP_STATUS_SERVER && (reason == KMIP_RESULT_REASON_ITEM_NOT_FOUND ||
                                            reason == KMIP_RESULT_REASON_OBJECT_NOT_FOUND ||
                                            reason == KMIP_RESULT_REASON_OBJECT_DESTROYED);
}

/* Destroy. The record of what is destroyed already, which some servers still
 * answer for, counts as destroyed. */
static kmip_status destroy_once(void *client, const char *id)
{
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_destroy(client, &destroy, &destroyed, &error);
    if (status == KMIP_STATUS_OK) {
        kmip_response_free(&destroyed);
    } else if (is_not_there(status, error)) {
        status = KMIP_STATUS_OK;
    }
    kmip_error_free(error);
    return status;
}

kmip_status connection_destroy(void *client, const char *id)
{
    kmip_item *reason = kmip_item_structure(KMIP_TAG_REVOCATION_REASON);
    kmip_item_add(reason, kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE,
                                                KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION));
    /* Only an active object needs revoking; the result does not matter. */
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = id;
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    if (kmip_revoke(client, &revoke, &revoked, NULL) == KMIP_STATUS_OK) {
        kmip_response_free(&revoked);
    }
    kmip_item_free(reason);
    kmip_status status = destroy_once(client, id);
    if (status != KMIP_STATUS_SERVER) {
        return status;
    }
    /* An archived object is not destroyed until it is recovered. */
    kmip_recover_request recover = KMIP_RECOVER_REQUEST_INIT;
    recover.unique_identifier.text = id;
    kmip_recover_response recovered = KMIP_RECOVER_RESPONSE_INIT;
    if (kmip_recover(client, &recover, &recovered, NULL) != KMIP_STATUS_OK) {
        return status;
    }
    kmip_response_free(&recovered);
    return destroy_once(client, id);
}

bool connection_exists(void *client, const char *id)
{
    kmip_item *wanted = kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE);
    const kmip_item *references[] = {wanted};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = id;
    request.attribute_references.items = references;
    request.attribute_references.count = 1;
    kmip_get_attributes_response answer = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_error *error = NULL;
    kmip_status status = kmip_get_attributes(client, &request, &answer, &error);
    kmip_item_free(wanted);
    if (status != KMIP_STATUS_OK) {
        bool there = !is_not_there(status, error);
        kmip_error_free(error);
        return there;
    }
    bool destroyed = false;
    for (size_t i = 0; i < kmip_attributes_count(answer.attributes); i++) {
        const kmip_item *attribute = kmip_attributes_at(answer.attributes, i);
        uint32_t state = 0;
        if (kmip_item_tag(attribute) == KMIP_TAG_STATE &&
            kmip_item_get_enumeration(attribute, &state)) {
            destroyed = destroyed || state == KMIP_STATE_DESTROYED ||
                        state == KMIP_STATE_DESTROYED_COMPROMISED;
        }
    }
    kmip_response_free(&answer);
    return !destroyed;
}

bool connection_obliterate(void *client, const char *id)
{
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
    if (kmip_destroy(client, &destroy, &destroyed, NULL) == KMIP_STATUS_OK) {
        kmip_response_free(&destroyed);
        return true;
    }
    kmip_obliterate_request obliterate = KMIP_OBLITERATE_REQUEST_INIT;
    obliterate.unique_identifier.text = id;
    kmip_obliterate_response obliterated = KMIP_OBLITERATE_RESPONSE_INIT;
    if (kmip_obliterate(client, &obliterate, &obliterated, NULL) == KMIP_STATUS_OK) {
        kmip_response_free(&obliterated);
        return true;
    }
    return false;
}

bool session_with_credential(session *s, const kmip_item *credential)
{
    session_reconnect(s);
    if (session_client(s) == NULL) {
        return false;
    }
    kmip_error *error = NULL;
    kmip_status status = kmip_client_add_credential(s->client, credential, &error);
    if (status != KMIP_STATUS_OK) {
        return fail_step(s, "Credential", status, error);
    }
    return true;
}

bool fail_step(session *s, const char *step, kmip_status status, kmip_error *error)
{
    const failure f = {status,
                       kmip_error_message(error),
                       kmip_error_detail(error),
                       kmip_error_result_reason(error),
                       kmip_error_result_message(error),
                       kmip_error_is_not_in_version(error)};
    set_failure(s, classify(step, &f));
    kmip_error_free(error);
    return false;
}

bool session_settle(session *s, const char *step, kmip_status status, void *response)
{
    if (status == KMIP_STATUS_OK) {
        if (response != NULL) {
            keep_response(s, response);
        }
        return true;
    }
    kmip_error *error = s->error;
    s->error = NULL;
    if (is_transport_failure(status)) {
        /* The connection may be unusable: the next request opens another. */
        session_reconnect(s);
    }
    return fail_step(s, step, status, error);
}
