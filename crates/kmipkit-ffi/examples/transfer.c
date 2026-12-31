/*
 * Move a key of one KMIP server to another, wrapped on the way: first a
 * rehearsal, which changes nothing, and then the transfer, with its report and
 * the table of old and new identifiers. From 1.3.0 on.
 *
 *   KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID \
 *   KMIP_TARGET_WRAPPING_KEY=ID ./transfer
 *
 * The source is the server of every example (common.h). KMIP_TARGET_HOST,
 * KMIP_TARGET_PORT, KMIP_TARGET_CA, KMIP_TARGET_CERT and KMIP_TARGET_KEY name
 * the target; what is not set is as in the source. The two wrapping keys are
 * the same AES key, by its identifier in each server: docs/transfer.md says how
 * to put it in both.
 */

#include "common.h"

static const char *target_variable(const char *name, const char *otherwise)
{
    const char *value = common_variable(name);
    return value != NULL ? value : otherwise;
}

static kmip_status connect_target(kmip_client **target, kmip_error **error)
{
    kmip_options options = common_standard_options();
    options.host = target_variable("KMIP_TARGET_HOST", options.host);
    options.ca_file = target_variable("KMIP_TARGET_CA", options.ca_file);
    options.certificate_file = target_variable("KMIP_TARGET_CERT", options.certificate_file);
    options.key_file = target_variable("KMIP_TARGET_KEY", options.key_file);
    const char *port = common_variable("KMIP_TARGET_PORT");
    if (port != NULL) {
        options.port = (uint16_t)strtoul(port, NULL, 10);
    }
    return kmip_connect(&options, target, error);
}

static kmip_status move(kmip_client *source, kmip_client *target, kmip_id key,
                        kmip_error **error)
{
    char journal[128];
    common_unique_name(journal, sizeof journal, "journal");
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.wrapping_key_in_source = common_variable("KMIP_WRAPPING_KEY");
    options.wrapping_key_in_target = common_variable("KMIP_TARGET_WRAPPING_KEY");
    /* `everything` in its place moves every object the client can see. */
    options.only.items = &key.text;
    options.only.count = 1;

    options.dry_run = true;
    kmip_transfer_report *report = NULL;
    kmip_status status =
        kmip_transfer(source, target, "old-kms", journal, &options, &report, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    printf("%s\n", kmip_transfer_report_text(report));
    kmip_transfer_report_free(report);

    options.dry_run = false;
    report = NULL;
    status = kmip_transfer(source, target, "old-kms", journal, &options, &report, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* kmip_transfer_report_json has all of it, for a program. */
    printf("%s\n%s", kmip_transfer_report_text(report), kmip_transfer_report_csv(report));
    for (size_t index = 0; index < kmip_transfer_report_object_count(report); index++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, index);
        /* Only what this run made: with no way, it was there already. */
        if (object->way != 0) {
            common_retire(target, (kmip_id){.text = object->target_id});
        }
    }
    kmip_transfer_report_free(report);
    remove(journal);
    return status;
}

static kmip_status example(kmip_client *source, kmip_error **error)
{
    kmip_client *target = NULL;
    kmip_status status = connect_target(&target, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* A key to move; yours are there already. */
    char name[128];
    common_unique_name(name, sizeof name, "transfer");
    kmip_id key = {0};
    status = common_create_aes_key(source, name,
                                   KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
                                   &key, error);
    if (status == KMIP_STATUS_OK) {
        status = move(source, target, key, error);
    }
    common_retire(source, key);
    common_free_id(key);
    kmip_client_free(target);
    return status;
}

int main(void)
{
    return common_run(example);
}
