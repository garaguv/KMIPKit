/*
 * Roll out a stricter policy without breaking a running program: first in
 * warn mode, where every request still goes out and what the policy would
 * refuse is reported; then enforced; then replaced while the program runs,
 * as a refresh from outside would. The server is named as for every
 * example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_rollout
 */

#include "common.h"

#include "kmipkit_agility.h"

/* The stricter policy: symmetric keys of 256 bits only. */
static const char STRICT[] =
    "format: 1\n"
    "name: strict\n"
    "rules:\n"
    "  - rule: aes-256\n"
    "    operations: [Create]\n"
    "    object_types: [Symmetric Key]\n"
    "    field: Cryptographic Length\n"
    "    allow: {at_least: 256}\n"
    "    reason: 128-bit keys are being retired\n";

/* What it is replaced with: 128 bits allowed again, and reported. */
static const char RELAXED[] =
    "format: 1\n"
    "name: relaxed\n"
    "rules:\n"
    "  - rule: aes-128-reported\n"
    "    operations: [Create]\n"
    "    field: Cryptographic Length\n"
    "    warn: 128\n";

/* [report] */
/* What the policy found: on the thread that sends the request. */
static void report(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    const char *what = finding->kind == KMIP_AGILITY_FINDING_REFUSED  ? "refused"
                       : finding->kind == KMIP_AGILITY_FINDING_WARNED ? "warned"
                       : finding->kind == KMIP_AGILITY_FINDING_FILLED ? "filled in"
                                                                       : "found";
    printf("policy %s, rule %s: %s%s: %s\n", finding->policy, finding->rule, what,
           finding->enforced ? "" : " (would be, once enforced)", finding->message);
}
/* [/report] */

/*
 * Asks for an AES key of 128 bits, what the stricter policy retires. If it
 * is made, says so after `said` and removes it.
 */
static kmip_status short_key(kmip_client *client, const char *said, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_symmetric_key(
        &request, attributes, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, 128, KMIP_KEY_PURPOSE_ENCRYPT, error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &request, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("%s: made %s\n", said, created.unique_identifier.text);
        common_retire(client, created.unique_identifier);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

static int failed(kmip_agility_error *problem)
{
    fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
    kmip_agility_error_free(problem);
    return EXIT_FAILURE;
}

static int example(kmip_client *client, const kmip_agility_guard *guard)
{
    kmip_error *error = NULL;
    kmip_agility_error *problem = NULL;

    /* [rollout] */
    /* 1. Warn mode: the key is made, and the finding says what would be
     *    refused. */
    if (kmip_agility_guard_on_finding(guard, report, NULL, &problem) != KMIP_STATUS_OK) {
        return failed(problem);
    }
    kmip_status status = short_key(client, "warn mode", &error);
    if (status != KMIP_STATUS_OK) {
        return common_report(status, error);
    }

    /* 2. Enforced: the same request is refused, and nothing is sent. */
    if (kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_ENFORCE, &problem) != KMIP_STATUS_OK) {
        return failed(problem);
    }
    status = short_key(client, "the enforced policy did not refuse a 128-bit key", &error);
    if (status != KMIP_STATUS_REFUSED) {
        return status == KMIP_STATUS_OK ? EXIT_FAILURE : common_report(status, error);
    }
    printf("enforced: refused: %s\n", kmip_error_message(error));
    kmip_error_free(error);
    error = NULL;

    /* 3. A new policy, put in force while the program runs: the requests
     *    sent from now on follow it. */
    kmip_agility_policy *relaxed = NULL;
    if (kmip_agility_policy_from_yaml(RELAXED, &relaxed, &problem) != KMIP_STATUS_OK) {
        return failed(problem);
    }
    status = kmip_agility_guard_set_policy(guard, relaxed, &problem);
    kmip_agility_policy_free(relaxed); /* the guard has its own copy */
    if (status != KMIP_STATUS_OK) {
        return failed(problem);
    }
    status = short_key(client, "policy relaxed", &error);
    /* [/rollout] */
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}

int main(void)
{
    kmip_agility_policy *strict = NULL;
    kmip_agility_error *problem = NULL;
    if (kmip_agility_policy_from_yaml(STRICT, &strict, &problem) != KMIP_STATUS_OK) {
        return failed(problem);
    }
    /* Warn mode: nothing is refused yet, everything is reported. */
    kmip_agility_guard *guard = NULL;
    kmip_status made = kmip_agility_guard_new(strict, KMIP_AGILITY_MODE_WARN, &guard, &problem);
    kmip_agility_policy_free(strict);
    if (made != KMIP_STATUS_OK) {
        return failed(problem);
    }
    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    int outcome = status == KMIP_STATUS_OK ? example(client, guard) : common_report(status, error);
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    return outcome;
}
