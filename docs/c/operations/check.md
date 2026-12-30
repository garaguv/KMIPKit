# Check (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_check` |
| Request | `kmip_check_request` |
| Response | `kmip_check_response` |

<!-- /generated -->

## Basic example

Asks whether a key may be used to encrypt. A denial can be a success that
returns the usage that is not allowed, or a refusal of the server.

```c
const uint32_t usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT;
kmip_check_request request = KMIP_CHECK_REQUEST_INIT;
request.unique_identifier.text = key;
request.cryptographic_usage_mask = &usage;
kmip_check_response checked = KMIP_CHECK_RESPONSE_INIT;
if (kmip_check(client, &request, &checked, &error) == KMIP_STATUS_OK) {
    /* An answer that does not name the key allows nothing. */
    bool allowed = checked.unique_identifier.text != NULL && checked.cryptographic_usage_mask == NULL;
    printf("%s\n", allowed ? "it may encrypt" : "it may not encrypt");
}
kmip_response_free(&checked);
```

## Advanced example

Finds a key by name, checks it and reads it, in one message. Each request
works on the object of the one before it, the *ID Placeholder*, and the batch
stops at the first failure: if the server refuses the *Check*, the key never
reaches the program. Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday
KMIP 0.17.0 refuse a *Check* of a use the key does not have. KMIP has another
answer for a use that is denied, a success with the values denied and no
identifier, after which the *Get* has no object to read (KMIP 2.1 §6.1.7):
the function looks at the answer to the *Check* and does not read the key.

```c
static kmip_status get_if_it_encrypts(kmip_client *client, const char *name, kmip_buffer *bytes,
                                      kmip_error **error)
{
    kmip_attributes *wanted = kmip_attributes_new();
    if (!kmip_attributes_add_name(wanted, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING)) {
        kmip_attributes_free(wanted); /* without the name, Locate finds every object */
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    locate.attributes = wanted;

    const kmip_id found = {.kind = KMIP_ID_PLACEHOLDER,
                           .number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER};
    const uint32_t usage = KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT;
    kmip_check_request check = KMIP_CHECK_REQUEST_INIT;
    check.unique_identifier = found;
    check.cryptographic_usage_mask = &usage;
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = found;

    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t located = 0, checked = 0, read = 0;
    kmip_status status = kmip_batch_set_error_continuation(
        batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_STOP, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_locate(batch, &locate, &located, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_check(batch, &check, &checked, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_get(batch, &get, &read, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }

    kmip_locate_response one = KMIP_LOCATE_RESPONSE_INIT;
    kmip_check_response answer = KMIP_CHECK_RESPONSE_INIT;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_locate(results, located, &one, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_check(results, checked, &answer, error); /* refused: here */
    }
    if (status == KMIP_STATUS_OK &&
        (answer.unique_identifier.text == NULL || answer.cryptographic_usage_mask != NULL)) {
        printf("%s may not encrypt\n", name); /* denied without a refusal */
        status = KMIP_STATUS_NOT_PERFORMED;
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_get(results, read, &got, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_object_key_bytes(got.object, kmip_client_version(client), bytes, error);
    }
    kmip_response_free(&one);
    kmip_response_free(&answer);
    kmip_response_free(&got);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_attributes_free(wanted);
    return status; /* the caller frees `bytes` with kmip_buffer_free */
}
```

It works only if one object has that name: with none or with several, the
*ID Placeholder* is empty and *Check* is refused.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `const int64_t *` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographic_usage_mask` | `const uint32_t *` | *Cryptographic Usage Mask*: the uses the client intends. |
| `lease_time` | `const uint32_t *` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usage_limits_count` | `const int64_t *` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographic_usage_mask` | `const uint32_t *` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `lease_time` | `const uint32_t *` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
