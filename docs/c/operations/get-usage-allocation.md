# Get Usage Allocation (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

A key with *Usage Limits* may protect only so many bytes or operations.
A program that uses its own copy of the key asks here for a part of what
is left, and the server takes it off the total.

It is not needed when the server does the work: *Encrypt* and *Sign*
take from the limit themselves.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_get_usage_allocation` |
| Request | `kmip_get_usage_allocation_request` |
| Response | `kmip_get_usage_allocation_response` |

<!-- /generated -->

## Basic example

Reserves 1000 units of a key that has *Usage Limits*, before using a copy of
it. The answer only repeats the identifier: that it succeeded is the result.

```c
kmip_get_usage_allocation_request request = KMIP_GET_USAGE_ALLOCATION_REQUEST_INIT;
request.unique_identifier.text = key;
request.usage_limits_count = 1000; /* bytes or operations: the unit of the key's limits */
kmip_get_usage_allocation_response reserved = KMIP_GET_USAGE_ALLOCATION_RESPONSE_INIT;
if (kmip_get_usage_allocation(client, &request, &reserved, &error) == KMIP_STATUS_OK) {
    printf("1000 units of %s are ours\n", reserved.unique_identifier.text);
}
kmip_response_free(&reserved);
```

## Advanced example

Makes a key that may only encrypt ten million bytes, and reserves them a
million at a time. A program that stops then loses one block at most. When
the key is spent, the server refuses, and that is the sign to replace it.

```c
#include <time.h>

static kmip_status create_limited_key(kmip_client *client, char *made, size_t size,
                                      kmip_error **error)
{
    kmip_item *limits = kmip_item_structure(KMIP_TAG_USAGE_LIMITS);
    kmip_item_add(limits, kmip_item_long_integer(KMIP_TAG_USAGE_LIMITS_TOTAL, 10000000));
    kmip_item_add(limits, kmip_item_enumeration(KMIP_TAG_USAGE_LIMITS_UNIT,
                                                KMIP_USAGE_LIMITS_UNIT_BYTE));

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&request, attributes, 256, error);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, (int64_t)time(NULL));
    kmip_attributes_add_item(attributes, limits); /* the list takes the item */

    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &request, &created, error);
    }
    if (status == KMIP_STATUS_OK &&
        (size_t)snprintf(made, size, "%s", created.unique_identifier.text) >= size) {
        fprintf(stderr, "no room for the identifier %s\n", created.unique_identifier.text);
        status = KMIP_STATUS_INVALID_ARGUMENT; /* the key exists: do not use the cut one */
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

/* Call it when the block before is used up. `spent` says that there is no more. */
static kmip_status reserve_block(kmip_client *client, const char *key, bool *spent,
                                 kmip_error **error)
{
    *spent = false;
    kmip_get_usage_allocation_request request = KMIP_GET_USAGE_ALLOCATION_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.usage_limits_count = 1000000;
    kmip_error *refused = NULL;
    kmip_get_usage_allocation_response reserved = KMIP_GET_USAGE_ALLOCATION_RESPONSE_INIT;
    kmip_status status = kmip_get_usage_allocation(client, &request, &reserved, &refused);
    kmip_response_free(&reserved);
    if (status == KMIP_STATUS_SERVER &&
        kmip_error_result_reason(refused) == KMIP_RESULT_REASON_USAGE_LIMIT_EXCEEDED) {
        *spent = true; /* not a failure: make another key (Re-key) */
        kmip_error_free(refused);
        return KMIP_STATUS_OK;
    }
    if (error != NULL) {
        *error = refused;
    } else {
        kmip_error_free(refused);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object whose usage is reserved. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `int64_t` | **Required.** *Usage Limits Count*: the amount to reserve, in the units of the object's *Usage Limits*. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The key has no *Usage Limits***: there is nothing to reserve.
- **Not enough is left**: the server refuses, and gives nothing.
- **What is not used is lost**: the server counts all of it as used.

## Related

[Check](check.md), [Encrypt](encrypt.md), [Obtain Lease](obtain-lease.md).

<!-- /generated -->
