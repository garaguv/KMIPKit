# Revoke (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

In KMIP 2.0 and 2.1, the *Revocation Reason* decides what happens:
*Key Compromise* or *CA Compromise* makes the object Compromised; any
other reason makes it Deactivated. In KMIP 3.0 it always makes it
Compromised, and *Deactivate* is the operation for a key that is
no longer needed.

A key that is Deactivated or Compromised protects nothing new. Whether
it still decrypts or verifies what it protected is the server's policy.

> [!WARNING]
> **There is no way back**: a revoked object is not activated again, and what it
> encrypted may stop being readable. Check the server's policy, and encrypt
> again with the new key before revoking the old one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_revoke` |
| Request | `kmip_revoke_request` |
| Response | `kmip_revoke_response` |

<!-- /generated -->

## Basic example

Ends the use of a key that is no longer needed, and says why. In KMIP 2.0
and 2.1 the key becomes Deactivated.

```c
kmip_item *reason = kmip_item_revocation_reason(
    KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, "the contract ended");
kmip_revoke_request request = KMIP_REVOKE_REQUEST_INIT;
request.unique_identifier.text = key;
request.revocation_reason = reason;
kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
if (kmip_revoke(client, &request, &revoked, &error) == KMIP_STATUS_OK) {
    printf("%s is revoked\n", revoked.unique_identifier.text);
}
kmip_response_free(&revoked);
kmip_item_free(reason);
```

In KMIP 3.0 use [Deactivate](deactivate.md) for this: there, *Revoke* makes
the key Compromised whatever the reason.

## Advanced example

Marks a key as compromised, with the date since when it may have been known
to others. Everything the key protected after that date is in doubt, so the
date is worth giving. The *State* is read after, to be sure.

```c
/* `since` is in seconds since 1970-01-01 UTC. */
static kmip_status report_compromise(kmip_client *client, const char *key, int64_t since,
                                     const char *what_happened, kmip_error **error)
{
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_KEY_COMPROMISE, what_happened);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = key;
    revoke.revocation_reason = reason;
    revoke.compromise_occurrence_date = &since;
    kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
    kmip_status status = kmip_revoke(client, &revoke, &revoked, error);
    kmip_response_free(&revoked);
    kmip_item_free(reason);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_item *wanted = kmip_item_attribute_reference(KMIP_TAG_STATE);
    const kmip_item *const references[] = {wanted};
    kmip_get_attributes_request get = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    get.unique_identifier.text = key;
    get.attribute_references.items = references;
    get.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    status = kmip_get_attributes(client, &get, &read, error);
    uint32_t state = 0;
    if (status == KMIP_STATUS_OK &&
        kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE), &state)) {
        printf("%s: %s\n", key,
               state == KMIP_STATE_COMPROMISED ? "compromised" : "in another state");
    }
    kmip_response_free(&read);
    kmip_item_free(wanted);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `revocation_reason` | `const kmip_item *` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `KMIP_TAG_REVOCATION_REASON`. |
| `compromise_occurrence_date` | `const int64_t *` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
