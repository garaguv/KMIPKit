# Destroy (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_destroy` |
| Request | `kmip_destroy_request` |
| Response | `kmip_destroy_response` |

<!-- /generated -->

## Basic example

Destroys a key that is already Deactivated.

```c
kmip_destroy_request request = KMIP_DESTROY_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
if (kmip_destroy(client, &request, &destroyed, &error) == KMIP_STATUS_OK) {
    printf("%s is destroyed\n", destroyed.unique_identifier.text);
}
kmip_response_free(&destroyed);
```

## Advanced example

Takes keys out of use whatever their state. `kmip_retire` reads the *State*,
ends the use of the key if it is Active, and destroys it. It is a function
of the library, not an operation of KMIP.

```c
/* Returns how many of the keys could not be destroyed. */
static size_t retire_all(kmip_client *client, const char *const *keys, size_t count,
                         const char *why)
{
    kmip_item *reason =
        kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, why);
    size_t left = 0;
    for (size_t i = 0; i < count; i++) {
        kmip_error *error = NULL;
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        /* 0: the program does not know the state. A KMIP_STATE_* saves reading it. */
        if (kmip_retire(client, &(kmip_id){.text = keys[i]}, reason, 0, &destroyed, &error) ==
            KMIP_STATUS_OK) {
            printf("%s is destroyed\n", destroyed.unique_identifier.text);
        } else {
            fprintf(stderr, "%s: %s\n", keys[i], kmip_error_message(error));
            kmip_error_free(error);
            left++;
        }
        kmip_response_free(&destroyed);
    }
    kmip_item_free(reason);
    return left;
}
```

For each key it sends *Get Attributes*; then, only if the key is Active,
*Revoke*, or *Deactivate* in KMIP 3.0 when the reason is not a compromise;
and then *Destroy*. The first one that fails ends the call, and what was
done stays done.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
