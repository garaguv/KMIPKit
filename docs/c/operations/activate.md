# Activate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Moves an object from the state Pre-Active to Active, with its
*Activation Date* now. Only an Active key encrypts, signs or derives.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_activate` |
| Request | `kmip_activate_request` |
| Response | `kmip_activate_response` |

<!-- /generated -->

## Basic example

Makes a new key Active, so that it can be used.

```c
kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
request.unique_identifier.text = key;
kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
if (kmip_activate(client, &request, &activated, &error) == KMIP_STATUS_OK) {
    printf("%s is active\n", activated.unique_identifier.text);
}
kmip_response_free(&activated);
```

## Advanced example

Makes a key and activates it in one message. It saves a round trip, and the
program does not have to know the identifier between the two requests:
*Activate* works on the *ID Placeholder*, the object that *Create* made.

```c
static kmip_status create_active_key(kmip_client *client, const char *name, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, error);
    kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
    activate.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;

    kmip_batch *batch = kmip_batch_new(client);
    kmip_batch_results *results = NULL;
    size_t created = 0, activated = 0;
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_create(batch, &create, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_add_activate(batch, &activate, &activated, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_send(batch, &results, error);
    }

    kmip_create_response key = KMIP_CREATE_RESPONSE_INIT;
    kmip_activate_response active = KMIP_ACTIVATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_batch_get_create(results, created, &key, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("made %s\n", key.unique_identifier.text);
        /* If this fails the key exists, and is Pre-Active. */
        status = kmip_batch_get_activate(results, activated, &active, error);
    }
    kmip_response_free(&active);
    kmip_response_free(&key);
    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    kmip_attributes_free(attributes);
    return status;
}
```

An *Activation Date* in the attributes does the same with one request
([Create](create.md)). Use the batch when the server does not take that
date.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object to activate. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is not Pre-Active**: an object is activated once, and KMIP allows it only in that state.
- **A pair is two objects**: the private and the public key are activated each on its own.

## Related

[Create](create.md), [Encrypt](encrypt.md), [Revoke](revoke.md), [Destroy](destroy.md).

<!-- /generated -->
