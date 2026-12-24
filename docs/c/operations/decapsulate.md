# Decapsulate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

With the private key and what *Encapsulate* gave to send, the server
recovers the shared secret and keeps it as an object, whose identifier
it answers with. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_decapsulate` |
| Request | `kmip_decapsulate_request` |
| Response | `kmip_decapsulate_response` |

<!-- /generated -->

## Basic example

Recovers the secret that the other end encapsulated. The secret stays in the
server: the answer has its identifier.

```c
static kmip_status receive_secret(kmip_client *client, const char *private_key,
                                  kmip_bytes encapsulated, kmip_error **error)
{
    kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&mlkem);

    kmip_decapsulate_request request = KMIP_DECAPSULATE_REQUEST_INIT;
    request.unique_identifier.text = private_key;
    request.cryptographic_parameters = parameters;
    request.data = encapsulated; /* the Data of the other end's Encapsulate */
    kmip_decapsulate_response received = KMIP_DECAPSULATE_RESPONSE_INIT;
    kmip_status status = kmip_decapsulate(client, &request, &received, error);
    if (status == KMIP_STATUS_OK) {
        printf("the secret is %s\n", received.unique_identifier.text);
    }
    kmip_response_free(&received);
    kmip_item_free(parameters);
    return status;
}
```

## Advanced example

Recovers the secret and derives an AES-256 key from it, which is what
encrypts the data of the session. The *Attributes* of *Decapsulate* give the
secret the usage *Derive Key* and make it Active.

```c
#include <time.h>

static kmip_status receive_session_key(kmip_client *client, const char *private_key,
                                       kmip_bytes encapsulated, kmip_error **error)
{
    kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
    kmip_item *kem = kmip_item_cryptographic_parameters(&mlkem);
    kmip_attributes *to_derive = kmip_attributes_new();
    kmip_attributes_add_usage(to_derive, KMIP_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY);
    kmip_attributes_add_date_time(to_derive, KMIP_TAG_ACTIVATION_DATE, (int64_t)time(NULL));

    kmip_decapsulate_request request = KMIP_DECAPSULATE_REQUEST_INIT;
    request.unique_identifier.text = private_key;
    request.cryptographic_parameters = kem;
    request.data = encapsulated;
    request.attributes = to_derive;
    kmip_decapsulate_response secret = KMIP_DECAPSULATE_RESPONSE_INIT;
    kmip_status status = kmip_decapsulate(client, &request, &secret, error);

    /* HKDF with SHA-256. The other end derives with the same text. */
    static const char purpose[] = "session key";
    kmip_cryptographic_parameters sha256 = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    sha256.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *how = kmip_item_structure(KMIP_TAG_DERIVATION_PARAMETERS);
    kmip_item_add(how, kmip_item_cryptographic_parameters(&sha256));
    kmip_item_add(how, kmip_item_bytes(KMIP_TAG_DERIVATION_DATA, (const uint8_t *)purpose,
                                       sizeof purpose - 1));
    kmip_attributes *aes = kmip_attributes_new();
    kmip_attributes_add_enumeration(aes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(aes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_attributes_add_usage(aes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);

    kmip_derive_key_request derive = KMIP_DERIVE_KEY_REQUEST_INIT;
    derive.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    derive.unique_identifiers.items = &secret.unique_identifier;
    derive.unique_identifiers.count = 1;
    derive.derivation_method = KMIP_DERIVATION_METHOD_HKDF;
    derive.derivation_parameters = how;
    derive.attributes = aes;
    kmip_derive_key_response derived = KMIP_DERIVE_KEY_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_derive_key(client, &derive, &derived, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("the session key is %s\n", derived.unique_identifier.text);
    }
    kmip_response_free(&derived);
    kmip_response_free(&secret);
    kmip_attributes_free(aes);
    kmip_attributes_free(to_derive);
    kmip_item_free(how);
    kmip_item_free(kem);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the private key. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_bytes` | **Required.** *Data*: the encapsulated secret received from the peer. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new secret data. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **An encapsulation for another key may give no error**: ML-KEM answers with a secret that is not the same. Confirm it with the other end, with a *MAC* for example.

## Related

[Encapsulate](encapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
