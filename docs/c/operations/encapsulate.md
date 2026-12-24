# Encapsulate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The key agreement of ML-KEM and other key encapsulation mechanisms. With
a public key, the server makes a shared secret and an *encapsulation* of
it. The encapsulation is sent to the holder of the private key, who
recovers the same secret with *Decapsulate*.

It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_encapsulate` |
| Request | `kmip_encapsulate_request` |
| Response | `kmip_encapsulate_response` |

<!-- /generated -->

## Basic example

Makes a shared secret for the holder of an ML-KEM private key. The secret
stays in the server, under the identifier of the answer; the *Data* of the
answer is what is sent.

```c
kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
kmip_item *parameters = kmip_item_cryptographic_parameters(&mlkem);

kmip_encapsulate_request request = KMIP_ENCAPSULATE_REQUEST_INIT;
request.unique_identifier.text = public_key; /* of the other end */
request.cryptographic_parameters = parameters;
kmip_encapsulate_response made = KMIP_ENCAPSULATE_RESPONSE_INIT;
if (parameters != NULL && kmip_encapsulate(client, &request, &made, &error) == KMIP_STATUS_OK) {
    printf("keep: the secret %s\n", made.unique_identifier.text);
    printf("send: %zu bytes\n", made.data.len); /* made.data.data */
}
kmip_response_free(&made);
kmip_item_free(parameters);
```

## Advanced example

The whole agreement between two ends, each with its own connection. The
sender encapsulates, the receiver decapsulates, and a *MAC* made by one and
verified by the other confirms that both have the same secret. ML-KEM does
not say by itself that they do not.

```c
#include <time.h>

/* What the new secret is for, in both ends: to make and to verify codes, from now on. */
static kmip_attributes *for_codes(void)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_GENERATE |
                                              KMIP_CRYPTOGRAPHIC_USAGE_MASK_MAC_VERIFY);
    kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, (int64_t)time(NULL));
    return attributes;
}

static kmip_status agree(kmip_client *sender, const char *public_key, kmip_client *receiver,
                         const char *private_key, bool *confirmed, kmip_error **error)
{
    *confirmed = false;
    kmip_cryptographic_parameters mlkem = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    mlkem.kem_algorithm = KMIP_KEM_ALGORITHM_MLKEM;
    kmip_item *kem = kmip_item_cryptographic_parameters(&mlkem);
    kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    hmac.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256;
    kmip_item *sha256 = kmip_item_cryptographic_parameters(&hmac);
    kmip_attributes *attributes = for_codes();

    /* The sender: a secret, and what to send. */
    kmip_encapsulate_request encapsulate = KMIP_ENCAPSULATE_REQUEST_INIT;
    encapsulate.unique_identifier.text = public_key;
    encapsulate.cryptographic_parameters = kem;
    encapsulate.attributes = attributes;
    kmip_encapsulate_response sent = KMIP_ENCAPSULATE_RESPONSE_INIT;
    kmip_status status = kmip_encapsulate(sender, &encapsulate, &sent, error);

    /* The receiver: the same secret, from what was sent. */
    kmip_decapsulate_request decapsulate = KMIP_DECAPSULATE_REQUEST_INIT;
    decapsulate.unique_identifier.text = private_key;
    decapsulate.cryptographic_parameters = kem;
    decapsulate.data = sent.data;
    decapsulate.attributes = attributes;
    kmip_decapsulate_response received = KMIP_DECAPSULATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_decapsulate(receiver, &decapsulate, &received, error);
    }

    /* The sender proves that it has the secret, and the receiver checks it. */
    static const char message[] = "key confirmation";
    const kmip_data data = {.data = (const uint8_t *)message, .len = sizeof message - 1};
    kmip_mac_request mac = KMIP_MAC_REQUEST_INIT;
    mac.unique_identifier = sent.unique_identifier;
    mac.cryptographic_parameters = sha256;
    mac.data = data;
    kmip_mac_response code = KMIP_MAC_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_mac(sender, &mac, &code, error);
    }
    kmip_mac_verify_request verify = KMIP_MAC_VERIFY_REQUEST_INIT;
    verify.unique_identifier = received.unique_identifier;
    verify.cryptographic_parameters = sha256;
    verify.data = data;
    verify.mac_data = code.mac_data;
    kmip_mac_verify_response checked = KMIP_MAC_VERIFY_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_mac_verify(receiver, &verify, &checked, error);
    }
    if (status == KMIP_STATUS_OK) {
        *confirmed = checked.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    }

    kmip_response_free(&checked);
    kmip_response_free(&code);
    kmip_response_free(&received);
    kmip_response_free(&sent);
    kmip_attributes_free(attributes);
    kmip_item_free(sha256);
    kmip_item_free(kem);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | **Required.** *Unique Identifier* of the public key to encapsulate for. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `attributes` | `const kmip_attributes *` | *Attributes* of the new secret. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new secret data. |
| `data` | `kmip_bytes` | *Data*: the encapsulated secret, to send to the peer. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The key is not one for encapsulation**: ML-KEM keys are. With RSA, the server has to support RSASVE.
- **The secret is not the encapsulation**: the first one is kept, the second one is sent.

## Related

[Decapsulate](decapsulate.md), [Create Key Pair](create-key-pair.md), [Derive Key](derive-key.md).

<!-- /generated -->
