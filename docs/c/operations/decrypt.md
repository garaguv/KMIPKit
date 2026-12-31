# Decrypt (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

It takes the ciphertext and what *Encrypt* gave with it: the same
*Cryptographic Parameters*, the IV and, with an authenticated mode, the
tag and the additional data.

> [!WARNING]
> **Plaintext that comes before the end is not verified.** With the data in
> several requests, a server may give plaintext before it looks at the tag.
> Keep it apart: do not show it, run it or act on it until the last answer
> ends well, and delete all of it if that one is refused. Without a tag (CBC,
> CTR) nothing ever says that the plaintext is right: have the data
> authenticated in another way.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_decrypt` |
| Request | `kmip_decrypt_request` |
| Response | `kmip_decrypt_response` |

<!-- /generated -->

## Basic example

Decrypts what the basic example of [Encrypt](encrypt.md) gave: the
ciphertext, with the same mode, the IV and the tag.

```c
static kmip_status open_sealed(kmip_client *client, const char *key, kmip_bytes ciphertext,
                               kmip_bytes iv, kmip_bytes tag, kmip_error **error)
{
    kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    gcm.iv_length = &iv_length;
    gcm.tag_length = &tag_length;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);

    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.cryptographic_parameters = parameters;
    request.data.data = ciphertext.data;
    request.data.len = ciphertext.len;
    request.iv_counter_nonce = iv;
    request.authenticated_encryption_tag = tag;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    kmip_status status = kmip_decrypt(client, &request, &opened, error);
    if (status == KMIP_STATUS_OK) {
        /* Bytes, not C text: there is no zero byte at the end. */
        printf("%.*s\n", (int)opened.data.len, (const char *)opened.data.data);
    }
    kmip_response_free(&opened); /* the plaintext is erased here */
    kmip_item_free(parameters);
    return status;
}
```

## Advanced example

Decrypts a record that was encrypted with *Additional Data*: here the number
of the customer, which is not encrypted but is part of the tag. A record
copied to another customer, or changed, does not decrypt.

```c
enum opened { OPENED, REFUSED, NO_ANSWER };

/* The additional data has to be the same bytes that were given to Encrypt. */
static enum opened open_record(kmip_client *client, const char *key, const char *customer,
                               kmip_bytes ciphertext, kmip_bytes iv, kmip_bytes tag)
{
    kmip_cryptographic_parameters gcm = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    gcm.block_cipher_mode = KMIP_BLOCK_CIPHER_MODE_GCM;
    const int32_t iv_length = 96; /* in bits */
    const int32_t tag_length = 16; /* in bytes: GCM needs both */
    gcm.iv_length = &iv_length;
    gcm.tag_length = &tag_length;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&gcm);

    kmip_decrypt_request request = KMIP_DECRYPT_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.cryptographic_parameters = parameters;
    request.data.data = ciphertext.data;
    request.data.len = ciphertext.len;
    request.iv_counter_nonce = iv;
    request.authenticated_encryption_tag = tag;
    request.authenticated_encryption_additional_data.data = (const uint8_t *)customer;
    request.authenticated_encryption_additional_data.len = strlen(customer);

    enum opened result = NO_ANSWER;
    kmip_error *error = NULL;
    kmip_decrypt_response opened = KMIP_DECRYPT_RESPONSE_INIT;
    kmip_status status = kmip_decrypt(client, &request, &opened, &error);
    if (status == KMIP_STATUS_OK) {
        printf("%zu bytes for customer %s\n", opened.data.len, customer);
        result = OPENED;
    } else {
        /* The server refused: it is how a wrong tag shows. There is no plaintext. */
        if (status == KMIP_STATUS_SERVER) {
            result = REFUSED;
        }
        fprintf(stderr, "not decrypted: %s\n", kmip_error_message(error));
    }
    kmip_error_free(error);
    kmip_response_free(&opened);
    kmip_item_free(parameters);
    return result;
}
```

Servers do not agree on the *Result Reason* of a wrong tag. A key that is not
Active is refused too, so write the message down before blaming the data.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* to decrypt. |
| `iv_counter_nonce` | `kmip_bytes` | *IV/Counter/Nonce* used to encrypt. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |
| `authenticated_encryption_additional_data` | `kmip_bytes` | *Authenticated Encryption Additional Data* given when encrypting (AEAD modes). |
| `authenticated_encryption_tag` | `kmip_bytes` | *Authenticated Encryption Tag* returned when encrypting (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `data` | `kmip_bytes` | *Data*: the plaintext. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The parameters are not those it was encrypted with**: with an authenticated mode the server refuses; with another, the result may be nonsense without an error.
- **The *Cryptographic Usage Mask* does not have *Decrypt***.
- **The key was replaced by *Re-key***: the data is still under the old one.

## Related

[Encrypt](encrypt.md), [Get](get.md), [Re-key](re-key.md).

<!-- /generated -->
