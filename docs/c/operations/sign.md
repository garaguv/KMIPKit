# Sign (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_sign` |
| Request | `kmip_sign_request` |
| Response | `kmip_sign_response` |

<!-- /generated -->

## Basic example

Signs a document with an RSA key: PKCS#1 v1.5 with SHA-256. The server
computes the digest.

```c
kmip_cryptographic_parameters rsa = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
rsa.digital_signature_algorithm = KMIP_DIGITAL_SIGNATURE_ALGORITHM_SHA_256_WITH_RSA_ENCRYPTION;
kmip_item *parameters = kmip_item_cryptographic_parameters(&rsa);

const char document[] = "pay 100 to Ana";
kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
request.unique_identifier.text = private_key;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)document;
request.data.len = sizeof document - 1;
kmip_sign_response signature = KMIP_SIGN_RESPONSE_INIT;
if (parameters != NULL && kmip_sign(client, &request, &signature, &error) == KMIP_STATUS_OK) {
    /* The bytes are in signature.signature_data.data. */
    printf("signature of %zu bytes\n", signature.signature_data.len);
}
kmip_response_free(&signature);
kmip_item_free(parameters);
```

## Advanced example

Signs a digest that the program computed, with RSASSA-PSS. Use it for a
large file, or for a document that must not leave the program: only 32 bytes
are sent.

```c
/* `signature` receives the bytes and `*len` their number; `size` is its room. */
static kmip_status sign_digest(kmip_client *client, const char *private_key,
                               const uint8_t digest[32], uint8_t *signature, size_t size,
                               size_t *len, kmip_error **error)
{
    static const int32_t salt = 32;
    kmip_cryptographic_parameters pss = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    pss.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    pss.padding_method = KMIP_PADDING_METHOD_PSS;
    pss.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256; /* what made the digest */
    pss.salt_length = &salt;
    pss.mask_generator = KMIP_MASK_GENERATOR_MGF1;
    pss.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&pss);

    kmip_sign_request request = KMIP_SIGN_REQUEST_INIT;
    request.unique_identifier.text = private_key;
    request.cryptographic_parameters = parameters;
    request.digested_data.data = digest; /* not `data`: it would be hashed again */
    request.digested_data.len = 32;
    kmip_sign_response signed_data = KMIP_SIGN_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (parameters != NULL) {
        status = kmip_sign(client, &request, &signed_data, error);
    }
    if (status == KMIP_STATUS_OK && signed_data.signature_data.len > size) {
        status = KMIP_STATUS_INVALID_ARGUMENT; /* 384 bytes for RSA-3072 */
    }
    if (status == KMIP_STATUS_OK) {
        memcpy(signature, signed_data.signature_data.data, signed_data.signature_data.len);
        *len = signed_data.signature_data.len;
    }
    kmip_response_free(&signed_data);
    kmip_item_free(parameters);
    return status;
}
```

Who verifies needs the same padding, hash and salt length
([Signature Verify](signature-verify.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* to sign. |
| `digested_data` | `kmip_bytes` | *Digested Data*: the digest of the data, instead of the data. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signature_data` | `kmip_bytes` | *Signature Data*: the signature. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
