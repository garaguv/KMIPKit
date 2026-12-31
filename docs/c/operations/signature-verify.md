# Signature Verify (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_signature_verify` |
| Request | `kmip_signature_verify_request` |
| Response | `kmip_signature_verify_response` |

<!-- /generated -->

## Basic example

Verifies the signature of the basic example of [Sign](sign.md), with the
public key. The call succeeds also for a signature that is not valid: the
answer is in the *Validity Indicator*.

```c
static kmip_status check_document(kmip_client *client, const char *public_key,
                                  const char *document, kmip_bytes signature, bool *valid,
                                  kmip_error **error)
{
    kmip_cryptographic_parameters rsa = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    rsa.digital_signature_algorithm =
        KMIP_DIGITAL_SIGNATURE_ALGORITHM_SHA_256_WITH_RSA_ENCRYPTION;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&rsa);

    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public_key;
    request.cryptographic_parameters = parameters;
    request.data.data = (const uint8_t *)document;
    request.data.len = strlen(document);
    request.signature_data = signature;
    kmip_signature_verify_response answer = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    kmip_status status = kmip_signature_verify(client, &request, &answer, error);
    *valid = status == KMIP_STATUS_OK &&
             answer.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    kmip_response_free(&answer);
    kmip_item_free(parameters);
    return status;
}
```

## Advanced example

Verifies an RSASSA-PSS signature over a digest, and keeps apart three things
that are not the same: the signature is not valid, the server cannot tell,
and there was no answer. Only the last one is worth trying again.

```c
enum verdict { GOOD, FORGED, NOT_KNOWN, TRY_AGAIN };

static enum verdict verify_digest(kmip_client *client, const char *public_key,
                                  const uint8_t digest[32], kmip_bytes signature)
{
    static const int32_t salt = 32;
    kmip_cryptographic_parameters pss = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    pss.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA;
    pss.padding_method = KMIP_PADDING_METHOD_PSS;
    pss.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    pss.salt_length = &salt;
    pss.mask_generator = KMIP_MASK_GENERATOR_MGF1;
    pss.mask_generator_hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&pss);

    kmip_signature_verify_request request = KMIP_SIGNATURE_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = public_key;
    request.cryptographic_parameters = parameters;
    request.digested_data.data = digest;
    request.digested_data.len = 32;
    request.signature_data = signature;

    enum verdict verdict = NOT_KNOWN;
    kmip_error *error = NULL;
    kmip_signature_verify_response answer = KMIP_SIGNATURE_VERIFY_RESPONSE_INIT;
    if (kmip_signature_verify(client, &request, &answer, &error) == KMIP_STATUS_OK) {
        switch (answer.validity_indicator) {
        case KMIP_VALIDITY_INDICATOR_VALID:
            verdict = GOOD;
            break;
        case KMIP_VALIDITY_INDICATOR_INVALID:
            verdict = FORGED; /* or other parameters than those it was signed with */
            break;
        default: /* KMIP_VALIDITY_INDICATOR_UNKNOWN */
            break;
        }
    } else {
        fprintf(stderr, "not verified: %s\n", kmip_error_message(error));
        if (kmip_error_is_connection_failure(error)) {
            verdict = TRY_AGAIN;
        }
        kmip_error_free(error);
    }
    kmip_response_free(&answer);
    kmip_item_free(parameters);
    return verdict;
}
```

Whatever is not `GOOD` is not accepted.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* that was signed. |
| `digested_data` | `kmip_bytes` | *Digested Data*: the digest of the data, instead of the data. |
| `signature_data` | `kmip_bytes` | *Signature Data*: the signature to verify. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `uint32_t` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `data` | `kmip_bytes` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
