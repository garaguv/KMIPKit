# MAC Verify (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_mac_verify` |
| Request | `kmip_mac_verify_request` |
| Response | `kmip_mac_verify_response` |

<!-- /generated -->

## Basic example

Checks the code of a message, made as in the basic example of
[MAC](mac.md). The call succeeds also for a wrong code: the answer is in the
*Validity Indicator*.

```c
static const uint8_t code[32] = {0}; /* the code that came with the message */
const char message[] = "order 1234: 3 boxes";

kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
hmac.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256;
kmip_item *parameters = kmip_item_cryptographic_parameters(&hmac);
kmip_mac_verify_request request = KMIP_MAC_VERIFY_REQUEST_INIT;
request.unique_identifier.text = key;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)message;
request.data.len = sizeof message - 1;
request.mac_data.data = code;
request.mac_data.len = sizeof code;
kmip_mac_verify_response checked = KMIP_MAC_VERIFY_RESPONSE_INIT;
if (parameters != NULL && kmip_mac_verify(client, &request, &checked, &error) == KMIP_STATUS_OK) {
    bool valid = checked.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    printf("%s\n", valid ? "the message is authentic" : "the message was changed");
}
kmip_response_free(&checked);
kmip_item_free(parameters);
```

## Advanced example

Accepts or rejects a token that came from outside: its text, followed by 32
bytes of HMAC-SHA256. Any answer that is not a clear yes is a no: a short
token, a wrong code, a refusal, a server that does not answer.

```c
static bool token_is_good(kmip_client *client, const char *key, const uint8_t *token, size_t len)
{
    enum { CODE = 32 };
    if (len <= CODE) {
        return false;
    }
    kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    hmac.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&hmac);

    kmip_mac_verify_request request = KMIP_MAC_VERIFY_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.cryptographic_parameters = parameters;
    request.data.data = token;
    request.data.len = len - CODE;
    request.mac_data.data = token + len - CODE;
    request.mac_data.len = CODE;

    bool good = false;
    kmip_error *error = NULL;
    kmip_mac_verify_response checked = KMIP_MAC_VERIFY_RESPONSE_INIT;
    if (parameters != NULL &&
        kmip_mac_verify(client, &request, &checked, &error) == KMIP_STATUS_OK) {
        good = checked.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    } else {
        /* For the log of the program: whoever sent the token is only told no. */
        const char *message = kmip_error_message(error);
        fprintf(stderr, "token not checked: %s\n", message != NULL ? message : "no details");
        kmip_error_free(error);
    }
    kmip_response_free(&checked);
    kmip_item_free(parameters);
    return good;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* that was authenticated. |
| `mac_data` | `kmip_bytes` | *MAC Data*: the code to verify. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `uint32_t` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
