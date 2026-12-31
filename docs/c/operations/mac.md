# MAC (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_mac` |
| Request | `kmip_mac_request` |
| Response | `kmip_mac_response` |

<!-- /generated -->

## Basic example

Makes an HMAC-SHA256 of a message with a key of the server.

```c
kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
hmac.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256;
kmip_item *parameters = kmip_item_cryptographic_parameters(&hmac);

const char message[] = "order 1234: 3 boxes";
kmip_mac_request request = KMIP_MAC_REQUEST_INIT;
request.unique_identifier.text = key;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)message;
request.data.len = sizeof message - 1;
kmip_mac_response made = KMIP_MAC_RESPONSE_INIT;
if (parameters != NULL && kmip_mac(client, &request, &made, &error) == KMIP_STATUS_OK) {
    printf("code of %zu bytes\n", made.mac_data.len); /* 32, in made.mac_data.data */
}
kmip_response_free(&made);
kmip_item_free(parameters);
```

## Advanced example

Makes the code of data that arrives little by little, such as a log or a
download, without having all of it in memory.

```c
/* `code` receives the 32 bytes. */
static kmip_status mac_stream(kmip_client *client, const char *key, FILE *in, uint8_t code[32],
                              kmip_error **error)
{
    static const bool yes = true;
    kmip_cryptographic_parameters hmac = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    hmac.cryptographic_algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&hmac);

    uint8_t chunk[65536];
    kmip_mac_response before = KMIP_MAC_RESPONSE_INIT; /* it has the correlation value */
    kmip_status status = parameters != NULL ? KMIP_STATUS_OK : KMIP_STATUS_INVALID_ARGUMENT;
    bool begun = false, last = false;
    while (status == KMIP_STATUS_OK && !last) {
        size_t len = fread(chunk, 1, sizeof chunk, in);
        last = len < sizeof chunk; /* the last part may be empty */

        kmip_mac_request request = KMIP_MAC_REQUEST_INIT;
        request.unique_identifier.text = key;
        request.cryptographic_parameters = parameters;
        request.data.data = chunk;
        request.data.len = len;
        request.correlation_value = before.correlation_value;
        request.init_indicator = begun ? NULL : &yes;
        request.final_indicator = last ? &yes : NULL;
        kmip_mac_response part = KMIP_MAC_RESPONSE_INIT;
        status = kmip_mac(client, &request, &part, error);
        if (status == KMIP_STATUS_OK && last) {
            /* Only the last answer has the code of everything. */
            if (part.mac_data.len == 32 && !ferror(in)) {
                memcpy(code, part.mac_data.data, 32);
            } else {
                status = KMIP_STATUS_INVALID_RESPONSE;
            }
        } else if (status == KMIP_STATUS_OK && part.correlation_value.data == NULL) {
            status = KMIP_STATUS_INVALID_RESPONSE; /* the server does not work in parts */
        }
        kmip_response_free(&before);
        before = part; /* each answer may bring another value, for the next part */
        begun = true;
    }
    kmip_response_free(&before);
    kmip_item_free(parameters);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `const kmip_item *` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* to authenticate. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `mac_data` | `kmip_bytes` | *MAC Data*: the code. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
