# Hash (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_hash` |
| Request | `kmip_hash_request` |
| Response | `kmip_hash_response` |

<!-- /generated -->

## Basic example

Computes the SHA-256 of some data. There is no key: the algorithm goes in the
*Cryptographic Parameters*.

```c
kmip_cryptographic_parameters sha256 = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
sha256.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
kmip_item *parameters = kmip_item_cryptographic_parameters(&sha256);

const char data[] = "a message";
kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
request.cryptographic_parameters = parameters;
request.data.data = (const uint8_t *)data;
request.data.len = sizeof data - 1;
kmip_hash_response digest = KMIP_HASH_RESPONSE_INIT;
if (kmip_hash(client, &request, &digest, &error) == KMIP_STATUS_OK) {
    for (size_t i = 0; i < digest.data.len; i++) {
        printf("%02x", digest.data.data[i]);
    }
    printf("\n");
}
kmip_response_free(&digest);
kmip_item_free(parameters);
```

## Advanced example

Computes the SHA-256 of a file of any size, in parts. Use it when a rule asks
for the digest to come from the server's cryptographic module; in any other
case it is faster to compute it in the program.

```c
/* `digest` receives the 32 bytes. */
static kmip_status hash_file(kmip_client *client, FILE *in, uint8_t digest[32],
                             kmip_error **error)
{
    static const bool yes = true;
    kmip_cryptographic_parameters sha256 = KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT;
    sha256.hashing_algorithm = KMIP_HASHING_ALGORITHM_SHA_256;
    kmip_item *parameters = kmip_item_cryptographic_parameters(&sha256);

    uint8_t chunk[65536];
    kmip_hash_response before = KMIP_HASH_RESPONSE_INIT; /* it has the correlation value */
    kmip_status status = KMIP_STATUS_OK;
    bool begun = false, last = false;
    while (status == KMIP_STATUS_OK && !last) {
        size_t len = fread(chunk, 1, sizeof chunk, in);
        last = len < sizeof chunk; /* the last part may be empty */

        kmip_hash_request request = KMIP_HASH_REQUEST_INIT;
        request.cryptographic_parameters = parameters;
        request.data.data = chunk;
        request.data.len = len;
        request.correlation_value = before.correlation_value;
        request.init_indicator = begun ? NULL : &yes;
        request.final_indicator = last ? &yes : NULL;
        kmip_hash_response part = KMIP_HASH_RESPONSE_INIT;
        status = kmip_hash(client, &request, &part, error);
        if (status == KMIP_STATUS_OK && last) {
            /* Only the last answer has the digest of everything. */
            if (part.data.len == 32 && !ferror(in)) {
                memcpy(digest, part.data.data, 32);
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
| `cryptographic_parameters` | `const kmip_item *` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `kmip_data` | *Data* to hash. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `const bool *` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `const bool *` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `data` | `kmip_bytes` | *Data*: the digest. |
| `correlation_value` | `kmip_bytes` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
