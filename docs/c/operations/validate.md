# Validate (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_validate` |
| Request | `kmip_validate_request` |
| Response | `kmip_validate_response` |

<!-- /generated -->

## Basic example

Asks whether a certificate of the server is valid today. `id` is its
identifier.

```c
const kmip_id certificate = {.text = id};
kmip_validate_request request = KMIP_VALIDATE_REQUEST_INIT;
request.unique_identifiers.items = &certificate;
request.unique_identifiers.count = 1;
kmip_validate_response answer = KMIP_VALIDATE_RESPONSE_INIT;
if (kmip_validate(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    bool valid = answer.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
    printf("%s\n", valid ? "valid" : "not valid, or the server cannot tell");
}
kmip_response_free(&answer);
```

## Advanced example

Checks a chain that the program received, at the date of a signature: a
certificate that has expired since then was still good on that day. The
certificates are sent as they are, and the server stores none of them.

```c
/* `chain` has certificates in DER; `date` is in seconds since 1970-01-01 UTC. */
static kmip_status chain_was_valid(kmip_client *client, const kmip_bytes *chain, size_t count,
                                   int64_t date, bool *valid, kmip_error **error)
{
    enum { MOST = 8 };
    *valid = false;
    if (count == 0 || count > MOST) {
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_item *made[MOST];
    const kmip_item *certificates[MOST];
    for (size_t i = 0; i < count; i++) {
        made[i] = kmip_item_certificate(KMIP_CERTIFICATE_TYPE_X_509, chain[i].data, chain[i].len);
        certificates[i] = made[i];
    }

    kmip_validate_request request = KMIP_VALIDATE_REQUEST_INIT;
    request.certificates.items = certificates;
    request.certificates.count = count;
    request.validity_date = &date;
    kmip_validate_response answer = KMIP_VALIDATE_RESPONSE_INIT;
    kmip_status status = kmip_validate(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        /* Invalid and Unknown are both a no. */
        *valid = answer.validity_indicator == KMIP_VALIDITY_INDICATOR_VALID;
        const char *shown = kmip_value_name(KMIP_TAG_VALIDITY_INDICATOR, answer.validity_indicator);
        printf("the chain: %s\n", shown != NULL ? shown : "?");
    }
    kmip_response_free(&answer);
    for (size_t i = 0; i < count; i++) {
        kmip_item_free(made[i]);
    }
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `kmip_item_list` | *Certificate*: certificates of the chain, given by value. Items with tag `KMIP_TAG_CERTIFICATE`. |
| `unique_identifiers` | `kmip_id_list` | *Unique Identifier* of certificates of the chain the server holds. |
| `validity_date` | `const int64_t *` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validity_indicator` | `uint32_t` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
