# Re-certify (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_re_certify` |
| Request | `kmip_re_certify_request` |
| Response | `kmip_re_certify_response` |

<!-- /generated -->

## Basic example

Renews a certificate. `id` is the one that is about to expire.

```c
kmip_re_certify_request request = KMIP_RE_CERTIFY_REQUEST_INIT;
request.unique_identifier.text = id;
kmip_re_certify_response renewed = KMIP_RE_CERTIFY_RESPONSE_INIT;
if (kmip_re_certify(client, &request, &renewed, &error) == KMIP_STATUS_OK) {
    printf("%s is renewed by %s\n", id, renewed.unique_identifier.text);
}
kmip_response_free(&renewed);
```

## Advanced example

Renews a certificate with new dates, and finds later which one is current.
With an *Offset* of 0 the new certificate is valid from now on, for as long
as the old one was; without it, it has the same dates. The name passes to
the new certificate, so the one that has the name is the current one.

```c
static kmip_status renew_from_now(kmip_client *client, const char *certificate,
                                  kmip_error **error)
{
    static const uint32_t now = 0;
    kmip_re_certify_request request = KMIP_RE_CERTIFY_REQUEST_INIT;
    request.unique_identifier.text = certificate;
    request.offset = &now;
    kmip_re_certify_response renewed = KMIP_RE_CERTIFY_RESPONSE_INIT;
    kmip_status status = kmip_re_certify(client, &request, &renewed, error);
    if (status == KMIP_STATUS_OK) {
        printf("%s is renewed by %s\n", certificate, renewed.unique_identifier.text);
    }
    kmip_response_free(&renewed);
    return status;
}

/* `current` receives the identifier of the certificate that has this name now. */
static kmip_status find_current(kmip_client *client, const char *name, char *current,
                                size_t size, kmip_error **error)
{
    kmip_attributes *wanted = kmip_attributes_new();
    bool built = kmip_attributes_add_enumeration(wanted, KMIP_TAG_OBJECT_TYPE,
                                                 KMIP_OBJECT_TYPE_CERTIFICATE);
    built &= kmip_attributes_add_name(wanted, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_locate_request request = KMIP_LOCATE_REQUEST_INIT;
    request.attributes = wanted;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    /* Without the name, it would find the certificates of any name. */
    kmip_status status =
        built ? kmip_locate(client, &request, &found, error) : KMIP_STATUS_INVALID_ARGUMENT;
    current[0] = '\0'; /* empty: no certificate has the name */
    if (status == KMIP_STATUS_OK && found.unique_identifiers.count > 0 &&
        (size_t)snprintf(current, size, "%s", found.unique_identifiers.items[0].text) >= size) {
        current[0] = '\0'; /* cut, it would name another object, or none */
        status = KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_response_free(&found);
    kmip_attributes_free(wanted);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `certificate_request_unique_identifier` | `kmip_id` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificate_request_type` | `uint32_t` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificate_request_value` | `kmip_bytes` | *Certificate Request Value*: the certificate request. |
| `offset` | `const uint32_t *` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `const kmip_attributes *` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
