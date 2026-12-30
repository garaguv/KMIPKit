# Certify (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_certify` |
| Request | `kmip_certify_request` |
| Response | `kmip_certify_response` |

<!-- /generated -->

## Basic example

Asks for an X.509 certificate for a public key of the server, and reads it.
The subject goes in the attributes.

```c
kmip_attributes *subject = kmip_attributes_new();
kmip_attributes_add_enumeration(subject, KMIP_TAG_CERTIFICATE_TYPE, KMIP_CERTIFICATE_TYPE_X_509);
kmip_attributes_add_text(subject, KMIP_TAG_CERTIFICATE_SUBJECT_CN, "www.example.com");
kmip_attributes_add_text(subject, KMIP_TAG_CERTIFICATE_SUBJECT_O, "Example");

kmip_certify_request certify = KMIP_CERTIFY_REQUEST_INIT;
certify.unique_identifier.text = public_key;
certify.attributes = subject;
kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
kmip_get_response got = KMIP_GET_RESPONSE_INIT;
if (kmip_certify(client, &certify, &certified, &error) == KMIP_STATUS_OK) {
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier = certified.unique_identifier;
    if (kmip_get(client, &get, &got, &error) == KMIP_STATUS_OK) {
        kmip_bytes der =
            kmip_item_get_bytes(kmip_item_child(got.object, KMIP_TAG_CERTIFICATE_VALUE));
        printf("%s: %zu bytes of DER\n", certified.unique_identifier.text, der.len);
    }
}
kmip_response_free(&got);
kmip_response_free(&certified);
kmip_attributes_free(subject);
```

## Advanced example

Signs a certificate request (PKCS#10) that was made outside the server, for
example by a web server that keeps its own key. The *Link* to a private key
says which authority signs, when the server has more than one.

```c
/* `pkcs10` is the request in DER. */
static kmip_status sign_request(kmip_client *client, kmip_bytes pkcs10, const char *authority_key,
                                kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CERTIFICATE_TYPE,
                                    KMIP_CERTIFICATE_TYPE_X_509);
    /* A link to the private key of the authority: Link in 2.x, Private Key Link in 3.0. */
    kmip_attributes_add_item(attributes, kmip_item_link(KMIP_LINK_TYPE_PRIVATE_KEY_LINK,
                                                        authority_key,
                                                        kmip_client_version(client)));

    /* No identifier: the public key and the subject are in the request. */
    kmip_certify_request request = KMIP_CERTIFY_REQUEST_INIT;
    request.certificate_request_type = KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10;
    request.certificate_request_value = pkcs10;
    request.attributes = attributes;
    kmip_certify_response certified = KMIP_CERTIFY_RESPONSE_INIT;
    kmip_status status = kmip_certify(client, &request, &certified, error);
    if (status == KMIP_STATUS_OK) {
        printf("the certificate is %s\n", certified.unique_identifier.text);
    }
    kmip_response_free(&certified);
    kmip_attributes_free(attributes);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificate_request_type` | `uint32_t` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificate_request_value` | `kmip_bytes` | *Certificate Request Value*: the certificate request. |
| `attributes` | `const kmip_attributes *` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
