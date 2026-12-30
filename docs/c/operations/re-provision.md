# Re-Provision (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The client asks, over a connection made with its current certificate, for
the one it will use from now on. It sends a certificate request to be
signed, or a certificate it already has, or nothing: then the server
makes the key too, and its private key is read with *Get*.

> [!WARNING]
> **The old certificate stops working**, for every program that uses it: the new
> one, with its key, has to be stored before closing the connection.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_re_provision` |
| Request | `kmip_re_provision_request` |
| Response | `kmip_re_provision_response` |

<!-- /generated -->

## Basic example

Asks for a new certificate for this client, with a certificate request made
with a new key.

```c
/* `pkcs10` is the request in DER, made with the new key of this client. */
static kmip_status ask_for_certificate(kmip_client *client, kmip_bytes pkcs10, kmip_error **error)
{
    kmip_item *csr = kmip_item_structure(KMIP_TAG_CERTIFICATE_REQUEST);
    kmip_item_add(csr, kmip_item_enumeration(KMIP_TAG_CERTIFICATE_REQUEST_TYPE,
                                             KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10));
    kmip_item_add(csr,
                  kmip_item_bytes(KMIP_TAG_CERTIFICATE_REQUEST_VALUE, pkcs10.data, pkcs10.len));

    kmip_re_provision_request request = KMIP_RE_PROVISION_REQUEST_INIT;
    request.certificate_request = csr;
    kmip_re_provision_response answer = KMIP_RE_PROVISION_RESPONSE_INIT;
    kmip_status status = kmip_re_provision(client, &request, &answer, error);
    if (status == KMIP_STATUS_OK) {
        const char *made = answer.unique_identifier.text; /* optional in the answer */
        printf("the new certificate is %s\n", made != NULL ? made : "not named");
    }
    kmip_response_free(&answer);
    kmip_item_free(csr);
    return status;
}
```

## Advanced example

Goes from the old certificate to the new one without being locked out: it
reads the new certificate, stores it, and connects with it. The old
connection is closed only when the new one works.

```c
/* Yours: writes the certificate (DER) as PEM to `path`, and says whether it could. */
bool store_as_pem(const char *path, kmip_bytes der);

/* `options` are those of `*client`; `made` is the identifier that Re-Provision gave. */
static kmip_status change_certificate(kmip_client **client, kmip_options *options,
                                      const char *made, const char *certificate_file,
                                      const char *key_file, kmip_error **error)
{
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = made;
    kmip_get_response got = KMIP_GET_RESPONSE_INIT;
    kmip_status status = kmip_get(*client, &get, &got, error);
    if (status == KMIP_STATUS_OK) {
        kmip_bytes der =
            kmip_item_get_bytes(kmip_item_child(got.object, KMIP_TAG_CERTIFICATE_VALUE));
        if (der.data == NULL || !store_as_pem(certificate_file, der)) {
            status = KMIP_STATUS_INTERNAL; /* nothing is stored: keep the old connection */
        }
    }
    kmip_response_free(&got);

    if (status == KMIP_STATUS_OK) {
        kmip_options with_new = *options;
        with_new.certificate_file = certificate_file;
        with_new.key_file = key_file; /* the key that signed the request */
        kmip_client *next = NULL;
        status = kmip_connect(&with_new, &next, error);
        if (status == KMIP_STATUS_OK) {
            kmip_client_free(*client);
            *client = next;
            *options = with_new;
        }
    }
    return status;
}
```

Store the new private key before sending *Re-Provision*: from its answer on,
the server may refuse the old certificate.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificate_request` | `const kmip_item *` | *Certificate Request* for the server to sign. An item with tag `KMIP_TAG_CERTIFICATE_REQUEST`. |
| `certificate` | `const kmip_item *` | *Certificate* to replace the current one with. An item with tag `KMIP_TAG_CERTIFICATE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
