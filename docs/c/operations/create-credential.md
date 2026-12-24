# Create Credential (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_create_credential` |
| Request | `kmip_create_credential_request` |
| Response | `kmip_create_credential_response` |

<!-- /generated -->

## Basic example

Makes a password credential. The password comes from the environment, and
never from the code.

```c
const char *password = getenv("NEW_USER_PASSWORD");
if (password != NULL) {
    kmip_item *credential = kmip_item_structure(KMIP_TAG_PASSWORD_CREDENTIAL);
    bool built = kmip_item_add(credential, kmip_item_text(KMIP_TAG_PASSWORD, password));

    kmip_create_credential_request request = KMIP_CREATE_CREDENTIAL_REQUEST_INIT;
    request.credential_type = KMIP_CREDENTIAL_TYPE_PASSWORD;
    request.credential = credential;
    kmip_create_credential_response created = KMIP_CREATE_CREDENTIAL_RESPONSE_INIT;
    if (!built) {
        fprintf(stderr, "the password is not UTF-8\n"); /* never a credential without one */
    } else if (kmip_create_credential(client, &request, &created, &error) == KMIP_STATUS_OK) {
        printf("the credential is %s\n", created.unique_identifier.text);
    }
    kmip_response_free(&created);
    kmip_item_free(credential);
}
```

A credential alone lets nobody in: link it to a user with
[Create User](create-user.md).

## Advanced example

Makes two stronger credentials: a certificate, for a program, and one-time
passwords (TOTP), for a person with an application in the telephone.

```c
static kmip_status create_one(kmip_client *client, uint32_t type, const kmip_item *credential,
                              kmip_create_credential_response *created, kmip_error **error)
{
    kmip_create_credential_request request = KMIP_CREATE_CREDENTIAL_REQUEST_INIT;
    request.credential_type = type; /* it has to agree with the structure */
    request.credential = credential;
    return kmip_create_credential(client, &request, created, error);
}

/* The client that presents this certificate (DER) in TLS is the user. */
static kmip_status certificate_credential(kmip_client *client, kmip_bytes der,
                                          kmip_create_credential_response *created,
                                          kmip_error **error)
{
    kmip_item *certificate = kmip_item_certificate(KMIP_CERTIFICATE_TYPE_X_509, der.data, der.len);
    kmip_status status =
        create_one(client, KMIP_CREDENTIAL_TYPE_CERTIFICATE, certificate, created, error);
    kmip_item_free(certificate);
    return status;
}

/* `seed` is secret and random: the application of the person has the same one. */
static kmip_status one_time_credential(kmip_client *client, const char *serial, kmip_bytes seed,
                                       kmip_create_credential_response *created,
                                       kmip_error **error)
{
    kmip_item *otp = kmip_item_structure(KMIP_TAG_OTP_CREDENTIAL);
    bool built = kmip_item_add(
        otp, kmip_item_enumeration(KMIP_TAG_OTP_ALGORITHM, KMIP_OTP_ALGORITHM_TOTP));
    built &= kmip_item_add(otp, kmip_item_enumeration(KMIP_TAG_OTP_DIGEST,
                                                      KMIP_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA1));
    built &= kmip_item_add(otp, kmip_item_text(KMIP_TAG_OTP_SERIAL, serial));
    built &= kmip_item_add(otp, kmip_item_bytes(KMIP_TAG_OTP_SEED, seed.data, seed.len));
    built &= kmip_item_add(otp, kmip_item_interval(KMIP_TAG_OTP_INTERVAL, 30)); /* seconds */
    built &= kmip_item_add(otp, kmip_item_integer(KMIP_TAG_OTP_DIGITS, 6));
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (built) {
        status = create_one(client, KMIP_CREDENTIAL_TYPE_ONE_TIME_PASSWORD, otp, created, error);
    }
    kmip_item_free(otp);
    return status;
}
```

The caller reads `created->unique_identifier.text` and frees `created` with
`kmip_response_free`.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credential_type` | `uint32_t` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `attributes` | `const kmip_attributes *` | *Attributes* to give the new object. |
| `credential` | `const kmip_item *` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
