# Create User (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `kmip_create_user` |
| Request | `kmip_create_user_request` |
| Response | `kmip_create_user_response` |

<!-- /generated -->

## Basic example

Makes a user with a name, and links to it a credential that was made before
with [Create Credential](create-credential.md). `id` is the credential.

```c
kmip_attributes *attributes = kmip_attributes_new();
bool built =
    kmip_attributes_add_name(attributes, "ana", KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
built &= kmip_attributes_add_item(attributes, kmip_item_reference(KMIP_TAG_CREDENTIAL_LINK, id));
kmip_create_user_request request = KMIP_CREATE_USER_REQUEST_INIT;
request.attributes = attributes;
kmip_create_user_response created = KMIP_CREATE_USER_RESPONSE_INIT;
if (built && kmip_create_user(client, &request, &created, &error) == KMIP_STATUS_OK) {
    printf("the user is %s\n", created.unique_identifier.text);
}
kmip_response_free(&created);
kmip_attributes_free(attributes);
```

## Advanced example

Makes a user ready to work: its password, and the user with that password and
in a group. If the user cannot be made, the credential is destroyed, so that
no password is left that belongs to nobody.

```c
/* `password` comes from outside the program; `group` is an existing group. */
static kmip_status add_user(kmip_client *client, const char *name, const char *password,
                            const char *group, kmip_error **error)
{
    kmip_item *secret = kmip_item_structure(KMIP_TAG_PASSWORD_CREDENTIAL);
    if (!kmip_item_add(secret, kmip_item_text(KMIP_TAG_PASSWORD, password))) {
        kmip_item_free(secret); /* null or not UTF-8: never a credential without a password */
        return KMIP_STATUS_INVALID_ARGUMENT;
    }
    kmip_create_credential_request first = KMIP_CREATE_CREDENTIAL_REQUEST_INIT;
    first.credential_type = KMIP_CREDENTIAL_TYPE_PASSWORD;
    first.credential = secret;
    kmip_create_credential_response credential = KMIP_CREATE_CREDENTIAL_RESPONSE_INIT;
    kmip_status status = kmip_create_credential(client, &first, &credential, error);
    kmip_item_free(secret);
    if (status != KMIP_STATUS_OK) {
        return status; /* nothing was made */
    }
    const char *made = credential.unique_identifier.text;

    kmip_attributes *attributes = kmip_attributes_new();
    bool built = kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    built &= kmip_attributes_add_item(attributes, kmip_item_reference(KMIP_TAG_CREDENTIAL_LINK, made));
    built &= kmip_attributes_add_item(attributes, kmip_item_reference(KMIP_TAG_GROUP_LINK, group));
    kmip_create_user_request second = KMIP_CREATE_USER_REQUEST_INIT;
    second.attributes = attributes;
    kmip_create_user_response user = KMIP_CREATE_USER_RESPONSE_INIT;
    status = built ? kmip_create_user(client, &second, &user, error) : KMIP_STATUS_INVALID_ARGUMENT;
    if (status == KMIP_STATUS_OK) {
        printf("%s is the user %s\n", name, user.unique_identifier.text);
    } else {
        /* `status` and `error` say what went wrong: a failure of this is only printed. */
        kmip_destroy_request undo = KMIP_DESTROY_REQUEST_INIT;
        undo.unique_identifier.text = made;
        kmip_destroy_response undone = KMIP_DESTROY_RESPONSE_INIT;
        if (kmip_destroy(client, &undo, &undone, NULL) != KMIP_STATUS_OK) {
            fprintf(stderr, "destroy the credential %s by hand\n", made);
        }
        kmip_response_free(&undone);
    }
    kmip_response_free(&user);
    kmip_attributes_free(attributes);
    kmip_response_free(&credential);
    return status;
}
```

If the connection is lost during *Create User*, the user may exist: look for
its name before trying again.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `const kmip_attributes *` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `kmip_id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
