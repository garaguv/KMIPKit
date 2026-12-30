# Query (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

Each *Query Function* asks for one thing: the operations, the object
types, the name and version of the server, its profiles, its
capabilities, its extensions... The answer has what was asked for and
the server has to say.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_query` |
| Request | `kmip_query_request` |
| Response | `kmip_query_response` |

<!-- /generated -->

## Basic example

Asks for the operations the server has, and for its name and version.

```c
static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
                                     KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
request.query_functions.items = functions;
request.query_functions.count = 2;
kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
if (kmip_query(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    const char *vendor = answer.vendor_identification; /* null: the server does not say */
    printf("vendor: %s\n", vendor != NULL ? vendor : "?");
    char *name = kmip_item_copy_text(
        kmip_item_child(answer.server_information, KMIP_TAG_SERVER_NAME));
    char *version = kmip_item_copy_text(
        kmip_item_child(answer.server_information, KMIP_TAG_SERVER_VERSION));
    printf("server: %s %s\n", name != NULL ? name : "?", version != NULL ? version : "?");
    kmip_string_free(name);
    kmip_string_free(version);
    for (size_t i = 0; i < answer.operations.count; i++) {
        const char *operation = kmip_value_name(KMIP_TAG_OPERATION, answer.operations.items[i]);
        printf("%s\n", operation != NULL ? operation : "an operation of its own");
    }
}
kmip_response_free(&answer);
```

## Advanced example

Checks, before the program starts its work, that the server has what it
needs: an operation, an object type and a profile. One clear message at the
start is better than a refusal in the middle.

```c
static bool has(kmip_u32_list list, uint32_t value)
{
    for (size_t i = 0; i < list.count; i++) {
        if (list.items[i] == value) {
            return true;
        }
    }
    return false;
}

static bool has_profile(kmip_item_list profiles, uint32_t wanted)
{
    for (size_t i = 0; i < profiles.count; i++) {
        uint32_t name = 0;
        if (kmip_item_get_enumeration(kmip_item_child(profiles.items[i], KMIP_TAG_PROFILE_NAME),
                                      &name) &&
            name == wanted) {
            return true;
        }
    }
    return false;
}

/* `ready` is false, and what is missing is printed, if the server does not serve. */
static kmip_status check_server(kmip_client *client, bool *ready, kmip_error **error)
{
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_OPERATIONS,
                                         KMIP_QUERY_FUNCTION_QUERY_OBJECTS,
                                         KMIP_QUERY_FUNCTION_QUERY_PROFILES};
    kmip_query_request request = KMIP_QUERY_REQUEST_INIT;
    request.query_functions.items = functions;
    request.query_functions.count = 3;
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    kmip_status status = kmip_query(client, &request, &answer, error);
    *ready = status == KMIP_STATUS_OK;
    if (*ready && !has(answer.operations, KMIP_OPERATION_ENCRYPT)) {
        fprintf(stderr, "the server does not encrypt\n");
        *ready = false;
    }
    if (*ready && !has(answer.object_types, KMIP_OBJECT_TYPE_SYMMETRIC_KEY)) {
        fprintf(stderr, "the server does not keep symmetric keys\n");
        *ready = false;
    }
    if (*ready && !has_profile(answer.profile_information,
                               KMIP_PROFILE_NAME_BASIC_CRYPTOGRAPHIC_SERVER)) {
        /* Not all servers list their profiles: say it, and go on. */
        fprintf(stderr, "the server does not say that it has the cryptographic profile\n");
    }
    kmip_response_free(&answer);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `kmip_u32_list` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `const kmip_item *` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `KMIP_TAG_OBJECT_GROUPS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `operations` | `kmip_u32_list` | *Operation*, once for each one supported. Values of `Operation`. |
| `object_types` | `kmip_u32_list` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendor_identification` | `const char *` | *Vendor Identification*: who made the server. |
| `server_information` | `const kmip_item *` | *Server Information*. An item with tag `KMIP_TAG_SERVER_INFORMATION`. |
| `application_namespaces` | `kmip_text_list` | *Application Namespace*, once for each one supported. |
| `extension_information` | `kmip_item_list` | *Extension Information*, once for each extension. Items with tag `KMIP_TAG_EXTENSION_INFORMATION`. |
| `attestation_types` | `kmip_u32_list` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rng_parameters` | `kmip_item_list` | *RNG Parameters*, once for each random number generator. Items with tag `KMIP_TAG_RNG_PARAMETERS`. |
| `profile_information` | `kmip_item_list` | *Profile Information*, once for each profile. Items with tag `KMIP_TAG_PROFILE_INFORMATION`. |
| `validation_information` | `kmip_item_list` | *Validation Information*, once for each validation. Items with tag `KMIP_TAG_VALIDATION_INFORMATION`. |
| `capability_information` | `kmip_item_list` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `KMIP_TAG_CAPABILITY_INFORMATION`. |
| `client_registration_methods` | `kmip_u32_list` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaults_information` | `const kmip_item *` | *Defaults Information*. An item with tag `KMIP_TAG_DEFAULTS_INFORMATION`. |
| `protection_storage_masks` | `kmip_u32_list` | *Protection Storage Masks* the server supports. |
| `credential_information` | `const kmip_item *` | *Credential Information*. KMIP 3.0. An item with tag `KMIP_TAG_CREDENTIAL_INFORMATION`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
