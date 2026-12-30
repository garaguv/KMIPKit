# Delegated Login (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_delegated_login` |
| Request | `kmip_delegated_login_request` |
| Response | `kmip_delegated_login_response` |

<!-- /generated -->

## Basic example

Gets a ticket that can only encrypt, and only with one key. It can be given
to a program that must not do anything else.

```c
kmip_item *operations = kmip_item_structure(KMIP_TAG_OPERATIONS);
bool built = kmip_item_add(operations,
                           kmip_item_enumeration(KMIP_TAG_OPERATION, KMIP_OPERATION_ENCRYPT));
kmip_item *objects = kmip_item_structure(KMIP_TAG_OBJECTS);
built &= kmip_item_add(objects, kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, key,
                                                            kmip_client_version(client)));
kmip_item *right = kmip_item_structure(KMIP_TAG_RIGHT);
built &= kmip_item_add(right, operations);
built &= kmip_item_add(right, objects);
kmip_item *rights = kmip_item_structure(KMIP_TAG_RIGHTS);
built &= kmip_item_add(rights, right);

kmip_delegated_login_request request = KMIP_DELEGATED_LOGIN_REQUEST_INIT;
request.rights = rights;
kmip_delegated_login_response login = KMIP_DELEGATED_LOGIN_RESPONSE_INIT;
if (built && kmip_delegated_login(client, &request, &login, &error) == KMIP_STATUS_OK) {
    kmip_bytes value = kmip_item_get_bytes(kmip_item_child(login.ticket, KMIP_TAG_TICKET_VALUE));
    printf("a ticket of %zu bytes\n", value.len);
}
kmip_response_free(&login);
kmip_item_free(rights); /* with everything added to it */
```

**Check every `kmip_item_add`**, as `built` does. It returns `false`, and adds
nothing, if the identifier is null or not UTF-8. The right would then have no
object, and a right without objects is over every object.

## Advanced example

Gives a worker two rights: to encrypt a thousand times with one key, and to
verify with another without a limit. The worker sends the ticket on its own
connection, and can do nothing else with it.

```c
/* The right to one operation on one object; `times` 0: without a limit. Null
 * if any part of it cannot be made: without it, the right would be a wider one. */
static kmip_item *right_to(uint32_t operation, const char *id, int64_t times, uint32_t version)
{
    kmip_item *right = kmip_item_structure(KMIP_TAG_RIGHT);
    bool built = true;
    if (times > 0) {
        kmip_item *limits = kmip_item_structure(KMIP_TAG_USAGE_LIMITS);
        built &= kmip_item_add(limits, kmip_item_long_integer(KMIP_TAG_USAGE_LIMITS_TOTAL, times));
        built &= kmip_item_add(limits, kmip_item_long_integer(KMIP_TAG_USAGE_LIMITS_COUNT, times));
        built &= kmip_item_add(limits, kmip_item_enumeration(KMIP_TAG_USAGE_LIMITS_UNIT,
                                                             KMIP_USAGE_LIMITS_UNIT_OBJECT));
        built &= kmip_item_add(right, limits);
    }
    kmip_item *operations = kmip_item_structure(KMIP_TAG_OPERATIONS);
    built &= kmip_item_add(operations, kmip_item_enumeration(KMIP_TAG_OPERATION, operation));
    built &= kmip_item_add(right, operations);
    kmip_item *objects = kmip_item_structure(KMIP_TAG_OBJECTS);
    built &= kmip_item_add(objects,
                           kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, id, version));
    built &= kmip_item_add(right, objects);
    if (!built) {
        kmip_item_free(right);
        return NULL;
    }
    return right;
}

static kmip_status give_rights(kmip_client *owner, const char *key, const char *public_key,
                               kmip_client *worker, kmip_error **error)
{
    uint32_t version = kmip_client_version(owner);
    kmip_item *rights = kmip_item_structure(KMIP_TAG_RIGHTS);
    bool built = kmip_item_add(rights, right_to(KMIP_OPERATION_ENCRYPT, key, 1000, version));
    built &= kmip_item_add(rights, right_to(KMIP_OPERATION_SIGNATURE_VERIFY, public_key, 0, version));
    kmip_item *hour = kmip_item_interval(KMIP_TAG_LEASE_TIME, 60 * 60);

    kmip_delegated_login_request request = KMIP_DELEGATED_LOGIN_REQUEST_INIT;
    request.rights = rights;
    request.lease_time = hour;
    kmip_delegated_login_response login = KMIP_DELEGATED_LOGIN_RESPONSE_INIT;
    kmip_status status = KMIP_STATUS_INVALID_ARGUMENT;
    if (built) {
        status = kmip_delegated_login(owner, &request, &login, error);
    }
    if (status == KMIP_STATUS_OK) {
        kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
        kmip_item_add(value, kmip_item_clone(login.ticket));
        kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
        kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                        KMIP_CREDENTIAL_TYPE_TICKET));
        kmip_item_add(credential, value);
        status = kmip_client_add_credential(worker, credential, error);
        kmip_item_free(credential);
    }
    kmip_response_free(&login);
    kmip_item_free(hour);
    kmip_item_free(rights);
    return status;
}
```

When the worker is another program, send it the ticket as you would send a
password.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `const kmip_item *` | *Lease Time*: how long the ticket should last. An item with tag `KMIP_TAG_LEASE_TIME`. |
| `request_count` | `const int32_t *` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `const kmip_item *` | *Usage Limits* for the operations performed with the ticket. An item with tag `KMIP_TAG_USAGE_LIMITS`. |
| `rights` | `const kmip_item *` | **Required.** *Rights* the ticket gives its holder. An item with tag `KMIP_TAG_RIGHTS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `const kmip_item *` | *Ticket*: the ticket. An item with tag `KMIP_TAG_TICKET`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
