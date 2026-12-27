# Set Constraints (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

From then on the server refuses what does not keep to them: a key of a
length that is not allowed, for example. The request has all of them,
not only the ones that change; without any, there are no constraints.
It is new in KMIP 2.1.

> [!WARNING]
> **It is for the whole server**, not for this client, and it replaces them all:
> those not in the request are gone. Read the current ones first with
> *Get Constraints*.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_set_constraints` |
| Request | `kmip_set_constraints_request` |
| Response | `kmip_set_constraints_response` |

<!-- /generated -->

## Basic example

From now on the server only takes AES keys of 256 bits. This replaces every
constraint there was.

```c
kmip_item *types = kmip_item_structure(KMIP_TAG_OBJECT_TYPES);
kmip_item_add(types, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
kmip_item *wanted = kmip_item_structure(KMIP_TAG_ATTRIBUTES);
kmip_item_add(wanted, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                            KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
kmip_item_add(wanted, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
kmip_item *constraint = kmip_item_structure(KMIP_TAG_CONSTRAINT);
bool built = kmip_item_add(constraint, types);
built &= kmip_item_add(constraint, wanted);
kmip_item *constraints = kmip_item_structure(KMIP_TAG_CONSTRAINTS);
built &= kmip_item_add(constraints, constraint);

kmip_set_constraints_request request = KMIP_SET_CONSTRAINTS_REQUEST_INIT;
request.constraints = constraints;
kmip_set_constraints_response answer = KMIP_SET_CONSTRAINTS_RESPONSE_INIT;
if (built && kmip_set_constraints(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    printf("the constraint is set\n");
}
kmip_response_free(&answer);
kmip_item_free(constraints); /* with everything added to it */
```

KMIP does not say whether a length in a constraint is the shortest allowed or
the only one. With 256, the longest of AES, it is the same.

## Advanced example

Adds one constraint and keeps those that other people set: it reads them,
adds the new one, and writes them all back. The second function removes them
all.

```c
/* `constraint` is a Constraint structure, as in the basic example; it stays the caller's. */
static kmip_status add_constraint(kmip_client *client, const kmip_item *constraint,
                                  kmip_error **error)
{
    kmip_get_constraints_request get = KMIP_GET_CONSTRAINTS_REQUEST_INIT;
    kmip_get_constraints_response current = KMIP_GET_CONSTRAINTS_RESPONSE_INIT;
    kmip_status status = kmip_get_constraints(client, &get, &current, error);
    if (status != KMIP_STATUS_OK) {
        return status; /* do not write what was not read */
    }
    kmip_item *all = current.constraints != NULL ? kmip_item_clone(current.constraints)
                                                 : kmip_item_structure(KMIP_TAG_CONSTRAINTS);
    kmip_response_free(&current);

    kmip_set_constraints_response answer = KMIP_SET_CONSTRAINTS_RESPONSE_INIT;
    status = KMIP_STATUS_INVALID_ARGUMENT;
    if (kmip_item_add(all, kmip_item_clone(constraint))) {
        kmip_set_constraints_request set = KMIP_SET_CONSTRAINTS_REQUEST_INIT;
        set.constraints = all;
        status = kmip_set_constraints(client, &set, &answer, error);
    }
    kmip_response_free(&answer);
    kmip_item_free(all);
    return status;
}

static kmip_status remove_constraints(kmip_client *client, kmip_error **error)
{
    kmip_set_constraints_request none = KMIP_SET_CONSTRAINTS_REQUEST_INIT; /* null: none */
    kmip_set_constraints_response answer = KMIP_SET_CONSTRAINTS_RESPONSE_INIT;
    kmip_status status = kmip_set_constraints(client, &none, &answer, error);
    kmip_response_free(&answer);
    return status;
}
```

Nothing stops another program from writing between the two requests: let only
one program change them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `constraints` | `const kmip_item *` | *Constraints* to apply from now on. An item with tag `KMIP_TAG_CONSTRAINTS`. |

## The response

No fields.

## What can go wrong

- **The server refuses**: expect to need an administrator's permission.
- **The connection is in 2.0**: the library refuses it before sending anything.

## Related

[Get Constraints](get-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
