# Get Constraints (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The answer has the *Constraints*: for some object types or groups, the
attributes a new object has to have, such as a length. KMIP does not say
if a length is the minimum or the only one allowed: ask the maker of the
server. It is new in KMIP 2.1.

| | |
|---|---|
| KMIP | 2.1, 3.0 |
| Call | `kmip_get_constraints` |
| Request | `kmip_get_constraints_request` |
| Response | `kmip_get_constraints_response` |

<!-- /generated -->

## Basic example

Prints the constraints that the server applies.

```c
kmip_get_constraints_request request = KMIP_GET_CONSTRAINTS_REQUEST_INIT;
kmip_get_constraints_response answer = KMIP_GET_CONSTRAINTS_RESPONSE_INIT;
if (kmip_get_constraints(client, &request, &answer, &error) == KMIP_STATUS_OK) {
    if (kmip_item_count(answer.constraints) == 0) { /* also if it is null */
        printf("no constraints\n");
    } else {
        char *text = kmip_item_describe(answer.constraints, NULL);
        printf("%s\n", text != NULL ? text : "?");
        kmip_string_free(text);
    }
}
kmip_response_free(&answer);
```

## Advanced example

Checks a planned AES key against the constraints before making it, to choose
another length or to tell the user why it cannot be done.

```c
/* Whether a constraint is about symmetric keys: it names them, or no type at all. */
static bool about_symmetric_keys(const kmip_item *constraint)
{
    const kmip_item *types = kmip_item_child(constraint, KMIP_TAG_OBJECT_TYPES);
    for (size_t i = 0; i < kmip_item_count(types); i++) {
        uint32_t type = 0;
        if (kmip_item_get_enumeration(kmip_item_at(types, i), &type) &&
            type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY) {
            return true;
        }
    }
    return types == NULL;
}

static kmip_status aes_length_allowed(kmip_client *client, int32_t bits, bool *allowed,
                                      kmip_error **error)
{
    kmip_get_constraints_request request = KMIP_GET_CONSTRAINTS_REQUEST_INIT;
    kmip_get_constraints_response answer = KMIP_GET_CONSTRAINTS_RESPONSE_INIT;
    kmip_status status = kmip_get_constraints(client, &request, &answer, error);
    *allowed = status == KMIP_STATUS_OK;
    for (size_t i = 0; i < kmip_item_count(answer.constraints); i++) {
        const kmip_item *constraint = kmip_item_at(answer.constraints, i);
        const kmip_item *wanted = kmip_item_child(constraint, KMIP_TAG_ATTRIBUTES);
        uint32_t algorithm = KMIP_CRYPTOGRAPHIC_ALGORITHM_AES; /* not said: any of them */
        kmip_item_get_enumeration(kmip_item_child(wanted, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM),
                                  &algorithm);
        int32_t length = 0;
        if (about_symmetric_keys(constraint) && algorithm == KMIP_CRYPTOGRAPHIC_ALGORITHM_AES &&
            kmip_item_get_integer(kmip_item_child(wanted, KMIP_TAG_CRYPTOGRAPHIC_LENGTH),
                                  &length) &&
            bits < length) {
            printf("AES keys of %d bits are too short here: %d\n", (int)bits, (int)length);
            *allowed = false;
        }
    }
    kmip_response_free(&answer);
    return status;
}
```

It reads the length of a constraint as the shortest allowed. KMIP does not
say whether it is that or the only one: look at what your server does. The
last word is the server's, which refuses a key with the *Result Reason*
*Constraint Violation*.

<!-- generated: reference -->

## The request

No fields.

## The response

| Field | Type | What it is |
|---|---|---|
| `constraints` | `const kmip_item *` | *Constraints* the server applies. An item with tag `KMIP_TAG_CONSTRAINTS`. |

## What can go wrong

- **The connection is in 2.0**: the library refuses it before sending anything.
- **An empty answer**: there are none.

## Related

[Set Constraints](set-constraints.md), [Set Defaults](set-defaults.md).

<!-- /generated -->
