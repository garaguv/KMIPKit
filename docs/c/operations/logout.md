# Logout (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_logout` |
| Request | `kmip_logout_request` |
| Response | `kmip_logout_response` |

<!-- /generated -->

## Basic example

Ends a ticket. `login` is the answer of [Login](login.md), which still holds
it.

```c
static kmip_status end_ticket(kmip_client *client, const kmip_login_response *login,
                              kmip_error **error)
{
    kmip_logout_request request = KMIP_LOGOUT_REQUEST_INIT;
    request.ticket = login->ticket;
    kmip_logout_response ended = KMIP_LOGOUT_RESPONSE_INIT;
    kmip_status status = kmip_logout(client, &request, &ended, error);
    if (status == KMIP_STATUS_OK) {
        printf("the ticket is of no use any more\n");
    }
    kmip_response_free(&ended);
    return status;
}
```

## Advanced example

Ends the ticket on every way out of a function. All the steps that can fail
jump to the same place, where the ticket is ended and freed. A ticket that
expired before is already what was wanted, so that refusal is not a problem.

```c
/* Frees `login` too. Returns false only if the ticket may still be good. */
static bool finish_session(kmip_client *client, kmip_login_response *login)
{
    if (login->ticket == NULL) {
        return true; /* there was no login */
    }
    kmip_logout_request request = KMIP_LOGOUT_REQUEST_INIT;
    request.ticket = login->ticket;
    kmip_error *error = NULL;
    kmip_logout_response ended = KMIP_LOGOUT_RESPONSE_INIT;
    bool over = kmip_logout(client, &request, &ended, &error) == KMIP_STATUS_OK ||
                kmip_error_result_reason(error) == KMIP_RESULT_REASON_INVALID_TICKET;
    if (!over) {
        fprintf(stderr, "the ticket may still be good: %s\n", kmip_error_message(error));
    }
    kmip_error_free(error);
    kmip_response_free(&ended);
    kmip_response_free(login);
    return over;
}

static kmip_status session(kmip_client *client, const char *key, kmip_error **error)
{
    kmip_login_request request = KMIP_LOGIN_REQUEST_INIT;
    kmip_login_response login = KMIP_LOGIN_RESPONSE_INIT;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    kmip_status status = kmip_login(client, &request, &login, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /* ... the steps of the session, each with its `goto done`: */
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = key;
    status = kmip_activate(client, &activate, &activated, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("%s is active\n", key);
done:
    kmip_response_free(&activated);
    finish_session(client, &login);
    return status;
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `const kmip_item *` | **Required.** *Ticket* to invalidate. An item with tag `KMIP_TAG_TICKET`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
