# Login (C)

<!-- generated: about -->

Part of the [C guide](../../c-abi.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `kmip_login` |
| Request | `kmip_login_request` |
| Response | `kmip_login_response` |

<!-- /generated -->

## Basic example

Gets a ticket and sends it with every request that follows on this
connection, as a *Credential*.

```c
kmip_login_request request = KMIP_LOGIN_REQUEST_INIT;
kmip_login_response login = KMIP_LOGIN_RESPONSE_INIT;
if (kmip_login(client, &request, &login, &error) == KMIP_STATUS_OK) {
    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_clone(login.ticket));
    kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                    KMIP_CREDENTIAL_TYPE_TICKET));
    kmip_item_add(credential, value);
    if (kmip_client_add_credential(client, credential, &error) == KMIP_STATUS_OK) {
        printf("from now on the ticket goes with every request\n");
    }
    kmip_item_free(credential); /* the client has its own copy */
}
kmip_response_free(&login);
```

## Advanced example

Does some work with a ticket that lasts ten minutes and a hundred requests at
most, and ends it whatever the result. If the ticket is stolen or the program
stops half way, it is soon of no use.

```c
/* Yours: what is done with the ticket. */
kmip_status do_the_work(kmip_client *session, kmip_error **error);

/* `client` logs in and out; `session` is another connection, which sends the ticket. */
static kmip_status work_with_ticket(kmip_client *client, kmip_client *session, kmip_error **error)
{
    static const int32_t requests = 100;
    kmip_item *minutes = kmip_item_interval(KMIP_TAG_LEASE_TIME, 10 * 60);
    kmip_login_request request = KMIP_LOGIN_REQUEST_INIT;
    request.lease_time = minutes;
    request.request_count = &requests;
    kmip_login_response login = KMIP_LOGIN_RESPONSE_INIT;
    kmip_status status = kmip_login(client, &request, &login, error);
    kmip_item_free(minutes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    kmip_item *value = kmip_item_structure(KMIP_TAG_CREDENTIAL_VALUE);
    kmip_item_add(value, kmip_item_clone(login.ticket));
    kmip_item *credential = kmip_item_structure(KMIP_TAG_CREDENTIAL);
    kmip_item_add(credential, kmip_item_enumeration(KMIP_TAG_CREDENTIAL_TYPE,
                                                    KMIP_CREDENTIAL_TYPE_TICKET));
    kmip_item_add(credential, value);
    status = kmip_client_add_credential(session, credential, error);
    if (status == KMIP_STATUS_OK) {
        status = do_the_work(session, error);
    }

    /* Always: whether the work went well or not. Its own error is not the result. */
    kmip_logout_request logout = KMIP_LOGOUT_REQUEST_INIT;
    logout.ticket = login.ticket;
    kmip_logout_response ended = KMIP_LOGOUT_RESPONSE_INIT;
    if (kmip_logout(client, &logout, &ended, NULL) != KMIP_STATUS_OK) {
        fprintf(stderr, "the ticket was not ended: it ends by itself in ten minutes\n");
    }
    kmip_response_free(&ended);
    kmip_response_free(&login);
    /* The ticket is of no use now: `session` stops sending it. */
    kmip_client_remove_credential(session, credential, NULL, NULL);
    kmip_item_free(credential);
    return status;
}
```

`session` goes on without the ticket: it can be used again, or logged in
again.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `const kmip_item *` | *Lease Time*: how long the ticket should last. An item with tag `KMIP_TAG_LEASE_TIME`. |
| `request_count` | `const int32_t *` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `const kmip_item *` | *Usage Limits* for the operations performed with the ticket. An item with tag `KMIP_TAG_USAGE_LIMITS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `const kmip_item *` | *Ticket*: the ticket. An item with tag `KMIP_TAG_TICKET`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
