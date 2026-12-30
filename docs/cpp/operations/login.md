# Login (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The client authenticates once, with its credentials, and gets a *Ticket*
to send instead of them. The request may limit its life: a date, a
number of requests, a kind of use.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.login` |
| Request | `LoginRequest` |
| Response | `LoginResponse` |

<!-- /generated -->

## Basic example

Obtain a session ticket from the server, and send it as the credential of the
requests that follow:

```cpp
kmipkit::LoginRequest req{};
auto res = client.login(req);
client.add_credential(kmipkit::Item::structure(kmipkit::Tag::Credential, {
    kmipkit::Item::enumeration(
        kmipkit::Tag::CredentialType, kmipkit::spec::CredentialType::Ticket),
    kmipkit::Item::structure(kmipkit::Tag::CredentialValue, {res.ticket}),
}));
```

## Advanced example

Request a bounded session ticket (300 seconds, 100 requests) and log out when finished:

```cpp
kmipkit::LoginRequest login{};
login.lease_time = kmipkit::Item::interval(kmipkit::spec::Tag::LeaseTime, 300);
login.request_count = 100;
auto session = client.login(login);

const kmipkit::Item credential = kmipkit::Item::structure(kmipkit::Tag::Credential, {
    kmipkit::Item::enumeration(
        kmipkit::Tag::CredentialType, kmipkit::spec::CredentialType::Ticket),
    kmipkit::Item::structure(kmipkit::Tag::CredentialValue, {session.ticket}),
});
client.add_credential(credential);
// ... perform authenticated operations ...
client.remove_credential(credential);
(void)client.logout(kmipkit::LogoutRequest{.ticket = session.ticket});
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `std::optional<Item>` | *Lease Time*: how long the ticket should last. An item with tag `Tag::LeaseTime`. |
| `request_count` | `std::optional<std::int32_t>` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `std::optional<Item>` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag::UsageLimits`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Tag::Ticket`. |

## What can go wrong

- **The ticket is a credential**: who has it is the client. Keep it as a password, and end it with *Logout*.
- **The ticket is not sent by itself**: it goes as a credential in the requests that follow.
- **The ticket may not be what authenticates**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 give a ticket, and also do the request without any credential.

## Related

[Logout](logout.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
