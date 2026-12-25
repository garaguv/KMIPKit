# Logout (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

The server stops accepting the ticket of *Login* or *Delegated Login*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.logout` |
| Request | `LogoutRequest` |
| Response | `LogoutResponse` |

<!-- /generated -->

## Basic example

Invalidate a session ticket obtained from *Login* or *Delegated Login*:

```cpp
kmipkit::LogoutRequest req{};
req.ticket = ticket;
(void)client.logout(req);
```

## Advanced example

Remove the ticket from the client's attached credentials before calling *Logout*:

```cpp
client.remove_credential(kmipkit::Item::structure(kmipkit::Tag::Credential, {
    kmipkit::Item::enumeration(
        kmipkit::Tag::CredentialType, kmipkit::spec::CredentialType::Ticket),
    kmipkit::Item::structure(kmipkit::Tag::CredentialValue, {ticket}),
}));
kmipkit::LogoutRequest req{};
req.ticket = ticket;
(void)client.logout(req);
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | **Required.** *Ticket* to invalidate. An item with tag `Tag::Ticket`. |

## The response

No fields.

## What can go wrong

- **The ticket already expired**: there is nothing left to end, and a refusal needs no action.

## Related

[Login](login.md), [Delegated Login](delegated-login.md).

<!-- /generated -->
