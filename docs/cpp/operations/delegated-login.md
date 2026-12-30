# Delegated Login (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delegated_login` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

Obtain a ticket that can only encrypt, to give to another program:

```cpp
kmipkit::DelegatedLoginRequest req{};
req.rights = kmipkit::Item::structure(kmipkit::Tag::Rights, {
    kmipkit::Item::structure(kmipkit::Tag::Right, {
        kmipkit::Item::structure(kmipkit::Tag::Operations, {kmipkit::Item::enumeration(
            kmipkit::Tag::Operation, kmipkit::spec::Operation::Encrypt)})}),
});
auto res = client.delegated_login(req);
```

A field that is missing from a right does not limit it: without *Objects*, the
ticket can encrypt with any key.

## Advanced example

A ticket for 10 requests in 10 minutes, to encrypt with one key, and the
credential the client that uses it sends (here, the same client):

```cpp
kmipkit::DelegatedLoginRequest req{};
req.request_count = 10;
req.lease_time = kmipkit::Item::interval(kmipkit::spec::Tag::LeaseTime, 600);
req.rights = kmipkit::Item::structure(kmipkit::Tag::Rights, {
    kmipkit::Item::structure(kmipkit::Tag::Right, {
        kmipkit::Item::structure(kmipkit::Tag::Operations, {kmipkit::Item::enumeration(
            kmipkit::Tag::Operation, kmipkit::spec::Operation::Encrypt)}),
        kmipkit::Item::structure(kmipkit::Tag::Objects, {
            kmipkit::Structures::unique_identifier(key, client.version())})}),
});

auto res = client.delegated_login(req);
client.add_credential(kmipkit::Item::structure(kmipkit::Tag::Credential, {
    kmipkit::Item::enumeration(
        kmipkit::Tag::CredentialType, kmipkit::spec::CredentialType::Ticket),
    kmipkit::Item::structure(kmipkit::Tag::CredentialValue, {res.ticket}),
}));
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `lease_time` | `std::optional<Item>` | *Lease Time*: how long the ticket should last. An item with tag `Tag::LeaseTime`. |
| `request_count` | `std::optional<std::int32_t>` | *Request Count*: how many requests may be made with the ticket. |
| `usage_limits` | `std::optional<Item>` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag::UsageLimits`. |
| `rights` | `Item` | **Required.** *Rights* the ticket gives its holder. An item with tag `Tag::Rights`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Tag::Ticket`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
