# Delegated Login (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.delegatedLogin` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

A ticket for another program, which may only encrypt, and only with one key.

```java
Item onlyEncrypt = Item.structure(Tag.RIGHTS,
    Item.structure(Tag.RIGHT,
        Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.ENCRYPT)),
        Item.structure(Tag.OBJECTS, client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, key))));
Item ticket = client.delegatedLogin(new DelegatedLoginRequest().rights(onlyEncrypt)).ticket();
byte[] toSend = ticket.encode(Encoding.TTLV);     // for the other program
```

What a *Right* does not say is not limited: without *Objects*, the ticket
would serve for every key.

## Advanced example

A ticket for a partner, for one hour: it may encrypt a hundred times with
one key, and verify with another as much as it wants. The partner uses the
ticket from its own client.

```java
static Item ticketForPartner(Client client, String encryptingKey, String verifyingKey) {
    Item mayEncrypt = Item.structure(Tag.RIGHT,
        Item.structure(Tag.USAGE_LIMITS,
            Item.longInteger(Tag.USAGE_LIMITS_TOTAL, 100),
            Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT)),
        Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.ENCRYPT)),
        Item.structure(Tag.OBJECTS, client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, encryptingKey)));
    Item mayVerify = Item.structure(Tag.RIGHT,
        Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.SIGNATURE_VERIFY)),
        Item.structure(Tag.OBJECTS, client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, verifyingKey)));
    return client.delegatedLogin(new DelegatedLoginRequest()
        .leaseTime(Item.interval(Tag.LEASE_TIME, (int) Duration.ofHours(1).toSeconds()))
        .rights(Item.structure(Tag.RIGHTS, mayEncrypt, mayVerify))).ticket();
}

/** In the program of the partner, which received the ticket. */
static EncryptResponse encryptAsPartner(ClientOptions options, Item ticket, String key, byte[] data) {
    try (Client partner = Client.connect(options)) {
        partner.addCredential(Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
            Item.structure(Tag.CREDENTIAL_VALUE, ticket)));
        return partner.encrypt(key, data).send();
    }
}
```

The ticket travels as bytes: `ticket.encode(Encoding.TTLV)` writes it and
`Item.decode(Encoding.TTLV, bytes)` reads it. Whoever has it can use it, so
send it as carefully as a password.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `leaseTime` | `Item` | *Lease Time*: how long the ticket should last. An item with tag `Tag.LEASE_TIME`. |
| `requestCount` | `Integer` | *Request Count*: how many requests may be made with the ticket. |
| `usageLimits` | `Item` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag.USAGE_LIMITS`. |
| `rights` | `Item` | **Required.** *Rights* the ticket gives its holder. An item with tag `Tag.RIGHTS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `ticket` | `Item` | *Ticket*: the ticket. An item with tag `Tag.TICKET`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
