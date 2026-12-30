# Delegated Login (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

As *Login*, with a list of *Rights*: which operations, on which objects,
how many times. Who receives the ticket can do that and nothing more, as
if it were this client.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.DelegatedLogin` |
| Request | `DelegatedLoginRequest` |
| Response | `DelegatedLoginResponse` |

<!-- /generated -->

## Basic example

A ticket for another program, which may only encrypt, and only with one key.

```csharp
Item onlyEncrypt = Item.Structure(Tag.Rights,
    Item.Structure(Tag.Right,
        Item.Structure(Tag.Operations, Item.Enumeration(Tag.Operation, Operation.Encrypt)),
        Item.Structure(Tag.Objects, client.UniqueIdentifier(Tag.UniqueIdentifier, key))));
Item ticket = client.DelegatedLogin(new DelegatedLoginRequest().WithRights(onlyEncrypt)).Ticket!;
byte[] toSend = ticket.Encode(Encoding.Ttlv);     // for the other program
```

What a *Right* does not say is not limited: without *Objects*, the ticket
would serve for every key.

## Advanced example

A ticket for a partner, for one hour: it may encrypt a hundred times with
one key, and verify with another as much as it wants. The partner uses the
ticket from its own client.

```csharp
static Item TicketForPartner(Client client, string encryptingKey, string verifyingKey)
{
    Item mayEncrypt = Item.Structure(Tag.Right,
        Item.Structure(Tag.UsageLimits,
            Item.LongInteger(Tag.UsageLimitsTotal, 100),
            Item.Enumeration(Tag.UsageLimitsUnit, UsageLimitsUnit.Object)),
        Item.Structure(Tag.Operations, Item.Enumeration(Tag.Operation, Operation.Encrypt)),
        Item.Structure(Tag.Objects, client.UniqueIdentifier(Tag.UniqueIdentifier, encryptingKey)));
    Item mayVerify = Item.Structure(Tag.Right,
        Item.Structure(Tag.Operations, Item.Enumeration(Tag.Operation, Operation.SignatureVerify)),
        Item.Structure(Tag.Objects, client.UniqueIdentifier(Tag.UniqueIdentifier, verifyingKey)));
    return client.DelegatedLogin(new DelegatedLoginRequest()
        .WithLeaseTime(Item.Interval(Tag.LeaseTime, (uint)TimeSpan.FromHours(1).TotalSeconds))
        .WithRights(Item.Structure(Tag.Rights, mayEncrypt, mayVerify))).Ticket!;
}

// In the program of the partner, which received the ticket.
static EncryptResponse EncryptAsPartner(ClientOptions options, Item ticket, string key, byte[] data)
{
    using Client partner = Client.Connect(options);
    partner.AddCredential(Item.Structure(Tag.Credential,
        Item.Enumeration(Tag.CredentialType, CredentialType.Ticket),
        Item.Structure(Tag.CredentialValue, ticket)));
    return partner.Encrypt(key, data).Send();
}
```

The ticket travels as bytes: `ticket.Encode(Encoding.Ttlv)` writes it and
`Item.Decode(Encoding.Ttlv, bytes)` reads it. Whoever has it can use it, so
send it as carefully as a password.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `LeaseTime` | `Item?` | *Lease Time*: how long the ticket should last. An item with tag `Tag.LeaseTime`. |
| `RequestCount` | `int?` | *Request Count*: how many requests may be made with the ticket. |
| `UsageLimits` | `Item?` | *Usage Limits* for the operations performed with the ticket. An item with tag `Tag.UsageLimits`. |
| `Rights` | `Item?` | **Required.** *Rights* the ticket gives its holder. An item with tag `Tag.Rights`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Ticket` | `Item?` | *Ticket*: the ticket. An item with tag `Tag.Ticket`. |

## What can go wrong

- **A right that says too much**: one without objects is a right over every object.
- **The ticket is a credential**: send it by a safe way.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, carries it out; Eviden KMS (formerly Cosmian KMS) 5.30.0, PQCToday KMIP 0.17.0 and PyKMIP 0.11.0 do not have it, and Utimaco ESKM 8.54.9 denied it.

## Related

[Login](login.md), [Logout](logout.md).

<!-- /generated -->
