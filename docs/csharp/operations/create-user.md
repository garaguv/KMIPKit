# Create User (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateUser` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

A user with a name and a credential. `credential` is the identifier
[Create Credential](create-credential.md) gave.

```csharp
static Id CreateUser(Client client, string name, string credential) =>
    client.Send(new CreateUserRequest()
        .WithAttributes(new Attributes()
            .AddName(name)
            .AddItem(Item.Reference(Tag.CredentialLink, credential))))
        .UniqueIdentifier!;
```

## Advanced example

Everything a new person needs, in order: the credential, the group and the
user with links to both. If a step fails, what was made before is removed,
so there is never a credential without its user.

```csharp
static Id Enrol(Client client, string name, string password, string group)
{
    var made = new List<Id>();
    try
    {
        Id credential = client.Send(new CreateCredentialRequest()
            .WithCredentialType(CredentialType.Password)
            .WithCredential(Item.Structure(Tag.PasswordCredential, Item.Text(Tag.Password, password))))
            .UniqueIdentifier!;
        made.Add(credential);

        Id team = client.Send(new CreateGroupRequest()
            .WithAttributes(new Attributes().AddName(group))).UniqueIdentifier!;
        made.Add(team);

        return client.Send(new CreateUserRequest()
            .WithAttributes(new Attributes()
                .AddName(name)
                .AddItem(Item.Reference(Tag.CredentialLink, credential.Text!))
                .AddItem(Item.Reference(Tag.GroupLink, team.Text!)))).UniqueIdentifier!;
    }
    catch (KmipException)
    {
        for (int i = made.Count - 1; i >= 0; i--)
        {
            try
            {
                client.Destroy(made[i]).Send();
            }
            catch (KmipException left)
            {
                Console.Error.WriteLine($"could not remove {made[i].Text}: {left.Message}");
            }
        }
        throw;
    }
}
```

The password comes from the person or from a secret store, never from the
code.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Attributes` | `Attributes?` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
