# Create Credential (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.CreateCredential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

A password, which the program reads from the environment and not from the
code.

```csharp
string password = Environment.GetEnvironmentVariable("NEW_USER_PASSWORD")
    ?? throw new InvalidOperationException("NEW_USER_PASSWORD is not set");
Id credential = client.CreateCredential(new CreateCredentialRequest()
    .WithCredentialType(CredentialType.Password)
    .WithCredential(Item.Structure(Tag.PasswordCredential, Item.Text(Tag.Password, password))))
    .UniqueIdentifier!;
Console.WriteLine($"credential {credential.Text}");
```

It serves for nothing until a user [has a link to it](create-user.md).

## Advanced example

A user who authenticates with a certificate, or with the codes of a device
that changes them every 30 seconds (TOTP). The seed of the device comes in a
file from its maker, and the server needs it to check the codes.

```csharp
static Id CertificateCredential(Client client, string derFile) =>
    client.CreateCredential(new CreateCredentialRequest()
        .WithCredentialType(CredentialType.Certificate)
        .WithCredential(Structures.Certificate(CertificateType.X509, File.ReadAllBytes(derFile))))
        .UniqueIdentifier!;

static Id OneTimePassword(Client client, string serial, string seedFile)
{
    byte[] seed = File.ReadAllBytes(seedFile);
    try
    {
        return client.CreateCredential(new CreateCredentialRequest()
            .WithCredentialType(CredentialType.OneTimePassword)
            .WithCredential(Item.Structure(Tag.OtpCredential,
                Item.Enumeration(Tag.OtpAlgorithm, OtpAlgorithm.Totp),
                Item.Enumeration(Tag.OtpDigest, CryptographicAlgorithm.HmacSha1),
                Item.Text(Tag.OtpSerial, serial),
                Item.Bytes(Tag.OtpSeed, seed),
                Item.Interval(Tag.OtpInterval, 30),
                Item.Integer(Tag.OtpDigits, 6))))
            .UniqueIdentifier!;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(seed);
    }
}

// A user may have several credentials: each link is one more value.
static void GiveTo(Client client, string user, Id credential)
{
    client.AddAttribute(user, Item.Reference(Tag.CredentialLink, credential.Text!)).Send();
}
```

TOTP devices use HMAC with SHA-1 unless their maker says another. The
credential of a certificate is the *Certificate* itself.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CredentialType` | `uint` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `Attributes` | `Attributes?` | *Attributes* to give the new object. |
| `Credential` | `Item?` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
