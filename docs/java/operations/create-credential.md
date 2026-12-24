# Create Credential (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.createCredential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

A password, which the program reads from the environment and not from the
code.

```java
String password = System.getenv("NEW_USER_PASSWORD");
if (password == null) {
    throw new IllegalStateException("NEW_USER_PASSWORD is not set");
}
Id credential = client.createCredential(new CreateCredentialRequest()
    .credentialType(CredentialType.PASSWORD)
    .credential(Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, password))))
    .uniqueIdentifier();
System.out.println("credential " + credential.text());
```

It serves for nothing until a user [has a link to it](create-user.md).

## Advanced example

A user who authenticates with a certificate, or with the codes of a device
that changes them every 30 seconds (TOTP). The seed of the device comes in a
file from its maker, and the server needs it to check the codes.

```java
static Id certificateCredential(Client client, Path derFile) throws java.io.IOException {
    return client.createCredential(new CreateCredentialRequest()
        .credentialType(CredentialType.CERTIFICATE)
        .credential(Structures.certificate(CertificateType.X_509, Files.readAllBytes(derFile))))
        .uniqueIdentifier();
}

static Id oneTimePassword(Client client, String serial, Path seedFile) throws java.io.IOException {
    byte[] seed = Files.readAllBytes(seedFile);
    try {
        return client.createCredential(new CreateCredentialRequest()
            .credentialType(CredentialType.ONE_TIME_PASSWORD)
            .credential(Item.structure(Tag.OTP_CREDENTIAL,
                Item.enumeration(Tag.OTP_ALGORITHM, OtpAlgorithm.TOTP),
                Item.enumeration(Tag.OTP_DIGEST, CryptographicAlgorithm.HMAC_SHA1),
                Item.text(Tag.OTP_SERIAL, serial),
                Item.bytes(Tag.OTP_SEED, seed),
                Item.interval(Tag.OTP_INTERVAL, 30),
                Item.integer(Tag.OTP_DIGITS, 6))))
            .uniqueIdentifier();
    } finally {
        Arrays.fill(seed, (byte) 0);
    }
}

/** A user may have several credentials: each link is one more value. */
static void giveTo(Client client, String user, Id credential) {
    client.addAttribute(user, Item.reference(Tag.CREDENTIAL_LINK, credential.text())).send();
}
```

TOTP devices use HMAC with SHA-1 unless their maker says another. The
credential of a certificate is the *Certificate* itself.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credentialType` | `int` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `attributes` | `Attributes` | *Attributes* to give the new object. |
| `credential` | `Item` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
