# Create Credential (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_credential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

Store a password credential on a KMIP 3.0 server:

```cpp
kmipkit::CreateCredentialRequest req{};
req.credential_type = kmipkit::spec::CredentialType::Password;
req.credential = kmipkit::Item::structure(
    kmipkit::spec::Tag::PasswordCredential,
    {kmipkit::Item::text(kmipkit::spec::Tag::Password, "initial-secret")});
auto res = client.create_credential(req);
```

## Advanced example

Create a named credential with explicit attributes and wipe the request afterward:

```cpp
kmipkit::CreateCredentialRequest req{};
req.credential_type = kmipkit::spec::CredentialType::Password;
req.attributes = kmipkit::Attributes{}
    .name("service-credential")
    .add_text(kmipkit::spec::Tag::Comment, "rotated quarterly");
req.credential = kmipkit::Item::structure(
    kmipkit::spec::Tag::PasswordCredential,
    {kmipkit::Item::text(kmipkit::spec::Tag::Password, "rotated-secret")});

auto res = client.create_credential(req);
req.wipe();
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credential_type` | `spec::CredentialType` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `attributes` | `Attributes` | *Attributes* to give the new object. |
| `credential` | `Item` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
