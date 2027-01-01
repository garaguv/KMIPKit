# Create User (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

An object that stands for who uses the server, with its name and, by a
*Credential Link*, what it authenticates with. It is new in KMIP 3.0:
before, users are managed outside KMIP.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_user` |
| Request | `CreateUserRequest` |
| Response | `CreateUserResponse` |

<!-- /generated -->

## Basic example

This creates a user with a name and a link to the credential that the user
authenticates with.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::Identifier;

let credential = "credential-1";    // identifier from Create Credential
let user = client
    .create_user()
    .name("anna")
    .credential_link(Identifier::Reference(credential.into()))
    .send()?;
println!("created {}", user.unique_identifier);
```

## Advanced example

A new user needs a credential and a group. This makes the three in order. If a
step fails, it destroys what it made before, so that nothing is left without an
owner.

```rust
use kmipkit::client::WithAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::objects::{ManagedObject, PasswordCredential};
use kmipkit::spec::CredentialType;
use kmipkit::{Error, Secret};

fn add_user(
    client: &mut Client,
    name: &str,
    password: String,
    made: &mut Vec<Identifier>,
) -> Result<Identifier, Error> {
    let credential = ManagedObject::PasswordCredential(PasswordCredential::default().with(|made| made.password = Some(Secret::new(password))));
    let credential = client.create_credential(CredentialType::Password, credential).send()?;
    made.push(credential.unique_identifier.clone());
    let group = client.create_group().name(format!("{name}-group")).send()?;
    made.push(group.unique_identifier.clone());
    let user = client
        .create_user()
        .name(name)
        .credential_link(Identifier::Reference(credential.unique_identifier.to_string()))
        .group_link(Identifier::Reference(group.unique_identifier.to_string()))
        .send()?;
    Ok(user.unique_identifier)
}

let mut made = Vec::new();
let password = std::env::var("NEW_USER_PASSWORD")?;
match add_user(&mut client, "anna", password, &mut made) {
    Ok(user) => println!("created {user}"),
    Err(error) => {
        for id in made.iter().rev() {
            if let Err(left) = client.destroy(id).send() {
                eprintln!("{id} is left on the server: {left}");
            }
        }
        return Err(error.into());
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `attributes` | `Vec<Attribute>` | *Attributes* of the new object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Identifier` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making users is for administrators.
- **A user without a credential** cannot authenticate: make the credential first.

## Related

[Create Credential](create-credential.md), [Create Group](create-group.md), [Deactivate](deactivate.md), [Destroy](destroy.md).

<!-- /generated -->
