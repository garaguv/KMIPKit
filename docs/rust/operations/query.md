# Query (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

Each *Query Function* asks for one thing: the operations, the object
types, the name and version of the server, its profiles, its
capabilities, its extensions... The answer has what was asked for and
the server has to say.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.query` |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

This asks which operations the server has and what server it is.

```rust
use kmipkit::spec::QueryFunction;

let answer = client
    .query([QueryFunction::QueryOperations, QueryFunction::QueryServerInformation])
    .send()?;
for operation in &answer.operations {
    println!("{operation}");
}
println!("vendor: {:?}", answer.vendor_identification);
if let Some(server) = &answer.server_information {
    println!("{:?} {:?}", server.product_name, server.server_version);
}
```

## Advanced example

This checks, before a program starts its work, that the server has all that the
program needs. It returns what is missing, so one run shows everything.

```rust
use kmipkit::Error;
use kmipkit::spec::{ObjectType, Operation, ProfileName, QueryFunction};

fn missing(client: &mut Client) -> Result<Vec<String>, Error> {
    let answer = client
        .query([
            QueryFunction::QueryOperations,
            QueryFunction::QueryObjects,
            QueryFunction::QueryProfiles,
        ])
        .send()?;
    let mut missing = Vec::new();
    for operation in [Operation::Create, Operation::Encrypt, Operation::Decrypt] {
        if !answer.operations.contains(&operation.into()) {
            missing.push(format!("operation {operation:?}"));
        }
    }
    if !answer.object_types.contains(&ObjectType::SymmetricKey.into()) {
        missing.push("symmetric keys".into());
    }
    let profile = ProfileName::BaselineServer;
    if !answer.profile_information.iter().any(|found| found.profile_name == profile) {
        missing.push(format!("profile {profile:?}"));
    }
    Ok(missing)
}

let missing = missing(&mut client)?;
if !missing.is_empty() {
    return Err(format!("this server does not have: {}", missing.join(", ")).into());
}
```

Many servers do not list their profiles. Ask for a profile only if the program
cannot work without it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `Vec<Enumerated<QueryFunction>>` | *Query Function*, once for each thing asked. |
| `object_groups` | `Option<ObjectGroups>` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). |

## The response

| Field | Type | What it is |
|---|---|---|
| `operations` | `Vec<Enumerated<Operation>>` | *Operation*, once for each one supported. |
| `object_types` | `Vec<Enumerated<ObjectType>>` | *Object Type*, once for each one supported. |
| `vendor_identification` | `Option<String>` | *Vendor Identification*: who made the server. |
| `server_information` | `Option<ServerInformation>` | *Server Information*. |
| `application_namespaces` | `Vec<String>` | *Application Namespace*, once for each one supported. |
| `extension_information` | `Vec<ExtensionInformation>` | *Extension Information*, once for each extension. |
| `attestation_types` | `Vec<Enumerated<AttestationType>>` | *Attestation Type*, once for each one supported. |
| `rng_parameters` | `Vec<RngParameters>` | *RNG Parameters*, once for each random number generator. |
| `profile_information` | `Vec<ProfileInformation>` | *Profile Information*, once for each profile. |
| `validation_information` | `Vec<ValidationInformation>` | *Validation Information*, once for each validation. |
| `capability_information` | `Vec<CapabilityInformation>` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. |
| `client_registration_methods` | `Vec<Enumerated<ClientRegistrationMethod>>` | *Client Registration Method*, once for each one supported. |
| `defaults_information` | `Option<DefaultsInformation>` | *Defaults Information*. |
| `protection_storage_masks` | `Option<Vec<ProtectionStorageMask>>` | *Protection Storage Masks* the server supports. |
| `credential_information` | `Option<CredentialInformation>` | *Credential Information*. KMIP 3.0. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
