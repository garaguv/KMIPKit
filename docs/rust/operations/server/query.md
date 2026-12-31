# Query, sent by the server (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../../rust.md): [every operation](../../operations.md).

The library answers by itself, with the operations it accepts from a
server and the object types of the KMIP version. A program can change
the answer, for example to say its name.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Who sends it | The server; the client answers ([how](../../server-requests.md)) |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

There is nothing to write: a handler that does not have `on_query` gives the
default answer, the operations and the object types that the library accepts.

```rust
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};

struct Receiver;

impl Handler for Receiver {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        println!("received {}", put.unique_identifier);
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        println!("changed {}", notification.unique_identifier);
        Ok(())
    }
}

client.serve(&mut Receiver)?;
```

## Advanced example

This handler starts from the default answer, adds who the client is, and takes
*Put* out of the operations, because this program only wants notifications. The
server then knows it before it sends an object.

```rust
use kmipkit::Version;
use kmipkit::protocol::operations::{
    NotifyRequest, PutRequest, QueryRequest, QueryResponse, ServerInformation,
};
use kmipkit::s2c::{Handler, Refusal, default_query};
use kmipkit::spec::{Operation, QueryFunction, ResultReason};

struct Watcher;

impl Handler for Watcher {
    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        let mut answer = default_query(&query, version);
        answer.operations.retain(|operation| *operation != Operation::Put);
        // Only what the server asked for goes in the answer.
        if query.query_functions.contains(&QueryFunction::QueryServerInformation.into()) {
            answer.vendor_identification = Some("Example".into());
            answer.server_information = Some(ServerInformation {
                product_name: Some("key watcher".into()),
                server_version: Some(env!("CARGO_PKG_VERSION").into()),
                ..ServerInformation::default()
            });
        }
        Ok(answer)
    }

    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Err(Refusal::new(ResultReason::OperationNotSupported, "only notifications"))
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        println!("changed {}", notification.unique_identifier);
        Ok(())
    }
}

client.serve(&mut Watcher)?;
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `Vec<Enumerated<QueryFunction>>` | *Query Function*, once for each thing asked. |
| `object_groups` | `Option<ObjectGroups>` | *Object Groups*: answer for the members of these groups only. |

## What the client answers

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

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 2.0.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
