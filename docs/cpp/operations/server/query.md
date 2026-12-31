# Query, sent by the server (C++)

<!-- generated: about -->

Part of the [C++ guide](../../../cpp.md): [every operation](../../operations.md).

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

Say who the client is, in the answer the library has made, with `Handler::on_query`:

```cpp
kmipkit::Handler handler{};
handler.on_query = [](const kmipkit::QueryRequest&,
                      kmipkit::Version,
                      kmipkit::QueryResponse& answer) {
    answer.vendor_identification = "example-cpp-client";
};
```

## Advanced example

Tailor the *Query* answer to the requested functions and the connection's KMIP version:

```cpp
kmipkit::Handler handler{};
handler.on_query = [](const kmipkit::QueryRequest& req,
                      kmipkit::Version version,
                      kmipkit::QueryResponse& answer) {
    for (auto function : req.query_functions) {
        if (function == kmipkit::spec::QueryFunction::QueryOperations) {
            answer.operations = {
                kmipkit::spec::Operation::Put, kmipkit::spec::Operation::Notify};
        } else if (function == kmipkit::spec::QueryFunction::QueryServerInformation) {
            answer.vendor_identification =
                "example-cpp-client/" + kmipkit::version_name(version);
        }
    }
};
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `std::vector<spec::QueryFunction>` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `std::optional<Item>` | *Object Groups*: answer for the members of these groups only. An item with tag `Tag::ObjectGroups`. |

## What the client answers

| Field | Type | What it is |
|---|---|---|
| `operations` | `std::vector<spec::Operation>` | *Operation*, once for each one supported. Values of `Operation`. |
| `object_types` | `std::vector<spec::ObjectType>` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendor_identification` | `std::optional<std::string>` | *Vendor Identification*: who made the server. |
| `server_information` | `std::optional<Item>` | *Server Information*. An item with tag `Tag::ServerInformation`. |
| `application_namespaces` | `std::vector<std::string>` | *Application Namespace*, once for each one supported. |
| `extension_information` | `std::vector<Item>` | *Extension Information*, once for each extension. Items with tag `Tag::ExtensionInformation`. |
| `attestation_types` | `std::vector<spec::AttestationType>` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rng_parameters` | `std::vector<Item>` | *RNG Parameters*, once for each random number generator. Items with tag `Tag::RNGParameters`. |
| `profile_information` | `std::vector<Item>` | *Profile Information*, once for each profile. Items with tag `Tag::ProfileInformation`. |
| `validation_information` | `std::vector<Item>` | *Validation Information*, once for each validation. Items with tag `Tag::ValidationInformation`. |
| `capability_information` | `std::vector<Item>` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag::CapabilityInformation`. |
| `client_registration_methods` | `std::vector<spec::ClientRegistrationMethod>` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaults_information` | `std::optional<Item>` | *Defaults Information*. An item with tag `Tag::DefaultsInformation`. |
| `protection_storage_masks` | `std::optional<std::vector<spec::ProtectionStorageMask>>` | *Protection Storage Masks* the server supports. |
| `credential_information` | `std::optional<Item>` | *Credential Information*. KMIP 3.0. An item with tag `Tag::CredentialInformation`. |

## What can go wrong

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 2.0.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
