# Query (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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

Ask the server which operations it supports and who it is:

```cpp
kmipkit::QueryRequest req{};
req.query_functions = {
    kmipkit::spec::QueryFunction::QueryOperations,
    kmipkit::spec::QueryFunction::QueryServerInformation,
};
auto res = client.query(req);
if (res.vendor_identification) {
    std::cout << "Vendor: " << *res.vendor_identification << '\n';
}
```

## Advanced example

Query server capabilities and pass the `QueryResponse` to `Profile::identify` to match a compatibility profile:

```cpp
kmipkit::QueryRequest req{};
req.query_functions = {
    kmipkit::spec::QueryFunction::QueryOperations,
    kmipkit::spec::QueryFunction::QueryObjects,
    kmipkit::spec::QueryFunction::QueryServerInformation,
    kmipkit::spec::QueryFunction::QueryExtensionList,
};
auto res = client.query(req);
auto detected = kmipkit::Profile::identify(res);
if (!detected.profiles.empty()) {
    std::cout << "Profile: " << detected.profiles.front().product() << '\n';
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `query_functions` | `std::vector<spec::QueryFunction>` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `object_groups` | `std::optional<Item>` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `Tag::ObjectGroups`. |

## The response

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

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
