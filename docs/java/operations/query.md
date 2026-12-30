# Query (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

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

What the server is and which operations it has.

```java
QueryResponse answer = client.query(new QueryRequest().queryFunctions(List.of(
    QueryFunction.QUERY_SERVER_INFORMATION, QueryFunction.QUERY_OPERATIONS)));
System.out.println("made by " + answer.vendorIdentification());
for (int operation : answer.operations()) {
    System.out.println(Kmip.valueName(Tag.OPERATION, operation));
}
```

## Advanced example

Before it starts, a program asks whether the server has all it needs, and
says what is missing. It is better than an error in the middle of the work.

```java
static List<String> missing(Client client) {
    QueryResponse server = client.query(new QueryRequest().queryFunctions(List.of(
        QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS, QueryFunction.QUERY_PROFILES)));
    List<Integer> operations = server.operations() == null ? List.of() : server.operations();
    List<Integer> types = server.objectTypes() == null ? List.of() : server.objectTypes();
    List<Item> profiles = server.profileInformation() == null ? List.of() : server.profileInformation();

    List<String> missing = new ArrayList<>();
    for (int operation : new int[] {Operation.CREATE, Operation.ENCRYPT, Operation.DECRYPT}) {
        if (!operations.contains(operation)) {
            missing.add("the operation " + Kmip.valueName(Tag.OPERATION, operation));
        }
    }
    if (!types.contains(ObjectType.SYMMETRIC_KEY)) {
        missing.add("symmetric keys");
    }
    if (profiles.stream().noneMatch(profile ->
            profile.child(Tag.PROFILE_NAME).enumerationValue() == ProfileName.BASELINE_SERVER)) {
        missing.add("the Baseline Server profile");
    }
    return missing;
}
```

Some servers do not say their profiles, or not all of them: a missing
profile is a reason to look, not always a reason to stop.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `queryFunctions` | `List<Integer>` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `objectGroups` | `Item` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `Tag.OBJECT_GROUPS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `operations` | `List<Integer>` | *Operation*, once for each one supported. Values of `Operation`. |
| `objectTypes` | `List<Integer>` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendorIdentification` | `String` | *Vendor Identification*: who made the server. |
| `serverInformation` | `Item` | *Server Information*. An item with tag `Tag.SERVER_INFORMATION`. |
| `applicationNamespaces` | `List<String>` | *Application Namespace*, once for each one supported. |
| `extensionInformation` | `List<Item>` | *Extension Information*, once for each extension. Items with tag `Tag.EXTENSION_INFORMATION`. |
| `attestationTypes` | `List<Integer>` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rngParameters` | `List<Item>` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RNG_PARAMETERS`. |
| `profileInformation` | `List<Item>` | *Profile Information*, once for each profile. Items with tag `Tag.PROFILE_INFORMATION`. |
| `validationInformation` | `List<Item>` | *Validation Information*, once for each validation. Items with tag `Tag.VALIDATION_INFORMATION`. |
| `capabilityInformation` | `List<Item>` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CAPABILITY_INFORMATION`. |
| `clientRegistrationMethods` | `List<Integer>` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaultsInformation` | `Item` | *Defaults Information*. An item with tag `Tag.DEFAULTS_INFORMATION`. |
| `protectionStorageMasks` | `List<Integer>` | *Protection Storage Masks* the server supports. |
| `credentialInformation` | `Item` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CREDENTIAL_INFORMATION`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
