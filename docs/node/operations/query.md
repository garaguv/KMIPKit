# Query (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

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

Asks which operations the server has and who made it.

```ts
import { QueryFunction, Tag, valueName } from 'kmipkit';

const answer = await client.query({
  queryFunctions: [
    QueryFunction.QUERY_OPERATIONS,
    QueryFunction.QUERY_SERVER_INFORMATION,
  ],
});
console.log('made by:', answer.vendorIdentification);
for (const operation of answer.operations ?? []) {
  console.log(valueName(Tag.OPERATION, operation) ?? operation);
}
```

## Advanced example

Checks at the start that the server has what the program needs, so that it
does not fail in the middle of its work.

```ts
import {
  ObjectType,
  Operation,
  ProfileName,
  QueryFunction,
  Tag,
  valueName,
} from 'kmipkit';

interface Needs {
  operations: Operation[];
  objectTypes: ObjectType[];
  profiles: ProfileName[];
}

/** What the server does not say it has. */
async function missing({
  operations,
  objectTypes,
  profiles,
}: Needs): Promise<string[]> {
  const answer = await client.query({
    queryFunctions: [
      QueryFunction.QUERY_OPERATIONS,
      QueryFunction.QUERY_OBJECTS,
      QueryFunction.QUERY_PROFILES,
    ],
  });
  const itsProfiles = answer.profileInformation?.map((item) =>
    item.child(Tag.PROFILE_NAME)?.getEnumeration(),
  );
  const lacks = (
    tag: Tag,
    wanted: number[],
    has?: readonly (number | null | undefined)[],
  ) =>
    wanted
      .filter((value) => !has?.includes(value))
      .map((value) => valueName(tag, value) ?? String(value));
  return [
    ...lacks(Tag.OPERATION, operations, answer.operations ?? []),
    ...lacks(Tag.OBJECT_TYPE, objectTypes, answer.objectTypes ?? []),
    ...lacks(Tag.PROFILE_NAME, profiles, itsProfiles),
  ];
}

const lacks = await missing({
  operations: [Operation.CREATE, Operation.ENCRYPT, Operation.DECRYPT],
  objectTypes: [ObjectType.SYMMETRIC_KEY],
  profiles: [ProfileName.BASELINE_SERVER],
});
if (lacks.length > 0) throw new Error(`the server does not have: ${lacks.join(', ')}`);
```

Some servers do not say their profiles (Cosmian KMS 5.30.0 gives none), and
a server may list an operation and refuse it to this client (Utimaco ESKM
8.54.9 does with *Obliterate*, in KMIP 3.0). Treat the answer as a help, and
the error of the operation as what counts.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `queryFunctions` | `readonly QueryFunction[]` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `objectGroups` | `Item \| { toItem(): Item }` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `Tag.OBJECT_GROUPS`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `operations` | `readonly Operation[] \| null` | *Operation*, once for each one supported. Values of `Operation`. |
| `objectTypes` | `readonly ObjectType[] \| null` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `vendorIdentification` | `string \| null` | *Vendor Identification*: who made the server. |
| `serverInformation` | `Item \| null` | *Server Information*. An item with tag `Tag.SERVER_INFORMATION`. |
| `applicationNamespaces` | `readonly string[] \| null` | *Application Namespace*, once for each one supported. |
| `extensionInformation` | `readonly Item[] \| null` | *Extension Information*, once for each extension. Items with tag `Tag.EXTENSION_INFORMATION`. |
| `attestationTypes` | `readonly AttestationType[] \| null` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `rngParameters` | `readonly Item[] \| null` | *RNG Parameters*, once for each random number generator. Items with tag `Tag.RNG_PARAMETERS`. |
| `profileInformation` | `readonly Item[] \| null` | *Profile Information*, once for each profile. Items with tag `Tag.PROFILE_INFORMATION`. |
| `validationInformation` | `readonly Item[] \| null` | *Validation Information*, once for each validation. Items with tag `Tag.VALIDATION_INFORMATION`. |
| `capabilityInformation` | `readonly Item[] \| null` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `Tag.CAPABILITY_INFORMATION`. |
| `clientRegistrationMethods` | `readonly ClientRegistrationMethod[] \| null` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `defaultsInformation` | `Item \| null` | *Defaults Information*. An item with tag `Tag.DEFAULTS_INFORMATION`. |
| `protectionStorageMasks` | `readonly number[] \| null` | *Protection Storage Masks* the server supports. |
| `credentialInformation` | `Item \| null` | *Credential Information*. KMIP 3.0. An item with tag `Tag.CREDENTIAL_INFORMATION`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
