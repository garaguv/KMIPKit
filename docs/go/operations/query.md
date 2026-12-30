# Query (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

Each *Query Function* asks for one thing: the operations, the object
types, the name and version of the server, its profiles, its
capabilities, its extensions... The answer has what was asked for and
the server has to say.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Query` |
| Request | `QueryRequest` |
| Response | `QueryResponse` |

<!-- /generated -->

## Basic example

Asks for the operations the server has and for what it says of itself.

```go
func describeServer(ctx context.Context, client *kmipkit.Client) error {
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{
		kmipkit.QueryFunctionQueryOperations,
		kmipkit.QueryFunctionQueryServerInformation,
	}})
	if err != nil {
		return err
	}
	if answer.VendorIdentification != nil {
		fmt.Println("made by:", *answer.VendorIdentification)
	}
	if version, ok := answer.ServerInformation.Child(kmipkit.TagServerVersion).AsText(); ok {
		fmt.Println("version:", version)
	}
	for _, operation := range answer.Operations {
		fmt.Println(operation)
	}
	return nil
}
```

## Advanced example

A program that checks, when it starts, that the server has what it needs:
some operations, an object type and a profile. It says everything that is
missing at once, not at the first request that fails.

```go
func checkServer(ctx context.Context, client *kmipkit.Client) error {
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{
		kmipkit.QueryFunctionQueryOperations,
		kmipkit.QueryFunctionQueryObjects,
		kmipkit.QueryFunctionQueryProfiles,
	}})
	if err != nil {
		return err
	}
	has := map[any]bool{}
	for _, operation := range answer.Operations {
		has[operation] = true
	}
	for _, objectType := range answer.ObjectTypes {
		has[objectType] = true
	}
	for _, profile := range answer.ProfileInformation {
		if name, ok := profile.Child(kmipkit.TagProfileName).AsEnumeration(); ok {
			has[kmipkit.ProfileName(name)] = true
		}
	}

	var missing error
	for _, needed := range []any{
		kmipkit.OperationCreate, kmipkit.OperationEncrypt, kmipkit.OperationDecrypt,
		kmipkit.ObjectTypeSymmetricKey,
		kmipkit.ProfileNameSymmetricKeyLifecycleServer,
	} {
		if !has[needed] {
			missing = errors.Join(missing, fmt.Errorf("the server does not have %v", needed))
		}
	}
	return missing
}
```

A server may say nothing of its profiles (Cosmian KMS 5.30.0 does not):
treat a missing profile as a warning if the program can work without it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `QueryFunctions` | `[]QueryFunction` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `ObjectGroups` | `*Item` | *Object Groups*: answer for the members of these groups only. KMIP 2.1 client-to-server only (OASIS 2.1 Table 282; removed in 3.0 Table 391). An item with tag `TagObjectGroups`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Operations` | `[]Operation` | *Operation*, once for each one supported. Values of `Operation`. |
| `ObjectTypes` | `[]ObjectType` | *Object Type*, once for each one supported. Values of `ObjectType`. |
| `VendorIdentification` | `*string` | *Vendor Identification*: who made the server. |
| `ServerInformation` | `*Item` | *Server Information*. An item with tag `TagServerInformation`. |
| `ApplicationNamespaces` | `[]string` | *Application Namespace*, once for each one supported. |
| `ExtensionInformation` | `[]*Item` | *Extension Information*, once for each extension. Items with tag `TagExtensionInformation`. |
| `AttestationTypes` | `[]AttestationType` | *Attestation Type*, once for each one supported. Values of `AttestationType`. |
| `RNGParameters` | `[]*Item` | *RNG Parameters*, once for each random number generator. Items with tag `TagRNGParameters`. |
| `ProfileInformation` | `[]*Item` | *Profile Information*, once for each profile. Items with tag `TagProfileInformation`. |
| `ValidationInformation` | `[]*Item` | *Validation Information*, once for each validation. Items with tag `TagValidationInformation`. |
| `CapabilityInformation` | `[]*Item` | *Capability Information*. KMIP 2.x allows several; KMIP 3.0 only one from a server. Items with tag `TagCapabilityInformation`. |
| `ClientRegistrationMethods` | `[]ClientRegistrationMethod` | *Client Registration Method*, once for each one supported. Values of `ClientRegistrationMethod`. |
| `DefaultsInformation` | `*Item` | *Defaults Information*. An item with tag `TagDefaultsInformation`. |
| `ProtectionStorageMasks` | `[]ProtectionStorageMask` | *Protection Storage Masks* the server supports. |
| `CredentialInformation` | `*Item` | *Credential Information*. KMIP 3.0. An item with tag `TagCredentialInformation`. |

## What can go wrong

- **A part is missing**: the server has nothing to say of that function, or does not know it. It is not an error.
- **What it lists and what it does are not always the same**: Utimaco ESKM 8.54.9 lists *Adjust Attribute* and *Set Endpoint Role*, and denies both.

## Related

[Discover Versions](discover-versions.md), [Ping](ping.md).

<!-- /generated -->
