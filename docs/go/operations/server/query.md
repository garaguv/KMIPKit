# Query, sent by the server (Go)

<!-- generated: about -->

Part of the [Go guide](../../../go.md): [every operation](../../operations.md).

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

There is nothing to write: an empty `Handler` gives the library's answer.

```go
func answerServer(client *kmipkit.Client) error {
	// Query, Discover Versions and Set Endpoint Role are answered by the
	// library. Put and Notify are refused until they have a function.
	end, err := client.Serve(&kmipkit.Handler{})
	if err != nil {
		return err
	}
	fmt.Println("ended:", end)
	return nil
}
```

## Advanced example

Says who this client is, so that an administrator can tell one from
another, and leaves *Notify* out of the operations, since the program has
no use for it. The function gets the library's answer and changes it.

```go
func onQuery(
	query *kmipkit.QueryRequest, version kmipkit.Version, answer *kmipkit.QueryResponse,
) *kmipkit.Refusal {
	for _, function := range query.QueryFunctions {
		switch function {
		case kmipkit.QueryFunctionQueryServerInformation:
			vendor := "example.com"
			answer.VendorIdentification = &vendor
			answer.ServerInformation = kmipkit.Structure(kmipkit.TagServerInformation,
				kmipkit.Text(kmipkit.TagServerName, "payments-client"),
				kmipkit.Text(kmipkit.TagServerVersion, "1.4"))
		case kmipkit.QueryFunctionQueryOperations:
			var accepted []kmipkit.Operation
			for _, operation := range answer.Operations {
				if operation != kmipkit.OperationNotify {
					accepted = append(accepted, operation)
				}
			}
			answer.Operations = accepted
		}
	}
	return nil
}

func serveAsPayments(client *kmipkit.Client, onPut func(*kmipkit.PutRequest) *kmipkit.Refusal) error {
	// No OnNotify: a Notify that comes all the same is refused.
	_, err := client.Serve(&kmipkit.Handler{OnPut: onPut, OnQuery: onQuery})
	return err
}
```

<!-- generated: reference -->

## What the server sends

| Field | Type | What it is |
|---|---|---|
| `QueryFunctions` | `[]QueryFunction` | *Query Function*, once for each thing asked. Values of `QueryFunction`. |
| `ObjectGroups` | `*Item` | *Object Groups*: answer for the members of these groups only. An item with tag `TagObjectGroups`. |

## What the client answers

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

- **Saying more than is done**: the server will send what the answer lists.
- **Saying what only a server says**: with an *Application Namespace*, a *Defaults Information*, a *Protection Storage Masks* or a *Credential Information* in the answer, the server is told *General Failure* from 2.0.0 on.

## Related

[Put](../server/put.md), [Notify](../server/notify.md), [Discover Versions](../discover-versions.md).

<!-- /generated -->
