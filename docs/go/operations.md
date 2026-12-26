# Every operation and its method

Part of the [Go guide](../go.md). Each operation of KMIP is a method, and
has a page with a basic example, an advanced one, the fields of the request
and of the response, and what can go wrong.

Every method is `client.Name(ctx, &kmipkit.NameRequest{...})` and returns
`(*kmipkit.NameResponse, error)`: *Create* is `client.Create(ctx,
&kmipkit.CreateRequest{...})`, which returns a `*kmipkit.CreateResponse`.
`Client`, `Pool` and `AsyncPool` have every one of them, with the same
signature ([how calls work](../go.md#how-calls-work)). The 24 requests
programs write most also have a
[shortcut](shortcuts.md#every-starting-call), which the examples use.

<!-- generated: index -->

## Making and storing objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create](operations/create.md) | `client.Create` | all | Makes a symmetric key, or a secret, on the server. |
| [Create Key Pair](operations/create-key-pair.md) | `client.CreateKeyPair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `client.Register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `client.Import` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
| [Derive Key](operations/derive-key.md) | `client.DeriveKey` | all | Makes a key or a secret from others the server has. |
| [Create Split Key](operations/create-split-key.md) | `client.CreateSplitKey` | all | Makes a key in parts, or splits one the server has. |
| [Join Split Key](operations/join-split-key.md) | `client.JoinSplitKey` | all | Rebuilds a key or a secret from its parts. |

## Reading and finding objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get](operations/get.md) | `client.Get` | all | Returns an object, with its key, in the clear or wrapped. |
| [Export](operations/export.md) | `client.Export` | all | Returns an object with all its attributes, to move it to another server. |
| [Locate](operations/locate.md) | `client.Locate` | all | Finds the objects whose attributes match. |
| [Check](operations/check.md) | `client.Check` | all | Asks whether an object may be used in a given way, without using it. |

## Life of an object

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Activate](operations/activate.md) | `client.Activate` | all | Lets an object be used. |
| [Revoke](operations/revoke.md) | `client.Revoke` | all | Takes an object out of use, with the reason. |
| [Deactivate](operations/deactivate.md) | `client.Deactivate` | 3.0 | Ends the use of an object that is not compromised. |
| [Destroy](operations/destroy.md) | `client.Destroy` | all | Destroys the key of an object; its attributes stay. |
| [Obliterate](operations/obliterate.md) | `client.Obliterate` | 3.0 | Removes an object and everything the server knew of it. |
| [Archive](operations/archive.md) | `client.Archive` | all | Tells the server that an object may be moved to slower storage. |
| [Recover](operations/recover.md) | `client.Recover` | all | Brings an archived object back. |
| [Re-key](operations/re-key.md) | `client.ReKey` | all | Replaces a symmetric key with a new one that has its attributes. |
| [Re-key Key Pair](operations/re-key-key-pair.md) | `client.ReKeyKeyPair` | all | Replaces a key pair with a new one that has its attributes. |
| [Obtain Lease](operations/obtain-lease.md) | `client.ObtainLease` | all | Asks for how long a copy of an object may be used. |
| [Get Usage Allocation](operations/get-usage-allocation.md) | `client.GetUsageAllocation` | all | Reserves part of what a key may still be used for. |

## Attributes

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get Attributes](operations/get-attributes.md) | `client.GetAttributes` | all | Returns attributes of an object. |
| [Get Attribute List](operations/get-attribute-list.md) | `client.GetAttributeList` | all | Returns which attributes an object has, without their values. |
| [Add Attribute](operations/add-attribute.md) | `client.AddAttribute` | all | Gives an object an attribute it does not have, or one more value. |
| [Set Attribute](operations/set-attribute.md) | `client.SetAttribute` | all | Sets an attribute that has one value, whether or not it had one. |
| [Modify Attribute](operations/modify-attribute.md) | `client.ModifyAttribute` | all | Changes one value of an attribute. |
| [Delete Attribute](operations/delete-attribute.md) | `client.DeleteAttribute` | all | Removes an attribute, or one of its values. |
| [Adjust Attribute](operations/adjust-attribute.md) | `client.AdjustAttribute` | all | Adds to, subtracts from or negates an attribute, without reading it. |

## Cryptography on the server

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Encrypt](operations/encrypt.md) | `client.Encrypt` | all | Encrypts data with a key that stays on the server. |
| [Decrypt](operations/decrypt.md) | `client.Decrypt` | all | Decrypts data with a key that stays on the server. |
| [Sign](operations/sign.md) | `client.Sign` | all | Signs data with a private key that stays on the server. |
| [Signature Verify](operations/signature-verify.md) | `client.SignatureVerify` | all | Checks a signature with a public key of the server. |
| [MAC](operations/mac.md) | `client.MAC` | all | Computes a message authentication code with a key of the server. |
| [MAC Verify](operations/mac-verify.md) | `client.MACVerify` | all | Checks a message authentication code with a key of the server. |
| [Hash](operations/hash.md) | `client.Hash` | all | Computes a digest on the server. |
| [Encapsulate](operations/encapsulate.md) | `client.Encapsulate` | 3.0 | Makes a secret that only the holder of a private key can recover. |
| [Decapsulate](operations/decapsulate.md) | `client.Decapsulate` | 3.0 | Recovers a secret that was encapsulated for a private key. |
| [RNG Retrieve](operations/rng-retrieve.md) | `client.RNGRetrieve` | all | Returns random bytes of the server. |
| [RNG Seed](operations/rng-seed.md) | `client.RNGSeed` | all | Gives the server's random generator more seed. |

## Certificates

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Certify](operations/certify.md) | `client.Certify` | all | Issues a certificate for a public key. |
| [Re-certify](operations/re-certify.md) | `client.ReCertify` | all | Renews a certificate, for the same key. |
| [Validate](operations/validate.md) | `client.Validate` | all | Checks a chain of certificates. |
| [Re-Provision](operations/re-provision.md) | `client.ReProvision` | all | Replaces the certificate this client authenticates with. |

## The server and the session

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Discover Versions](operations/discover-versions.md) | `client.DiscoverVersions` | all | Asks which KMIP versions the server speaks. |
| [Query](operations/query.md) | `client.Query` | all | Asks what the server supports and who it is. |
| [Ping](operations/ping.md) | `client.Ping` | 2.1, 3.0 | Checks that the server answers. |
| [Log](operations/log.md) | `client.Log` | all | Writes a message in the server's log. |
| [Login](operations/login.md) | `client.Login` | all | Gets a ticket to authenticate later requests with. |
| [Delegated Login](operations/delegated-login.md) | `client.DelegatedLogin` | all | Gets a ticket for somebody else, for only some operations. |
| [Logout](operations/logout.md) | `client.Logout` | all | Ends a ticket. |
| [Set Endpoint Role](operations/set-endpoint-role.md) | `client.SetEndpointRole` | all | Exchanges the roles of client and server on this connection. |
| [Get Constraints](operations/get-constraints.md) | `client.GetConstraints` | 2.1, 3.0 | Asks what limits the server puts on the attributes of new objects. |
| [Set Constraints](operations/set-constraints.md) | `client.SetConstraints` | 2.1, 3.0 | Replaces the limits on the attributes of new objects. |
| [Set Defaults](operations/set-defaults.md) | `client.SetDefaults` | 2.1, 3.0 | Replaces the attributes new objects get when the client gives none. |
| [PKCS#11](operations/pkcs11.md) | `client.PKCS11` | all | Calls a function of PKCS#11 on the server. |
| [Interop](operations/interop.md) | `client.Interop` | all | Tells a server under test where a test case begins and ends. |

## Requests answered later

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Poll](operations/poll.md) | `client.Poll` | all | Asks for the result of a request the server is still doing. |
| [Cancel](operations/cancel.md) | `client.Cancel` | all | Asks the server to stop a request it is still doing. |
| [Process](operations/process.md) | `client.Process` | 2.1, 3.0 | Asks the server to finish a pending request now. |
| [Query Asynchronous Requests](operations/query-asynchronous-requests.md) | `client.QueryAsynchronousRequests` | 2.1, 3.0 | Lists the requests the server has not finished, or nobody has collected. |

## Users, groups and credentials

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create User](operations/create-user.md) | `client.CreateUser` | 3.0 | Makes a user of the server. |
| [Create Group](operations/create-group.md) | `client.CreateGroup` | 3.0 | Makes a group. |
| [Create Credential](operations/create-credential.md) | `client.CreateCredential` | 3.0 | Stores what a user authenticates with. |

## Sent by the server

The client answers these ([how](server-requests.md)).

| Operation | KMIP | What it does |
|---|---|---|
| [Put](operations/server/put.md) | all | The server gives the client an object. |
| [Notify](operations/server/notify.md) | all | The server says that attributes of an object changed. |
| [Query](operations/server/query.md) | all | The server asks what the client supports. |
| [Discover Versions](operations/server/discover-versions.md) | all | The server asks which KMIP versions the client speaks. |
| [Set Endpoint Role](operations/server/set-endpoint-role.md) | all | The server gives the client back its role. |

<!-- /generated -->

## What is the same in every operation

- **A required field that was left out**: the compiler does not see it. The
  library does, before sending: `client.Create(ctx,
  &kmipkit.CreateRequest{})` returns `KMIPKit: ObjectType: is required`,
  which names the field of the request. The page of each operation marks
  the required fields, and `go doc` of each request type says what each
  field is.
- **An operation that the KMIP version of the connection does not have** is
  refused before anything is sent, with an `*Error` whose `NotInVersion` is
  true ([versioning.md](../versioning.md)).
- **An operation that the server does not have** is refused by the server
  (`StatusServer`, reason `ResultReasonOperationNotSupported`).
  [Query](operations/query.md) says which ones it has.

This page is complete by construction: a test of the binding
(`TestDocumentationLists`) fails if a method is missing from it.

## What only a server sends

*Put* and *Notify* go from the server to the client. A program receives
them with a `Handler` ([answering the server](server-requests.md)). The two
methods exist for a program that plays the server's part, as the tests of
the binding and of a listener do:

| Method | Operation | KMIP | Usually needs |
|---|---|---|---|
| `Put` | [*Put*](operations/server/put.md) | all | `UniqueIdentifier`, `PutFunction`, `Object` |
| `Notify` | [*Notify*](operations/server/notify.md) | all | `UniqueIdentifier`, `Attributes` |

```go
func playTheServer(ctx context.Context, toTheClient *kmipkit.Client, key kmipkit.ID, object *kmipkit.Item) error {
	if _, err := toTheClient.Put(ctx, &kmipkit.PutRequest{
		UniqueIdentifier: key, PutFunction: kmipkit.PutFunctionNew, Object: object,
	}); err != nil {
		return err
	}
	_, err := toTheClient.Notify(ctx, &kmipkit.NotifyRequest{
		UniqueIdentifier: key,
		Attributes:       kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive)),
	})
	return err
}
```

## Not methods named after an operation

| | How |
|---|---|
| Several requests in one message | `kmipkit.NewBatch()`, `client.SendBatch` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.Retire(ctx, id, reason)`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless it is compromised), *Destroy*, each in a message of its own ([Destroy](operations/destroy.md#advanced-example)) |
| Any request, with the response to fill | `client.Send(ctx, request, response)` ([requests](requests.md#sending-any-request-send)) |
| Any request with `CallOptions` (asynchronous indicator, vendor fields) | `client.SendWith(ctx, request, response, options)` ([more than the fields](requests.md#more-than-the-fields-calloptions)) |
| A response the library does not read into a struct | `client.SendRaw(ctx, request, options)`, `pool.SendRaw` and `pool.GoRaw` of an `AsyncPool` ([requests](requests.md#payloads-the-library-does-not-read)) |
| A payload you write yourself, for an operation of KMIP or of a vendor | `client.SendOperation(ctx, number, fields, options)`, `pool.SendOperation` and `pool.GoOperation` ([requests](requests.md#a-payload-you-write-yourself)) |
| A whole message already encoded | `client.Exchange(ctx, message, options)`, `pool.Exchange` and `pool.GoExchange` ([requests](requests.md#a-message-already-encoded)) |
| A check or a preview without sending | `client.ValidateRequest(request, options)`, `client.PreviewRequest(request, options)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The key of a managed object as bytes | `kmipkit.ObjectKeyBytes(object, client.Version())` ([keys](keys.md#importing-and-exporting-keys)) |
| An identifier inside an item, typed for the connection's version | `kmipkit.UniqueIdentifierItem(tag, text, client.Version())` ([items](requests.md#items-any-structure-of-kmip)) |
| Answering what a server sends | `client.Serve(handler)`, `kmipkit.Listen`, `kmipkit.Respond` ([answering the server](server-requests.md)) |
