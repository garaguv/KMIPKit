# Every operation

Part of the [Node.js guide](../node.md). Each of the 66 operations of KMIP
2.0, 2.1 and 3.0 is a method of `Client`. It takes the fields of the request,
sends it, and gives a promise of the response:

```ts
import { KeyPurpose } from 'kmipkit';

const created = await client.createAesKey(256, KeyPurpose.ENCRYPT, { name: 'backups' });
console.log('created', created.uniqueIdentifier);
```

Each operation has a page, with a basic example, an advanced one, and the
fields of its request and its response. The tables below have them all, by
what they are for. What they do not say is the same for every operation, and
it is [after them](#what-every-operation-has).

<!-- generated: index -->

## Making and storing objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create](operations/create.md) | `client.create` | all | Makes a symmetric key, or a secret, on the server. |
| [Create Key Pair](operations/create-key-pair.md) | `client.createKeyPair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `client.register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `client.import` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
| [Derive Key](operations/derive-key.md) | `client.deriveKey` | all | Makes a key or a secret from others the server has. |
| [Create Split Key](operations/create-split-key.md) | `client.createSplitKey` | all | Makes a key in parts, or splits one the server has. |
| [Join Split Key](operations/join-split-key.md) | `client.joinSplitKey` | all | Rebuilds a key or a secret from its parts. |

## Reading and finding objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get](operations/get.md) | `client.get` | all | Returns an object, with its key, in the clear or wrapped. |
| [Export](operations/export.md) | `client.export` | all | Returns an object with all its attributes, to move it to another server. |
| [Locate](operations/locate.md) | `client.locate` | all | Finds the objects whose attributes match. |
| [Check](operations/check.md) | `client.check` | all | Asks whether an object may be used in a given way, without using it. |

## Life of an object

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Activate](operations/activate.md) | `client.activate` | all | Lets an object be used. |
| [Revoke](operations/revoke.md) | `client.revoke` | all | Takes an object out of use, with the reason. |
| [Deactivate](operations/deactivate.md) | `client.deactivate` | 3.0 | Ends the use of an object that is not compromised. |
| [Destroy](operations/destroy.md) | `client.destroy` | all | Destroys the key of an object; its attributes stay. |
| [Obliterate](operations/obliterate.md) | `client.obliterate` | 3.0 | Removes an object and everything the server knew of it. |
| [Archive](operations/archive.md) | `client.archive` | all | Tells the server that an object may be moved to slower storage. |
| [Recover](operations/recover.md) | `client.recover` | all | Brings an archived object back. |
| [Re-key](operations/re-key.md) | `client.reKey` | all | Replaces a symmetric key with a new one that has its attributes. |
| [Re-key Key Pair](operations/re-key-key-pair.md) | `client.reKeyKeyPair` | all | Replaces a key pair with a new one that has its attributes. |
| [Obtain Lease](operations/obtain-lease.md) | `client.obtainLease` | all | Asks for how long a copy of an object may be used. |
| [Get Usage Allocation](operations/get-usage-allocation.md) | `client.getUsageAllocation` | all | Reserves part of what a key may still be used for. |

## Attributes

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get Attributes](operations/get-attributes.md) | `client.getAttributes` | all | Returns attributes of an object. |
| [Get Attribute List](operations/get-attribute-list.md) | `client.getAttributeList` | all | Returns which attributes an object has, without their values. |
| [Add Attribute](operations/add-attribute.md) | `client.addAttribute` | all | Gives an object an attribute it does not have, or one more value. |
| [Set Attribute](operations/set-attribute.md) | `client.setAttribute` | all | Sets an attribute that has one value, whether or not it had one. |
| [Modify Attribute](operations/modify-attribute.md) | `client.modifyAttribute` | all | Changes one value of an attribute. |
| [Delete Attribute](operations/delete-attribute.md) | `client.deleteAttribute` | all | Removes an attribute, or one of its values. |
| [Adjust Attribute](operations/adjust-attribute.md) | `client.adjustAttribute` | all | Adds to, subtracts from or negates an attribute, without reading it. |

## Cryptography on the server

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Encrypt](operations/encrypt.md) | `client.encrypt` | all | Encrypts data with a key that stays on the server. |
| [Decrypt](operations/decrypt.md) | `client.decrypt` | all | Decrypts data with a key that stays on the server. |
| [Sign](operations/sign.md) | `client.sign` | all | Signs data with a private key that stays on the server. |
| [Signature Verify](operations/signature-verify.md) | `client.signatureVerify` | all | Checks a signature with a public key of the server. |
| [MAC](operations/mac.md) | `client.mac` | all | Computes a message authentication code with a key of the server. |
| [MAC Verify](operations/mac-verify.md) | `client.macVerify` | all | Checks a message authentication code with a key of the server. |
| [Hash](operations/hash.md) | `client.hash` | all | Computes a digest on the server. |
| [Encapsulate](operations/encapsulate.md) | `client.encapsulate` | 3.0 | Makes a secret that only the holder of a private key can recover. |
| [Decapsulate](operations/decapsulate.md) | `client.decapsulate` | 3.0 | Recovers a secret that was encapsulated for a private key. |
| [RNG Retrieve](operations/rng-retrieve.md) | `client.rngRetrieve` | all | Returns random bytes of the server. |
| [RNG Seed](operations/rng-seed.md) | `client.rngSeed` | all | Gives the server's random generator more seed. |

## Certificates

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Certify](operations/certify.md) | `client.certify` | all | Issues a certificate for a public key. |
| [Re-certify](operations/re-certify.md) | `client.reCertify` | all | Renews a certificate, for the same key. |
| [Validate](operations/validate.md) | `client.validate` | all | Checks a chain of certificates. |
| [Re-Provision](operations/re-provision.md) | `client.reProvision` | all | Replaces the certificate this client authenticates with. |

## The server and the session

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Discover Versions](operations/discover-versions.md) | `client.discoverVersions` | all | Asks which KMIP versions the server speaks. |
| [Query](operations/query.md) | `client.query` | all | Asks what the server supports and who it is. |
| [Ping](operations/ping.md) | `client.ping` | 2.1, 3.0 | Checks that the server answers. |
| [Log](operations/log.md) | `client.log` | all | Writes a message in the server's log. |
| [Login](operations/login.md) | `client.login` | all | Gets a ticket to authenticate later requests with. |
| [Delegated Login](operations/delegated-login.md) | `client.delegatedLogin` | all | Gets a ticket for somebody else, for only some operations. |
| [Logout](operations/logout.md) | `client.logout` | all | Ends a ticket. |
| [Set Endpoint Role](operations/set-endpoint-role.md) | `client.setEndpointRole` | all | Exchanges the roles of client and server on this connection. |
| [Get Constraints](operations/get-constraints.md) | `client.getConstraints` | 2.1, 3.0 | Asks what limits the server puts on the attributes of new objects. |
| [Set Constraints](operations/set-constraints.md) | `client.setConstraints` | 2.1, 3.0 | Replaces the limits on the attributes of new objects. |
| [Set Defaults](operations/set-defaults.md) | `client.setDefaults` | 2.1, 3.0 | Replaces the attributes new objects get when the client gives none. |
| [PKCS#11](operations/pkcs11.md) | `client.pkcs11` | all | Calls a function of PKCS#11 on the server. |
| [Interop](operations/interop.md) | `client.interop` | all | Tells a server under test where a test case begins and ends. |

## Requests answered later

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Poll](operations/poll.md) | `client.poll` | all | Asks for the result of a request the server is still doing. |
| [Cancel](operations/cancel.md) | `client.cancel` | all | Asks the server to stop a request it is still doing. |
| [Process](operations/process.md) | `client.process` | 2.1, 3.0 | Asks the server to finish a pending request now. |
| [Query Asynchronous Requests](operations/query-asynchronous-requests.md) | `client.queryAsynchronousRequests` | 2.1, 3.0 | Lists the requests the server has not finished, or nobody has collected. |

## Users, groups and credentials

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create User](operations/create-user.md) | `client.createUser` | 3.0 | Makes a user of the server. |
| [Create Group](operations/create-group.md) | `client.createGroup` | 3.0 | Makes a group. |
| [Create Credential](operations/create-credential.md) | `client.createCredential` | 3.0 | Stores what a user authenticates with. |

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

## What every operation has

- **A method of `Client`**, with the name of the operation in camel case
  (`reKey`, `getAttributes`). Besides the fields of the request it takes
  `call` ([`Call`](requests.md#more-than-the-fields-call)).
- **The same method of `AsyncPool`**: `await pool.get(...)`
  ([pools](concurrency.md)).
- **A method of `Batch`** with the same name and arguments, which adds the
  request and returns its `Receipt` ([batches](batches.md)).
- **A request class and a response class** (`CreateRequest` and
  `CreateResponse` for *Create*), whose declarations say what each field is.
  `client.send(request)` sends a request built beforehand
  ([requests](requests.md#requests-as-objects)).
- **A function that gives the request without sending it**, for the 24
  methods of the shortcuts ([below](#arguments)): named after the method with
  `Request` (`getRequest(key)`), with the same arguments. For the others, the
  request class is that.

## Arguments

Most methods take one object with the fields of the request. These 22, the
ones used most, take the first ones before it ([shortcuts](shortcuts.md)):

| Methods | First arguments |
|---|---|
| `create` | `objectType` |
| `createKeyPair` | `algorithm`, `length` |
| `register` | `object` |
| `locate` | none |
| `get`, `getAttributes`, `activate`, `destroy`, `reKey`, `certify` | `uniqueIdentifier` |
| `reKeyKeyPair` | `privateKeyUniqueIdentifier` |
| `revoke` | `uniqueIdentifier`, `revocationReason` |
| `addAttribute`, `setAttribute`, `modifyAttribute` | `uniqueIdentifier`, `newAttribute` |
| `deleteAttribute` | `uniqueIdentifier`, `attributeReference` |
| `encrypt`, `decrypt`, `sign`, `mac` | `uniqueIdentifier`, `data` |
| `signatureVerify` | `uniqueIdentifier`, `data`, `signatureData` |
| `macVerify` | `uniqueIdentifier`, `data`, `macData` |

*Create* has two more methods: `createSymmetricKey(algorithm, length, purpose)` and
`createAesKey(length, purpose)`. These two, `create`, `createKeyPair`, `register`,
`reKey`, `certify` and `locate` take `name`; the ones that create or
register take `usage` too ([what they fill](shortcuts.md#what-a-shortcut-fills)).

Every other field may be left out, or be `null` or `undefined`: they are the
same. What KMIP requires is checked by the library before the request is
sent, in the version of the connection. A field the request does not have is
a `TypeError`, not ignored.

## What a server has

- **An operation that the KMIP version of the connection does not have** is
  refused before anything is sent. The column *KMIP* of the tables says which
  versions have it, from the tables of the specification in `spec/`.
- **An operation that the server does not have** is refused by the server:
  none of the servers tested has all of them. *[Query](operations/query.md)*
  with `QueryFunction.QUERY_OPERATIONS` asks it, and the
  [verification battery](../../verifications/runners/node/README.md) tries them.

## Not operations

| | How |
|---|---|
| Several requests in one message | `batch.send()` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(uniqueIdentifier, reason)`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless it is compromised), *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object)) |
| A request built beforehand, with a `Call` (asynchronous indicator, vendor fields, the settings of that request) | `client.send(request, call)` ([requests](requests.md#requests-as-objects)) |
| A response the library does not read into a class | `client.sendRaw(request)`, `pool.sendRaw(request)` ([diagnostics](diagnostics.md#the-raw-message)) |
| A payload you write yourself, for an operation of KMIP or of a vendor | `client.sendOperation(number, fields)`, also on an `AsyncPool` ([requests](requests.md#a-payload-you-write-yourself)) |
| A whole message already encoded | `client.exchange(message)`, also on an `AsyncPool` ([requests](requests.md#a-message-already-encoded)) |
| A check or a preview without sending | `client.validateRequest(request)`, `client.previewRequest(request)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| Answering what a server sends | `client.serve(handler)`, a listener ([answering the server](server-requests.md)) |
