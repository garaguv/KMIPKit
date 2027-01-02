# Every operation

Part of the [Python guide](../python.md). Each of the 66 operations of KMIP
2.0, 2.1 and 3.0 is a method of `Client`. It takes the fields of the request
as arguments, sends it, and returns the response:

```python
from kmipkit.constants import KeyPurpose

created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")
print("created", created.unique_identifier)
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
| [Create Key Pair](operations/create-key-pair.md) | `client.create_key_pair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `client.register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `client.import_` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
| [Derive Key](operations/derive-key.md) | `client.derive_key` | all | Makes a key or a secret from others the server has. |
| [Create Split Key](operations/create-split-key.md) | `client.create_split_key` | all | Makes a key in parts, or splits one the server has. |
| [Join Split Key](operations/join-split-key.md) | `client.join_split_key` | all | Rebuilds a key or a secret from its parts. |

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
| [Re-key](operations/re-key.md) | `client.re_key` | all | Replaces a symmetric key with a new one that has its attributes. |
| [Re-key Key Pair](operations/re-key-key-pair.md) | `client.re_key_key_pair` | all | Replaces a key pair with a new one that has its attributes. |
| [Obtain Lease](operations/obtain-lease.md) | `client.obtain_lease` | all | Asks for how long a copy of an object may be used. |
| [Get Usage Allocation](operations/get-usage-allocation.md) | `client.get_usage_allocation` | all | Reserves part of what a key may still be used for. |

## Attributes

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Get Attributes](operations/get-attributes.md) | `client.get_attributes` | all | Returns attributes of an object. |
| [Get Attribute List](operations/get-attribute-list.md) | `client.get_attribute_list` | all | Returns which attributes an object has, without their values. |
| [Add Attribute](operations/add-attribute.md) | `client.add_attribute` | all | Gives an object an attribute it does not have, or one more value. |
| [Set Attribute](operations/set-attribute.md) | `client.set_attribute` | all | Sets an attribute that has one value, whether or not it had one. |
| [Modify Attribute](operations/modify-attribute.md) | `client.modify_attribute` | all | Changes one value of an attribute. |
| [Delete Attribute](operations/delete-attribute.md) | `client.delete_attribute` | all | Removes an attribute, or one of its values. |
| [Adjust Attribute](operations/adjust-attribute.md) | `client.adjust_attribute` | all | Adds to, subtracts from or negates an attribute, without reading it. |

## Cryptography on the server

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Encrypt](operations/encrypt.md) | `client.encrypt` | all | Encrypts data with a key that stays on the server. |
| [Decrypt](operations/decrypt.md) | `client.decrypt` | all | Decrypts data with a key that stays on the server. |
| [Sign](operations/sign.md) | `client.sign` | all | Signs data with a private key that stays on the server. |
| [Signature Verify](operations/signature-verify.md) | `client.signature_verify` | all | Checks a signature with a public key of the server. |
| [MAC](operations/mac.md) | `client.mac` | all | Computes a message authentication code with a key of the server. |
| [MAC Verify](operations/mac-verify.md) | `client.mac_verify` | all | Checks a message authentication code with a key of the server. |
| [Hash](operations/hash.md) | `client.hash` | all | Computes a digest on the server. |
| [Encapsulate](operations/encapsulate.md) | `client.encapsulate` | 3.0 | Makes a secret that only the holder of a private key can recover. |
| [Decapsulate](operations/decapsulate.md) | `client.decapsulate` | 3.0 | Recovers a secret that was encapsulated for a private key. |
| [RNG Retrieve](operations/rng-retrieve.md) | `client.rng_retrieve` | all | Returns random bytes of the server. |
| [RNG Seed](operations/rng-seed.md) | `client.rng_seed` | all | Gives the server's random generator more seed. |

## Certificates

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Certify](operations/certify.md) | `client.certify` | all | Issues a certificate for a public key. |
| [Re-certify](operations/re-certify.md) | `client.re_certify` | all | Renews a certificate, for the same key. |
| [Validate](operations/validate.md) | `client.validate` | all | Checks a chain of certificates. |
| [Re-Provision](operations/re-provision.md) | `client.re_provision` | all | Replaces the certificate this client authenticates with. |

## The server and the session

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Discover Versions](operations/discover-versions.md) | `client.discover_versions` | all | Asks which KMIP versions the server speaks. |
| [Query](operations/query.md) | `client.query` | all | Asks what the server supports and who it is. |
| [Ping](operations/ping.md) | `client.ping` | 2.1, 3.0 | Checks that the server answers. |
| [Log](operations/log.md) | `client.log` | all | Writes a message in the server's log. |
| [Login](operations/login.md) | `client.login` | all | Gets a ticket to authenticate later requests with. |
| [Delegated Login](operations/delegated-login.md) | `client.delegated_login` | all | Gets a ticket for somebody else, for only some operations. |
| [Logout](operations/logout.md) | `client.logout` | all | Ends a ticket. |
| [Set Endpoint Role](operations/set-endpoint-role.md) | `client.set_endpoint_role` | all | Exchanges the roles of client and server on this connection. |
| [Get Constraints](operations/get-constraints.md) | `client.get_constraints` | 2.1, 3.0 | Asks what limits the server puts on the attributes of new objects. |
| [Set Constraints](operations/set-constraints.md) | `client.set_constraints` | 2.1, 3.0 | Replaces the limits on the attributes of new objects. |
| [Set Defaults](operations/set-defaults.md) | `client.set_defaults` | 2.1, 3.0 | Replaces the attributes new objects get when the client gives none. |
| [PKCS#11](operations/pkcs11.md) | `client.pkcs11` | all | Calls a function of PKCS#11 on the server. |
| [Interop](operations/interop.md) | `client.interop` | all | Tells a server under test where a test case begins and ends. |

## Requests answered later

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Poll](operations/poll.md) | `client.poll` | all | Asks for the result of a request the server is still doing. |
| [Cancel](operations/cancel.md) | `client.cancel` | all | Asks the server to stop a request it is still doing. |
| [Process](operations/process.md) | `client.process` | 2.1, 3.0 | Asks the server to finish a pending request now. |
| [Query Asynchronous Requests](operations/query-asynchronous-requests.md) | `client.query_asynchronous_requests` | 2.1, 3.0 | Lists the requests the server has not finished, or nobody has collected. |

## Users, groups and credentials

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create User](operations/create-user.md) | `client.create_user` | 3.0 | Makes a user of the server. |
| [Create Group](operations/create-group.md) | `client.create_group` | 3.0 | Makes a group. |
| [Create Credential](operations/create-credential.md) | `client.create_credential` | 3.0 | Stores what a user authenticates with. |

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

- **A method of `Client`**, with the name of the operation in lower case and
  `_` between the words (`import_` ends in `_`, because `import` is a keyword
  of Python). Besides the fields of the request it takes `call=`
  ([`Call`](requests.md#more-than-the-fields-call)).
- **A coroutine of `AsyncPool`** with the same name and arguments:
  `await pool.get(...)` ([concurrency](concurrency.md)).
- **A method of `Batch`** with the same name and arguments, which adds the
  request and returns its `Receipt` ([batches](batches.md)).
- **A request class and a response class** in `kmipkit.operations`
  (`CreateRequest` and `CreateResponse` for *Create*), whose docstrings say
  what each field is. `client.send(request)` sends a request built beforehand
  ([requests](requests.md#requests-as-objects)).
- **A function of `kmipkit.operations`**, for the 24 methods of the
  shortcuts ([below](#arguments)): named after the method with
  `_request`, with the same arguments, it returns the request without
  sending it (`operations.get_request(key)`). For the others, the request
  class is that.

## Arguments

Most methods take the fields of the request by name only. These 22, the ones
used most, also take the first ones by position ([shortcuts](shortcuts.md)):

| Methods | First arguments |
|---|---|
| `create` | `object_type` |
| `create_key_pair` | `algorithm`, `length` |
| `register` | `object` |
| `locate` | none |
| `get`, `get_attributes`, `activate`, `destroy`, `re_key`, `certify` | `unique_identifier` |
| `re_key_key_pair` | `private_key_unique_identifier` |
| `revoke` | `unique_identifier`, `revocation_reason` |
| `add_attribute`, `set_attribute`, `modify_attribute` | `unique_identifier`, `new_attribute` |
| `delete_attribute` | `unique_identifier`, `attribute_reference` |
| `encrypt`, `decrypt`, `sign`, `mac` | `unique_identifier`, `data` |
| `signature_verify` | `unique_identifier`, `data`, `signature_data` |
| `mac_verify` | `unique_identifier`, `data`, `mac_data` |

*Create* has two more methods: `create_symmetric_key(algorithm, length, purpose)` and
`create_aes_key(length, purpose)`. These two, `create`, `create_key_pair`, `register`,
`re_key`, `certify` and `locate` take `name=`; the ones that create or
register take `usage=` too, and for `create_key_pair` each of the two is a
pair, private then public ([what they fill](shortcuts.md#what-a-shortcut-fills)).

Every other argument is optional in Python, and one that is not given is
`None`, or `0` for an enumeration. What KMIP requires is checked by the
library before the request is sent, in the version of the connection.

## What a server has

- **An operation that the KMIP version of the connection does not have** is
  refused before anything is sent. The column *KMIP* of the tables says which
  versions have it, from the tables of the specification in `spec/`.
- **An operation that the server does not have** is refused by the server,
  and most servers have only a part of them.
  `client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])` asks it
  ([Query](operations/query.md)), and the
  [verification battery](../../verifications/runners/python/README.md) tries them.

## Not operations

| | How |
|---|---|
| Several requests in one message | `batch.send()` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(unique_identifier, reason.to_item())`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless it is compromised), *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object)) |
| A request built beforehand, with a `Call` (asynchronous indicator, vendor fields, the settings of that request) | `client.send(request, call=...)` ([requests](requests.md#requests-as-objects)) |
| A response the library does not read into a class | `client.send_raw(request)`, `await pool.send_raw(request)` ([diagnostics](diagnostics.md#the-raw-message)) |
| A payload you write yourself, for an operation of KMIP or of a vendor | `client.send_operation(number, fields)`, `await pool.send_operation(...)` ([requests](requests.md#a-payload-you-write-yourself)) |
| A whole message already encoded | `client.exchange(message)`, `await pool.exchange(...)` ([requests](requests.md#a-message-already-encoded)) |
| A check or a preview without sending | `client.validate_request(request)`, `client.preview_request(request)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| Answering what a server sends | `client.serve(handler)`, a listener ([answering the server](server-requests.md)) |
