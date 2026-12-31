# Every operation

Part of the [Java guide](../java.md). KMIP has an operation for each thing a
client asks of a server. Each one has a page here, with a basic and an
advanced example, its fields and what can go wrong.

Every operation is a method of `Client` that takes its request and returns
its response: *Create* is `client.create(new CreateRequest()...)`, which
returns a `CreateResponse`. The ones programs use most also start with a
[shortcut](shortcuts.md), which fills the request and ends with `.send()`:

```java
// The request form: every operation has it.
QueryResponse server = client.query(new QueryRequest()
    .queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
System.out.println(server.vendorIdentification());

// A shortcut.
CreateResponse created = client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").send();
System.out.println(created.uniqueIdentifier().text());
```

Both throw a `KmipException` if it does not go well ([errors](errors.md)).
`AsyncPool` has the same methods, each returning a `CompletableFuture` of
the same response ([the asynchronous
pool](concurrency.md#without-blocking-the-asynchronous-pool)).

In the tables, *KMIP* is the versions that have the operation. One that the
version of the connection does not have is refused before anything is sent,
with a `KmipException` whose `isNotInVersion()` is true
([versioning.md](../versioning.md)). One that the server does not have is
refused by the server (kind `SERVER`, reason *Operation Not Supported*).

<!-- generated: index -->

## Making and storing objects

| Operation | Call | KMIP | What it does |
|---|---|---|---|
| [Create](operations/create.md) | `client.create` | all | Makes a symmetric key, or a secret, on the server. |
| [Create Key Pair](operations/create-key-pair.md) | `client.createKeyPair` | all | Makes a public and a private key on the server. |
| [Register](operations/register.md) | `client.register` | all | Stores on the server an object the program already has. |
| [Import](operations/import.md) | `client.import_` | all | Stores an object with its identifier and all its attributes, as they were in another server. |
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

## Every call in one place

One line for each operation, in the request form, with the fields it
usually needs. The comment names the operation and, in parentheses, the
KMIP versions that have it when they are not all three.

This page is complete by construction: a test of the binding (`GuideTest`)
fails if a method of `Operations`, the interface of these methods, is
missing from it, and compiles every block of it and of the page of each
operation.

The setters of a request are the fields of the specification. The compiler
does not see a required field that was left out; the library does, before
sending: `client.create(new CreateRequest())` throws a
`KmipException` of the kind `INVALID_ARGUMENT` that says
`objectType: is required`, the name of the setter that was not called.

In the fragments, `key`, `privateKey`, `publicKey` and `certificate` are
identifiers (`String`), `data` and `signature` are `byte[]`, and `client` is
a connected `Client`, as in the [rest of the guide](../java.md#how-calls-work).

### Objects and certificates

```java
Attributes aes = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256);
Attributes rsa = new Attributes()
    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
    .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048);
Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);

Item object = client.get(new GetRequest().uniqueIdentifier(key)).object();      // Get
client.create(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(aes));   // Create
client.createKeyPair(new CreateKeyPairRequest().commonAttributes(rsa));         // Create Key Pair
client.register(new RegisterRequest().objectType(ObjectType.SYMMETRIC_KEY).object(object)); // Register
client.import_(new ImportRequest()                                              // Import
    .uniqueIdentifier(key).objectType(ObjectType.SYMMETRIC_KEY).object(object));
client.export(new ExportRequest().uniqueIdentifier(key));                       // Export
client.locate(new LocateRequest().attributes(new Attributes().addName("backups")));        // Locate
client.check(new CheckRequest().uniqueIdentifier(key));                         // Check
client.activate(new ActivateRequest().uniqueIdentifier(key));                   // Activate
client.revoke(new RevokeRequest().uniqueIdentifier(key).revocationReason(reason));          // Revoke
client.deactivate(new DeactivateRequest().uniqueIdentifier(key));               // Deactivate (3.0)
client.destroy(new DestroyRequest().uniqueIdentifier(key));                     // Destroy
client.obliterate(new ObliterateRequest().uniqueIdentifier(key));               // Obliterate (3.0)
client.archive(new ArchiveRequest().uniqueIdentifier(key));                     // Archive
client.recover(new RecoverRequest().uniqueIdentifier(key));                     // Recover
client.obtainLease(new ObtainLeaseRequest().uniqueIdentifier(key));             // Obtain Lease
client.getUsageAllocation(new GetUsageAllocationRequest()                       // Get Usage Allocation
    .uniqueIdentifier(key).usageLimitsCount(1000));
client.reKey(new ReKeyRequest().uniqueIdentifier(key));                         // Re-key
client.reKeyKeyPair(new ReKeyKeyPairRequest().privateKeyUniqueIdentifier(privateKey));     // Re-key Key Pair
client.deriveKey(new DeriveKeyRequest()                                         // Derive Key
    .objectType(ObjectType.SYMMETRIC_KEY)
    .uniqueIdentifiers(List.of(Id.of(key)))
    .derivationMethod(DerivationMethod.HMAC)
    .derivationParameters(Item.structure(Tag.DERIVATION_PARAMETERS))
    .attributes(aes));
client.createSplitKey(new CreateSplitKeyRequest()                               // Create Split Key: 5 parts, any 3 rebuild it
    .objectType(ObjectType.SPLIT_KEY)
    .splitKeyParts(5).splitKeyThreshold(3).splitKeyMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8)
    .attributes(aes));
client.joinSplitKey(new JoinSplitKeyRequest()                                   // Join Split Key
    .objectType(ObjectType.SYMMETRIC_KEY).uniqueIdentifiers(List.of(Id.of(key))));
client.certify(new CertifyRequest().uniqueIdentifier(publicKey));               // Certify
client.reCertify(new ReCertifyRequest().uniqueIdentifier(certificate));         // Re-certify
client.validate(new ValidateRequest().uniqueIdentifiers(List.of(Id.of(certificate))));     // Validate
client.reProvision(new ReProvisionRequest());                                   // Re-Provision
client.createUser(new CreateUserRequest().attributes(new Attributes().addName("ana")));    // Create User (3.0)
client.createGroup(new CreateGroupRequest().attributes(new Attributes().addName("ops")));  // Create Group (3.0)
client.createCredential(new CreateCredentialRequest()                           // Create Credential (3.0)
    .credentialType(CredentialType.PASSWORD)
    .credential(Item.structure(Tag.PASSWORD_CREDENTIAL,
        Item.text(Tag.PASSWORD, System.getenv("NEW_USER_PASSWORD")))));
```

Guides: [keys, certificates and attributes](keys.md);
[importing and exporting keys](keys.md#importing-and-exporting-keys) for *Register*,
*Export* and *Import*.

### Attributes of an object

```java
client.getAttributes(new GetAttributesRequest().uniqueIdentifier(key));         // Get Attributes
client.getAttributeList(new GetAttributeListRequest().uniqueIdentifier(key));   // Get Attribute List
client.addAttribute(new AddAttributeRequest()                                   // Add Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "first")));
client.setAttribute(new SetAttributeRequest()                                   // Set Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "only")));
client.modifyAttribute(new ModifyAttributeRequest()                             // Modify Attribute
    .uniqueIdentifier(key).newAttribute(Item.text(Tag.COMMENT, "other")));
client.deleteAttribute(new DeleteAttributeRequest()                             // Delete Attribute
    .uniqueIdentifier(key).attributeReference(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.COMMENT)));
client.adjustAttribute(new AdjustAttributeRequest()                             // Adjust Attribute
    .uniqueIdentifier(key)
    .attributeReference(Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.PROTECTION_PERIOD))
    .adjustmentType(AdjustmentType.INCREMENT));
```

Guide: [attributes](keys.md#attributes).

### Encryption, signatures, random bytes

```java
Item parameters = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256).item();

client.encrypt(new EncryptRequest().uniqueIdentifier(key).data(data));          // Encrypt
client.decrypt(new DecryptRequest().uniqueIdentifier(key).data(data));          // Decrypt
client.sign(new SignRequest().uniqueIdentifier(privateKey).data(data));         // Sign
client.signatureVerify(new SignatureVerifyRequest()                             // Signature Verify
    .uniqueIdentifier(publicKey).data(data).signatureData(signature));
client.mac(new MacRequest().uniqueIdentifier(key).data(data));                  // MAC
client.macVerify(new MacVerifyRequest().uniqueIdentifier(key).data(data).macData(signature));  // MAC Verify
client.hash(new HashRequest().cryptographicParameters(parameters).data(data));  // Hash
client.rngRetrieve(new RngRetrieveRequest().dataLength(32));                    // RNG Retrieve
client.rngSeed(new RngSeedRequest().data(data));                                // RNG Seed
client.encapsulate(new EncapsulateRequest().uniqueIdentifier(publicKey));       // Encapsulate (3.0)
client.decapsulate(new DecapsulateRequest().uniqueIdentifier(privateKey).data(data));         // Decapsulate (3.0)
```

Guide: [cryptography on the server](cryptography.md).

### The server, sessions and pending requests

```java
byte[] correlation = new byte[8];          // what a PENDING error gave: error.correlationValue()
Item ticket = client.login(new LoginRequest()).ticket();                        // Login

client.discoverVersions(new DiscoverVersionsRequest());                         // Discover Versions (ProtocolVersion reads the answer)
client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));  // Query
client.ping(new PingRequest());                                                 // Ping (2.1, 3.0)
client.log(new LogRequest().logMessage("a message for the server's log"));      // Log
client.delegatedLogin(new DelegatedLoginRequest().rights(Item.structure(Tag.RIGHTS)));     // Delegated Login
client.logout(new LogoutRequest().ticket(ticket));                              // Logout
client.setDefaults(new SetDefaultsRequest());                                   // Set Defaults (2.1, 3.0)
client.setConstraints(new SetConstraintsRequest());                             // Set Constraints (2.1, 3.0)
client.getConstraints(new GetConstraintsRequest());                             // Get Constraints (2.1, 3.0)
client.poll(new PollRequest().asynchronousCorrelationValue(correlation));       // Poll
client.cancel(new CancelRequest().asynchronousCorrelationValue(correlation));   // Cancel
client.process(new ProcessRequest().asynchronousCorrelationValue(correlation)); // Process (2.1, 3.0)
client.queryAsynchronousRequests(new QueryAsynchronousRequestsRequest());       // Query Asynchronous Requests (2.1, 3.0)
client.setEndpointRole(new SetEndpointRoleRequest().endpointRole(EndpointRole.SERVER));    // Set Endpoint Role
client.pkcs11(new Pkcs11Request().function(Pkcs11Function.C_INITIALIZE));       // PKCS#11; the number of the function, from 1
client.interop(new InteropRequest()                                             // Interop
    .interopFunction(InteropFunction.BEGIN).interopIdentifier("TC-1"));
```

Guides: [what the server supports](connecting.md#what-the-server-supports),
[asynchronous operations](batches.md#asynchronous-operations),
[another credential](connecting.md#user-names-passwords-and-other-credentials)
for the ticket of *Login*. `client.serve(handler)` sends *Set Endpoint
Role* itself ([answering the server](server-requests.md#answering-on-the-clients-connection)).

### Put and Notify

*Put* and *Notify* go from the server to the client. A program receives
them with a `Handler` ([answering the server](server-requests.md)). The
two methods exist for a program that plays the server's part, as the tests
of the binding and of a listener do:

```java
client.put(new PutRequest()                                                     // Put
    .uniqueIdentifier(key).putFunction(PutFunction.NEW)
    .object(client.get(new GetRequest().uniqueIdentifier(key)).object()));
client.notify(new NotifyRequest()                                               // Notify
    .uniqueIdentifier(key).attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE)));
```

## Not methods of `Operations`

| | How |
|---|---|
| A request started from what it always needs, as in Rust | `client.createAesKey(256, KeyPurpose.ENCRYPT)`, `client.get(key)`... and `.send()` ([shortcuts](shortcuts.md)) |
| Several requests in one message | `client.batch()` ([batches](batches.md)) |
| Taking an object out of use whatever its state | `client.retire(id, reason).send()`: *Get Attributes*, *Revoke* if Active (*Deactivate* in KMIP 3.0, unless it is compromised), *Destroy*, each in a message of its own ([shortcuts](shortcuts.md#retiring-an-object)) |
| Any request, with a `Call` (asynchronous indicator, vendor fields, the settings of that request) | `client.send(request, call)` ([a call](requests.md#more-than-the-fields-a-call)) |
| A response the library does not read into a record | `client.sendRaw(request)` or `sendRaw(request, call)`, the same of an `AsyncPool` ([requests](requests.md#payloads-the-library-does-not-read)) |
| A payload you write yourself, for an operation of KMIP or of a vendor | `client.sendOperation(number, fields)`, the same of an `AsyncPool` ([requests](requests.md#a-payload-you-write-yourself)) |
| A whole message already encoded | `client.exchange(message)`, the same of an `AsyncPool` ([requests](requests.md#a-message-already-encoded)) |
| A check or a preview without sending | `client.validateRequest(request)`, `client.previewRequest(request)` ([diagnostics](diagnostics.md#checking-and-previewing-a-request)) |
| The key of a managed object as bytes | `client.keyBytes(object)` ([keys](keys.md#importing-and-exporting-keys)) |
| An identifier inside an item, typed for the connection's version | `client.uniqueIdentifier(tag, text)` ([items](requests.md#items-any-structure-of-kmip)) |
