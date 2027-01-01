# Shortcuts: the Rust calls in Java

Part of the [Java guide](../java.md). The Rust client starts a request with
a method that takes what the operation always needs, and adds the rest with
methods of what it returns. `Client` and `AsyncPool` have the same
shortcuts, with the same names in Java's case
([decision 0028](../decisions/0028-shortcuts-in-every-binding.md)):

```java
CreateResponse created = client
    .createAesKey(256, KeyPurpose.ENCRYPT)                  // Create, Symmetric Key, AES, 256 bits
    .name("backups")                    // + Name
    .send();
System.out.println("created " + created.uniqueIdentifier());
```

That is the request form's

```java
CreateResponse created = client.send(new CreateRequest()
    .objectType(ObjectType.SYMMETRIC_KEY)
    .attributes(new Attributes()
        .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .addName("backups")
        .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)));
System.out.println("created " + created.uniqueIdentifier());
```

The shortcut builds that same `CreateRequest`, and what is sent is the
same, byte for byte. What each shortcut puts in its request besides its
arguments (here the object type, the algorithm and the length, first in
the list) is the same in every language, and listed once in
[shortcuts.md](../shortcuts.md#what-the-shortcuts-fill).

The [request form](requests.md) stays: it has every field of every
operation, and it is what to use for a field no shortcut
covers ([below](#a-field-no-shortcut-covers)).

## How a shortcut is shaped

- **A start** is a method of `Client` (from the interface `Shortcuts`) and
  of `AsyncPool` (from `AsyncShortcuts`), next to the method of the same
  operation that takes a request: `client.get(key)` beside
  `client.send(new GetRequest()...)`. A `Pool` lends `Client`s, which have
  them.
- **It returns the request being prepared**: a `CreateCall`, a `GetCall`...
  (one class per operation that has something to refine; `OperationCall`
  for the others). Its methods add to the request and return it, so that
  they chain. Nothing is sent until `.send()`.
- **What `send()` returns** is the type parameter of the class: the
  response from a `Client` (`CreateCall<CreateResponse>`), a
  `CompletableFuture` of it from an `AsyncPool`
  (`CreateCall<CompletableFuture<CreateResponse>>`).
- **Arguments** are as in the request form: an identifier is a `String`
  (what the server gave) or an `Id` (any of its forms, a placeholder of a
  batch among them); data are `byte[]`; algorithms, masks and tags are the
  `int` constants of `io.github.kmipkit.spec`; a structure is an `Item`.
- A shortcut can be sent again, or changed and sent again. It is for one
  thread at a time, like a request.

## Starting calls

Those of [the Rust shortcuts](../rust/shortcuts.md#starting-calls), the requests
programs write most. Each takes Rust's arguments in Rust's order; where
Rust takes an identifier, Java takes a `String` or an `Id`. None takes
`null`: it throws `NullPointerException` before anything is sent.

Java chooses between `get(String)` and `get(Id)` by the type of the argument.
A `null` written as is has none to choose by, and `client.get(null)` does not
compile (*reference to get is ambiguous*); neither would take it anyway.

| Rust | Java | Returns, from a `Client` |
|---|---|---|
| `create(object_type)` | `client.create(objectType)` | `CreateCall<CreateResponse>` |
| `create_symmetric_key(algorithm, length, purpose)` | `client.createSymmetricKey(algorithm, length, purpose)` | `CreateCall<CreateResponse>` |
| `create_aes_key(length, purpose)` | `client.createAesKey(length, purpose)` | `CreateCall<CreateResponse>` |
| `create_key_pair(algorithm, length, purpose)` | `client.createKeyPair(algorithm, length, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_hmac_key(hashing_algorithm, length)` | `client.createHmacKey(hashingAlgorithm, length)` | `CreateCall<CreateResponse>` |
| `create_rsa_key_pair(length, purpose)` | `client.createRsaKeyPair(length, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_ec_key_pair(curve, purpose)` | `client.createEcKeyPair(curve, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_key_pair_of(algorithm)` | `client.createKeyPairOf(algorithm)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `register(object)` | `client.register(object)`, the object an `Item` (`Structures.symmetricKey(...)`...) | `RegisterCall<RegisterResponse>` |
| `register_symmetric_key(algorithm, key, usage)` | `client.registerSymmetricKey(algorithm, key, usage)` | `RegisterCall<RegisterResponse>` |
| `register_private_key(key, usage, passphrase)` | `client.registerPrivateKey(key, usage, passphrase)` | `RegisterCall<RegisterResponse>` |
| `register_public_key(key, usage)` | `client.registerPublicKey(key, usage)` | `RegisterCall<RegisterResponse>` |
| `register_certificate(certificate, usage)` | `client.registerCertificate(certificate, usage)` | `RegisterCall<RegisterResponse>` |
| `locate()` | `client.locate()` | `LocateCall<LocateResponse>` |
| `get(id)` | `client.get(id)` | `GetCall<GetResponse>` |
| `get_attributes(id)` | `client.getAttributes(id)` | `GetAttributesCall<GetAttributesResponse>` |
| `activate(id)` | `client.activate(id)` | `OperationCall<ActivateRequest, ActivateResponse>` |
| `revoke(id, reason)` | `client.revoke(id, reason)`, the reason from `Structures.revocationReason(code)` | `RevokeCall<RevokeResponse>` |
| `destroy(id)` | `client.destroy(id)` | `OperationCall<DestroyRequest, DestroyResponse>` |
| `add_attribute(id, attribute)` | `client.addAttribute(id, attribute)` | `OperationCall<AddAttributeRequest, AddAttributeResponse>` |
| `set_attribute(id, attribute)` | `client.setAttribute(id, attribute)` | `OperationCall<SetAttributeRequest, SetAttributeResponse>` |
| `modify_attribute(id, attribute)` | `client.modifyAttribute(id, attribute)` | `ModifyAttributeCall<ModifyAttributeResponse>` |
| `delete_attribute(id, tag)` | `client.deleteAttribute(id, attributeTag)`, or `client.deleteAttribute(id, reference)` with an *Attribute Reference* item | `OperationCall<DeleteAttributeRequest, DeleteAttributeResponse>` |
| `re_key(id)` | `client.reKey(id)` | `ReKeyCall<ReKeyResponse>` |
| `re_key_key_pair(private_key_id)` | `client.reKeyKeyPair(privateKeyId)` | `OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse>` |
| `certify(id)` | `client.certify(id)` | `CertifyCall<CertifyResponse>` |
| `encrypt(id, data)` | `client.encrypt(id, data)` | `EncryptCall<EncryptResponse>` |
| `decrypt(id, data)` | `client.decrypt(id, data)` | `DecryptCall<DecryptResponse>` |
| `sign(id, data)` | `client.sign(id, data)` | `SignCall<SignResponse>` |
| `signature_verify(id, data, signature)` | `client.signatureVerify(id, data, signature)` | `SignatureVerifyCall<SignatureVerifyResponse>` |
| `mac(id, data)` | `client.mac(id, data)` | `MacCall<MacResponse>` |
| `mac_verify(id, data, mac)` | `client.macVerify(id, data, mac)` | `MacVerifyCall<MacVerifyResponse>` |

The data of the six cryptographic calls is a `byte[]` or, from 1.3.0 on, an
`OperationData`: in a [batch](batches.md), `OperationData.outputOf(...)`,
what an earlier request produced
(`batch.add(client.encrypt(newKey, OperationData.outputOf(Data.DECRYPT)).request())`).

`register` reads the *Object Type* from the object, and refuses an item
that is not a managed object (`INVALID_ARGUMENT`) before anything is sent.
`deleteAttribute` and `.attribute(...)` of *Get Attributes* take the
attribute in any of three forms:

- **its tag**, an `int` (`Tag.CONTACT_INFORMATION`, or a tag of a vendor,
  `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`), from which they make the
  *Attribute Reference*; a number that is not a tag is `INVALID_ARGUMENT`;
- **the name of a vendor attribute**, a `VendorAttributeName`: its vendor and
  its name ([vendors](vendors.md#vendor-attributes-by-vendor-and-name));
- **the *Attribute Reference* itself**, an `Item`, sent as it is.

```java
VendorAttributeName tier = VendorAttributeName.of("example", "tier");
GetAttributesResponse read = client.getAttributes(key).attribute(Tag.STATE).attribute(tier).send();
client.deleteAttribute(key, tier).send();
```

## The other operations

From 1.6.0 on there is one for each other operation too, which takes what Rust's
takes. It gives an `OperationCall`, which has what every
shortcut has: any other field is set with `.with(request -> ...)`.

| Rust | Java |
|---|---|
| `derive_key(object_type, id, derivation_method, derivation_parameters)` | `deriveKey(objectType, id, derivationMethod, derivationParameters)` |
| `re_certify(id)` | `reCertify(id)` |
| `check(id)` | `check(id)` |
| `get_attribute_list(id)` | `getAttributeList(id)` |
| `obtain_lease(id)` | `obtainLease(id)` |
| `get_usage_allocation(id, usage_limits_count)` | `getUsageAllocation(id, usageLimitsCount)` |
| `archive(id)` | `archive(id)` |
| `recover(id)` | `recover(id)` |
| `validate()` | `validate()` |
| `query(query_functions)` | `query(queryFunctions)` |
| `cancel(correlation_value)` | `cancel(correlationValue)` |
| `poll(correlation_value)` | `poll(correlationValue)` |
| `put(id, object)` | `put(id, object)` |
| `notify(id, attributes)` | `notify(id, attributes)` |
| `discover_versions()` | `discoverVersions()` |
| `rng_retrieve(data_length)` | `rngRetrieve(dataLength)` |
| `rng_seed(data)` | `rngSeed(data)` |
| `hash(cryptographic_parameters, data)` | `hash(cryptographicParameters, data)` |
| `create_split_key(split_key_parts, split_key_threshold, split_key_method)` | `createSplitKey(splitKeyParts, splitKeyThreshold, splitKeyMethod)` |
| `join_split_key(object_type, unique_identifiers)` | `joinSplitKey(objectType, uniqueIdentifiers)` |
| `import(id, object)` | `import_(id, object)` |
| `export(id)` | `export(id)` |
| `log(log_message)` | `log(logMessage)` |
| `login()` | `login()` |
| `logout(ticket)` | `logout(ticket)` |
| `delegated_login(rights)` | `delegatedLogin(rights)` |
| `adjust_attribute(id, attribute_reference, adjustment_type)` | `adjustAttribute(id, attributeReference, adjustmentType)` |
| `set_endpoint_role(endpoint_role)` | `setEndpointRole(endpointRole)` |
| `pkcs11(function)` | `pkcs11(function)` |
| `interop(interop_function, interop_identifier)` | `interop(interopFunction, interopIdentifier)` |
| `re_provision()` | `reProvision()` |
| `set_defaults(defaults_information)` | `setDefaults(defaultsInformation)` |
| `set_constraints(constraints)` | `setConstraints(constraints)` |
| `get_constraints()` | `getConstraints()` |
| `query_asynchronous_requests()` | `queryAsynchronousRequests()` |
| `process(correlation_value)` | `process(correlationValue)` |
| `ping()` | `ping()` |
| `obliterate(id)` | `obliterate(id)` |
| `create_user()` | `createUser()` |
| `create_group()` | `createGroup()` |
| `create_credential(credential_type, credential)` | `createCredential(credentialType, credential)` |
| `deactivate(id)` | `deactivate(id)` |
| `encapsulate(id)` | `encapsulate(id)` |
| `decapsulate(id, data)` | `decapsulate(id, data)` |

The *Object Type* of `import_` is read from the object, that of
`createSplitKey` is *Split Key*, and the *Put Function* of `put` is *New*.

## The refinements

What adds to a request. Each is on the classes of the Rust calls that have
it, and nowhere else.

| Rust | Java | On |
|---|---|---|
| `.name(text)` | `.name(text)`: a *Name* of type *Uninterpreted Text String* | `CreateCall`, `RegisterCall`, `LocateCall` (the name to find), `ReKeyCall`, `CertifyCall` |
| `.attribute(attribute)` | `.attribute(item)`: one more attribute, as an `Item` | the same |
| `.vendor_attribute(name, value)` | `.vendorAttribute(name, value)`: the name of a [vendor attribute](vendors.md#vendor-attributes-by-vendor-and-name) and its value | the same |
| `.usage(mask)` | `.usage(mask)`: the *Cryptographic Usage Mask* | `CreateCall`, `RegisterCall` |
| `.name(private, public)` | `.name(privateName, publicName)`: a name for each key, since in KMIP a name is of one object only | `CreateKeyPairCall` |
| `.usage(private, public)` | `.usage(privateMask, publicMask)`: a mask for each key | `CreateKeyPairCall` |
| `.active()` | `.active()`: an *Activation Date* that has passed: the object is *Active* at once | `CreateCall`, `CreateKeyPairCall`, `RegisterCall` |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `.privateKeyAttribute(item)`, `.publicKeyAttribute(item)` | `CreateKeyPairCall` |
| `.maximum_items(n)`, `.offset_items(n)` | `.maximumItems(n)`, `.offsetItems(n)` | `LocateCall` |
| `.key_format(format)` | `.keyFormat(format)`: *Key Format Type* | `GetCall` |
| `.key_wrap_type(type)` | `.keyWrapType(type)`: *Key Wrap Type* | `GetCall` |
| `.key_compression(type)` | `.keyCompression(type)`: *Key Compression Type* | `GetCall` |
| `.wrapped_with(specification)` | `.wrappedWith(item)`: *Key Wrapping Specification* | `GetCall` |
| `.attribute(tag)` | `.attribute(attributeTag)`, or `.attribute(reference)` with an *Attribute Reference* item: one more *Attribute Reference* | `GetAttributesCall` |
| `.compromised_at(seconds)` | `.compromisedAt(seconds)`, or `.compromisedAt(instant)` | `RevokeCall` |
| `.replacing(current)` | `.replacing(item)`: *Current Attribute* | `ModifyAttributeCall` |
| `.parameters(parameters)` | `.parameters(parameters)`: *Cryptographic Parameters*, a `new CryptographicParameters()...` (from 1.3.0 on) or its `item()` | the six cryptographic calls |
| `.iv(bytes)` | `.iv(bytes)`: *IV/Counter/Nonce* | `EncryptCall`, `DecryptCall` |
| `.additional_data(bytes)` | `.additionalData(bytes)`: *Authenticated Encryption Additional Data* | `EncryptCall`, `DecryptCall` |
| `.tag(bytes)` | `.tag(bytes)`: *Authenticated Encryption Tag* | `DecryptCall` |
| `.first_part()`, `.next_part(value)`, `.last_part()` | `.firstPart()`, `.nextPart(correlationValue)`, `.lastPart()` | the six cryptographic calls |

The attributes a refinement adds come after those the start fills, in the
order given: `createAesKey(256, KeyPurpose.ENCRYPT).name("k").usage(...)` sends the algorithm,
the length, the name and the mask, in that order.

## What every shortcut has

| Rust | Java | Does |
|---|---|---|
| `.send()` | `.send()` | Sends the request with its call: the response, or its future. |
| `.request()`, `.into_request()` | `.request()` | The request, to put in a [batch](#in-a-batch), send later or keep. It is the object the shortcut fills, not a copy. |
| `.with(change)` | `.with(request -> ...)` | Changes any field of the request ([below](#a-field-no-shortcut-covers)). |
| a setting of the call, `.mask_names(...)`... | `.call(call)` | What the request is sent with: a [`Call`](requests.md#more-than-the-fields-a-call). |
| `.asynchronous(indicator)` | `.asynchronous(indicator)` | The *Asynchronous Indicator* of that call. |
| `.extension_field(item)` | `.extensionField(item)` | A vendor's field after the request's, in that call. |
| `.validate()` | `.validate()` | Checks the request without sending it. |
| `.preview()` | `.preview()` | The message as text, without its secrets. Nothing is sent. |

## Without waiting: an AsyncPool

The same starts on an `AsyncPool` return the same classes, whose `send()`
returns at once with a `CompletableFuture`:

```java
static CompletableFuture<DestroyResponse> makeAndDestroy(AsyncPool pool) {
    return pool.createAesKey(256, KeyPurpose.ENCRYPT)
        .name("backups")
        .send()                                          // CompletableFuture<CreateResponse>
        .thenCompose(created -> pool.destroy(created.uniqueIdentifier()).send());
}
```

A request that fails gives a future that fails with the `KmipException`
(`join()` wraps it in a `CompletionException`, which
`KmipException.from(failure)` unwraps), as `pool.send(request)` does. `validate()` and `preview()` of a shortcut of the pool are those of
the pool ([concurrency](concurrency.md#without-blocking-the-asynchronous-pool)).

## In a batch

A batch takes requests: `.request()` gives the one a shortcut built.

```java
try (Batch batch = client.batch()) {
    Receipt<CreateResponse> created = batch.add(client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").request());
    Receipt<ActivateResponse> activated = batch.add(
        client.activate(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)).request());
    BatchResults results = batch.send();
    results.get(activated);
    System.out.println("created and activated " + results.get(created).uniqueIdentifier());
}
```

What `.call(...)`, `.asynchronous(...)` and `.extensionField(...)` add is
not in the request: a batch says those for its whole message
(`batch.asynchronous(...)`, `batch.maskNames(...)`: [batches](batches.md)).

## Checking and previewing

```java
CreateCall<CreateResponse> call = client.createAesKey(256, KeyPurpose.ENCRYPT).name("backups");
call.validate();                    // can it be sent on this connection?
System.out.println(call.preview()); // the message, without its secrets
CreateResponse created = call.send();
System.out.println("created " + created.uniqueIdentifier());
```

They are `client.validateRequest(request, call)` and
`client.previewRequest(request, call)` on the shortcut's request and call
([diagnostics](diagnostics.md)).

## What a request is sent with

`.call(call)` gives the [`Call`](requests.md#more-than-the-fields-a-call)
the request is sent with: the settings of this request where servers
differ, before those of the connection and of its profile
([profiles.md](../profiles.md#in-each-language)).
`.asynchronous(indicator)` and `.extensionField(item)` set that call's
fields, and make one if none was given:

```java
GetResponse got = client.get(key)
    .keyFormat(KeyFormatType.RAW)
    .call(new Call().unreadableAttributes(UnreadableAttributes.KEEP))
    .send();
System.out.println(got.unreadAttributes().size() + " attributes kept unread");
```

`.call(call)` replaces the call given before; what `.asynchronous` and
`.extensionField` do after it, they do to that `Call` object, which the
shortcut then holds. `.call(null)` goes back to nothing more than the
request.

## A field no shortcut covers

Three ways, from the shortest:

- **Any attribute** of the calls that take attributes is `.attribute(item)`:
  Rust's one method per attribute (`.extractable(false)`) is
  `.attribute(Item.bool(Tag.EXTRACTABLE, false))`.
- **Any field** of the request is `.with(request -> ...)`, which gets the
  request itself: every setter of the [request form](requests.md) is there.
- **An operation of a vendor** is [`sendOperation`](requests.md#a-payload-you-write-yourself).

```java
CreateResponse created = client.createAesKey(256, KeyPurpose.ENCRYPT)
    .name("backups")
    .attribute(Item.bool(Tag.SENSITIVE, true))
    .attribute(Item.text(Tag.OBJECT_GROUP, "finance"))
    .send();
LocateResponse archived = client.locate()
    .name("backups")
    .with(request -> request.storageStatusMask(StorageStatusMask.ARCHIVAL_STORAGE))
    .send();
QueryResponse answer = client.send(new QueryRequest()
    .queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
System.out.println(created.uniqueIdentifier() + " " + archived.uniqueIdentifiers() + " "
    + answer.operations().size());
```

## The classes

| Class | Is |
|---|---|
| `Shortcuts`, `AsyncShortcuts` | The starts, as default methods: of `Client` and of `AsyncPool`. Sealed: only those two implement them. |
| `Shortcut<Q, T, S>` | What every shortcut has: `send`, `request`, `with`, `call`, `asynchronous`, `extensionField`, `validate`, `preview`. `Q` is the request, `T` what `send()` returns, `S` the class itself. Rust's `kmipkit::client::Call`. |
| `AttributesCall<Q, T, S>` | `attribute`, for the calls that take attributes. |
| `NamedCall<Q, T, S>` | `name` too, for those of one object. |
| `CryptographicCall<Q, T, S>` | `parameters`, `firstPart`, `nextPart`, `lastPart`, for the six cryptographic calls. |
| `CreateCall<T>`, `CreateKeyPairCall<T>`, `RegisterCall<T>`, `LocateCall<T>`, `GetCall<T>`, `GetAttributesCall<T>`, `RevokeCall<T>`, `ModifyAttributeCall<T>`, `ReKeyCall<T>`, `CertifyCall<T>`, `EncryptCall<T>`, `DecryptCall<T>`, `SignCall<T>`, `SignatureVerifyCall<T>`, `MacCall<T>`, `MacVerifyCall<T>` | One per operation with refinements. |
| `OperationCall<Q, T>` | The operations with nothing to refine: *Activate*, *Destroy*, *Add Attribute*, *Set Attribute*, *Delete Attribute*, *Re-key Key Pair*. |

A variable of a shortcut is written with its class, as above
(`CreateCall<CreateResponse> call = client.createAesKey(256, KeyPurpose.ENCRYPT)`), or with
`var`. The Javadoc of each method names its Rust equivalent.

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| Rust | Java |
|---|---|
| `encrypt_aes_gcm(key, data)` | `client.encryptAesGcm(key, data)` |
| `decrypt_aes_gcm(encrypted)` | `client.decryptAesGcm(encrypted)` |
| `encrypt_chacha20_poly1305(key, data)` | `client.encryptChaCha20Poly1305(key, data)` |
| `decrypt_chacha20_poly1305(encrypted)` | `client.decryptChaCha20Poly1305(encrypted)` |
| `find_by_name(name)` | `client.findByName(name)` |
| `derive_aes_key_hkdf(key, length, purpose, salt, info)` | `client.deriveAesKeyHkdf(key, length, purpose, salt, info)` |
| `derive_aes_key_pbkdf2(password, length, purpose, salt)` | `client.deriveAesKeyPbkdf2(password, length, purpose, salt)` |
| `get_wrapped_key(key, wrapping_key)` | `client.getWrappedKey(key, wrappingKey)` |
| `register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage)` | `client.registerWrappedKey(algorithm, length, wrapped, wrappingKey, usage)` |
| `import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage)` | `client.importWrappedKey(id, algorithm, length, wrapped, wrappingKey, usage)` |
| `certify_csr(csr)` | `client.certifyCsr(csr)` |
| `post_quantum_readiness()` | `client.postQuantumReadiness()` |
| `register_private_key_seed(algorithm, seed, usage)` | `client.registerPrivateKeySeed(algorithm, seed, usage)` |
| `import_private_key_seed(id, algorithm, seed, usage)` | `client.importPrivateKeySeed(id, algorithm, seed, usage)` |
| `get_private_key_seed(key)` | `client.getPrivateKeySeed(key)` |
| `get_protection(id)` | `client.getProtection(id)` |

`encryptAesGcm` gives an `EncryptedData` (`key`, `iv`, `data`, `tag`), which decrypting takes;
`findByName` a `Found` (`one`, `all`); and `postQuantumReadiness` a `PostQuantumReadiness`
(`ready`, `connection`, `server`, `encapsulation`, `explanation`), where null is *not known*. But
for the last one, `.send()` sends them. The derived key is a `DeriveKeyCall` and the imported one an
`ImportCall`, with `.name(text)`, `.attribute(item)` and `.active()`; the additional data is
`.additionalData(bytes)`. An `AsyncPool` has them too.

Of a pair, `.seed(seed)` gives the seed it comes from; and of any new object,
`.protectedFor(years, level)` says how long it has to protect ([post-quantum
keys](post-quantum.md#a-seed-and-how-long-a-key-protects)).

How a key is wrapped is a `WrapMode`, the last argument of the three with an `Id`: `PADDED` without it,
`UNPADDED` or `OF_THE_KEY`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `.active()` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```java
// The password, stored in the server; and an AES key derived from it. The salt is kept to derive the
// same key again.
Item secret = Structures.secretData(SecretDataType.PASSWORD,
    Structures.keyBlock(KeyFormatType.OPAQUE, "correct horse battery".getBytes(StandardCharsets.UTF_8)));
Id password = client.register(secret).usage(CryptographicUsageMask.DERIVE_KEY).active().send()
    .uniqueIdentifier();
byte[] salt = new byte[16];
new java.security.SecureRandom().nextBytes(salt);
Id ofPassword = client.deriveAesKeyPbkdf2(password, 256, KeyPurpose.ENCRYPT, salt).active().send()
    .uniqueIdentifier();

// A key to derive others from, and one of them.
Id parent = client.createAesKey(256, KeyPurpose.ENCRYPT).usage(CryptographicUsageMask.DERIVE_KEY).active().send()
    .uniqueIdentifier();
byte[] info = "invoices".getBytes(StandardCharsets.UTF_8);
Id forInvoices = client.deriveAesKeyHkdf(parent, 256, KeyPurpose.ENCRYPT, null, info, 0).active().send()
    .uniqueIdentifier();

// A key to wrap others with; and one of them, read wrapped with it and stored again.
Id wrapping = client.createAesKey(256, KeyPurpose.WRAP).active().send().uniqueIdentifier();
byte[] wrapped = client.getWrappedKey(forInvoices, wrapping, WrapMode.PADDED).send();
Id copied = client.registerWrappedKey(CryptographicAlgorithm.AES, 256, wrapped, wrapping,
    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT, WrapMode.PADDED).active().send()
    .uniqueIdentifier();

// A certificate for the request, signed by an authority of the server.
byte[] csr = Files.readAllBytes(Path.of("request.pem"));
Id signed = client.certifyCsr(csr)
    .attribute(Item.link(LinkType.CERTIFICATE_LINK, "the authority", client.version()))
    .send().uniqueIdentifier();
```

## Retiring an object

`client.retire(id, reason)` is Rust's `client.retire`: not the shortcut of
one request but a `RetireCall` that sends up to three, each in a message of
its own (*Get Attributes* of the *State*; *Revoke* only if the object is
Active, or in KMIP 3.0 *Deactivate* unless the reason is a compromise;
*Destroy*), and returns the *Destroy* response.
`.state(State.DEACTIVATED)` gives the state the program knows and saves
the first. An `AsyncPool` has it too: `pool.retire(id, reason).send()`
returns at once with a `CompletableFuture<DestroyResponse>`, and the pool
sends the requests one after the other on one of its connections
(`RetireCall<T>` is typed by what `send()` returns, as the other shortcuts
are). It has no request to put in a batch
([where retire is](../shortcuts.md#where-retire-is)).

## Rotating a key or a pair in one call

From 2.0.0 on. `client.rotateKey(key)` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```java
RotatedKey rotated = client.rotateKey(key);
System.out.println(rotated.uniqueIdentifier() + " takes the place of " + rotated.replaced());
rotated.problems().forEach(problem -> System.err.println(problem.message()));
```

The key may be a name too: `Id.name("payments")`. `RotatedKey` has `uniqueIdentifier`, `publicKey`, `state`, `publicState`, `replaced`, `replacedPublicKey`, `replacedState`, `replacedPublicState` (null or 0 for what is not of a pair, or could not be read) and `problems`, a `KeyProblem` each: its `message`, and its `kind`, a `KeyProblemKind`. `rotateKey(key, call)` says what each request is sent with. `AsyncPool` has both, which give a `CompletableFuture`. Cancelled, among the causes of its `CancellationException` is the `KmipException` that says what may have been done.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `client.planPurge(id)` only reads, and says what would be done; `client.purge(plan)` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```java
PurgePlan plan = client.planPurge(key);
System.out.println(plan.text());
Purged purged = client.purge(plan); // only once somebody has looked at the plan
System.out.println(purged.confirmed());
```

`PurgePlan` has `kmipVersion`, `vendorIdentification`, `serverName`, `serverSerialNumber`, `uniqueIdentifier`, `objectType`, `initialDate`, `state`, `names`, `cryptographicAlgorithm`, `cryptographicLength`, `links`, `reasonCode`, `reasonMessage`, `steps` (the names of KMIP; the date in seconds since 1970), and `text`, for a person to read. Its links are `PurgeLink`: `linkType` and `object`. `Purged` has `uniqueIdentifier`, `done` and `confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is `ErrorKind.PLAN_CHANGED`, and nothing was touched; if it stopped half way the error has `values()` with `interrupted()`, with what was done. `planPurge(id, reason, call)` and `purge(plan, call)` say why, and what each request is sent with. `AsyncPool` has both, which give a `CompletableFuture`. Cancelled, among the causes of its `CancellationException` is the `KmipException` that says what was done.

## Where they are tested

`ShortcutsTest` (bindings/java/src/test/java/io/github/kmipkit) sends
every start, with every refinement, to the echo server of the repository's
test server, and checks that the document it received is the one the
request form sends; it compares the requests and their previews too, from
a `Client` and from an `AsyncPool`. It makes a round trip with each
shortcut the test server carries out (*Create*, *Register*, *Get*, *Get
Attributes*, *Locate* by name, *Activate*, *Revoke*, *Destroy*, *Add*,
*Set*, *Modify* and *Delete Attribute*, *Encrypt* and *Decrypt*), alone
and in a batch, and with *Re-key*; sends *Re-key Key Pair* for a symmetric
key, which the server refuses as the wrong type of object, and the others
(*Create Key Pair*, *Certify*, *Sign*, *Signature Verify*, *MAC*, *MAC
Verify*) to be refused as not supported, which shows the message went
through, checks that a `null` literal does not
compile where a start and the request form share a name, and checks
that the starts and the refinements of
[the Rust shortcuts](../rust/shortcuts.md#starting-calls) are
here under their Rust names. `GuideTest` checks that this page lists each
of them ([how the guide is checked](internals.md#how-the-documentation-is-checked)).
