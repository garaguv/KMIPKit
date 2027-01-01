# Shortcuts: the Rust calls in C#

Part of the [C# guide](../csharp.md). The Rust client starts a request with a
method taking what the operation always needs, and adds optional fields with
chained methods. `Client` and `AsyncPool` expose the same shortcuts in C#
PascalCase ([decision 0028](../decisions/0028-shortcuts-in-every-binding.md)):

```csharp
CreateResponse created = client
    .CreateAesKey(256, KeyPurpose.Encrypt)                  // Create, Symmetric Key, AES, 256 bits
    .WithName("backups")                // + Name
    .Send();
Console.WriteLine($"created {created.UniqueIdentifier}");
```

That builds the exact same `CreateRequest` as the request form:

```csharp
CreateResponse created = client.Send(new CreateRequest()
    .WithObjectType(ObjectType.SymmetricKey)
    .WithAttributes(new Attributes()
        .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
        .AddInteger(Tag.CryptographicLength, 256)
        .AddName("backups")
        .AddUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)));
Console.WriteLine($"created {created.UniqueIdentifier}");
```

What is sent on the wire is identical, byte for byte. What each shortcut fills
in besides its arguments is the same in every language and is listed in
[shortcuts.md](../shortcuts.md#what-the-shortcuts-fill).

The [request form](requests.md) remains available for every operation and field
no shortcut covers ([below](#a-field-no-shortcut-covers)).

## How a shortcut is shaped

- **A start** is a method of `Client` and of `AsyncPool`, overloaded alongside the request-form method on
  `Client` (`client.Get(key)` next to `client.Send(new GetRequest()...)`). A
  `Pool` lends `Client` instances, which inherit all shortcuts.
- **It returns a fluent builder**: `CreateCall<TResult>`, `GetCall<TResult>`...
  (one class per operation with specialized refinements; `OperationCall<TRequest, TResult>`
  for the rest). Its `With...` methods mutate the underlying request and return
  the builder so they chain. Nothing is sent until `.Send()`.
- **What `Send()` returns** is `TResult`: the response directly from `Client`
  (`CreateCall<CreateResponse>`), or `Task<TResponse>` from `AsyncPool`
  (`CreateCall<Task<CreateResponse>>`).
- **Arguments** match the request form: identifiers accept `string` or `Id`;
  data is `byte[]` or, from 1.3.0 on, `OperationData` (in a [batch](batches.md),
  `OperationData.OutputOf(...)`, what an earlier request produced); algorithms, masks and tags are `uint` constants from
  `KmipKit.Spec`; structures are `Item` (or `CryptographicParameters` for
  `WithParameters`).
- A shortcut can be sent more than once, or modified between sends. Like a
  request, it is meant for one thread at a time.

## Starting calls

All the starts from [the Rust shortcuts](../rust/shortcuts.md#starting-calls),
taking Rust's arguments in Rust's order. Passing `null` throws
`ArgumentNullException` before anything is sent.

| Rust | C# | Returns from `Client` |
|---|---|---|
| `create(object_type)` | `client.Create(objectType)` | `CreateCall<CreateResponse>` |
| `create_symmetric_key(algorithm, length, purpose)` | `client.CreateSymmetricKey(algorithm, length, purpose)` | `CreateCall<CreateResponse>` |
| `create_aes_key(length, purpose)` | `client.CreateAesKey(length, purpose)` | `CreateCall<CreateResponse>` |
| `create_key_pair(algorithm, length, purpose)` | `client.CreateKeyPair(algorithm, length, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_hmac_key(hashing_algorithm, length)` | `client.CreateHmacKey(hashingAlgorithm, length)` | `CreateCall<CreateResponse>` |
| `create_rsa_key_pair(length, purpose)` | `client.CreateRsaKeyPair(length, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_ec_key_pair(curve, purpose)` | `client.CreateEcKeyPair(curve, purpose)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `create_key_pair_of(algorithm)` | `client.CreateKeyPairOf(algorithm)` | `CreateKeyPairCall<CreateKeyPairResponse>` |
| `register(object)` | `client.Register(managedObject)` (an `Item`, e.g. `Structures.SymmetricKey(...)`) | `RegisterCall<RegisterResponse>` |
| `register_symmetric_key(algorithm, key, usage)` | `client.RegisterSymmetricKey(algorithm, key, usage)` | `RegisterCall<RegisterResponse>` |
| `register_private_key(key, usage, passphrase)` | `client.RegisterPrivateKey(key, usage, passphrase)` | `RegisterCall<RegisterResponse>` |
| `register_public_key(key, usage)` | `client.RegisterPublicKey(key, usage)` | `RegisterCall<RegisterResponse>` |
| `register_certificate(certificate, usage)` | `client.RegisterCertificate(certificate, usage)` | `RegisterCall<RegisterResponse>` |
| `locate()` | `client.Locate()` | `LocateCall<LocateResponse>` |
| `get(id)` | `client.Get(id)` (`string` or `Id`) | `GetCall<GetResponse>` |
| `get_attributes(id)` | `client.GetAttributes(id)` | `GetAttributesCall<GetAttributesResponse>` |
| `activate(id)` | `client.Activate(id)` | `OperationCall<ActivateRequest, ActivateResponse>` |
| `revoke(id, reason)` | `client.Revoke(id, reason)` (`Structures.RevocationReason(...)`) | `RevokeCall<RevokeResponse>` |
| `destroy(id)` | `client.Destroy(id)` | `OperationCall<DestroyRequest, DestroyResponse>` |
| `add_attribute(id, attribute)` | `client.AddAttribute(id, attribute)` | `OperationCall<AddAttributeRequest, AddAttributeResponse>` |
| `set_attribute(id, attribute)` | `client.SetAttribute(id, attribute)` | `OperationCall<SetAttributeRequest, SetAttributeResponse>` |
| `modify_attribute(id, attribute)` | `client.ModifyAttribute(id, attribute)` | `ModifyAttributeCall<ModifyAttributeResponse>` |
| `delete_attribute(id, tag)` | `client.DeleteAttribute(id, attributeTag)` or `client.DeleteAttribute(id, attributeReference)` | `OperationCall<DeleteAttributeRequest, DeleteAttributeResponse>` |
| `re_key(id)` | `client.ReKey(id)` | `ReKeyCall<ReKeyResponse>` |
| `re_key_key_pair(private_key_id)` | `client.ReKeyKeyPair(privateKeyId)` | `OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse>` |
| `certify(id)` | `client.Certify(id)` | `CertifyCall<CertifyResponse>` |
| `encrypt(id, data)` | `client.Encrypt(id, data)` | `EncryptCall<EncryptResponse>` |
| `decrypt(id, data)` | `client.Decrypt(id, data)` | `DecryptCall<DecryptResponse>` |
| `sign(id, data)` | `client.Sign(id, data)` | `SignCall<SignResponse>` |
| `signature_verify(id, data, signature)` | `client.SignatureVerify(id, data, signature)` | `SignatureVerifyCall<SignatureVerifyResponse>` |
| `mac(id, data)` | `client.Mac(id, data)` | `MacCall<MacResponse>` |
| `mac_verify(id, data, mac)` | `client.MacVerify(id, data, mac)` | `MacVerifyCall<MacVerifyResponse>` |

`Register` infers *Object Type* from the managed object item and refuses
non-managed-object items with `KmipLibraryException` (`ErrorKind.InvalidArgument`)
before sending. `DeleteAttribute` and `GetAttributesCall.WithAttribute` accept
either form:

- **a tag** (`uint` from `KmipKit.Spec.Tag` or a vendor tag like
  `Cosmian.Tag.CertificateAttributes`), converted into an *Attribute Reference*;
- **the name of a vendor attribute**, a `VendorAttributeName`: the pair of its
  vendor and its name
  ([vendors](vendors.md#vendor-attributes-by-vendor-and-name));
- **an *Attribute Reference* `Item`**, sent as given.

```csharp
VendorAttributeName tier = ("example", "tier");
GetAttributesResponse read = client.GetAttributes(key)
    .WithAttribute(Tag.State)
    .WithAttribute(tier)
    .Send();
client.DeleteAttribute(key, tier).Send();
```

## The other operations

From 1.6.0 on there is one for each other operation too, which takes what Rust's
takes. They give an `OperationCall`: any other field is set with
`.With(request => ...)`.

| Rust | C# |
|---|---|
| `derive_key(object_type, id, derivation_method, derivation_parameters)` | `DeriveKey(objectType, id, derivationMethod, derivationParameters)` |
| `re_certify(id)` | `ReCertify(id)` |
| `check(id)` | `Check(id)` |
| `get_attribute_list(id)` | `GetAttributeList(id)` |
| `obtain_lease(id)` | `ObtainLease(id)` |
| `get_usage_allocation(id, usage_limits_count)` | `GetUsageAllocation(id, usageLimitsCount)` |
| `archive(id)` | `Archive(id)` |
| `recover(id)` | `Recover(id)` |
| `validate()` | `Validate()` |
| `query(query_functions)` | `Query(queryFunctions)` |
| `cancel(correlation_value)` | `Cancel(correlationValue)` |
| `poll(correlation_value)` | `Poll(correlationValue)` |
| `put(id, object)` | `Put(id, object)` |
| `notify(id, attributes)` | `Notify(id, attributes)` |
| `discover_versions()` | `DiscoverVersions()` |
| `rng_retrieve(data_length)` | `RngRetrieve(dataLength)` |
| `rng_seed(data)` | `RngSeed(data)` |
| `hash(cryptographic_parameters, data)` | `Hash(cryptographicParameters, data)` |
| `create_split_key(split_key_parts, split_key_threshold, split_key_method)` | `CreateSplitKey(splitKeyParts, splitKeyThreshold, splitKeyMethod)` |
| `join_split_key(object_type, unique_identifiers)` | `JoinSplitKey(objectType, uniqueIdentifiers)` |
| `import(id, object)` | `Import(id, object)` |
| `export(id)` | `Export(id)` |
| `log(log_message)` | `Log(logMessage)` |
| `login()` | `Login()` |
| `logout(ticket)` | `Logout(ticket)` |
| `delegated_login(rights)` | `DelegatedLogin(rights)` |
| `adjust_attribute(id, attribute_reference, adjustment_type)` | `AdjustAttribute(id, attributeReference, adjustmentType)` |
| `set_endpoint_role(endpoint_role)` | `SetEndpointRole(endpointRole)` |
| `pkcs11(function)` | `Pkcs11(function)` |
| `interop(interop_function, interop_identifier)` | `Interop(interopFunction, interopIdentifier)` |
| `re_provision()` | `ReProvision()` |
| `set_defaults(defaults_information)` | `SetDefaults(defaultsInformation)` |
| `set_constraints(constraints)` | `SetConstraints(constraints)` |
| `get_constraints()` | `GetConstraints()` |
| `query_asynchronous_requests()` | `QueryAsynchronousRequests()` |
| `process(correlation_value)` | `Process(correlationValue)` |
| `ping()` | `Ping()` |
| `obliterate(id)` | `Obliterate(id)` |
| `create_user()` | `CreateUser()` |
| `create_group()` | `CreateGroup()` |
| `create_credential(credential_type, credential)` | `CreateCredential(credentialType, credential)` |
| `deactivate(id)` | `Deactivate(id)` |
| `encapsulate(id)` | `Encapsulate(id)` |
| `decapsulate(id, data)` | `Decapsulate(id, data)` |

The *Object Type* of `Import` is read from the object, that of `CreateSplitKey` is
*Split Key*, and the *Put Function* of `Put` is *New*.

## The refinements

| Rust | C# | On |
|---|---|---|
| `.name(text)` | `.WithName(text)` (*Uninterpreted Text String* *Name*) | `CreateCall`, `RegisterCall`, `LocateCall`, `ReKeyCall`, `CertifyCall` |
| `.attribute(attribute)` | `.WithAttribute(item)` | the same |
| `.vendor_attribute(name, value)` | `.WithVendorAttribute(name, value)`: the name of a [vendor attribute](vendors.md#vendor-attributes-by-vendor-and-name) and its value | the same |
| `.usage(mask)` | `.WithUsage(mask)` | `CreateCall`, `RegisterCall` |
| `.name(private, public)` | `.WithName(privateName, publicName)`: a name for each key, since in KMIP a name is of one object only | `CreateKeyPairCall` |
| `.usage(private, public)` | `.WithUsage(privateMask, publicMask)` | `CreateKeyPairCall` |
| `.active()` | `.WithActive()`: an *Activation Date* that has passed: the object is *Active* at once | `CreateCall`, `CreateKeyPairCall`, `RegisterCall` |
| `.private_key_attribute(a)`, `.public_key_attribute(a)` | `.WithPrivateKeyAttribute(item)`, `.WithPublicKeyAttribute(item)` | `CreateKeyPairCall` |
| `.maximum_items(n)`, `.offset_items(n)` | `.WithMaximumItems(n)`, `.WithOffsetItems(n)` | `LocateCall` |
| `.key_format(format)` | `.WithKeyFormat(format)` | `GetCall` |
| `.key_wrap_type(type)` | `.WithKeyWrapType(type)` | `GetCall` |
| `.key_compression(type)` | `.WithKeyCompression(type)` | `GetCall` |
| `.wrapped_with(specification)` | `.WithWrappedWith(item)` | `GetCall` |
| `.attribute(tag)` | `.WithAttribute(attributeTag)` or `.WithAttribute(referenceItem)` | `GetAttributesCall` |
| `.compromised_at(seconds)` | `.WithCompromisedAt(long)` or `.WithCompromisedAt(DateTimeOffset)` | `RevokeCall` |
| `.replacing(current)` | `.WithReplacing(item)` | `ModifyAttributeCall` |
| `.parameters(parameters)` | `.WithParameters(item)` or `.WithParameters(CryptographicParameters)` | the six cryptographic calls |
| `.iv(bytes)` | `.WithIv(bytes)` | `EncryptCall`, `DecryptCall` |
| `.additional_data(bytes)` | `.WithAdditionalData(bytes)` | `EncryptCall`, `DecryptCall` |
| `.tag(bytes)` | `.WithTag(bytes)` | `DecryptCall` |
| `.first_part()`, `.next_part(value)`, `.last_part()` | `.FirstPart()`, `.NextPart(correlationValue)`, `.LastPart()` | the six cryptographic calls |

Refined attributes are appended after those filled by the starting call, in the
order called.

## What every shortcut has

Inherited from `Shortcut<TRequest, TResult, TSelf>`:

| Rust | C# | Does |
|---|---|---|
| `.send()` | `.Send()` | Sends the request with its `Call` and returns the response (or `Task<TResponse>` on `AsyncPool`, where `.Send(cancellationToken)` takes [a token that cancels it](concurrency.md)). |
| `.request()`, `.into_request()` | `.Request` | The underlying request object, to pass to a [batch](#in-a-batch), send later, or inspect. |
| `.with(change)` | `.With(req => ...)` | Mutates any field of `.Request` ([below](#a-field-no-shortcut-covers)). |
| per-call settings | `.WithCall(call)` | Sets the [`Call`](requests.md#more-than-the-fields-a-call) for this send. |
| `.asynchronous(indicator)` | `.WithAsynchronous(indicator)` | Sets *Asynchronous Indicator* on the shortcut's `Call`. |
| `.extension_field(item)` | `.WithExtensionField(item)` | Appends a vendor extension field on the shortcut's `Call`. |
| `.validate()` | `.Validate()` | Validates the request locally without sending it. |
| `.preview()` | `.Preview()` | Returns the redacted preview text without sending it. |

## Without waiting: an AsyncPool

The same starts on `AsyncPool` return the same builder types, with `Send()`
returning `Task<TResponse>`:

```csharp
static async Task<DestroyResponse> MakeAndDestroyAsync(AsyncPool pool)
{
    CreateResponse created = await pool.CreateAesKey(256, KeyPurpose.Encrypt)
        .WithName("backups")
        .Send();
    return await pool.Destroy(created.UniqueIdentifier!).Send();
}
```

Failures fault the returned `Task` with `KmipException` (`await` unwraps it
directly; `.Wait()`/`.Result` wraps it in `AggregateException`, which
`KmipException.From(ex)` unwraps). `.Validate()` and `.Preview()` validate and
preview against the pool's negotiated version and settings
([concurrency](concurrency.md#without-blocking-the-asynchronous-pool)).

## In a batch

`Batch.Add` accepts any `Request<TResponse>`; pass `.Request` from a shortcut:

```csharp
using var batch = client.Batch();
Receipt<CreateResponse> created = batch.Add(
    client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("backups").Request);
Receipt<ActivateResponse> activated = batch.Add(
    client.Activate(Id.Placeholder()).Request);
BatchResults results = batch.Send();
results.Get(activated);
Console.WriteLine($"created and activated {results.Get(created).UniqueIdentifier}");
```

Per-call options set via `.WithCall(...)`, `.WithAsynchronous(...)`, or
`.WithExtensionField(...)` are not part of `.Request`; configure batch-level
settings on the `Batch` itself ([batches](batches.md)).

## Checking and previewing

```csharp
var call = client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("backups");
call.Validate();                    // can it be sent on this connection?
Console.WriteLine(call.Preview());  // the message, without secrets
CreateResponse created = call.Send();
```

These forward to `client.ValidateRequest(call.Request, ...)` and
`client.PreviewRequest(call.Request, ...)` ([diagnostics](diagnostics.md)).

## What a request is sent with

`.WithCall(call)` attaches a [`Call`](requests.md#more-than-the-fields-a-call)
to override connection or profile settings for that single request.
`.WithAsynchronous(indicator)` and `.WithExtensionField(item)` mutate that
`Call`, creating one if none was attached:

```csharp
GetResponse got = client.Get(key)
    .WithKeyFormat(KeyFormatType.Raw)
    .WithCall(new Call().WithUnreadableAttributes(UnreadableAttributes.Keep))
    .Send();
Console.WriteLine($"{got.UnreadAttributes.Count} attributes kept unread");
```

`.WithCall(null)` clears any previously attached `Call`.

## A field no shortcut covers

Three options, from shortest to most general:

- **Any object attribute**: `.WithAttribute(item)`.
- **Any field on the request**: `.With(req => req.WithStorageStatusMask(...))`.
- **The whole request**: the request form.

```csharp
CreateResponse created = client.CreateAesKey(256, KeyPurpose.Encrypt)
    .WithName("backups")
    .WithAttribute(Item.Bool(Tag.Sensitive, true))
    .WithAttribute(Item.Text(Tag.ObjectGroup, "finance"))
    .Send();

LocateResponse archived = client.Locate()
    .WithName("backups")
    .With(req => req.WithStorageStatusMask(StorageStatusMask.ArchivalStorage))
    .Send();

QueryResponse answer = client.Send(new QueryRequest()
    .WithQueryFunctions([QueryFunction.QueryOperations]));
```

## The classes

| Type | Role |
|---|---|
| `Client`, `AsyncPool` | Have every start, those of the [keys made for one thing](keys.md#keys-made-for-one-thing) too. |
| `Shortcut<TRequest, TResult, TSelf>` | Common base: `Send`, `Request`, `With`, `WithCall`, `WithAsynchronous`, `WithExtensionField`, `Validate`, `Preview`. |
| `AttributesCall<TRequest, TResult, TSelf>` | Adds `WithName` and `WithAttribute`. |
| `CryptographicCall<TRequest, TResult, TSelf>` | Adds `WithParameters`, `FirstPart`, `NextPart`, `LastPart`. |
| `CreateCall<T>`, `CreateKeyPairCall<T>`, `RegisterCall<T>`, `LocateCall<T>`, `GetCall<T>`, `GetAttributesCall<T>`, `RevokeCall<T>`, `ModifyAttributeCall<T>`, `ReKeyCall<T>`, `CertifyCall<T>`, `EncryptCall<T>`, `DecryptCall<T>`, `SignCall<T>`, `SignatureVerifyCall<T>`, `MacCall<T>`, `MacVerifyCall<T>` | Operation-specific shortcut builders. |
| `OperationCall<TRequest, TResult>` | Shortcut builder for operations with no extra refinements: *Activate*, *Destroy*, *Add Attribute*, *Set Attribute*, *Delete Attribute*, *Re-key Key Pair*. |

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| What | Call |
|---|---|
| Encrypt, AES-GCM | `client.EncryptAesGcm(key, data)` |
| Decrypt it | `client.DecryptAesGcm(encrypted)` |
| Encrypt, ChaCha20-Poly1305 | `client.EncryptChaCha20Poly1305(key, data)` |
| Decrypt it, ChaCha20-Poly1305 | `client.DecryptChaCha20Poly1305(encrypted)` |
| An object by its name | `client.FindByName(name)` |
| An AES key by HKDF | `client.DeriveAesKeyHkdf(key, length, purpose, salt, info)` |
| An AES key by PBKDF2 | `client.DeriveAesKeyPbkdf2(password, length, purpose, salt)` |
| A key wrapped with another, read | `client.GetWrappedKey(key, wrappingKey)` |
| The same, registered | `client.RegisterWrappedKey(algorithm, length, wrapped, wrappingKey, usage)` |
| The same, imported | `client.ImportWrappedKey(id, algorithm, length, wrapped, wrappingKey, usage)` |
| A certificate for a CSR | `client.CertifyCsr(csr)` |
| Is the server ready for post-quantum | `client.PostQuantumReadiness()`, and `await pool.PostQuantumReadinessAsync()` |

`EncryptAesGcm` gives an `EncryptedData` (`Key`, `Iv`, `Data`, `Tag`), which decrypting takes;
`FindByName` a `Found` (`One`, `All`); and `PostQuantumReadiness` a `PostQuantumReadiness`
(`Ready`, `Connection`, `Server`, `Encapsulation`, `Explanation`), where null is *not known*. But
for the last one, `.Send()` sends them. The derived key is a `DeriveKeyCall` and the imported one an
`ImportCall`, with `.WithName(text)`, `.WithAttribute(item)` and `.WithActive()`; the additional data
is `.WithAdditionalData(bytes)`. An `AsyncPool` has them too.

How a key is wrapped is a `WrapMode`, the last argument of the three: `Padded` without it, `Unpadded`
or `OfTheKey`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `.WithActive()` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```csharp
// The password, stored in the server; and an AES key derived from it. The salt is kept to derive the
// same key again.
Item secret = Structures.SecretData(SecretDataType.Password,
    Structures.KeyBlock(KeyFormatType.Opaque, System.Text.Encoding.UTF8.GetBytes("correct horse battery")));
Id password = client.Register(secret).WithUsage(CryptographicUsageMask.DeriveKey).WithActive().Send()
    .UniqueIdentifier!;
byte[] salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
Id ofPassword = client.DeriveAesKeyPbkdf2(password, 256, KeyPurpose.Encrypt, salt).WithActive().Send()
    .UniqueIdentifier!;

// A key to derive others from, and one of them.
Id parent = client.CreateAesKey(256, KeyPurpose.Encrypt).WithUsage(CryptographicUsageMask.DeriveKey).WithActive().Send()
    .UniqueIdentifier!;
Id forInvoices = client.DeriveAesKeyHkdf(parent, 256, KeyPurpose.Encrypt, null,
    System.Text.Encoding.UTF8.GetBytes("invoices")).WithActive().Send().UniqueIdentifier!;

// A key to wrap others with; and one of them, read wrapped with it and stored again.
Id wrappingKey = client.CreateAesKey(256, KeyPurpose.Wrap).WithActive().Send().UniqueIdentifier!;
byte[] wrapped = client.GetWrappedKey(forInvoices, wrappingKey).Send();
Id copied = client.RegisterWrappedKey(CryptographicAlgorithm.Aes, 256, wrapped, wrappingKey,
    CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt).WithActive().Send().UniqueIdentifier!;

// A certificate for the request, signed by an authority of the server.
Id certificate = client.CertifyCsr(System.IO.File.ReadAllBytes("request.pem"))
    .WithAttribute(Item.Link(LinkType.CertificateLink, "the authority", client.Version))
    .Send().UniqueIdentifier!;
```

## Retiring an object

`client.Retire(id, reason)` is Rust's `client.retire`: not a single KMIP
operation, but a `RetireCall<DestroyResponse>` that sends up to three separate
messages (*Get Attributes* for *State*, *Revoke* — or *Deactivate* in KMIP 3.0
for non-compromise reasons — if Active, then *Destroy*) and returns the
`DestroyResponse`. `.WithState(State.Deactivated)` skips *Get Attributes* when
the state is already known.

`AsyncPool.Retire(id, reason)` returns `RetireCall<Task<DestroyResponse>>` and
runs the sequence asynchronously on one pooled connection. Because retire is
multi-message, it has no `.Request` for a batch
([where retire is](../shortcuts.md#where-retire-is)).

## Rotating a key or a pair in one call

From 2.0.0 on. `client.RotateKey(key)` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```csharp
RotatedKey rotated = client.RotateKey(key);
Console.WriteLine($"{rotated.UniqueIdentifier} takes the place of {rotated.Replaced}");
foreach (KeyProblem problem in rotated.Problems)
{
    Console.Error.WriteLine(problem.Message);
}
```

The key may be a name too: `Id.Name("payments")`. `RotatedKey` has `UniqueIdentifier`, `PublicKey`, `State`, `PublicState`, `Replaced`, `ReplacedPublicKey`, `ReplacedState`, `ReplacedPublicState` (null for what is not of a pair, or could not be read) and `Problems`, a `KeyProblem` each: its `Message`, and its `Kind`, a `KeyProblemKind`. It takes a `Call` too. On an `AsyncPool` it is `RotateKeyAsync`; cancelled, the inner exception is the `KmipException` that says what may have been done.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `client.PlanPurge(id)` only reads, and says what would be done; `client.Purge(plan)` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```csharp
PurgePlan plan = client.PlanPurge(key);
Console.WriteLine(plan);
Purged purged = client.Purge(plan); // only once somebody has looked at the plan
Console.WriteLine(purged.Confirmed);
```

`PurgePlan` has `KmipVersion`, `VendorIdentification`, `ServerName`, `ServerSerialNumber`, `UniqueIdentifier`, `ObjectType`, `InitialDate`, `State`, `Names`, `CryptographicAlgorithm`, `CryptographicLength`, `Links`, `ReasonCode`, `ReasonMessage`, `Steps` (the names of KMIP; the date in seconds since 1970), and its `ToString()` is for a person to read. Its links are `PurgeLink`: `LinkType` and `Object`. `Purged` has `UniqueIdentifier`, `Done` and `Confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is `ErrorKind.PlanChanged`, and nothing was touched; if it stopped half way the error has `Values.Interrupted`, with what was done. Both take a `Call`, and the plan a reason too. `AsyncPool` has `PlanPurgeAsync` and `PurgeAsync`. Cancelled, the `InnerException` of its `TaskCanceledException` is the `KmipException` that says what was done.

## Where they are tested

`ShortcutsTest` in `bindings/csharp/tests/KmipKit.Tests/ShortcutsTest.cs` checks
every shortcut start and refinement on both `Client` and `AsyncPool` against the
echo server and test server of `kmipkit-test-server`, verifying wire parity with
the request form, batches, previews, and retire flows.
