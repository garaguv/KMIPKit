# Shortcuts: the Rust calls in Go

Part of the [Go guide](../go.md). The Rust client writes the requests
programs send most in one line, `client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups")`;
the Go binding has the same shortcuts, with Rust's names, in Go's way of
writing them. What each one fills is the same in every language and is
listed once, in [shortcuts.md](../shortcuts.md#what-the-shortcuts-fill);
this page is how Go spells them.

```go
func backupKey(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt,
		kmipkit.WithName("backups"))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, nil
}
```

That is Rust's
`client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").send()`,
and the request it sends is the one the
[request form](requests.md#requests-and-shortcuts) builds with
its fields: *Create* of a *Symmetric Key* with the attributes
*Cryptographic Algorithm* AES, *Cryptographic Length* 256, *Name*
`backups` and *Cryptographic Usage Mask* Encrypt | Decrypt, in that order.

## The two forms

Go has no overloading, and the methods named after the operations
(`client.Create(ctx, *CreateRequest)`) are the request form. So:

- **Every shortcut is a constructor of the request**, named after Rust's
  call: `kmipkit.NewEncryptRequest(id, data, options...)` is
  `client.encrypt(id, data)`. It returns the request struct of the
  operation, which is given to the method of the operation, to `Send`,
  `SendWith`, `Batch.Add`, `AsyncPool.Go`, `ValidateRequest` and
  `PreviewRequest`, of a `Client`, a `Pool` or an `AsyncPool` alike.
- **Rust's refining methods are options**, given after the arguments:
  `.name("backups")` is `kmipkit.WithName("backups")`. They are applied in
  the order given, and each adds to the request what Rust's method adds.
- **Two shortcuts are also methods**, the two whose Rust name is free in
  Go: `client.CreateAESKey(ctx, length, purpose, options...)` and
  `client.CreateSymmetricKey(ctx, algorithm, length, purpose, options...)`, which
  send `NewAESKeyRequest` and `NewSymmetricKeyRequest` and wait for the
  answer. `Client`, `Pool` and `AsyncPool` have both.
- **`Retire` is a method too**, and has no request: it is not a shortcut
  of one operation but several requests in a row (*Get Attributes*,
  *Revoke* if the object is Active, or in KMIP 3.0 *Deactivate* unless the
  reason is a compromise, *Destroy*), Rust's `client.retire(id, reason)` ([retiring an object](../shortcuts.md#retiring-an-object)).
  `Client`, `Pool` and `AsyncPool` have it:
  `client.Retire(ctx, key, reason)`, with
  `kmipkit.WithState(state)`, a `RetireOption`, for a state the program
  knows. `AsyncPool.Retire` waits for the answer as the pool's other
  methods do; the pool sends the requests one after the other on one of
  its connections. There is no request to give to `Go` or to a `Batch`
  ([where retire is](../shortcuts.md#where-retire-is)).

So the rule is: a method where Rust's name is free in Go or where there is
no single request to build; a `New…Request` constructor everywhere else.

```go
func encryptOnce(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, data []byte) ([]byte, error) {
	ivLength, tagLength, randomIV := int32(96), int32(16), true // in bits and in bytes: GCM needs both; and the server makes the IV
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, data,
		kmipkit.CryptographicParameters{
			BlockCipherMode:        kmipkit.BlockCipherModeGCM,
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
			IVLength:              &ivLength,
			TagLength:              &tagLength,
			RandomIV:               &randomIV,
		},
		kmipkit.WithAdditionalData([]byte("customer 42"))))
	if err != nil {
		return nil, err
	}
	return encrypted.Data, nil
}
```

An identifier is a `kmipkit.ID`, as in every request: `kmipkit.TextID(s)`
for one kept as text, `created.UniqueIdentifier` as the server returned
it, `kmipkit.PlaceholderID(...)` in a batch
([identifiers](requests.md#identifiers)).

## Every starting call

The calls every binding has ([the list](../rust/shortcuts.md#starting-calls)).
Those of the other operations have no options ([below](#the-other-operations)).

| Rust | Go | Options |
|---|---|---|
| `create(object_type)` | `kmipkit.NewCreateRequest(objectType, ...)` | `CreateOption` |
| `create_symmetric_key(algorithm, length, purpose)` | `kmipkit.NewSymmetricKeyRequest(algorithm, length, purpose, ...)`; sent at once: `client.CreateSymmetricKey(ctx, algorithm, length, purpose, ...)` | `CreateOption` |
| `create_aes_key(length, purpose)` | `kmipkit.NewAESKeyRequest(length, purpose, ...)`; sent at once: `client.CreateAESKey(ctx, length, purpose, ...)` | `CreateOption` |
| `create_key_pair(algorithm, length, purpose)` | `kmipkit.NewCreateKeyPairRequest(algorithm, length, purpose, ...)` | `CreateKeyPairOption` |
| `create_hmac_key(hashing_algorithm, length)` | `kmipkit.NewHMACKeyRequest(hashingAlgorithm, length, ...)`, or `client.CreateHMACKey(ctx, ...)` | `CreateOption` |
| `create_rsa_key_pair(length, purpose)` | `kmipkit.NewRSAKeyPairRequest(length, purpose, ...)`, or `client.CreateRSAKeyPair(ctx, ...)` | `CreateKeyPairOption` |
| `create_ec_key_pair(curve, purpose)` | `kmipkit.NewECKeyPairRequest(curve, purpose, ...)`, or `client.CreateECKeyPair(ctx, ...)` | `CreateKeyPairOption` |
| `create_key_pair_of(algorithm)` | `kmipkit.NewKeyPairOfRequest(algorithm, ...)`, or `client.CreateKeyPairOf(ctx, ...)` | `CreateKeyPairOption` |
| `register(object)` | `kmipkit.NewRegisterRequest(object, ...)` | `RegisterOption` |
| `register_symmetric_key(algorithm, key, usage)` | `kmipkit.NewSymmetricKeyRegisterRequest(algorithm, key, usage, ...)`, or `client.RegisterSymmetricKey(ctx, ...)` | `RegisterOption` |
| `register_private_key(key, usage, passphrase)` | `kmipkit.NewPrivateKeyRegisterRequest(key, usage, passphrase, ...)`, or `client.RegisterPrivateKey(ctx, ...)` | `RegisterOption` |
| `register_public_key(key, usage)` | `kmipkit.NewPublicKeyRegisterRequest(key, usage, ...)`, or `client.RegisterPublicKey(ctx, ...)` | `RegisterOption` |
| `register_certificate(certificate, usage)` | `kmipkit.NewCertificateRegisterRequest(certificate, usage, ...)`, or `client.RegisterCertificate(ctx, ...)` | `RegisterOption` |
| `locate()` | `kmipkit.NewLocateRequest(...)` | `LocateOption` |
| `get(id)` | `kmipkit.NewGetRequest(id, ...)` | `GetOption` |
| `get_attributes(id)` | `kmipkit.NewGetAttributesRequest(id, ...)` | `GetAttributesOption` |
| `activate(id)` | `kmipkit.NewActivateRequest(id)` | |
| `revoke(id, reason)` | `kmipkit.NewRevokeRequest(id, reason, ...)` | `RevokeOption` |
| `destroy(id)` | `kmipkit.NewDestroyRequest(id)` | |
| `add_attribute(id, attribute)` | `kmipkit.NewAddAttributeRequest(id, attribute)` | |
| `set_attribute(id, attribute)` | `kmipkit.NewSetAttributeRequest(id, attribute)` | |
| `modify_attribute(id, attribute)` | `kmipkit.NewModifyAttributeRequest(id, attribute, ...)` | `ModifyAttributeOption` |
| `delete_attribute(id, tag)` | `kmipkit.NewDeleteAttributeRequest(id, attribute)`: a `Tag` or an *Attribute Reference* item (`AttributeReference`) | |
| `re_key(id)` | `kmipkit.NewReKeyRequest(id, ...)` | `ReKeyOption` |
| `re_key_key_pair(private_key_id)` | `kmipkit.NewReKeyKeyPairRequest(privateKeyID)` | |
| `certify(id)` | `kmipkit.NewCertifyRequest(id, ...)` | `CertifyOption` |
| `encrypt(id, data)` | `kmipkit.NewEncryptRequest(id, data, ...)` | `EncryptOption` |
| `decrypt(id, data)` | `kmipkit.NewDecryptRequest(id, data, ...)` | `DecryptOption` |
| `sign(id, data)` | `kmipkit.NewSignRequest(id, data, ...)` | `SignOption` |
| `signature_verify(id, data, signature)` | `kmipkit.NewSignatureVerifyRequest(id, data, signature, ...)` | `SignatureVerifyOption` |
| `mac(id, data)` | `kmipkit.NewMACRequest(id, data, ...)` | `MACOption` |
| `mac_verify(id, data, mac)` | `kmipkit.NewMACVerifyRequest(id, data, mac, ...)` | `MACVerifyOption` |

The arguments have the types of the fields they fill: an `ID`, data and
signatures as `[]byte`, an attribute, a reason, an object or a wrapping
specification as a structure by its fields (`RevocationReason{...}`,
`SymmetricKey{...}`, `CryptographicParameters{...}`) or an `*Item`
([items](requests.md#items-any-structure-of-kmip)),
an algorithm as a `CryptographicAlgorithm`, a tag as a `Tag`.

## The other operations

From 1.6.0 on there is one for each other operation too, which takes what Rust's
takes. It has no options: the other fields are set in the request it
returns.

| Rust | Go |
|---|---|
| `derive_key(object_type, id, derivation_method, derivation_parameters)` | `kmipkit.NewDeriveKeyRequest(objectType, id, derivationMethod, derivationParameters)` |
| `re_certify(id)` | `kmipkit.NewReCertifyRequest(id)` |
| `check(id)` | `kmipkit.NewCheckRequest(id)` |
| `get_attribute_list(id)` | `kmipkit.NewGetAttributeListRequest(id)` |
| `obtain_lease(id)` | `kmipkit.NewObtainLeaseRequest(id)` |
| `get_usage_allocation(id, usage_limits_count)` | `kmipkit.NewGetUsageAllocationRequest(id, usageLimitsCount)` |
| `archive(id)` | `kmipkit.NewArchiveRequest(id)` |
| `recover(id)` | `kmipkit.NewRecoverRequest(id)` |
| `validate()` | `kmipkit.NewValidateRequest()` |
| `query(query_functions)` | `kmipkit.NewQueryRequest(queryFunctions)` |
| `cancel(correlation_value)` | `kmipkit.NewCancelRequest(correlationValue)` |
| `poll(correlation_value)` | `kmipkit.NewPollRequest(correlationValue)` |
| `put(id, object)` | `kmipkit.NewPutRequest(id, object)` |
| `notify(id, attributes)` | `kmipkit.NewNotifyRequest(id, attributes)` |
| `discover_versions()` | `kmipkit.NewDiscoverVersionsRequest()` |
| `rng_retrieve(data_length)` | `kmipkit.NewRNGRetrieveRequest(dataLength)` |
| `rng_seed(data)` | `kmipkit.NewRNGSeedRequest(data)` |
| `hash(cryptographic_parameters, data)` | `kmipkit.NewHashRequest(cryptographicParameters, data)` |
| `create_split_key(split_key_parts, split_key_threshold, split_key_method)` | `kmipkit.NewCreateSplitKeyRequest(splitKeyParts, splitKeyThreshold, splitKeyMethod)` |
| `join_split_key(object_type, unique_identifiers)` | `kmipkit.NewJoinSplitKeyRequest(objectType, uniqueIdentifiers)` |
| `import(id, object)` | `kmipkit.NewImportRequest(id, object)` |
| `export(id)` | `kmipkit.NewExportRequest(id)` |
| `log(log_message)` | `kmipkit.NewLogRequest(logMessage)` |
| `login()` | `kmipkit.NewLoginRequest()` |
| `logout(ticket)` | `kmipkit.NewLogoutRequest(ticket)` |
| `delegated_login(rights)` | `kmipkit.NewDelegatedLoginRequest(rights)` |
| `adjust_attribute(id, attribute_reference, adjustment_type)` | `kmipkit.NewAdjustAttributeRequest(id, attributeReference, adjustmentType)` |
| `set_endpoint_role(endpoint_role)` | `kmipkit.NewSetEndpointRoleRequest(endpointRole)` |
| `pkcs11(function)` | `kmipkit.NewPKCS11Request(function)` |
| `interop(interop_function, interop_identifier)` | `kmipkit.NewInteropRequest(interopFunction, interopIdentifier)` |
| `re_provision()` | `kmipkit.NewReProvisionRequest()` |
| `set_defaults(defaults_information)` | `kmipkit.NewSetDefaultsRequest(defaultsInformation)` |
| `set_constraints(constraints)` | `kmipkit.NewSetConstraintsRequest(constraints)` |
| `get_constraints()` | `kmipkit.NewGetConstraintsRequest()` |
| `query_asynchronous_requests()` | `kmipkit.NewQueryAsynchronousRequestsRequest()` |
| `process(correlation_value)` | `kmipkit.NewProcessRequest(correlationValue)` |
| `ping()` | `kmipkit.NewPingRequest()` |
| `obliterate(id)` | `kmipkit.NewObliterateRequest(id)` |
| `create_user()` | `kmipkit.NewCreateUserRequest()` |
| `create_group()` | `kmipkit.NewCreateGroupRequest()` |
| `create_credential(credential_type, credential)` | `kmipkit.NewCreateCredentialRequest(credentialType, credential)` |
| `deactivate(id)` | `kmipkit.NewDeactivateRequest(id)` |
| `encapsulate(id)` | `kmipkit.NewEncapsulateRequest(id)` |
| `decapsulate(id, data)` | `kmipkit.NewDecapsulateRequest(id, data)` |

The *Object Type* of `NewImportRequest` is read from the object, that of
`NewCreateSplitKeyRequest` is *Split Key*, and the *Put Function* of
`NewPutRequest` is *New*.

## What programs use most

From 2.0.0 on. What each sends, and what it does not say, is in
[the shortcuts of every language](../shortcuts.md#what-programs-use-most).

| What | Call |
|---|---|
| Encrypt, AES-GCM | `client.EncryptAESGCM(ctx, key, data)` |
| Decrypt it | `client.DecryptAESGCM(ctx, encrypted)` |
| Encrypt, ChaCha20-Poly1305 | `client.EncryptChaCha20Poly1305(ctx, key, data)` |
| Decrypt it, ChaCha20-Poly1305 | `client.DecryptChaCha20Poly1305(ctx, encrypted)` |
| An object by its name | `client.FindByName(ctx, name)` |
| An AES key by HKDF | `client.DeriveAESKeyHKDF(ctx, key, length, purpose, salt, info, hash)`, or `NewAESKeyHKDFRequest` |
| An AES key by PBKDF2 | `client.DeriveAESKeyPBKDF2(ctx, password, length, purpose, salt, iterations, hash)`, or `NewAESKeyPBKDF2Request` |
| A key wrapped with another, read | `client.GetWrappedKey(ctx, key, wrappingKey, how)` |
| The same, registered | `client.RegisterWrappedKey(ctx, algorithm, length, wrapped, wrappingKey, usage, how)`, or `NewWrappedKeyRegisterRequest` |
| The same, imported | `client.ImportWrappedKey(ctx, id, algorithm, length, wrapped, wrappingKey, usage, how)`, or `NewWrappedKeyImportRequest` |
| A certificate for a CSR | `client.CertifyCSR(ctx, csr)`, or `NewCSRCertifyRequest` |
| Is the server ready for post-quantum | `client.PostQuantumReadiness(ctx)` |

`EncryptAESGCM` gives an `EncryptedData` (`Key`, `IV`, `Data`, `Tag`), which decrypting takes;
`FindByName` a `Found` (`One`, `All`); and `PostQuantumReadiness` a `PostQuantumReadiness`
(`Ready`, `Connection`, `Server`, `Encapsulation`, `Explanation`), where nil is *not known*. A
`Client`, a `Pool` and an `AsyncPool` have them. The derived key takes `DeriveKeyOption` and the
imported one `ImportOption`: `WithName`, `WithAttribute`, `WithActive`; the additional data is
`WithAdditionalData`.

`how` a key is wrapped is a `WrapMode`: `WrapModePadded`, `WrapModeUnpadded` or `WrapModeOfTheKey`.

### What comes before

What is derived from has to be in the server, for *Derive Key* and *Active*. A key that is derived,
registered or imported does nothing until it is activated, which `WithActive()` does in the same request. A
server that has several authorities, or none of its own, signs a CSR with the one whose certificate a
*Certificate Link* of the new one says.

```go
// keyOfAPassword is the password, stored in the server, and an AES key derived from it. The
// salt is of 16 bytes at random (crypto/rand), and is kept to derive the same key again.
func keyOfAPassword(ctx context.Context, client *kmipkit.Client, password, salt []byte) (*kmipkit.DeriveKeyResponse, error) {
	secret, err := kmipkit.SecretData{
		SecretDataType: kmipkit.SecretDataTypePassword,
		KeyBlock:       kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: password},
	}.ToItem()
	if err != nil {
		return nil, err
	}
	stored, err := client.Register(ctx, kmipkit.NewRegisterRequest(secret,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskDeriveKey), kmipkit.WithActive()))
	if err != nil {
		return nil, err
	}
	return client.DeriveAESKeyPBKDF2(ctx, stored.UniqueIdentifier, 256, kmipkit.KeyPurposeEncrypt, salt, 0, 0,
		kmipkit.WithActive())
}

// keyForInvoices is a key to derive others from, and one of them.
func keyForInvoices(ctx context.Context, client *kmipkit.Client) (*kmipkit.DeriveKeyResponse, error) {
	parent, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskDeriveKey), kmipkit.WithActive())
	if err != nil {
		return nil, err
	}
	return client.DeriveAESKeyHKDF(ctx, parent.UniqueIdentifier, 256, kmipkit.KeyPurposeEncrypt, nil, []byte("invoices"), 0,
		kmipkit.WithActive())
}

// copied is a key to wrap others with; and key, read wrapped with it and stored again.
func copied(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (*kmipkit.RegisterResponse, error) {
	wrapping, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeWrap, kmipkit.WithActive())
	if err != nil {
		return nil, err
	}
	with, how := wrapping.UniqueIdentifier, kmipkit.WrapModePadded
	wrapped, err := client.GetWrappedKey(ctx, key, with, how)
	if err != nil {
		return nil, err
	}
	usage := kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt
	return client.RegisterWrappedKey(ctx, kmipkit.CryptographicAlgorithmAES, 256, wrapped, with, usage, how,
		kmipkit.WithActive())
}

// signed is a certificate for the request, signed by an authority of the server.
func signed(ctx context.Context, client *kmipkit.Client, csr []byte, authority string) (*kmipkit.CertifyResponse, error) {
	link, err := kmipkit.LinkAttribute(kmipkit.LinkTypeCertificateLink, authority, client.Version())
	if err != nil {
		return nil, err
	}
	return client.CertifyCSR(ctx, csr, kmipkit.WithAttribute(link))
}
```

## Every refinement

| Rust | Go | On |
|---|---|---|
| `.name(text)` | `kmipkit.WithName(text)` | create, symmetric and AES key, key pair (both keys), register, locate, re-key, certify |
| `.attribute(attribute)` | `kmipkit.WithAttribute(item)` | the same |
| `.vendor_attribute(name, value)` | `kmipkit.WithVendorAttribute(name, value)`: the name of a [vendor attribute](vendors.md#vendor-attributes-by-vendor-and-name) and its value | the same |
| `.usage(mask)` | `kmipkit.WithUsage(mask)` | create, symmetric and AES key, register |
| `.usage(private, public)` | `kmipkit.WithKeyPairUsage(private, public)` | key pair |
| `.active()` | `kmipkit.WithActive()`: an *Activation Date* that has passed: the object is *Active* at once | create, key pair, register |
| `.private_key_attribute(a)` | `kmipkit.WithPrivateKeyAttribute(item)` | key pair |
| `.public_key_attribute(a)` | `kmipkit.WithPublicKeyAttribute(item)` | key pair |
| `.maximum_items(n)` | `kmipkit.WithMaximumItems(n)` | locate |
| `.offset_items(n)` | `kmipkit.WithOffsetItems(n)` | locate |
| `.key_format(format)` | `kmipkit.WithKeyFormat(format)` | get |
| `.key_wrap_type(type)` | `kmipkit.WithKeyWrapType(wrapType)` | get |
| `.key_compression(type)` | `kmipkit.WithKeyCompression(compression)` | get |
| `.wrapped_with(specification)` | `kmipkit.WithWrapping(specification)`; a nil one is refused when sending | get |
| `.attribute(tag)` | `kmipkit.WithAttributeReference(attribute)`: a `Tag` or an *Attribute Reference* item | get attributes |
| `.compromised_at(seconds)` | `kmipkit.WithCompromisedAt(seconds)` | revoke |
| `.replacing(current)` | `kmipkit.WithReplacing(current)`; a nil one is refused when sending (from 1.6.0 on), as that of `WithWrapping` | modify attribute |
| `.parameters(parameters)` | `kmipkit.CryptographicParameters{...}`, or `kmipkit.WithParameters(item)` | the six cryptographic starts |
| `.iv(bytes)` | `kmipkit.WithIV(iv)` | encrypt, decrypt |
| `.additional_data(bytes)` | `kmipkit.WithAdditionalData(data)` | encrypt, decrypt |
| `.tag(bytes)` | `kmipkit.WithTag(tag)` | decrypt |
| `.first_part()` | `kmipkit.WithFirstPart()` | the six cryptographic starts |
| `.next_part(value)` | `kmipkit.WithNextPart(correlationValue)` | the six cryptographic starts |
| `.last_part()` | `kmipkit.WithLastPart()` | the six cryptographic starts |

Rust's `.attribute` is two methods, one for the calls that make objects
(an attribute) and one for *Get Attributes* (a tag, or an
`AttributeReference`); Go names the second `WithAttributeReference`. Rust's methods with an attribute's name
(`.extractable(false)`, the trait `WithAttributes`) are Rust only: in Go,
`kmipkit.WithAttribute(kmipkit.Boolean(kmipkit.TagExtractable, false))`.

## An option fits only the requests it refines

Each start takes its own interface of options (`CreateOption`,
`EncryptOption`...), and each option is a type that has the methods of the
interfaces it fits:

| An option of type | Returned by | Fits |
|---|---|---|
| `NameOption` | `WithName` | `CreateOption`, `RegisterOption`, `LocateOption`, `ReKeyOption`, `CertifyOption` |
| `AttributeOption` | `WithAttribute` | `CreateOption`, `CreateKeyPairOption`, `RegisterOption`, `LocateOption`, `ReKeyOption`, `CertifyOption` |
| `UsageOption` | `WithUsage` | `CreateOption`, `RegisterOption` |
| `CryptographicOption` | `WithParameters`, `WithFirstPart`, `WithNextPart`, `WithLastPart` | `EncryptOption`, `DecryptOption`, `SignOption`, `SignatureVerifyOption`, `MACOption`, `MACVerifyOption` |
| `CipherOption` | `WithIV`, `WithAdditionalData` | `EncryptOption`, `DecryptOption` |
| `ActiveOption` | `WithActive` | `CreateOption`, `CreateKeyPairOption`, `RegisterOption` |
| `CreateKeyPairOption` | `WithKeyPairName`, `WithKeyPairUsage`, `WithPrivateKeyAttribute`, `WithPublicKeyAttribute` | that one |
| `LocateOption` | `WithMaximumItems`, `WithOffsetItems` | that one |
| `GetOption` | `WithKeyFormat`, `WithKeyWrapType`, `WithKeyCompression`, `WithWrapping` | that one |
| `GetAttributesOption` | `WithAttributeReference` | that one |
| `RevokeOption` | `WithCompromisedAt` | that one |
| `ModifyAttributeOption` | `WithReplacing` | that one |
| `DecryptOption` | `WithTag` | that one |

An option given to a request it does not refine does not compile:

```text
cannot use kmipkit.WithIV(nil) (value of struct type kmipkit.CipherOption) as kmipkit.GetOption value in argument to kmipkit.NewGetRequest: kmipkit.CipherOption does not implement kmipkit.GetOption (missing method applyGet)
```

The methods of the interfaces are not exported: the options are the
package's. An option can be kept in a variable and given to several
requests (an `EncryptOption` and a `DecryptOption` at once, for a
`CryptographicOption`); a `nil` option is skipped. A list of options of one
kind is a slice of its interface:

```go
func certifyWithSubject(ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID, commonName string) (*kmipkit.CertifyResponse, error) {
	subject := []kmipkit.CertifyOption{
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectCN, commonName)),
	}
	return client.Certify(ctx, kmipkit.NewCertifyRequest(publicKey, subject...))
}
```

## What they fill

Exactly what Rust's calls fill, listed in
[shortcuts.md](../shortcuts.md#what-the-shortcuts-fill). In Go:

- `NewSymmetricKeyRequest` and `NewAESKeyRequest` set `ObjectType` to
  `ObjectTypeSymmetricKey` and start `Attributes` with *Cryptographic
  Algorithm* and *Cryptographic Length*; `NewCreateKeyPairRequest` starts
  `CommonAttributes` with the same two. The options add after them, in
  their order.
- `WithName` adds the *Name* as `Attributes.AddName(text,
  kmipkit.NameTypeUninterpretedTextString)` does, or `AddName(text, 0)`,
  the same: a structure in KMIP 2.x, a text in 3.0, as the connection
  writes a name.
- `WithUsage` adds `kmipkit.Mask(kmipkit.TagCryptographicUsageMask, mask)`.
  `WithKeyPairUsage(private, public)` adds one to `PrivateKeyAttributes`
  and one to `PublicKeyAttributes`.
- `NewRegisterRequest(object)` reads `ObjectType` from the object: a
  `SymmetricKey{...}` is `ObjectTypeSymmetricKey`, a
  `Certificate{...}` `ObjectTypeCertificate`. An item that is not a
  managed object leaves it 0, and sending the request fails before
  anything is sent.
- `NewDeleteAttributeRequest(id, attribute)` and
  `WithAttributeReference(attribute)` take a `kmipkit.AttributeReference`,
  as Rust's take a `Tag` or an `AttributeReference`: a `Tag` (`TagState`,
  or a tag of a vendor, `cosmian.TagCertificateAttributes`), of which they
  write the *Attribute Reference*, a `VendorAttributeName`, a vendor
  attribute by its vendor and name
  ([vendors](vendors.md#vendor-attributes-by-vendor-and-name)), or an
  `*Item`, the *Attribute Reference* itself, sent as it is.
  No other type is one, so a number written without a type does not
  compile there: `kmipkit.Tag(0x540001)`. A number that is not a tag is
  refused when the request is sent
  (`invalid Attribute Reference: 0x000012 is not a tag`), and so is a nil
  reference given to `WithAttributeReference`.
- `WithFirstPart` and `WithLastPart` set `InitIndicator` and
  `FinalIndicator` to true.
- A list of attributes no option adds to stays `nil`, as in the request
  form: a *Locate* without options finds every object; a *Re-key* without
  them sends no attributes.

A tag and the name of a vendor attribute, in one request and the next:

```go
func stateAndTier(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	tier := kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "tier"}
	if _, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagState), kmipkit.WithAttributeReference(tier))); err != nil {
		return err
	}
	_, err := client.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, tier))
	return err
}
```

## A batch, the asynchronous pool, validating and previewing

A constructor's request is a request: it goes wherever one goes.

```go
func createAndActivate(ctx context.Context, client *kmipkit.Client) (kmipkit.ID, error) {
	batch := client.NewBatch()
	var created kmipkit.CreateResponse
	request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
	if err != nil {
		return kmipkit.ID{}, err
	}
	create, err := batch.Add(request, &created)
	if err != nil {
		return kmipkit.ID{}, err
	}
	activate, err := batch.Add(kmipkit.NewActivateRequest(kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)), nil)
	if err != nil {
		return kmipkit.ID{}, err
	}
	results, err := batch.Send(ctx)
	if err != nil {
		return kmipkit.ID{}, err
	}
	return created.UniqueIdentifier, errors.Join(results.Err(create), results.Err(activate))
}

func manyAtOnce(pool *kmipkit.AsyncPool, key kmipkit.ID, messages [][]byte) error {
	done := make(chan *kmipkit.Pending, len(messages))
	for _, message := range messages {
		if _, err := pool.Go(kmipkit.NewEncryptRequest(key, message), &kmipkit.EncryptResponse{}, nil, done); err != nil {
			return err
		}
	}
	var failed error
	for range messages {
		failed = errors.Join(failed, (<-done).Err)
	}
	return failed
}

func checkFirst(client *kmipkit.Client) error {
	request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
	if err != nil {
		return err
	}
	if err := client.ValidateRequest(request, nil); err != nil {
		return err // what this connection cannot write, found without the server
	}
	preview, err := client.PreviewRequest(request, nil)
	if err != nil {
		return err
	}
	fmt.Println(preview) // the message as it would travel, without its secrets
	return nil
}
```

`ValidateRequest` and `PreviewRequest` are methods of a `Pool` and of an
`AsyncPool` too, with the same arguments: they need no connection, and none sends
anything ([pools](concurrency.md#several-goroutines-a-pool)). An `AsyncPool` has
the methods of the shortcuts too: `pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, ...)`
waits for the answer while the pool's thread carries the request
([the asynchronous pool](concurrency.md#the-asynchronous-pool)).

## Settings of a call

What a request is sent with besides its fields (the *Asynchronous
Indicator*, a vendor's field, how its JSON or XML is written, Rust's
`.asynchronous(...)`, `.extension_field(...)`, `.mask_names(...)`) is a
`*kmipkit.CallOptions`, given to `SendWith` with the request the shortcut
built ([more than the fields](requests.md#more-than-the-fields-calloptions)):

```go
func getKeepingUnread(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) (*kmipkit.GetResponse, error) {
	var got kmipkit.GetResponse
	err := client.SendWith(ctx, kmipkit.NewGetRequest(key, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw)), &got,
		&kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
	return &got, err
}
```

`CreateAESKey` and `CreateSymmetricKey` send with nothing more; for a
setting, send their request, `NewAESKeyRequest(...)`, with `SendWith`.

## A field no shortcut covers

The constructor returns the request struct, whose every field can be set
before it is sent: Rust's `.with(|request| ...)`. The request form, the
struct written whole, is the other way
([the request form](requests.md#requests-and-shortcuts)).

```go
// reEncrypt decrypts with one key and encrypts the result with another, in
// one message: the plaintext never leaves the server.
func reEncrypt(ctx context.Context, client *kmipkit.Client, oldKey, newKey kmipkit.ID, ciphertext []byte) (*kmipkit.EncryptResponse, error) {
	batch := client.NewBatch()
	decrypt, err := batch.Add(kmipkit.NewDecryptRequest(oldKey, ciphertext), nil)
	if err != nil {
		return nil, err
	}
	if err := batch.Ephemeral(decrypt); err != nil { // its output stays on the server
		return nil, err
	}
	// Data an earlier item of the batch produced: the data argument is
	// bytes, so the field is set on the request.
	encrypt := kmipkit.NewEncryptRequest(newKey, nil)
	encrypt.Data = kmipkit.DataOutputOf(kmipkit.DataDecrypt)
	var encrypted kmipkit.EncryptResponse
	encrypts, err := batch.Add(encrypt, &encrypted)
	if err != nil {
		return nil, err
	}
	results, err := batch.Send(ctx)
	if err != nil {
		return nil, err
	}
	return &encrypted, errors.Join(results.Err(decrypt), results.Err(encrypts))
}

func softwareProtectedKey(ctx context.Context, client *kmipkit.Client) (*kmipkit.CreateResponse, error) {
	request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
	if err != nil {
		return nil, err
	}
	request.ProtectionStorageMasks = []kmipkit.ProtectionStorageMask{kmipkit.ProtectionStorageMaskSoftware}
	return client.Create(ctx, request)
}
```

## Rotating a key or a pair in one call

From 2.0.0 on. `Client.RotateKey` replaces a key, or a pair by its private key, with a new one that takes its name
([what it does and what it does not](../shortcuts.md#rotating-a-key-or-a-pair-in-one-call)).

> [!WARNING]
> **Keep with the data the identifier of the key that encrypted it**: after this the name leads to the new key. And
> **look at the problems**: once the new key is made the call does not fail.

```go
func rotate(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	rotated, err := client.RotateKey(ctx, key, nil)
	if err != nil {
		return err
	}
	fmt.Println(rotated.UniqueIdentifier, "takes the place of", rotated.Replaced)
	for _, problem := range rotated.Problems {
		fmt.Println(problem)
	}
	return nil
}
```

The key may be a name too: `kmipkit.NameID("payments")`. `RotatedKey` has `UniqueIdentifier`, `PublicKey`, `State`, `PublicState`, `Replaced`, `ReplacedPublicKey`, `ReplacedState`, `ReplacedPublicState` (nil or 0 for what is not of a pair, or could not be read) and `Problems`, a `KeyProblem` each: its `Message`, and its `Kind`, a `KeyProblemKind`: `KeyProblemNameNotMoved`, `KeyProblemNotActive`, `KeyProblemDates`, `KeyProblemUnread` or `KeyProblemNotAsReplaced`. The last argument is a `*CallOptions`, or nil. `Pool.RotateKey` and `AsyncPool.RotateKey` are the same.

## Destroying an object and all trace of it

From 2.0.0 on, over KMIP 3.0. `Client.PlanPurge` only reads, and says what would be done; `Client.Purge` does it if the server and the object are still those of the plan
([what it compares](../shortcuts.md#destroying-an-object-and-all-trace-of-it)).

> [!WARNING]
> **A purge destroys the object for ever**, and the record that it existed: what only that key opens is lost, and
> every key that was wrapped with it. KMIP has no request that compares and destroys: an object that another program begins to use in the moment between the
> last look and *Destroy* is destroyed all the same. While a purge runs, nobody else should change it. What stays,
> and what else can go wrong, is in [the page of every
> language](../shortcuts.md#destroying-an-object-and-all-trace-of-it).

```go
func purge(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	plan, err := client.PlanPurge(ctx, key, nil, nil)
	if err != nil {
		return err
	}
	fmt.Println(plan)
	purged, err := client.Purge(ctx, plan, nil) // only once somebody has looked at the plan
	if err != nil {
		return err
	}
	fmt.Println(purged.Confirmed)
	return nil
}
```

`PurgePlan` has `KMIPVersion`, `VendorIdentification`, `ServerName`, `ServerSerialNumber`, `UniqueIdentifier`, `ObjectType`, `InitialDate`, `State`, `Names`, `CryptographicAlgorithm`, `CryptographicLength`, `Links`, `ReasonCode`, `ReasonMessage`, `Steps` (the names of KMIP; the date in seconds since 1970), and its `String()` is for a person to read. Its links are `PurgeLink`: `LinkType` and `Object`. `Purged` has `UniqueIdentifier`, `Done` and `Confirmed`: whether the server says after it that there is no such object. If anything is not as in the plan it is `StatusPlanChanged`, and nothing was touched; if it stopped half way the error has `Values.Interrupted`, with what was done. The last argument is a `*CallOptions`, and the third of the plan a reason: either may be nil. `Pool.PlanPurge`, `Pool.Purge`, `AsyncPool.PlanPurge` and `AsyncPool.Purge` are the same.

## Where they are tested

`bindings/go/shortcuts_test.go`, against the test server of the
repository: every start with every option, compared with the request form
both as a Go value and as the message each would send; each sent to the
server, with a round trip for each it carries out (*Create*, *Register*,
*Get*, *Get Attributes*, *Locate* by name, *Activate*, *Revoke*,
*Destroy*, *Add*, *Set*, *Modify* and *Delete Attribute*, *Re-key*,
*Encrypt* and *Decrypt*), *Re-key Key Pair* refused for a key that is of
no pair, and the others (*Create Key Pair*, *Certify*, *Sign*, *Signature
Verify*, *MAC*, *MAC Verify*) read and refused as not supported; a batch, a `Pool` (with its
`ValidateRequest` and `PreviewRequest`) and an `AsyncPool`
(`shortcuts_async_test.go`); that every start of
[shortcuts.md](../shortcuts.md) marked "all" is in the package, with its
Rust name in its documentation and a row in this page; and that options
given to requests they do not refine do not compile. `go doc` shows each
constructor and option with the Rust call it is:

```bash
go doc github.com/garaguv/KMIPKit/bindings/go.NewAESKeyRequest
```
