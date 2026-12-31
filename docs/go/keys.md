# Keys, certificates and attributes

Part of the [Go guide](../go.md). What a program does with the objects on a
server: creates them, finds them, changes their attributes, puts them in
use and retires them, stores keys it already has and takes keys out, and
has certificates issued. The programs are
[`key_lifecycle`](../../bindings/go/examples/key_lifecycle/main.go),
[`wrap_export`](../../bindings/go/examples/wrap_export/main.go) and
[`certificate`](../../bindings/go/examples/certificate/main.go). The
requests are written with the [shortcuts](shortcuts.md) (Rust's calls:
`client.CreateAESKey` is `client.create_aes_key`); each is also a struct
that can be written whole, [the request form](requests.md#requests-and-shortcuts),
for the fields no shortcut covers.

## The life of a key

A key on a KMIP server has a state. It is created *Pre-Active* (nobody can
use it yet), becomes *Active*, and is revoked (*Deactivated* or
*Compromised*) when it is retired. KMIP destroys an object only in the
Pre-Active or Deactivated state (KMIP 2.1 §6.1.15), and a Compromised one
becomes Destroyed Compromised (the state model, §4.57), so an Active key is
taken out of use first (*Revoke*, or *Deactivate* in KMIP 3.0): that works
with every server. The library
does not check the state; the server does. A server may not enforce the
rule; Eviden KMS (formerly Cosmian KMS) 5.30.0 does (it refuses with *Wrong Key Lifecycle State*,
in the [verification](../interop/README.md)). KMIP leaves a key that has been
re-keyed in the state it had. Some servers leave it Deactivated (Eviden KMS
5.30.0 does), and then it can be destroyed without revoking it. Eviden KMS
5.30.0 also refuses to revoke a key that is still Pre-Active, unless
the reason is a compromise. `client.Retire(ctx, id, reason)` does the right
thing in every state (below).

**In KMIP 3.0, *Revoke* always makes the object Compromised**, whatever the
reason (§6.1.51). To end the use of a key that is not compromised there is
*Deactivate* (`client.Deactivate`), which 2.0 and 2.1 do not have. `client.Retire`
sends the one that is due in the version of the connection.

Eviden KMS 5.30.0 refuses a *Get* of a Deactivated key, so of the old key
after every Re-key: *Permission Denied*, `DENIED`. It is the server's
policy, not the client's identity, and the error's hint says both;
`client.Export` gives the key
([D17](../interop/cosmian-kms-5.31.0.md#d17-get-of-a-deactivated-key-is-denied)).

```go
func lifeOfAKey(ctx context.Context, client *kmipkit.Client, name string) error {
	// 1. Create. The server makes the key; it never has to leave it. The
	//    usage mask says what the key may do, and the server refuses the rest.
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt,
		kmipkit.WithName(name))
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier

	// 2. Activate: from now on the key can be used.
	if _, err := client.Activate(ctx, kmipkit.NewActivateRequest(key)); err != nil {
		return err
	}

	// 3. Rotate: a new key with the same attributes replaces this one. The
	//    server links the two, so the old one can still decrypt old data.
	rotated, err := client.ReKey(ctx, kmipkit.NewReKeyRequest(key))
	if err != nil {
		return err
	}

	// 4. Retire both. KMIP does not let an Active key be destroyed: Retire
	//    reads the state (Get Attributes), revokes the key (in 3.0, deactivates
	//    it) only if it is Active, and then destroys it (Destroy).
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
	for _, id := range []kmipkit.ID{key, rotated.UniqueIdentifier} {
		if _, err := client.Retire(ctx, id, reason); err != nil {
			return err
		}
	}
	return nil
}
```

`client.Retire` is a convenience of this library over standard
operations, not an operation of KMIP: *Get Attributes* of the object's
*State* (only the state is read: an attribute of the answer the library
cannot read is set aside, whatever the options say), *Revoke* only if the
state is *Active* (in KMIP 3.0, *Deactivate* unless the reason is a
compromise), and *Destroy*, each in a message of its own.
`kmipkit.WithState(kmipkit.StateDeactivated)` gives the state the program
knows and saves the *Get Attributes*. The first request that fails is the
error, and what was done stays done
([retiring an object](../shortcuts.md#retiring-an-object)).

The other operations of an object's life: *Archive* and *Recover* move it
to and from storage the server keeps apart, *Obliterate* (KMIP 3.0) removes
even its record, *Check* asks whether it may be used for something, and
*Obtain Lease* asks for a lease to use it. All are methods with the same
shape ([every operation](operations.md)). A key that was compromised is revoked
with `kmipkit.RevocationReasonCodeKeyCompromise` and the date it happened,
`kmipkit.WithCompromisedAt(seconds)`.

### Other key types

A key pair is created in one request, with attributes for both halves and
for each: the algorithm and the length, and `WithAttribute`, go in the common
attributes; `WithKeyPairName(private, public)`, `WithKeyPairUsage(private, public)`,
`WithPrivateKeyAttribute` and `WithPublicKeyAttribute` in those of one key.
In KMIP a name is of one object only, so each key has its own:

```go
func rsaKeyPair(ctx context.Context, client *kmipkit.Client) (private, public kmipkit.ID, err error) {
	request, err := kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign,
		kmipkit.WithKeyPairName("signer", "signer-public"))
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	pair, err := client.CreateKeyPair(ctx, request)
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}
	return pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier, nil
}
```

An elliptic-curve pair names its curve too
(`kmipkit.WithAttribute(kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256})`
with `CryptographicAlgorithmECDSA` or `CryptographicAlgorithmEC`); *Re-key
Key Pair* rotates a pair, `kmipkit.NewReKeyKeyPairRequest(privateKey)`. A secret that is not a key (a password, a seed)
is a *Secret Data* object, and which algorithms and lengths a server makes
is the server's to say (*Query*, or its documentation).

## Keys made for one thing

One call makes a key, or a pair, of one kind, with the usage that its purpose
needs and nothing else: a key that encrypts does not wrap, and the public key
of a pair that signs only verifies. The purpose is a
`KeyPurpose`: `KeyPurposeEncrypt`, `KeyPurposeWrap`, `KeyPurposeSign` or
`KeyPurposeKeyAgreement`.

```go
func makeKeys(ctx context.Context, client *kmipkit.Client) error {
	_, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt,
		kmipkit.WithName("payments"), kmipkit.WithActive())
	if err != nil {
		return err
	}
	_, err = client.CreateECKeyPair(ctx, kmipkit.RecommendedCurveP256, kmipkit.KeyPurposeSign,
		kmipkit.WithKeyPairName("signer", "signer-public"), kmipkit.WithActive())
	if err != nil {
		return err
	}
	// KMIP 3.0.
	_, err = client.CreateKeyPairOf(ctx, kmipkit.CryptographicAlgorithmMLDSA65, kmipkit.WithActive())
	return err
}
```

| | |
|---|---|
| `CreateAESKey(length, purpose)` | An AES key of 128, 192 or 256 bits, to encrypt or to wrap |
| `CreateHMACKey(hashingAlgorithm, length)` | A key of 112 bits or more, to make and verify HMAC codes |
| `CreateRSAKeyPair(length, purpose)` | An RSA pair of 2048 bits or more, to sign, to encrypt or to wrap |
| `CreateECKeyPair(curve, purpose)` | A pair of a curve of 224 bits or more, with its length, to sign or to agree on a secret |
| `CreateKeyPairOf(algorithm)` | A pair of an algorithm whose name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one |
| `CreateSymmetricKey(ctx, algorithm, length, purpose, ...)` | A key of any other symmetric algorithm, to encrypt or to wrap |
| `NewCreateKeyPairRequest(algorithm, length, purpose, ...)` | A pair of any other algorithm, each key with its part of the purpose |

X25519, X448, ML-DSA, SLH-DSA, ML-KEM and its hybrids need KMIP 3.0. In 2.0
and 2.1 a pair of Curve25519 is a `CreateKeyPair` of *ECDH* and 256 bits, with
the *Recommended Curve* CURVE25519 in the *Cryptographic Domain Parameters*.

`WithUsage` and an *Activation Date* given after replace what is there.

What is not of the table is an error that is `StatusInvalidRequest`, and
nothing is sent: an RSA pair of 1024 bits, an AES key to sign, a curve whose
name does not say its length. The two general ones check neither the
length nor the algorithm: the server says it.

Each has a function that gives its request, for a batch: `NewAESKeyRequest`,
`NewHMACKeyRequest`, `NewRSAKeyPairRequest`, `NewECKeyPairRequest`,
`NewKeyPairOfRequest`.

`kmipkit.WithActive()` makes the new object *Active*, ready to use, in the
same request, so that no program finds it half made; it is of *Create*,
*Create Key Pair* and *Register*. It is an *Activation Date* that has passed,
one hour ago (KMIP 2.1 §4.57). **The answer does not have the state.** If a
server does not take the date as one that has passed, because its clock is
more than an hour behind for example, the object is there and is *Pre-Active*,
and using it fails with *Wrong Key Lifecycle State*. *Get Attributes* with
`kmipkit.WithAttributeReference(kmipkit.TagState)` says its state, and
*Activate* activates it. In the request form, `Attributes.AddActive` adds it.
A server may refuse the date instead, with *Invalid Field*, as PyKMIP 0.11.0
does: nothing is made then, and the program asks again without
`kmipkit.WithActive()` and sends an *Activate*.

- **X25519, X448 and the curves for a secret** have *Key Agreement* and *Derive
  Key*, the operation of KMIP that agrees on it.
- **ML-KEM and its hybrids** have *Key Agreement* in both keys: KMIP has no
  usage for encapsulating. They go without a length, as ML-DSA and SLH-DSA do.

## Attributes

Every object has attributes: some the server sets (*State*, *Initial
Date*, *Unique Identifier*), some the client gives when it creates the
object, and some the client may change later.

```go
func attributesOf(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	// Which attributes it has: their names, as Attribute References.
	// In the request form.
	list, err := client.GetAttributeList(ctx, &kmipkit.GetAttributeListRequest{UniqueIdentifier: id})
	if err != nil {
		return err
	}
	fmt.Println(len(list.AttributeReferences), "attributes")

	// Their values: all of them...
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id))
	if err != nil {
		return err
	}
	if name, ok := read.Attributes.Name(); ok {
		fmt.Println("name:", name)
	}

	// ...or those asked for, by tag.
	read, err = client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagCryptographicLength),
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return err
	}
	if length, ok := read.Attributes.Get(kmipkit.TagCryptographicLength).AsInteger(); ok {
		fmt.Println("length:", length)
	}
	return nil
}
```

Changing them, one per request:

```go
func changeAttributes(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	// Set: the attribute gets this value, whether it had one or not.
	contact := kmipkit.Text(kmipkit.TagContactInformation, "security@example.com")
	if _, err := client.SetAttribute(ctx, kmipkit.NewSetAttributeRequest(id, contact)); err != nil {
		return err
	}
	// Add: one more value of an attribute that can have several.
	backups := kmipkit.Text(kmipkit.TagObjectGroup, "backups")
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, backups)); err != nil {
		return err
	}
	// A Name: a structure in KMIP 2.x, a text in 3.0; Name writes it, and
	// the library sends it as the connection's version does.
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, kmipkit.Name("payroll-2026"))); err != nil {
		return err
	}
	// Modify: this value becomes that one.
	archives := kmipkit.Text(kmipkit.TagObjectGroup, "archives")
	if _, err := client.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(id, archives,
		kmipkit.WithReplacing(backups))); err != nil {
		return err
	}
	// Delete: every value, by the tag of the attribute (an Attribute
	// Reference). One value alone is deleted by giving it as
	// DeleteAttributeRequest.CurrentAttribute, in the request form.
	_, err := client.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, kmipkit.TagContactInformation))
	return err
}
```

Which attributes a client may set, and on which objects, is the
specification's (and then the server's) rule: an attribute the server sets
itself is refused with `ResultReasonPermissionDenied` or
`ResultReasonAttributeReadOnly`. *Adjust Attribute* changes a number or a
date by an amount; the *Name* of KMIP 3.0 is a text, of 2.x a structure,
which `Name`, `AddName` and `Attributes.Name` handle for both.

## Finding objects: Locate

*Locate* takes attributes and returns the identifiers of the objects that
have all of them. A program usually keeps the name of a key, not the
identifier the server chose:

```go
func byName(ctx context.Context, client *kmipkit.Client, name string) ([]kmipkit.ID, error) {
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
	if err != nil {
		return nil, err
	}
	return found.UniqueIdentifiers, nil
}

func activeAESKeys(ctx context.Context, client *kmipkit.Client) ([]kmipkit.ID, error) {
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(
		kmipkit.WithMaximumItems(100),
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)),
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive))))
	if err != nil {
		return nil, err
	}
	return found.UniqueIdentifiers, nil
}
```

`WithMaximumItems` and `WithOffsetItems` (the fields `MaximumItems` and
`OffsetItems`) page through many results;
`LocatedItems`, when the server says it, is how many there are in all. An
empty result is not an error. How a server matches (a name exactly, a date
as a range) is the specification's, and servers differ in what they search
by: Eviden KMS 5.30.0 ignores an attribute it does not index, so a
*Locate* by it also finds objects that do not have it
([D12](../interop/cosmian-kms-5.31.0.md#d12-locate-ignores-attributes-it-does-not-index)).
Check what is found before destroying it.

## Importing and exporting keys

### Storing a key you have: Register

```go
func registerAESKey(ctx context.Context, client *kmipkit.Client, material kmipkit.Secret) (kmipkit.ID, error) {
	bits := int32(8 * len(material))
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            material,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}}
	// The Object Type is read from the object: Symmetric Key.
	registered, err := client.Register(ctx, kmipkit.NewRegisterRequest(key,
		kmipkit.WithName("imported"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return registered.UniqueIdentifier, nil
}
```

The object is the managed object of KMIP: a *Symmetric Key* holds a *Key
Block*, which holds the *Key Format Type*, the *Key Value* with the *Key
Material*, the algorithm and the length. `SymmetricKey`, `KeyBlock` and the
other objects write it as the specification does, the same as the Rust
API, and the functions that make a request take it as it is: one without a
field that it needs (no format, no material) is an error of the request, or of
its `ToItem`. The
`CryptographicLength` is a pointer: nil is left out, and a 0 is sent. So is the
`QLength` of `CryptographicDomainParameters`. The other objects *Register*
takes:

```go
// publicKeySPKI is a SubjectPublicKeyInfo in DER, what x509.MarshalPKIXPublicKey gives: not a certificate.
func otherObjects(privateKeyPKCS8, publicKeySPKI, password, certificateDER []byte) []kmipkit.ItemSource {
	bits := int32(2048)
	return []kmipkit.ItemSource{
		kmipkit.PrivateKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypePKCS8, KeyMaterial: privateKeyPKCS8,
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmRSA, CryptographicLength: &bits,
		}},
		kmipkit.PublicKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeX509, KeyMaterial: publicKeySPKI,
		}},
		kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword, KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: password,
		}},
		kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509, CertificateValue: certificateDER},
	}
}
```

`kmipkit.NewRegisterRequest(object)` takes each and sets the `ObjectType`
that goes with it (`ObjectTypePrivateKey`, `ObjectTypePublicKey`,
`ObjectTypeSecretData`, `ObjectTypeCertificate`); in the request form,
they are `RegisterRequest.Object` and `RegisterRequest.ObjectType`. The other objects
(`SplitKey`, `OpaqueObject`, `PGPKey`...) and a key block that is wrapped or
transparent are written by their
[`ToItem`](requests.md#every-structure-of-kmip-by-its-fields). The C copy of the
material is erased when the call returns; the program's own copy is the
program's to `Wipe`, and the item's (`Item.Wipe`) too.

### Taking a key out: Get, wrapped or in the clear

`Get` returns the object. In the clear, `ObjectKeyBytes` takes its bytes
out, in any format whose material is bytes (Raw, PKCS #8...):

```go
func keyInTheClear(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) (kmipkit.Secret, error) {
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return nil, err
	}
	defer got.Wipe() // the response holds the key: erase it once it is not needed
	return kmipkit.ObjectKeyBytes(got.Object, client.Version())
}
```

A server gives a key in the clear only if it is *Extractable* and not
*Sensitive*; many keys should never be let out. Wrapped, the server encrypts it
with another key it holds first, and the key never leaves in the clear:

```go
func keyWrapped(ctx context.Context, client *kmipkit.Client, id, wrappingKey kmipkit.ID) (kmipkit.Secret, error) {
	specification, err := kmipkit.KeyWrappingSpecification{
		WrappingMethod: kmipkit.WrappingMethodEncrypt,
		EncryptionKeyInformation: &kmipkit.KeyInformation{
			UniqueIdentifier: wrappingKey,
			CryptographicParameters: &kmipkit.CryptographicParameters{
				BlockCipherMode:        kmipkit.BlockCipherModeNISTKeyWrap,
				CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
			},
		},
		// The key bytes alone, not a TTLV structure around them: what any
		// other implementation of RFC 3394 unwraps.
		EncodingOption: kmipkit.EncodingOptionNoEncoding,
	}.ToItem()
	if err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id, kmipkit.WithWrapping(specification)))
	if err != nil {
		return nil, err
	}
	var key kmipkit.SymmetricKey
	if err := key.FromItem(got.Object); err != nil {
		return nil, err
	}
	if key.KeyBlock.WrappedKeyValue == nil {
		return nil, errors.New("the server returned the key unwrapped")
	}
	return key.KeyBlock.WrappedKeyValue, nil
}
```

The wrapping key needs `kmipkit.CryptographicUsageMaskWrapKey`, and must be active. Its own
*Cryptographic Parameters* have to be those that the request says, or the server refuses (KMIP
2.1, *Key Wrapping Specification*): make it with them, as
[`wrap_export`](../../bindings/go/examples/wrap_export/main.go) does.

`kmipkit.WithKeyFormat(...)` asks for another format
(`KeyFormatTypePKCS8`, `KeyFormatTypeTransparentSymmetricKey`...);
`WithKeyWrapType` and `WithKeyCompression` set the other two fields of
*Get* that say how a key comes back. *Export* is *Get* with the attributes of the object besides; *Import* is *Register*
of what *Export* gave, on the same or another server, keeping the
identifier.

## Keys and certificates of a file

One call registers a key or a certificate as a file has it, in PEM or in DER,
with the attributes that KMIP requires of a *Register*, and one more writes in
PEM or DER what a server gives.

```go
func registerFiles(ctx context.Context, client *kmipkit.Client) error {
	key, err := os.ReadFile("signer.pem")
	if err != nil {
		return err
	}
	_, err = client.RegisterPrivateKey(ctx, key, kmipkit.CryptographicUsageMaskSign, "",
		kmipkit.WithName("signer"), kmipkit.WithActive())
	if err != nil {
		return err
	}
	certificate, err := os.ReadFile("signer-certificate.pem")
	if err != nil {
		return err
	}
	stored, err := client.RegisterCertificate(ctx, certificate, kmipkit.CryptographicUsageMaskVerify)
	if err != nil {
		return err
	}
	given, err := client.Get(ctx, kmipkit.NewGetRequest(stored.UniqueIdentifier))
	if err != nil {
		return err
	}
	pem, err := kmipkit.ObjectPEM(given.Object)
	if err != nil {
		return err
	}
	return os.WriteFile("copy.pem", pem, 0o600)
}
```

| | |
|---|---|
| `RegisterSymmetricKey(algorithm, key, usage)` | The bytes of a key of AES, Triple DES, Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or HMAC, whose length they are: 192 bits for the 24 bytes of a Triple DES key. One of 168 bits is registered as an object, whose *Key Block* says it |
| `RegisterPrivateKey(key, usage, passphrase)` | A private key: PKCS#8, encrypted or not, PKCS#1 or SEC 1 |
| `RegisterPublicKey(key, usage)` | A public key: a SubjectPublicKeyInfo, or an RSA one of PKCS#1 |
| `RegisterCertificate(certificate, usage)` | An X.509 certificate, whose key is for the usage given |
| `kmipkit.ObjectDER(object)`, `kmipkit.ObjectPEM(object)` | What a server gave: an X.509 certificate, a PKCS#10 request, a public key as a SubjectPublicKeyInfo or a private one in PKCS#8, not encrypted. A private key is read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key* |

What cannot be read is an error that is `StatusConfiguration`, a missing usage
one that is `StatusInvalidRequest`, and nothing is sent. No error says what
the file has.

Each has a function that gives its request, for a batch:
`NewSymmetricKeyRegisterRequest`, `NewPrivateKeyRegisterRequest`,
`NewPublicKeyRegisterRequest`, `NewCertificateRegisterRequest`.

- **The usage** is always said, because KMIP requires it and a server may not
  change it later: *Sign* for a key that signs, *Verify* for its public key
  and its certificate.
- **An encrypted key** needs its passphrase, which is `""` for one that is
  not. Without it the call fails: nothing is asked for on the terminal. The
  key is sent without that encryption, inside TLS.
- **The algorithm** is read in the key: RSA, elliptic curves (*EC*), DSA, DH,
  Ed25519, Ed448 and, in KMIP 3.0, X25519, X448 and ML-DSA. One that is not
  known is refused, and never sent as another.
- **One of each.** A PEM with two keys, or with a chain of certificates, is
  refused: each is registered on its own. A certificate goes with its
  *Certificate Type* and *Certificate Length*, and the algorithm and the
  length of its key. A server that refuses one of them takes the certificate
  as an object.
- **Anything else** is an object: *Register* with `NewRegisterRequest(object)`
  takes a *Secret Data*, an *Opaque Object*, a key wrapped by another or one
  of another algorithm. The key and the certificate of a PKCS#12 file are
  taken out of it first (`openssl pkcs12 -in FILE -nodes`), and a certificate
  request goes to *Certify*.
- **A private key that comes in another format**, RSA or DSA as numbers for
  example, has no DER here: `KeyFormatType: kmipkit.KeyFormatTypePKCS8` of the
  *Get* asks for one that has.

## A secret for the program's settings

A password or a token that lives in the KMS, read when the program starts:
the configuration has its name (`name=database-password`) or its Unique
Identifier. The rules it follows, and how to change a secret, are in
[secrets in a program's configuration](../config-secrets.md). It takes a
*Secret Data*, and no other object of that page, and it accepts one whose
*State* the KMS does not give. Copy the function `secret` of this program:

<!-- go-example: bindings/go/examples/config_secret/main.go -->
```go
// A setting of a program that comes from the KMS: the configuration has the
// name of the secret (name=database-password) and the program reads its
// value once, when it starts. If it cannot be read, the program does not
// start.
//
// Copy secret. The rest registers a secret to read, and destroys it at the
// end. docs/config-secrets.md says what to look after.
//
//	go run ./examples/config_secret
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// secret is the text of the secret that reference names: name=NAME, or a
// Unique Identifier. It fails if there is not exactly one, if it was revoked,
// if its state cannot be read, if it is empty or if it is not text; no error
// has the value.
func secret(ctx context.Context, client *kmipkit.Client, reference string) (string, error) {
	id := kmipkit.TextID(reference)
	if name, ok := strings.CutPrefix(reference, "name="); ok {
		found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
		if err != nil {
			return "", fmt.Errorf("%s: %w", reference, err)
		}
		count := len(found.UniqueIdentifiers)
		// A server may give the first alone, and say how many there are.
		if count == 1 && found.LocatedItems != nil {
			count = max(count, int(*found.LocatedItems))
		}
		if count != 1 {
			return "", fmt.Errorf("%s: the KMS has %d objects with that name", reference, count)
		}
		id = found.UniqueIdentifiers[0]
	}
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	// Set apart, and not an error, with UnreadableAttributesKeep or a profile that has it.
	for _, item := range read.UnreadAttributes {
		if item.Tag == kmipkit.TagState {
			return "", fmt.Errorf("%s: its state cannot be read", reference)
		}
	}
	if state, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok &&
		kmipkit.State(state) != kmipkit.StatePreActive && kmipkit.State(state) != kmipkit.StateActive {
		return "", fmt.Errorf("%s: it was revoked or destroyed", reference)
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer got.Wipe()
	if got.Object.Tag != kmipkit.TagSecretData {
		return "", fmt.Errorf("%s: it is not a Secret Data", reference)
	}
	value, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	defer value.Wipe()
	if len(value) == 0 {
		return "", fmt.Errorf("%s: it is empty", reference)
	}
	if !utf8.Valid(value) {
		return "", fmt.Errorf("%s: it is not text in UTF-8", reference)
	}
	return string(value), nil
}

func example(ctx context.Context, client *kmipkit.Client) error {
	name := common.UniqueName("database-password")
	registered, err := client.Register(ctx, kmipkit.NewRegisterRequest(kmipkit.SecretData{
		SecretDataType: kmipkit.SecretDataTypePassword,
		KeyBlock:       kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: []byte("correct horse")},
	}, kmipkit.WithName(name)))
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, registered.UniqueIdentifier)

	password, err := secret(ctx, client, "name="+name)
	if err != nil {
		return err
	}
	fmt.Printf("a password of %d characters\n", len(password))
	if _, err := secret(ctx, client, "name="+name+"-of-another-program"); err == nil {
		return errors.New("a secret that is not there was read")
	}
	fmt.Println("without the secret, the program would not start")
	return nil
}

func main() { common.Run(example) }
```

It gives a `string`, which any library of settings takes: `viper.Set(key, value)`,
a field of the structure that `envconfig` or `koanf` filled, the DSN of
`sql.Open`. If the secret cannot be read it is an error, and the program should
end there: do not go on with an empty password. For a new value, restart the
program.

## Certificates

A server that is a certificate authority issues certificates for the
public keys it holds:

```go
func selfSigned(ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID) (*x509.Certificate, error) {
	certified, err := client.Certify(ctx, kmipkit.NewCertifyRequest(publicKey,
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509)),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectCN, "backup-service")),
		kmipkit.WithAttribute(kmipkit.Text(kmipkit.TagCertificateSubjectO, "Example"))))
	if err != nil {
		return nil, err
	}
	// A certificate is a managed object like a key: Get returns it, in DER.
	got, err := client.Get(ctx, kmipkit.NewGetRequest(certified.UniqueIdentifier))
	if err != nil {
		return nil, err
	}
	der, ok := got.Object.Child(kmipkit.TagCertificateValue).AsBytes()
	if !ok {
		return nil, fmt.Errorf("%v is not a certificate", certified.UniqueIdentifier)
	}
	return x509.ParseCertificate(der)
}
```

The request names no authority, and KMIP leaves to the server which one
signs then. Eviden KMS 5.30.0 signs with the private key of the same pair
(self-signed), which is why `examples/certificate` makes that key with
*Certificate Sign*. The DER is what `crypto/x509` reads and
`pem.Encode` writes as PEM, as the example does. *Re-certify* renews one.
How the subject is given differs between servers: KMIP 2.x has an attribute
per field, as above; Eviden KMS 5.30.0 reads it from a structure of its
own ([discrepancy D13](../interop/cosmian-kms-5.31.0.md#the-differences),
[vendor extensions](vendors.md)); `examples/certificate` does either.
