# Post-quantum keys in Go

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`NewCreateKeyPairRequest(algorithm, length, purpose)` is not used:

```go
func signingPair(ctx context.Context, client *kmipkit.Client) (*kmipkit.CreateKeyPairResponse, error) {
	return client.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().Add(kmipkit.Enumeration(
			kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmMLDSA65)),
		PrivateKeyAttributes: kmipkit.NewAttributes().Add(kmipkit.Mask(
			kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskSign)),
		PublicKeyAttributes: kmipkit.NewAttributes().Add(kmipkit.Mask(
			kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskVerify)),
	})
}
```

Then activate both keys. For ML-KEM, give the algorithm ML-KEM-768 and the usage *Key
Agreement* to both keys.

## Sign and verify with ML-DSA

An altered document is an answer, not an error: anything but *Valid* is a
refusal.

```go
func signAndVerify(ctx context.Context, client *kmipkit.Client,
	privateKey, publicKey kmipkit.ID, data []byte) (bool, error) {
	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(privateKey, data))
	if err != nil {
		return false, err
	}
	verified, err := client.SignatureVerify(ctx,
		kmipkit.NewSignatureVerifyRequest(publicKey, data, signed.SignatureData))
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

## Share a secret with ML-KEM

```go
// share gives the two objects with the same secret: the sender's and the
// receiver's.
func share(ctx context.Context, client *kmipkit.Client,
	privateKey, publicKey kmipkit.ID) (sender, receiver kmipkit.ID, err error) {
	kem := kmipkit.CryptographicParameters{KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM}
	toDerive := kmipkit.NewAttributes().Add(kmipkit.Mask(
		kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey))
	sent, err := client.Encapsulate(ctx, (&kmipkit.EncapsulateRequest{
		UniqueIdentifier: publicKey, Attributes: toDerive}).WithCryptographicParameters(kem))
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}

	// sent.Data goes to the receiver, who has the private key.
	received, err := client.Decapsulate(ctx, (&kmipkit.DecapsulateRequest{
		UniqueIdentifier: privateKey, Data: sent.Data, Attributes: toDerive}).WithCryptographicParameters(kem))
	if err != nil {
		return sent.UniqueIdentifier, kmipkit.ID{}, err
	}
	return sent.UniqueIdentifier, received.UniqueIdentifier, nil
}
```

Then activate each secret; each side derives a key from its secret with
[Derive Key](operations/derive-key.md), with the same method and the same
*Derivation Data*. Bytes altered on the way give another secret and no
error: use the key with AES-GCM or a MAC, which notice.

### An AES key in one call

`client.EncapsulateAESKey` and `client.DecapsulateAESKey` do all of that in one call: *Encapsulate*
or *Decapsulate*, and *Derive Key* with HKDF. Then they ask the server to destroy
the secret, so that only the key stays. From 2.0.0 on.

> [!WARNING]
> **Nobody is authenticated, and altered bytes are not noticed.** Anyone with the public key can
> make a key for its owner: say who sends it in another way, for example with a signature of what is
> sent. If those bytes were altered on the way, each side has another key and there is no error: it
> is seen when the first message does not open.
>
> **The secret may stay in the server, also when the call ends well.** Look at `Left` each time, and destroy
> what it has: whoever may use the secret can make the key again.

- **The pair needs the usage *Key Agreement***, as that of [a key pair](#a-key-pair), and KMIP 3.0.
- **The key is to *Encrypt* and *Decrypt***: the `Usage` of the `SharedKeyOptions` says another, and 0 is one not given, which is those two.
- **It was only tried on test servers.**

```go
// shareKey gives the same AES key on both sides: the sender's and the receiver's.
func shareKey(ctx context.Context, client *kmipkit.Client,
	privateKey, publicKey kmipkit.ID) (sender, receiver kmipkit.ID, err error) {
	orders := []byte("orders, 2027")
	sent, err := client.EncapsulateAESKey(ctx, publicKey, 256, orders, nil)
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}

	// sent.Encapsulated goes to the receiver, who has the private key.
	received, err := client.DecapsulateAESKey(ctx, privateKey, sent.Encapsulated, 256, orders, nil)
	if err != nil {
		return sent.Key, kmipkit.ID{}, err
	}
	return sent.Key, received.Key, nil
}
```

- The bits (128, 192 or 256) and the information, which says what the key is for and is no secret,
  have to be the same on both sides, byte for byte: if not, the keys are different, with no error.
- The other side may be another product: the key is HKDF (RFC 5869) with SHA-256 of the ML-KEM
  secret, with no *Salt* and the information as its `info`, which KMIP calls *Derivation Data*.
- A failure half way has `Interrupted` in its `Values`, and says in `Left` what could not be
  destroyed. If only the secret stayed, the key is given, and its own `Left` says it: destroy it,
  for whoever may use it can make the key again.
- A call of an asynchronous pool whose context ends leaves in the server what it had made: the
  secret, from which the key can be made again, and the key. The log says their names, which start
  with `kmipkit-kem-`: look for them with *Locate* and destroy them. The secret ends by itself in a
  day, if the server keeps its *Deactivation Date*.
- The key is not *Extractable*, and has a random name that starts with `kmipkit-kem-`. They give a
  `SharedKey`, take a `SharedKeyOptions`, and an asynchronous pool has them too
  (`AsyncPool.EncapsulateAESKey` and `AsyncPool.DecapsulateAESKey`).

## A seed, and how long a key protects

From 2.0.0 on. What they are, and the warning that goes with a seed, is in
[post-quantum keys](../post-quantum.md#the-seed-of-a-private-key).

| What | How |
|---|---|
| A pair from its seed | `CreateKeyPairOf(ctx, algorithm, WithSeed(seed))` |
| A private key given as its seed | `RegisterPrivateKeySeed(ctx, algorithm, seed, usage)`, or `NewPrivateKeySeedRegisterRequest` |
| The same, with its identifier | `ImportPrivateKeySeed(ctx, id, algorithm, seed, usage)`, or `NewPrivateKeySeedImportRequest` |
| The seed of a key of the server | `GetPrivateKeySeed(ctx, key)`, nil if the server gives none |
| For how many years a new key has to protect | `WithProtection(years, ProtectionLevelHigh)` (a `ProtectionOption`), or `AddProtection` of `Attributes` |
| What the server kept of it | `GetProtection(ctx, id)`: a `Protection` (`Period`, `Level`, `QuantumSafe`, `Unread`) |

## The whole of it

[`examples/post_quantum`](../../bindings/go/examples/post_quantum/main.go) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/go/examples/README.md).

```sh
cd bindings/go && go run ./examples/post_quantum
```
