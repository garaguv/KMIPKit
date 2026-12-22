# Post-quantum keys in Go

What ML-DSA and ML-KEM do, what a server must have, and what to watch for
are on the [page for every language](../post-quantum.md). **It needs a
KMIP 3.0 server**: with 2.0 or 2.1 the library refuses the request and sends
nothing.

## A key pair

The algorithm fixes the sizes, so the request has no length and
`NewCreateKeyPairRequest(algorithm, length)` is not used:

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
	kem := kmipkit.CryptographicParameters{KEMAlgorithm: kmipkit.KEMAlgorithmMLKEM}.Item()
	toDerive := kmipkit.NewAttributes().Add(kmipkit.Mask(
		kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey))
	sent, err := client.Encapsulate(ctx, &kmipkit.EncapsulateRequest{
		UniqueIdentifier: publicKey, CryptographicParameters: kem, Attributes: toDerive})
	if err != nil {
		return kmipkit.ID{}, kmipkit.ID{}, err
	}

	// sent.Data goes to the receiver, who has the private key.
	received, err := client.Decapsulate(ctx, &kmipkit.DecapsulateRequest{
		UniqueIdentifier: privateKey, CryptographicParameters: kem,
		Data: sent.Data, Attributes: toDerive})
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

## The whole of it

[`examples/post_quantum`](../../bindings/go/examples/post_quantum/main.go) does all this, up to
a message that one side encrypts and the other decrypts. How to run it, and
its variables, are in the [README of the examples](../../bindings/go/examples/README.md).

```sh
cd bindings/go && go run ./examples/post_quantum
```
