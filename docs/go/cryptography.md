# Cryptography on the server

Part of the [Go guide](../go.md). A KMIP server does the cryptography with
keys it keeps: the program sends data and gets the result, and never holds
the key. The programs are
[`encrypt`](../../bindings/go/examples/encrypt/main.go) and
[`sign`](../../bindings/go/examples/sign/main.go). The requests are
written with the [shortcuts](shortcuts.md), Rust's calls:
`kmipkit.NewEncryptRequest(key, data, kmipkit.WithIV(iv))` is
`client.encrypt(key, data).iv(iv)`.

Which algorithms, modes and paddings a server does is the server's to say
([what the servers tested do](../interop.md#servers-tested)). The examples
use AES-GCM and RSA-PSS with SHA-256. The key must be *Active* and its usage
mask must allow the operation, or the server refuses with
`ResultReasonPermissionDenied`, `ResultReasonIncompatibleCryptographicUsageMask`
or a reason of its own.

Nothing here is done by Go's `crypto` packages: the bytes go to the server
and come back. Results that may be secret (a plaintext, random bytes) are a
`kmipkit.Secret`, which prints as `<redacted>` and is erased by `Wipe`
([secrets](safety.md#secrets)). That is on purpose, so that a log line
never holds a plaintext; to use the bytes, convert them, and print them
only knowing what they are:

```go
func printPlaintext(decrypted *kmipkit.DecryptResponse) {
	plain := []byte(decrypted.Data) // a Secret is a []byte: the conversion copies nothing
	fmt.Printf("%s\n", plain)       // what fmt.Println(decrypted.Data) shows as <redacted>
}
```

## Encrypt and decrypt

How a key is used is said in its *Cryptographic Parameters*:
`kmipkit.CryptographicParameters` has a field for each of the structure's,
every one optional (an enumeration left at 0, a number or a Boolean left
nil, bytes left nil are not sent). From 1.7.0 on it is itself an option of
any of the six cryptographic requests; before, `kmipkit.WithParameters` gives
them its `Item`. Kept in a variable, the same one serves *Encrypt* and
*Decrypt*.

```go
var (
	ivLength int32 = 96   // in bits
	tagLength int32 = 16   // in bytes: GCM needs both
	randomIV        = true // the server makes the IV
)

var gcm = kmipkit.CryptographicParameters{
	BlockCipherMode:        kmipkit.BlockCipherModeGCM,
	CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
	IVLength:              &ivLength,
	TagLength:              &tagLength,
	RandomIV:               &randomIV,
}

func roundTrip(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, plaintext, associated []byte) error {
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, plaintext, gcm,
		kmipkit.WithAdditionalData(associated)))
	if err != nil {
		return err
	}
	// Three things come back, and all three are needed to decrypt: store
	// them together. None of them is secret.
	decrypted, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, encrypted.Data, gcm,
		kmipkit.WithIV(encrypted.IVCounterNonce),
		kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag),
		kmipkit.WithAdditionalData(associated)))
	if err != nil {
		return err // other additional data, or a changed byte: refused
	}
	defer decrypted.Wipe()
	if !bytes.Equal(decrypted.Data, plaintext) {
		return errors.New("the server did not return the plaintext")
	}
	return nil
}
```

`RandomIV` asks the server to make the IV, and the answer has it. Without that,
and without an IV in the request, Utimaco ESKM 8.54.9 refuses. A program
that must choose it gives `kmipkit.WithIV(iv)` to *Encrypt* (the field
`IVCounterNonce`). With no
`CryptographicParameters`, the server uses those
the key was created with, if it has any. A field of KMIP 3.0
(`Deterministic`, `KEMAlgorithm`...) makes a request of an older version
fail before it is sent, with `Error.NotInVersion`. `examples/encrypt` does the
same, and then shows that decrypting with other additional data is
refused: an `*Error` of the kind `StatusServer`, whose text is the
server's.

## Parameters ready to use

These functions give the parameters of the algorithms used most, with every
field that KMIP asks of each, and those whose default in KMIP is not what a
program expects: the mask of OAEP and PSS uses SHA-1 if nobody says another.
Any field can still be changed after. They send nothing.

```go
// signPSS signs with RSA-PSS and SHA-256: its mask too, and a salt as long as
// the hash.
func signPSS(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, data []byte) ([]byte, error) {
	pss, err := kmipkit.RSAPSSParameters(kmipkit.HashingAlgorithmSHA256, 32)
	if err != nil {
		return nil, err
	}
	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(key, data, pss))
	if err != nil {
		return nil, err
	}
	return signed.SignatureData, nil
}
```

| | |
|---|---|
| `AESGCMParameters(randomIV)` | AES-GCM: an IV of 96 bits, a tag of 16 bytes |
| `AESCCMParameters(dataLength, ivLength, tagLength, randomIV)` | AES-CCM: refused if data of so many bytes do not fit with a nonce of `ivLength` bits |
| `AESCBCPKCS5Parameters(randomIV)` | AES-CBC with the padding of PKCS#5; it does not notice data that somebody changed |
| `AESCTRParameters(counterLength, initialCounterValue, randomIV)` | AES-CTR, with the *IV Length* that KMIP requires; it does not notice them either |
| `AESKeyWrapParameters(withPadding)` | AES Key Wrap to wrap a key: RFC 3394, or RFC 5649 with padding |
| `ChaCha20Poly1305Parameters(randomIV)` | ChaCha20-Poly1305: a nonce of 96 bits, a tag of 16 bytes |
| `RSAOAEPParameters(hashingAlgorithm, maskHashingAlgorithm, pSource)` | RSA-OAEP, with the hash of its mask and its label |
| `RSAPSSParameters(hashingAlgorithm, saltLength)` | RSA-PSS, with the same hash in its mask and a salt of so many bytes |
| `RSAPKCS1v15Parameters(hashingAlgorithm)` | RSA PKCS#1 v1.5, to sign |
| `ECDSAParameters(hashingAlgorithm)` | ECDSA |
| `HMACParameters(hashingAlgorithm)` | HMAC |
| `CMACParameters(algorithm)` | CMAC, with AES or Triple DES |
| `MLDSAParameters(algorithm, context, deterministic)` | ML-DSA, with a context of 255 bytes at most. KMIP 3.0 |
| `HashMLDSAParameters(algorithm, context, deterministic)` | ML-DSA of the hash of the message. KMIP 3.0 |
| `SLHDSAParameters(algorithm, context, deterministic)` | SLH-DSA, of the message or of its hash. KMIP 3.0 |
| `MLKEMAlgorithm(category)` | The ML-KEM of a security category of NIST: 1, 3 or 5 |
| `MLDSAAlgorithm(category, preHash)` | The ML-DSA of one: 2, 3 or 5 |
| `SLHDSAAlgorithm(category, shake, fast, preHash)` | The SLH-DSA of one: 1, 3 or 5 |

- `randomIV` asks the server to make the IV, which the answer has: true to
  encrypt, false to decrypt or if the program gives the IV. Of
  ChaCha20-Poly1305, only ask it of a server that never repeats a nonce: 96
  bits at random are too few for many messages with a key.
- `ivLength` and `counterLength` are in bits; the tag, the salt and the data,
  in bytes, as KMIP counts them.
- `initialCounterValue` is where the counter starts, or nil if the IV says it;
  1, with a counter of 32 bits, is RFC 3686.
- What the algorithm does not take is an error that is `StatusInvalidRequest`: a
  hash that KMIP has no signature for, a tag of 5 bytes, a context of 256.
- What one field says has no function, and `CryptographicParameters` sets it:
  the *KEM Algorithm* of *Encapsulate*, or the *Block Cipher Mode* of
  AES-XTS. An Ed25519 or Ed448 key signs without parameters.

## Sign and verify

```go
var saltLength = int32(32) // that of the digest

var pss = kmipkit.CryptographicParameters{
	PaddingMethod:                 kmipkit.PaddingMethodPSS,
	HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
	SaltLength:                    &saltLength,
	MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
	MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
	CryptographicAlgorithm:        kmipkit.CryptographicAlgorithmRSA,
}

func signAndVerify(ctx context.Context, client *kmipkit.Client, private, public kmipkit.ID, document []byte) (bool, error) {
	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(private, document, pss))
	if err != nil {
		return false, err
	}
	verified, err := client.SignatureVerify(ctx,
		kmipkit.NewSignatureVerifyRequest(public, document, signed.SignatureData, pss))
	if err != nil {
		return false, err
	}
	return verified.ValidityIndicator == kmipkit.ValidityIndicatorValid, nil
}
```

Say the mask, its hash and the salt, and not only the padding: KMIP has other
values for what is left out, and most programs do not verify that signature.
The `crypto.Signer` of the library says them by itself
([keys of the platform](platform-keys.md)).

A signature that does not match is not an error: the server answers, and
`ValidityIndicator` says `ValidityIndicatorInvalid`. The key pair is the
one [created with *Create Key Pair*](keys.md#other-key-types): the
private key needs `CryptographicUsageMaskSign`, the public key
`CryptographicUsageMaskVerify`. The public key can also be fetched with
*Get* and used with `crypto/rsa` locally.

`DigestedData` instead of `Data` signs a digest the program computed: a
field no shortcut covers, set on the request
(`request := kmipkit.NewSignRequest(private, nil, pss)`, then
`request.DigestedData = digest`).

## MAC, hash and random bytes

```go
func macHashRandom(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, message []byte) error {
	// A message authentication code, and its check.
	mac, err := client.MAC(ctx, kmipkit.NewMACRequest(key, message))
	if err != nil {
		return err
	}
	checked, err := client.MACVerify(ctx, kmipkit.NewMACVerifyRequest(key, message, mac.MACData))
	if err != nil {
		return err
	}
	fmt.Println("authentic:", checked.ValidityIndicator == kmipkit.ValidityIndicatorValid)

	// A digest: no key, the algorithm in the parameters. In the
	// request form, as RNG Retrieve below.
	digest, err := client.Hash(ctx, &kmipkit.HashRequest{
		CryptographicParameters: kmipkit.CryptographicParameters{
			HashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
		}.Item(),
		Data: kmipkit.DataBytes(message),
	})
	if err != nil {
		return err
	}
	fmt.Println("digest:", len(digest.Data), "bytes")

	// Random bytes from the server's generator.
	random, err := client.RNGRetrieve(ctx, &kmipkit.RNGRetrieveRequest{DataLength: 32})
	if err != nil {
		return err
	}
	defer random.Wipe()
	fmt.Println("random:", len(random.Data), "bytes")
	return nil
}
```

The key of a MAC is one created for it (`CryptographicAlgorithmHMACSHA256`
and the usage mask bits `CryptographicUsageMaskMACGenerate` and
`CryptographicUsageMaskMACVerify`). *RNG Seed* gives the server's generator
entropy. KMIP 3.0 adds key encapsulation: `client.Encapsulate` with a
public key, and `client.Decapsulate` with the private one.

## Data in several parts

Data that is not whole in memory goes in several requests that the server joins:
`client.EncryptParts`, `Client.DecryptParts`, `Client.SignParts`, `Client.SignatureVerifyParts`,
`Client.MACParts`, `Client.MACVerifyParts` and `Client.HashParts` take what the operation needs, and
give where to add the data, in pieces of any length. From 2.0.0 on.

```go
// encryptInParts gives the ciphertext, and what has to be kept with it: the IV and the tag.
func encryptInParts(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, blocks [][]byte) (ciphertext, iv, tag []byte, err error) {
	parts, err := client.EncryptParts(ctx, &kmipkit.EncryptRequest{
		UniqueIdentifier:        key,
		CryptographicParameters: kmipkit.AESGCMParameters(true).Item(), // the server makes the IV
	}, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	defer parts.Close()
	for _, block := range blocks {
		piece, err := parts.Add(ctx, block)
		if err != nil {
			return nil, nil, nil, err
		}
		ciphertext = append(ciphertext, piece...)
	}
	end, err := parts.Finish(ctx) // what was left
	if err != nil {
		return nil, nil, nil, err
	}
	return append(ciphertext, end.Data...), end.IVCounterNonce, end.AuthenticatedEncryptionTag, nil
}
```

- **For a file, or for data that is kept, use an [envelope](envelope.md#files)**: the server sees 32
  bytes of it, and the IV and the tag are not lost. This is for data that the server itself has to
  process.
- *Encrypt* and *Decrypt* need the *Block Cipher Mode* in the parameters, the *Tag Length* with GCM,
  and the IV. Each `Add` of an *Encrypt* gives what the server had of the part before, often
  nothing; the rest comes with `Finish`.
- **What a *Decrypt* gives before `Finish` is not verified**: it is an `Unverified`
  (`Unverified.UnverifiedBytes`). Keep it apart until `Finish` ends well, and delete all of it if it
  does not. Without a tag (CBC, CTR) nothing ever says that it is right: have the data authenticated
  in another way.
- What could not be added, for any reason, closes the parts, and the data begins again. A context
  that has ended is such a reason too. No part is sent twice, whatever `Retry` says.
- Meanwhile the client sends nothing else: it is an error of kind `StatusInvalidArgument`. A client
  of an asynchronous pool (`AsyncPool.Acquire`) has them too: `AsyncClient.EncryptParts` and the
  others. They give a `Parts`, an `EncryptParts` or a `DecryptParts`, with `Add`, `Finish` and
  `Close`.
- `File` adds a whole file, for the operations that give a result at the end.
- How much comes out is checked: with GCM, CTR and the like it is as much as went in; an *Encrypt*
  with CBC, ECB or PCBC gives no less, and a *Decrypt* at most a block less, if its *Padding Method*
  is said and is not *Zeros*.
- Not every server takes data in parts: a *Query* with `QueryFunctionQueryCapabilities` is where one
  says it. How much data it takes is its own limit too: one may keep all of it until the tag, and
  refuse it at the end.

To write each request by hand there are `WithFirstPart`, `WithNextPart` and `WithLastPart`, and the
fields `InitIndicator`, `CorrelationValue` and `FinalIndicator`: the first and the last say so, and
each after the first gives the *Correlation Value* of the answer to the first (KMIP 2.1, section
6.1). The largest message the library reads is a setting, 16 MiB by default
([`MaxMessageSize`](settings.md#what-is-accepted)).

## Chaining operations in a batch

In a [batch](batches.md), the data of a request can be the result of an
earlier one without the program sending it again: `kmipkit.DataOutputOf(...)` and
`kmipkit.DataIndex(n)` in place of `DataBytes`, as `PlaceholderID` and
`IndexID` are for identifiers. A shortcut takes the data as bytes; for
these, set the field of the request it built
([a field no shortcut covers](shortcuts.md#a-field-no-shortcut-covers)). `DataOutputOf` takes a `kmipkit.Data`
(`DataEncrypt`, `DataDecrypt`, `DataHash`...): which output of the earlier
request. So that this output does not leave the server either, mark the earlier request
ephemeral ([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).
