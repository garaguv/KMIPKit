# Encrypt (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

The program sends the data and gets the ciphertext. How it is encrypted
(the mode, the padding, whether the server makes the IV) is in the
*Cryptographic Parameters* of the request or, if it has none, in those
of the key.

What has to be kept with the ciphertext is what *Decrypt* will need: the
IV and, with GCM or another authenticated mode, the tag.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Encrypt` |
| Request | `EncryptRequest` |
| Response | `EncryptResponse` |

<!-- /generated -->

## Basic example

AES-GCM with an IV made by the server. The three things the answer brings
are kept together.

```go
// sealed is what has to be stored to decrypt later.
type sealed struct {
	Ciphertext, IV, Tag []byte
}

func encrypt(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, data []byte) (*sealed, error) {
	random, ivLength, tagLength := true, int32(96), int32(16)
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, data,
		kmipkit.WithParameters(kmipkit.CryptographicParameters{
			BlockCipherMode: kmipkit.BlockCipherModeGCM,
			RandomIV:        &random, // the server makes the IV
			IVLength:       &ivLength,
			TagLength:       &tagLength,
		}.Item())))
	if err != nil {
		return nil, err
	}
	return &sealed{
		Ciphertext: encrypted.Data,
		IV:         encrypted.IVCounterNonce,
		Tag:        encrypted.AuthenticatedEncryptionTag,
	}, nil
}
```

## Advanced example

A file too large for one message, sent in parts. The server ties the parts
together with the *Correlation Value* it gives. The IV comes with the first
answer and the tag with the last one.

```go
func encryptStream(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, in io.Reader, out io.Writer,
) (iv, tag []byte, err error) {
	random, ivLength, tagLength := true, int32(96), int32(16)
	parameters := kmipkit.CryptographicParameters{
		BlockCipherMode: kmipkit.BlockCipherModeGCM, RandomIV: &random, IVLength: &ivLength, TagLength: &tagLength}.Item()
	options := []kmipkit.EncryptOption{kmipkit.WithParameters(parameters), kmipkit.WithFirstPart()}
	part := make([]byte, 1<<20)
	for {
		n, err := io.ReadFull(in, part)
		last := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !last {
			return nil, nil, err
		}
		if last {
			options = append(options, kmipkit.WithLastPart())
		}
		answer, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, part[:n], options...))
		if err != nil {
			return nil, nil, err
		}
		if _, err := out.Write(answer.Data); err != nil {
			return nil, nil, err
		}
		if len(answer.IVCounterNonce) > 0 {
			iv = answer.IVCounterNonce
		}
		if last {
			if iv == nil || answer.AuthenticatedEncryptionTag == nil {
				return nil, nil, errors.New("the server did not return the IV and the tag")
			}
			return iv, answer.AuthenticatedEncryptionTag, nil
		}
		if answer.CorrelationValue == nil {
			return nil, nil, errors.New("the server does not take data in parts")
		}
		options = []kmipkit.EncryptOption{kmipkit.WithNextPart(answer.CorrelationValue)}
	}
}
```

Not every server takes data in parts: PQCToday KMIP 0.17.0 does not. If it
fails halfway, throw away what was written: without the tag it cannot be
checked.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* to encrypt. |
| `IVCounterNonce` | `[]byte` | *IV/Counter/Nonce*, if the mode needs one and the server is not asked to generate it. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |
| `AuthenticatedEncryptionAdditionalData` | `[]byte` | *Authenticated Encryption Additional Data*: authenticated but not encrypted (AEAD modes). |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `Data` | `Secret` | *Data*: the ciphertext. |
| `IVCounterNonce` | `[]byte` | *IV/Counter/Nonce* the server generated, if it was asked to. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |
| `AuthenticatedEncryptionTag` | `[]byte` | *Authenticated Encryption Tag*, needed to decrypt (AEAD modes). |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Encrypt*.
- **The IV or the tag was not kept**: without them the data cannot be decrypted.
- **An IV used twice** with the same key breaks GCM and CTR. Let the server make it (*Random IV*).
- **The data is too large for one message**: send it in parts, or encrypt it with a key of its own and only that key here.
- **The *Usage Limits* of the key are spent**: the server refuses.

## Related

[Decrypt](decrypt.md), [Create](create.md), [Activate](activate.md), [MAC](mac.md).

<!-- /generated -->
