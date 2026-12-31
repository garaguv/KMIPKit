# MAC (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.MAC` |
| Request | `MACRequest` |
| Response | `MACResponse` |

<!-- /generated -->

## Basic example

An HMAC-SHA256 of some data.

```go
func authenticate(ctx context.Context, client *kmipkit.Client, key kmipkit.ID, data []byte) ([]byte, error) {
	made, err := client.MAC(ctx, kmipkit.NewMACRequest(key, data,
		kmipkit.CryptographicParameters{
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256,
		}))
	if err != nil {
		return nil, err
	}
	return made.MACData, nil // 32 bytes
}
```

## Advanced example

The code of a stream, whose length is not known and that does not have to
fit in memory. It is sent in parts, and the code comes with the last
answer.

```go
func authenticateStream(
	ctx context.Context, client *kmipkit.Client, key kmipkit.ID, in io.Reader,
) ([]byte, error) {
	options := []kmipkit.MACOption{
		kmipkit.CryptographicParameters{
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256,
		},
		kmipkit.WithFirstPart(),
	}
	part := make([]byte, 1<<20)
	for {
		n, err := io.ReadFull(in, part)
		last := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !last {
			return nil, err
		}
		if last {
			options = append(options, kmipkit.WithLastPart())
		}
		answer, err := client.MAC(ctx, kmipkit.NewMACRequest(key, part[:n], options...))
		if err != nil {
			return nil, err
		}
		if last {
			return answer.MACData, nil
		}
		if answer.CorrelationValue == nil {
			return nil, errors.New("the server does not take data in parts")
		}
		// What ties this part to the next one.
		options = []kmipkit.MACOption{kmipkit.WithNextPart(answer.CorrelationValue)}
	}
}
```

Not every server takes data in parts: PQCToday KMIP 0.17.0 does not.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `*Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* to authenticate. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `MACData` | `[]byte` | *MAC Data*: the code. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
