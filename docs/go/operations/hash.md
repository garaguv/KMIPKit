# Hash (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

It needs no key: the request has the data and the *Hashing Algorithm*,
in the *Cryptographic Parameters*. The same digest can be computed in
the program; this is for when it has to be made by the server's
cryptographic module.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Hash` |
| Request | `HashRequest` |
| Response | `HashResponse` |

<!-- /generated -->

## Basic example

The SHA-256 of some data.

```go
func hash(ctx context.Context, client *kmipkit.Client, data []byte) ([]byte, error) {
	hashed, err := client.Hash(ctx, &kmipkit.HashRequest{
		CryptographicParameters: kmipkit.CryptographicParameters{
			HashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
		}.Item(),
		Data: kmipkit.DataBytes(data),
	})
	if err != nil {
		return nil, err
	}
	fmt.Printf("%x\n", []byte(hashed.Data))
	return hashed.Data, nil
}
```

## Advanced example

The digest of a file, sent in parts. The parameters go with every one,
and the digest comes with the last answer.

```go
func hashFile(ctx context.Context, client *kmipkit.Client, path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	yes := true
	request := &kmipkit.HashRequest{
		InitIndicator: &yes,
		CryptographicParameters: kmipkit.CryptographicParameters{
			HashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
		}.Item(),
	}
	part := make([]byte, 1<<20)
	for {
		n, err := io.ReadFull(file, part)
		last := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !last {
			return nil, err
		}
		request.Data = kmipkit.DataBytes(part[:n])
		if last {
			request.FinalIndicator = &yes
		}
		answer, err := client.Hash(ctx, request)
		if err != nil {
			return nil, err
		}
		if last {
			return answer.Data, nil
		}
		if answer.CorrelationValue == nil {
			return nil, errors.New("the server does not take data in parts")
		}
		request.InitIndicator, request.CorrelationValue = nil, answer.CorrelationValue
	}
}
```

Not every server takes data in parts: PQCToday KMIP 0.17.0 does not.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `CryptographicParameters` | `*Item` | **Required.** *Cryptographic Parameters*: the hashing algorithm. An item with tag `TagCryptographicParameters`. |
| `Data` | `OperationData` | *Data* to hash. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `*bool` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `*bool` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Data` | `Secret` | *Data*: the digest. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The algorithm is missing**: here it is required.
- **The data crosses the network** to be hashed: for much data, hash it in the program.

## Related

[Sign](sign.md), [MAC](mac.md).

<!-- /generated -->
