# PKCS#11 (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For programs that speak PKCS#11 to a module that is behind a KMIP
server. The request has the number of the function and its parameters as
bytes, encoded as the *PKCS#11 profile* of KMIP says; the answer, the
output as bytes and the return code. The library carries them and does
not read them.

The number of each function and of each return code is a constant of the
library. In JSON and XML both are written as that number, in hexadecimal,
and read by their name in PKCS#11 too: `C_Initialize`, `OK`.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.PKCS11` |
| Request | `PKCS11Request` |
| Response | `PKCS11Response` |

<!-- /generated -->

## Basic example

Calls `C_Initialize` and looks at its return code.

```go
func initialize(ctx context.Context, client *kmipkit.Client) ([]byte, error) {
	answer, err := client.PKCS11(ctx, &kmipkit.PKCS11Request{
		Function:        uint32(kmipkit.PKCS11FunctionCInitialize),
		InputParameters: []byte{1}, // the version of the encoding
	})
	if err != nil {
		return nil, err // KMIP failed: the function was not called
	}
	if answer.ReturnCode != 0 { // CKR_OK
		return nil, fmt.Errorf("C_Initialize: CKR 0x%08X", answer.ReturnCode)
	}
	return answer.CorrelationValue, nil // for the calls that follow
}
```

The number of a function is its place in the function list of PKCS#11,
counted from 1: the `PKCS11Function` constants have them all.

## Advanced example

Several calls in a row: each sends the *Correlation Value* the server last
gave, which is how the server knows that they belong together. The module
is finalized at the end, also when a call in between fails.

```go
type pkcs11Session struct {
	client      *kmipkit.Client
	correlation []byte
}

func (s *pkcs11Session) call(ctx context.Context, function uint32, input []byte) ([]byte, error) {
	answer, err := s.client.PKCS11(ctx, &kmipkit.PKCS11Request{
		Function: function, CorrelationValue: s.correlation, InputParameters: input})
	if err != nil {
		return nil, err
	}
	if answer.ReturnCode != 0 {
		return nil, fmt.Errorf("function %d: CKR 0x%08X", function, answer.ReturnCode)
	}
	if len(answer.CorrelationValue) > 0 {
		s.correlation = answer.CorrelationValue
	}
	return answer.OutputParameters, nil
}

func cryptokiVersion(ctx context.Context, client *kmipkit.Client) (version string, err error) {
	session := &pkcs11Session{client: client}
	if _, err := session.call(ctx, uint32(kmipkit.PKCS11FunctionCInitialize), []byte{1}); err != nil {
		return "", err
	}
	defer func() {
		_, finalErr := session.call(ctx, uint32(kmipkit.PKCS11FunctionCFinalize), nil)
		err = errors.Join(err, finalErr)
	}()
	info, err := session.call(ctx, uint32(kmipkit.PKCS11FunctionCGetInfo), nil)
	if err != nil {
		return "", err
	}
	if len(info) < 2 { // CK_INFO starts with cryptokiVersion
		return "", errors.New("C_GetInfo: the output is too short")
	}
	return fmt.Sprintf("%d.%d", info[0], info[1]), nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Interface` | `*string` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `Function` | `uint32` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `InputParameters` | `Secret` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Interface` | `*string` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `Function` | `uint32` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `CorrelationValue` | `[]byte` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `OutputParameters` | `Secret` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `ReturnCode` | `uint32` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->
