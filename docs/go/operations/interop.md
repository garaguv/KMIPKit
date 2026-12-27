# Interop (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Tells a test server where a test case begins and ends.

```go
func testCase(ctx context.Context, client *kmipkit.Client, name string, run func() error) error {
	if _, err := client.Interop(ctx, &kmipkit.InteropRequest{
		InteropFunction: kmipkit.InteropFunctionBegin, InteropIdentifier: name}); err != nil {
		return err
	}
	if err := run(); err != nil {
		return err
	}
	_, err := client.Interop(ctx, &kmipkit.InteropRequest{
		InteropFunction: kmipkit.InteropFunctionEnd, InteropIdentifier: name})
	return err // the answers have no fields
}
```

## Advanced example

A runner for a list of cases. Each one starts from an empty server, and is
ended also when it fails, so that a case does not spoil the next.

```go
type interopCase struct {
	name string
	run  func(context.Context, *kmipkit.Client) error
}

// runCases empties the server: only for one that is there for tests.
func runCases(ctx context.Context, client *kmipkit.Client, cases []interopCase) (failed int, err error) {
	tell := func(function kmipkit.InteropFunction, name string) error {
		_, err := client.Interop(ctx, &kmipkit.InteropRequest{
			InteropFunction: function, InteropIdentifier: name})
		return err
	}
	for _, c := range cases {
		if err := tell(kmipkit.InteropFunctionReset, c.name); err != nil {
			return failed, fmt.Errorf("reset %s: %w", c.name, err)
		}
		if err := tell(kmipkit.InteropFunctionBegin, c.name); err != nil {
			return failed, fmt.Errorf("begin %s: %w", c.name, err)
		}
		result := c.run(ctx, client)
		if err := tell(kmipkit.InteropFunctionEnd, c.name); err != nil {
			return failed, fmt.Errorf("end %s: %w", c.name, errors.Join(result, err))
		}
		if result != nil {
			failed++
			fmt.Printf("FAILED %s: %v\n", c.name, result)
			continue
		}
		fmt.Println("passed", c.name)
	}
	return failed, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `InteropFunction` | `InteropFunction` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `InteropIdentifier` | `string` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
