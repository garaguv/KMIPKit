# Interop (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.Interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Tells the server under test that a test case begins, and that it ends.

```csharp
client.Interop(new InteropRequest()
    .WithInteropFunction(InteropFunction.Begin).WithInteropIdentifier("TC-CREATE-1"));
Id created = client.CreateAesKey(256).Send().UniqueIdentifier!;
Console.WriteLine($"the case made {created.Text}");
client.Interop(new InteropRequest()
    .WithInteropFunction(InteropFunction.End).WithInteropIdentifier("TC-CREATE-1"));
```

Only a server made for tests has this operation.

## Advanced example

Runs a list of test cases. Before each one the server goes back to a known
state, and the end is said also when the case fails, so that one failure
does not spoil the next case.

```csharp
static int RunCases(Client client, IReadOnlyDictionary<string, Action<Client>> cases)
{
    int failed = 0;
    foreach (var (name, test) in cases)
    {
        Interop(client, InteropFunction.Reset, name);
        Interop(client, InteropFunction.Begin, name);
        try
        {
            test(client);
            Console.WriteLine($"{name}: passed");
        }
        catch (Exception failure)
        {
            failed++;
            Console.WriteLine($"{name}: failed: {failure.Message}");
        }
        finally
        {
            Interop(client, InteropFunction.End, name);
        }
    }
    return failed;
}

static void Interop(Client client, uint function, string name) =>
    client.Interop(new InteropRequest().WithInteropFunction(function).WithInteropIdentifier(name));
```

*Reset* may delete what the server has. Never send it to a server that is
used for anything but tests.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `InteropFunction` | `uint` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `InteropIdentifier` | `string?` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.
- ***Reset* may empty the server**: never send it to one with keys that matter.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
