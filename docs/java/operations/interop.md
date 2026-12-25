# Interop (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Tells the server under test that a test case begins, and that it ends.

```java
client.interop(new InteropRequest()
    .interopFunction(InteropFunction.BEGIN).interopIdentifier("TC-CREATE-1"));
Id created = client.createAesKey(256).send().uniqueIdentifier();
System.out.println("the case made " + created.text());
client.interop(new InteropRequest()
    .interopFunction(InteropFunction.END).interopIdentifier("TC-CREATE-1"));
```

Only a server made for tests has this operation.

## Advanced example

Runs a list of test cases. Before each one the server goes back to a known
state, and the end is said also when the case fails, so that one failure
does not spoil the next case.

```java
static int runCases(Client client, java.util.Map<String, java.util.function.Consumer<Client>> cases) {
    int failed = 0;
    for (var each : cases.entrySet()) {
        interop(client, InteropFunction.RESET, each.getKey());
        interop(client, InteropFunction.BEGIN, each.getKey());
        try {
            each.getValue().accept(client);
            System.out.println(each.getKey() + ": passed");
        } catch (RuntimeException | AssertionError failure) {
            failed++;
            System.out.println(each.getKey() + ": failed: " + failure.getMessage());
        } finally {
            interop(client, InteropFunction.END, each.getKey());
        }
    }
    return failed;
}

static void interop(Client client, int function, String name) {
    client.interop(new InteropRequest().interopFunction(function).interopIdentifier(name));
}
```

*Reset* may delete what the server has. Never send it to a server that is
used for anything but tests.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interopFunction` | `int` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `interopIdentifier` | `String` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.
- ***Reset* may empty the server**: never send it to one with keys that matter.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
