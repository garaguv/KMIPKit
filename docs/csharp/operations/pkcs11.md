# PKCS#11 (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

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
| Call | `client.Pkcs11` |
| Request | `Pkcs11Request` |
| Response | `Pkcs11Response` |

<!-- /generated -->

## Basic example

Calls `C_Initialize`, the first function of PKCS#11. Functions are numbered
by their place in the list of PKCS#11, from 1: `Pkcs11Function` has them all.

```csharp
Pkcs11Response initialized = client.Pkcs11(new Pkcs11Request()
    .WithFunction(Pkcs11Function.CInitialize)
    .WithInputParameters([1]));                     // version 1 of how parameters are written
if (initialized.ReturnCode != 0)                    // 0 is CKR_OK
{
    Console.WriteLine($"C_Initialize failed: 0x{initialized.ReturnCode:X8}");
}
```

A function that fails is not an exception: read the *Return Code*.

## Advanced example

Three calls in a row: start, ask who made the module, and end. Each sends
the *Correlation Value* the server last gave, which is how the server knows
that they belong together. The module is finalized at the end, also when the
call in between fails.

```csharp
static string CryptokiLibrary(Client client)
{
    byte[]? correlation = null;                     // what the server last gave

    byte[]? Call(string name, uint function, byte[]? input = null)
    {
        Pkcs11Response answer = client.Pkcs11(new Pkcs11Request()
            .WithFunction(function)
            .WithCorrelationValue(correlation)
            .WithInputParameters(input));
        correlation = answer.CorrelationValue ?? correlation;
        if (answer.ReturnCode != 0)
        {
            throw new InvalidOperationException($"{name}: 0x{answer.ReturnCode:X8}");
        }
        return answer.OutputParameters;
    }

    Call("C_Initialize", Pkcs11Function.CInitialize, [1]);
    try
    {
        byte[] info = Call("C_GetInfo", Pkcs11Function.CGetInfo)!;
        // CK_INFO: the version in 2 bytes, then the maker in 32, with spaces.
        string maker = System.Text.Encoding.UTF8.GetString(info, 2, 32).Trim();
        return $"PKCS#11 {info[0]}.{info[1]}, {maker}";
    }
    finally
    {
        Call("C_Finalize", Pkcs11Function.CFinalize);
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `Interface` | `string?` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `Function` | `uint` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `InputParameters` | `byte[]?` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `Interface` | `string?` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `Function` | `uint` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `OutputParameters` | `byte[]?` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `ReturnCode` | `uint` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->
