# MAC Verify (C#)

<!-- generated: about -->

Part of the [C# guide](../../csharp.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.MacVerify` |
| Request | `MacVerifyRequest` |
| Response | `MacVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a code made as in the [basic example of MAC](mac.md#basic-example).
Here `code` is what came with the data.

```csharp
static bool Matches(Client client, string key, byte[] data, byte[] code)
{
    var hmac = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.HmacSha256);
    MacVerifyResponse verified = client.MacVerify(key, data, code)
        .WithParameters(hmac)
        .Send();
    return verified.ValidityIndicator == ValidityIndicator.Valid;
}
```

## Advanced example

A token that another service gives to the users: the data and its code, in
Base64url and with a point between them. The program accepts the data only if
the server says that the code is valid. In every other case, an error of the
server included, it does not.

```csharp
static string? AcceptToken(Client client, string key, string token)
{
    string[] parts = token.Split('.');
    if (parts.Length != 2)
    {
        return null;
    }
    var hmac = new CryptographicParameters()
        .WithCryptographicAlgorithm(CryptographicAlgorithm.HmacSha256);
    try
    {
        byte[] payload = DecodeBase64Url(parts[0]);
        byte[] code = DecodeBase64Url(parts[1]);
        uint validity = client.MacVerify(key, payload, code)
            .WithParameters(hmac)
            .Send().ValidityIndicator;
        return validity == ValidityIndicator.Valid
            ? System.Text.Encoding.UTF8.GetString(payload)
            : null;
    }
    catch (FormatException)
    {
        return null;
    }
    catch (KmipException failure)
    {
        Console.Error.WriteLine($"a token was not checked: {failure.Message}");
        return null;
    }
}

static byte[] DecodeBase64Url(string text)
{
    string padded = text.Replace('-', '+').Replace('_', '/');
    padded = padded.PadRight((padded.Length + 3) / 4 * 4, '=');
    return Convert.FromBase64String(padded);
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `CryptographicParameters` | `Item?` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CryptographicParameters`. |
| `Data` | `OperationData?` | *Data* that was authenticated. |
| `MacData` | `byte[]?` | *MAC Data*: the code to verify. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `InitIndicator` | `bool?` | *Init Indicator*: this is the first request of a multi-part operation. |
| `FinalIndicator` | `bool?` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `Id?` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `ValidityIndicator` | `uint` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `CorrelationValue` | `byte[]?` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
