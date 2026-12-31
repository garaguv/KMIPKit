# MAC Verify (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.macVerify` |
| Request | `MacVerifyRequest` |
| Response | `MacVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a code made as in the [basic example of MAC](mac.md#basic-example).
Here `code` is what came with the data.

```java
static boolean matches(Client client, String key, byte[] data, byte[] code) {
    Item hmac = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256)
        .item();
    MacVerifyResponse verified = client.macVerify(key, data, code).parameters(hmac).send();
    return verified.validityIndicator() == ValidityIndicator.VALID;
}
```

## Advanced example

A token that another service gives to the users: the data and its code, in
Base64url and with a point between them. The program accepts the data only if
the server says that the code is valid. In every other case, an error of the
server included, it does not.

```java
static Optional<String> acceptToken(Client client, String key, String token) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 2) {
        return Optional.empty();
    }
    Item hmac = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256)
        .item();
    try {
        var base64 = java.util.Base64.getUrlDecoder();
        byte[] payload = base64.decode(parts[0]);
        int validity = client.macVerify(key, payload, base64.decode(parts[1]))
            .parameters(hmac)
            .send().validityIndicator();
        return validity == ValidityIndicator.VALID
            ? Optional.of(new String(payload, StandardCharsets.UTF_8))
            : Optional.empty();
    } catch (IllegalArgumentException notBase64) {
        return Optional.empty();
    } catch (KmipException failure) {
        System.err.println("a token was not checked: " + failure.getMessage());
        return Optional.empty();
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* that was authenticated. |
| `macData` | `byte[]` | *MAC Data*: the code to verify. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validityIndicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
