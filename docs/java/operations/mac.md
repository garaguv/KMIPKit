# MAC (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

It proves that who made the code had the key, and that the data has not
changed. The algorithm (HMAC-SHA256...) is in the *Cryptographic
Parameters* or is that of the key.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.mac` |
| Request | `MacRequest` |
| Response | `MacResponse` |

<!-- /generated -->

## Basic example

Computes an HMAC with SHA-256 over the data. Whoever may use the key can
check that the data did not change.

```java
Item hmac = new CryptographicParameters()
    .cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256)
    .item();
byte[] code = client.mac(key, data).parameters(hmac).send().macData();
System.out.println(code.length + " bytes");       // 32
```

The key needs *MAC Generate* in its *Cryptographic Usage Mask*.

## Advanced example

The same for data that arrives little by little, as a stream from the
network. The program never has it all in memory, and the code is in the
answer to the last part.

```java
static byte[] macOf(Client client, String key, java.io.InputStream stream) throws java.io.IOException {
    Item hmac = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.HMAC_SHA256)
        .item();
    byte[] correlation = null;
    byte[] part = stream.readNBytes(1 << 20);
    while (true) {
        byte[] next = stream.readNBytes(1 << 20);
        boolean last = next.length == 0;
        MacResponse answer = client.send(new MacRequest()
            .uniqueIdentifier(key)
            .cryptographicParameters(hmac)
            .data(part)
            .initIndicator(correlation == null ? true : null)
            .correlationValue(correlation)
            .finalIndicator(last ? true : null));
        if (last) {
            return answer.macData();
        }
        correlation = answer.correlationValue();
        if (correlation == null) {
            throw new java.io.IOException("the server does not take data in parts");
        }
        part = next;
    }
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `OperationData` | *Data* to authenticate. |
| `correlationValue` | `byte[]` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `Boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `Boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `macData` | `byte[]` | *MAC Data*: the code. |
| `correlationValue` | `byte[]` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *MAC Generate*.
- **No algorithm**: neither the request nor the key says which one.

## Related

[MAC Verify](mac-verify.md), [Hash](hash.md), [Sign](sign.md).

<!-- /generated -->
