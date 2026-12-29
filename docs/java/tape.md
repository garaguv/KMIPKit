# The keys of tapes, in Java

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

`Tape` has three functions. They ask nothing of the KMS: two of them give a list of attributes, to
which the program adds the rest of the request:

```java
import io.github.kmipkit.Client;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.Tape;
import io.github.kmipkit.TapeFormat;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.util.List;

class TapeKeys {
    /** The KAD that the drive authenticates: here there is none. */
    private static final byte[] NONE = {};

    /** Makes the key. The KAD is what the program writes on the tape: in LTO-6, at most 32 bytes. */
    static Id create(Client client, byte[] kad, String barcode) {
        return client.create(new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(Tape.attributesToCreate(TapeFormat.LTO6, kad, NONE, barcode)
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addUsage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)))
            .uniqueIdentifier();
    }

    /** The tape is back in the drive: which is its key? */
    static Id find(Client client, byte[] kad) {
        List<Id> keys = client.locate(new LocateRequest()
            .attributes(Tape.attributesToLocate(TapeFormat.LTO6, kad, NONE))).uniqueIdentifiers();
        if (keys.size() != 1) {
            throw new IllegalStateException(keys.size() + " keys for this tape");
        }
        return keys.get(0);
    }
}
```

| Function | What it gives |
|---|---|
| `Tape.attributesToCreate(format, unauthenticatedKad, authenticatedKad, barcode)` | The *Alternative Name* and the *Application Specific Information* |
| `Tape.attributesToLocate(format, unauthenticatedKad, authenticatedKad)` | Only the second |
| `Tape.keyIdentifier(format, unauthenticatedKad, authenticatedKad)` | The text that the second has: for a log, or for the table of tapes of the program |

`TapeFormat` is `LTO`, `LTO4`, `LTO5`, `LTO6` or `LTO7` ([the formats](../tape.md#the-formats)).

| `KmipException.kind()` | What happened |
|---|---|
| `INVALID_ARGUMENT` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

A null argument is a `NullPointerException`: give an empty array for a KAD that the tape does not
have. [The example](../../bindings/java/examples/TapeExample.java) makes the key of a tape and finds
it.
