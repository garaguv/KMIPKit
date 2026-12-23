# Moving the keys of a server to another, in Java

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).

`Transfer.run` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```java
import io.github.kmipkit.Client;
import io.github.kmipkit.Transfer;
import io.github.kmipkit.TransferOptions;
import io.github.kmipkit.TransferReport;
import io.github.kmipkit.TransferredObject;
import java.nio.file.Files;
import java.nio.file.Path;

class ToNewKms {
    static void move(Client oldKms, Client newKms) throws java.io.IOException {
        Path journal = Path.of("old-kms.journal");
        TransferOptions options = new TransferOptions().wrappingKey("kek-in-old", "kek-in-new");

        // Changes nothing.
        System.out.println(Transfer.run(oldKms, newKms, "old-kms", journal, options.dryRun(true)).text());

        TransferReport report = Transfer.run(oldKms, newKms, "old-kms", journal, options.dryRun(false));
        Files.writeString(Path.of("identifiers.csv"), report.csv());
        for (TransferredObject object : report.objects()) {
            if (object.reason() != null) {
                System.out.println(object.sourceId() + ": " + object.reason());
            }
        }
        if (report.stopped() != null) {
            System.out.println("run it again: " + report.stopped());
        }
    }
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `dryRun(boolean)` | `false` | A rehearsal: nothing is changed in either server, nor is the journal written |
| `only(List<String>)` | All the client can see | Only these objects, by their identifier in the source. An empty list moves none |
| `wrappingKey(inSource, inTarget)` | None | The AES key, in both servers, that wraps the others on the way |
| `allowClearMaterial(boolean)` | `false` | Secret material may pass through the memory of this process in clear |
| `registerOnly(boolean)` | `false` | *Register* also where the target has *Import* |
| `checkUse(boolean)` | `false` | Uses each key: the target encrypts or signs, the source decrypts or verifies |

`TransferReport` has `objects()`, `notes()`, `complete()` and `stopped()`, and as text `text()`, `json()` and `csv()`.
Of each `TransferredObject`, its `outcome()` is `MOVED`, `ALREADY_THERE`, `WOULD_MOVE`, `DIFFERS` or `NOT_MOVED`.

| `KmipException.kind()` | What happened |
|---|---|
| `INVALID_ARGUMENT` | Both clients are the same one. Nothing was sent |
| `CONFIGURATION` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile. It can take long: call it in a thread of its own.
[The example](../../bindings/java/examples/TransferExample.java) rehearses and moves a key; it needs a second server,
`KMIP_TARGET_HOST`.
