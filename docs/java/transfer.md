# Moving the keys of a server to another, in Java

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`Transfer.run` takes a client of each server, a name for the source that you choose and keep (1 to 64 letters,
digits, `-`, `_` or `.`), the file of the journal and the options and gives a report:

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
        TransferOptions options = new TransferOptions().everything(true).wrappingKey("kek-in-old", "kek-in-new");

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
            System.out.println("stopped: " + report.stopped());
        }
    }
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `dryRun(boolean)` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything(boolean)` | `false` | Every object the client can see. This or `only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `only(List<String>)` | `null`: none said | Only these objects, by their identifier in the source. An empty list moves none, and a note of the report says so |
| `wrappingKey(inSource, inTarget)` | None | The AES key, in both servers, that wraps the others on the way |
| `allowClearMaterial(boolean)` | `false` | Secret material may pass through the memory of this process in clear |
| `registerOnly(boolean)` | `false` | *Register* also where the target has *Import* |
| `checkUse(boolean)` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

`TransferReport` has `objects()`, `notes()`, `complete()`, `stopped()`, `source()` (the name) and `dryRun()`, and as
text `text()`, `json()` and `csv()`, the table of identifiers. Of each `TransferredObject` (null is what there is not):

| `TransferredObject` | |
|---|---|
| `sourceId()`, `targetId()` | Its identifier in each server. One with a zero character is not given (empty, and `null`), and `reason()` says so |
| `objectType()`, `name()` | Its *Object Type*, by its name in KMIP, and its first *Name* |
| `outcome()` | A `TransferOutcome`: `MOVED`, `ALREADY_THERE`, `WOULD_MOVE`, `DIFFERS` or `NOT_MOVED` |
| `reason()` | Why it was not moved, or differs |
| `way()` | A `TransferWay`: `IMPORT` or `REGISTER` |
| `material()` | A `TransferMaterial`: `WRAPPED`, `AS_STORED`, `PUBLIC` or `CLEAR` |
| `lost()` | What the target does not have of it, each with its reason |
| `compared()`, `notCompared()` | What both servers say the same of, and what could not be compared. Only `Digest` and `Use` in `compared()` say that it is the same key |

| `KmipException.kind()` | What happened |
|---|---|
| `INVALID_ARGUMENT` | Both clients are the same one. Nothing was sent |
| `CONFIGURATION` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile. It can take long: call it in a thread of its own.
[The example](../../bindings/java/examples/TransferExample.java) rehearses and moves a key; it needs the wrapping key
of each server, `KMIP_WRAPPING_KEY` and `KMIP_TARGET_WRAPPING_KEY`, and the second server in `KMIP_TARGET_HOST`
([the variables](../../bindings/java/examples/README.md)).
