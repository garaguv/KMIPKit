# Moving the keys of a server to another, in Node.js

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what
does not work are on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`transfer.run` takes a client of each server, a name for the source that you choose and
keep, and the file of the journal, and gives a report. First a rehearsal, which writes
nothing:

```ts
import type { Client } from 'kmipkit';
import { transfer } from 'kmipkit';

async function rehearse(oldKms: Client, newKms: Client): Promise<void> {
  const report = await transfer.run(oldKms, newKms, 'old-kms', 'old-kms.journal', {
    everything: true,
    wrappingKey: { source: 'kek-in-old', target: 'kek-in-new' },
    dryRun: true,
  });
  console.log(report.text);
}
```

Then the transfer. Run it again after a stop, with the same name and the same journal: it
goes on where it was.

```ts
import type { Client } from 'kmipkit';
import { transfer } from 'kmipkit';

async function moveKeys(oldKms: Client, newKms: Client): Promise<void> {
  const report = await transfer.run(oldKms, newKms, 'old-kms', 'old-kms.journal', {
    everything: true,
    wrappingKey: { source: 'kek-in-old', target: 'kek-in-new' },
  });
  for (const { sourceId, reason } of report.objects) {
    if (reason !== null) console.log(`${sourceId}: ${reason}`);
  }
  if (report.stopped !== null) console.log(`stopped: ${report.stopped}`);
}
```

| Option (`TransferOptions`) | Default | |
|---|---|---|
| `dryRun` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything` | `false` | Every object the client can see. This or `only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `only` | None said | Only these objects, by their identifier in the source. An empty array moves none, and a note of the report says so |
| `wrappingKey` | None | The AES key, in both servers, that wraps the others on the way: its identifier in the `source` and that in the `target` |
| `allowClearMaterial` | `false` | Secret material may pass through the memory of this process in clear |
| `registerOnly` | `false` | *Register* also where the target has *Import* |
| `checkUse` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

`TransferReport` has `objects`, `notes`, `complete`, `stopped`, `source` and `dryRun`, and as text
`text`, `json` and `csv`, the table of identifiers. Of each `TransferredObject`:

| Field | What it is |
|---|---|
| `sourceId`, `targetId`, `objectType`, `name` | Its identifiers, `null` in the target if it is not there, its *Object Type* and its first *Name*. An identifier with a zero character is not given (empty, and `null`), and `reason` says so |
| `outcome` (`TransferOutcome`) | `MOVED`, `ALREADY_THERE`, `WOULD_MOVE`, `DIFFERS` or `NOT_MOVED` |
| `reason` | Why it was not moved, or differs |
| `way` (`TransferWay`) | `IMPORT` or `REGISTER` |
| `material` (`TransferMaterial`) | `WRAPPED`, `AS_STORED`, `PUBLIC` or `CLEAR` |
| `lost`, `compared`, `notCompared` | What the target does not have of it, what both servers say the same of, and what could not be compared |

| Error | What happened |
|---|---|
| `InvalidArgument` | Neither `everything` nor `only` is given, or both are; or both clients are the same one. Nothing was sent |
| `ConfigurationError` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another `KmipError` | The source could not be listed, or a connection was lost before the first object |

What else is asked of either client waits until the end, which may be hours: give the transfer
two clients of its own. The event loop goes on meanwhile. **Nothing cancels it** but the end of the
process: one that is killed goes on where it was when it is run again.

[The example](../../bindings/node/examples/transfer.ts) rehearses and moves a key:

```sh
KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID KMIP_TARGET_WRAPPING_KEY=ID \
    node bindings/node/examples/transfer.ts
```
