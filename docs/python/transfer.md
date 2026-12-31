# Moving the keys of a server to another, in Python

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what
does not work are on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`transfer.run` takes a client of each server, a name for the source that you choose and
keep, and the file of the journal, and gives a report:

```python
from kmipkit import Client, transfer


def move_keys(old_kms: Client, new_kms: Client) -> None:
    kek = ("kek-in-old", "kek-in-new")
    journal = "old-kms.journal"
    # A rehearsal: it writes nothing.
    rehearsal = transfer.run(
        old_kms, new_kms, "old-kms", journal, everything=True, wrapping_key=kek, dry_run=True
    )
    print(rehearsal.text)

    report = transfer.run(old_kms, new_kms, "old-kms", journal, everything=True, wrapping_key=kek)
    for moved in report.objects:
        if moved.reason is not None:
            print(f"{moved.source_id}: {moved.reason}")
    if report.stopped is not None:
        print(f"stopped: {report.stopped}")
```

| Argument | Default | |
|---|---|---|
| `dry_run` | `False` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything` | `False` | Every object the client can see. This or `only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `only` | `None`: none said | Only these objects, by their identifier in the source. An empty list moves none, and a note of the report says so |
| `wrapping_key` | `None` | The AES key, in both servers, that wraps the others on the way, as a pair: its identifier in the source and that in the target |
| `allow_clear_material` | `False` | Secret material may pass through the memory of this process in clear |
| `register_only` | `False` | *Register* also where the target has *Import* |
| `check_use` | `False` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

`TransferReport` has `objects`, `notes`, `complete`, `stopped`, `source` (the name) and
`dry_run`, and as text `text`, `json` and `csv`, the table of identifiers. Of each
`TransferredObject` (`None` is what there is not; the enumerations are in
`kmipkit.constants`):

| `TransferredObject` | |
|---|---|
| `source_id`, `target_id` | Its identifier in each server. `target_id` is `None` if it is not in the target. One with a zero byte is not given (empty, and `None`), and `reason` says so |
| `object_type`, `name` | Its *Object Type*, by its name in KMIP, and its first *Name* |
| `outcome` | A `TransferOutcome`: `MOVED`, `ALREADY_THERE`, `WOULD_MOVE`, `DIFFERS` or `NOT_MOVED` |
| `reason` | Why it was not moved, or differs |
| `way` | A `TransferWay`: `IMPORT` or `REGISTER`. `None` if it did not get to the target |
| `material` | A `TransferMaterial`: `WRAPPED`, `AS_STORED`, `PUBLIC` or `CLEAR`. `None` if it did not get to the target |
| `lost` | What the target does not have of it, each with its reason |
| `compared`, `not_compared` | What both servers say the same of, and what could not be compared. Only `Digest` and `Use` in `compared` say that it is the same key |

| Exception | What happened |
|---|---|
| `InvalidArgument` | Neither `everything` nor `only` is given, or both are; or both clients are the same one. Nothing was sent |
| `ConfigurationError` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another `KmipError` | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile, and Python does not see Ctrl-C until the
end: a process that is killed goes on where it was when it is run again.
[The example](../../bindings/python/examples/transfer_keys.py) rehearses and moves a key:

```sh
KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID KMIP_TARGET_WRAPPING_KEY=ID \
    python bindings/python/examples/transfer_keys.py
```
