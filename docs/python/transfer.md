# Moving the keys of a server to another, in Python

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what
does not work are on the [page for every language](../transfer.md).

`transfer.run` takes a client of each server, a name for the source that you choose and
keep, and the file of the journal, and gives a report:

```python
from kmipkit import Client, transfer


def move_keys(old_kms: Client, new_kms: Client) -> None:
    kek = ("kek-in-old", "kek-in-new")
    # A rehearsal: it changes nothing.
    rehearsal = transfer.run(
        old_kms, new_kms, "old-kms", "old-kms.journal", wrapping_key=kek, dry_run=True
    )
    print(rehearsal.text)

    report = transfer.run(old_kms, new_kms, "old-kms", "old-kms.journal", wrapping_key=kek)
    for moved in report.objects:
        if moved.reason is not None:
            print(f"{moved.source_id}: {moved.reason}")
    if report.stopped is not None:
        print(f"run it again: {report.stopped}")
```

| Argument | Default | |
|---|---|---|
| `dry_run` | `False` | A rehearsal: nothing is changed in either server, nor is the journal written |
| `only` | `None`: all the client can see | Only these objects, by their identifier in the source. An empty list moves none |
| `wrapping_key` | `None` | The AES key, in both servers, that wraps the others on the way: its identifier in the source and that in the target |
| `allow_clear_material` | `False` | Secret material may pass through the memory of this process in clear |
| `register_only` | `False` | *Register* also where the target has *Import* |
| `check_use` | `False` | Uses each key: the target encrypts or signs, the source decrypts or verifies |

`TransferReport` has `objects`, `notes`, `complete` and `stopped`, and as text `text`,
`json` and `csv`, the table of identifiers. Of each `TransferredObject`, its `outcome` is
`MOVED`, `ALREADY_THERE`, `WOULD_MOVE`, `DIFFERS` or `NOT_MOVED` (`TransferOutcome`), its
`way` is `IMPORT` or `REGISTER` (`TransferWay`), and its `material` is `WRAPPED`,
`AS_STORED`, `PUBLIC` or `CLEAR` (`TransferMaterial`). The three are in `kmipkit.constants`.

| Exception | What happened |
|---|---|
| `InvalidArgument` | Both clients are the same one. Nothing was sent |
| `ConfigurationError` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another `KmipError` | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile, and Python does not see Ctrl-C until the
end: a process that is killed goes on where it was when it is run again.
[The example](../../bindings/python/examples/transfer_keys.py) rehearses and moves a key:

```sh
KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID KMIP_TARGET_WRAPPING_KEY=ID \
    python bindings/python/examples/transfer_keys.py
```
