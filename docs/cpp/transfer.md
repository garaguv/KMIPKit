# Moving the keys of a server to another, in C++

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).

`Transfer::run` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```cpp
void move_keys(kmipkit::Client& old_kms, kmipkit::Client& new_kms) {
    kmipkit::TransferOptions options;
    options.wrapping_key_in_source = "kek-in-old";
    options.wrapping_key_in_target = "kek-in-new";
    options.dry_run = true; // A rehearsal: it changes nothing.
    std::cout << kmipkit::Transfer::run(old_kms, new_kms, "old-kms", "old-kms.journal", options).text;

    options.dry_run = false;
    const auto report = kmipkit::Transfer::run(old_kms, new_kms, "old-kms", "old-kms.journal", options);
    for (const auto& object : report.objects) {
        if (!object.reason.empty()) {
            std::cout << object.source_id << ": " << object.reason << '\n';
        }
    }
    if (!report.stopped.empty()) {
        std::cout << "run it again: " << report.stopped << '\n';
    }
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `dry_run` | `false` | A rehearsal: nothing is changed in either server, nor is the journal written |
| `only` | All the client can see | Only these objects, by their identifier in the source. An empty list moves none |
| `wrapping_key_in_source`, `wrapping_key_in_target` | None | The AES key, in both servers, that wraps the others on the way |
| `allow_clear_material` | `false` | Secret material may pass through the memory of this process in clear |
| `register_only` | `false` | *Register* also where the target has *Import* |
| `check_use` | `false` | Uses each key: the target encrypts or signs, the source decrypts or verifies |

`TransferReport` has `objects`, `notes`, `complete` and `stopped`, and as text `text`, `json` and `csv`, the table of
identifiers. Of each `TransferredObject`, its `outcome` is `Moved`, `AlreadyThere`, `WouldMove`, `Differs` or
`NotMoved`.

| `Error::kind()` | What happened |
|---|---|
| `InvalidArgument` | Both clients are the same one, or only one identifier of the wrapping key is given. Nothing was sent |
| `Configuration` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile.
[The example](../../bindings/cpp/examples/transfer.cpp) rehearses and moves a key; it needs a second server,
`KMIP_TARGET_HOST`.
