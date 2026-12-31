# Moving the keys of a server to another, in C++

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`Transfer::run` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```cpp
void move_keys(kmipkit::Client& old_kms, kmipkit::Client& new_kms) {
    kmipkit::TransferOptions options;
    options.everything = true;
    options.wrapping_key_in_source = "kek-in-old";
    options.wrapping_key_in_target = "kek-in-new";
    options.dry_run = true; // A rehearsal: it writes nothing.
    std::cout << kmipkit::Transfer::run(old_kms, new_kms, "old-kms", "old-kms.journal", options).text;

    options.dry_run = false;
    const auto report = kmipkit::Transfer::run(old_kms, new_kms, "old-kms", "old-kms.journal", options);
    for (const auto& object : report.objects) {
        if (!object.reason.empty()) {
            std::cout << object.source_id << ": " << object.reason << '\n';
        }
    }
    if (!report.stopped.empty()) {
        std::cout << "stopped: " << report.stopped << '\n';
    }
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `dry_run` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything` | `false` | Every object the client can see. This or `only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `only` | None said | Only these objects, by their identifier in the source. An empty list moves none, and a note of the report says so |
| `wrapping_key_in_source`, `wrapping_key_in_target` | None | The AES key, in both servers, that wraps the others on the way |
| `allow_clear_material` | `false` | Secret material may pass through the memory of this process in clear |
| `register_only` | `false` | *Register* also where the target has *Import* |
| `check_use` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

| `TransferReport` | |
|---|---|
| `complete` | Whether it got to its end, every object is in the target and the servers say nothing different of any. What could not be compared is in each object |
| `stopped` | Why it stopped before the end, or empty. After a connection that was lost or a journal that could not be written, run it again. A source that gave in clear a key it was asked for wrapped, or that does not list all of its objects, stops it too |
| `objects` | Each object, a `TransferredObject`, in the order they were moved |
| `notes` | What there is to say of the run as a whole |
| `text`, `json`, `csv` | The report for people and for a program, and the table of identifiers |
| `source`, `dry_run` | What the run was told |

| `TransferredObject` | |
|---|---|
| `source_id`, `target_id` | The old identifier and the new one, empty if it is not in the target. Of an identifier with a zero byte, empty too, and `reason` says so |
| `object_type`, `name` | What it is, empty if it is not known |
| `outcome` | `TransferOutcome::Moved`, `AlreadyThere`, `WouldMove` in a rehearsal, `Differs` or `NotMoved` |
| `reason` | Of the last two, why |
| `way` | `TransferWay::Import` or `Register`; `std::nullopt` if it did not get there |
| `material` | `TransferMaterial::Wrapped`, `AsStored`, `Public` or `Clear`; `std::nullopt` if it did not get there |
| `lost`, `compared`, `not_compared` | Lists of texts: what the target does not have, what both say the same of, and what could not be compared |

An object whose *Name* is an empty text looks the same as one with none: the `json` of the
report has `null` for what there is not.

| `Error::kind()` | What happened |
|---|---|
| `InvalidArgument` | Neither `everything` nor `only` is given, or both are; both clients are the same one; or only one identifier of the wrapping key is given. Nothing was sent |
| `Configuration` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another thread meanwhile.
[The example](../../bindings/cpp/examples/transfer.cpp) rehearses and moves a key; it needs a second server,
`KMIP_TARGET_HOST`.
