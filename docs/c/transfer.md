# Moving the keys of a server to another, in C

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`kmip_transfer` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```c
static kmip_status move_keys(kmip_client *old_kms, kmip_client *new_kms, kmip_error **error)
{
    kmip_transfer_options options = KMIP_TRANSFER_OPTIONS_INIT;
    options.everything = true;
    options.wrapping_key_in_source = "kek-in-old";
    options.wrapping_key_in_target = "kek-in-new";
    options.dry_run = true; /* A rehearsal: it changes nothing. */

    kmip_transfer_report *report = NULL;
    const kmip_status status = kmip_transfer(old_kms, new_kms, "old-kms", "old-kms.journal",
                                             &options, &report, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* OK says only that there is a report: a connection lost half way is in it. */
    if (kmip_transfer_report_stopped(report) != NULL) {
        printf("stopped: %s\n", kmip_transfer_report_stopped(report));
    }
    for (size_t index = 0; index < kmip_transfer_report_object_count(report); index++) {
        const kmip_transferred_object *object = kmip_transfer_report_object(report, index);
        if (object->reason != NULL) {
            printf("%s: %s\n", object->source_id, object->reason);
        }
    }
    puts(kmip_transfer_report_complete(report) ? "complete" : "NOT complete: keep the old server");
    kmip_transfer_report_free(report);
    return status;
}
```

| Option | Default | |
|---|---|---|
| `dry_run` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything` | `false` | Every object the client can see. This or `only` has to be given, and not both. From 2.0.0 on: before, it was what was moved if nothing said what |
| `only` | `NULL` items: none said | Only these objects, by their identifier in the source. A list of none moves none, and a note of the report says so |
| `wrapping_key_in_source`, `wrapping_key_in_target` | `NULL` | The AES key, in both servers, that wraps the others on the way |
| `allow_clear_material` | `false` | Secret material may pass through the memory of this process in clear |
| `register_only` | `false` | *Register* also where the target has *Import* |
| `check_use` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

| Of the report | |
|---|---|
| `kmip_transfer_report_complete` | Whether it got to its end, every object is in the target and the servers say nothing different of any. What could not be compared is in each object |
| `kmip_transfer_report_stopped` | Why it stopped before the end, or `NULL`. After a connection that was lost or a journal that could not be written, run it again. A source that gave in clear a key it was asked for wrapped, or that does not list all of its objects, stops it too |
| `kmip_transfer_report_object_count`, `kmip_transfer_report_object` | Each object: `source_id`, `target_id`, `outcome`, `reason`, `way`, `material`, `lost`... |
| `kmip_transfer_report_note_count`, `kmip_transfer_report_note` | What there is to say of the run as a whole |
| `kmip_transfer_report_text`, `kmip_transfer_report_json`, `kmip_transfer_report_csv` | The report for people and for a program, and the table of identifiers |

`kmip_transfer_report_source` and `kmip_transfer_report_dry_run` give what the run was told.

Of each object, a `kmip_transferred_object`:

| Field | |
|---|---|
| `source_id`, `target_id` | The old identifier and the new one, `NULL` if it is not in the target. Of an identifier with a zero byte, `NULL` too, and `reason` says so |
| `object_type`, `name` | What it is, `NULL` if it is not known |
| `outcome` | `KMIP_TRANSFER_OUTCOME_MOVED`, `KMIP_TRANSFER_OUTCOME_ALREADY_THERE`, `KMIP_TRANSFER_OUTCOME_WOULD_MOVE` in a rehearsal, `KMIP_TRANSFER_OUTCOME_DIFFERS` or `KMIP_TRANSFER_OUTCOME_NOT_MOVED` |
| `reason` | Of the last two, why |
| `way` | `KMIP_TRANSFER_WAY_IMPORT` or `KMIP_TRANSFER_WAY_REGISTER`; 0 if it did not get there |
| `material` | `KMIP_TRANSFER_MATERIAL_WRAPPED`, `KMIP_TRANSFER_MATERIAL_AS_STORED`, `KMIP_TRANSFER_MATERIAL_PUBLIC` or `KMIP_TRANSFER_MATERIAL_CLEAR`; 0 if it did not get there |
| `lost`, `compared`, `not_compared` | Lists of texts: what the target does not have, what both say the same of, and what could not be compared |

What they give is of the report: copy what you keep before `kmip_transfer_report_free`.

| Status | What happened |
|---|---|
| `KMIP_STATUS_OK` | There is a report. Look at it: some object may not have been moved |
| `KMIP_STATUS_INVALID_ARGUMENT` | An argument is missing, or both clients are the same one. Nothing was sent |
| `KMIP_STATUS_CONFIGURATION` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client may be used by another thread meanwhile.

[`transfer.c`](../../crates/kmipkit-ffi/examples/transfer.c) rehearses and moves a key:

```sh
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples transfer
KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID KMIP_TARGET_WRAPPING_KEY=ID \
    crates/kmipkit-ffi/examples/transfer
```
