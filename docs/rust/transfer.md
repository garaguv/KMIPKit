# Moving the keys of a server to another, in Rust

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what does not work are
on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`transfer` takes a client of each server, a name for the source that you choose and keep, the file of the
journal and the options, and gives a report:

```rust
use std::path::Path;

use kmipkit::Client;
use kmipkit::transfer::{TransferOptions, transfer};

let mut old = Client::builder("old-kms.example.com").connect()?;
let mut new = Client::builder("new-kms.example.com").connect()?;
let options = TransferOptions::everything().wrapping_key("kek-in-old", "kek-in-new");
let journal = Path::new("old-kms.journal");

// Changes nothing.
let rehearsal = transfer(&mut old, &mut new, "old-kms", journal, &options.clone().dry_run(true))?;
print!("{}", rehearsal.to_text());

let report = transfer(&mut old, &mut new, "old-kms", journal, &options)?;
std::fs::write("report.json", report.to_json())?;
std::fs::write("identifiers.csv", report.to_csv())?;
```

| Option | Default | |
|---|---|---|
| `dry_run(bool)` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `everything()`, or `only(ids)` | None: the options begin with one of them | Every object the client can see, or only these, by their identifier in the source. An empty list moves none, and a note of the report says so |
| `wrapping_key(in_source, in_target)` | None | The AES key, in both servers, that wraps the others on the way |
| `allow_clear_material(bool)` | `false` | Secret material may pass through the memory of this program in clear |
| `register_only(bool)` | `false` | *Register* also where the target has *Import* |
| `check_use(bool)` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

What happened to each object is in `report.objects`, and no error of one stops the others:

```rust
use kmipkit::transfer::{TransferOutcome, TransferReport};

fn missing(report: &TransferReport) {
    for object in &report.objects {
        if let TransferOutcome::NotMoved | TransferOutcome::Differs = object.outcome {
            let why = object.reason.as_deref().unwrap_or_default();
            println!("{}: {why}", object.source_id);
        }
    }
    if let Some(why) = &report.stopped {
        println!("stopped: {why}");
    }
}
```

`report.is_complete()` says whether the run got to its end with every object in the target and nothing
different, and `report.notes` has what is of the run and of no object. Of each object, its `outcome` is `Moved`,
`AlreadyThere`, `WouldMove` (in a rehearsal), `Differs` or `NotMoved`; `target_id` is its identifier in the
target; `way` (`Import` or `Register`) and `material` (`Wrapped`, `AsStored`, `Public` or `Clear`) say how it
went; `lost` has what the target does not have of it, and `compared` and `not_compared` what was compared and
what could not be. These enumerations are `#[non_exhaustive]`: a `match` needs a `_` arm.

`Error::Transfer`, of the kind *Configuration*, is of what no object can go without: a name, a journal or a wrapping
key that cannot be used. A connection that is lost before the first object is the error it always is; after it, the
report has it in `stopped`.

It is synchronous. With `kmipkit::aio`, call it in `spawn_blocking` with two `Client` of its own.

[The example](../../crates/kmipkit/examples/transfer.rs) puts the same wrapping key in both servers without it being
in clear, rehearses and moves a key:

```sh
KMIP_TARGET_HOST=new-kms.example.com cargo run -p kmipkit --example transfer
```
