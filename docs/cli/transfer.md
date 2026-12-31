# The objects of a server moved to another

[Moving the keys of a server to another](../transfer.md) says how it is prepared.

## `kmipkit transfer NAME`

From 1.3.0 on. Moves the keys and other objects of a server to another, wrapped on the way, and says
what each became and what it lost. [Its page](../transfer.md) has what is moved, how to put the wrapping
key in both servers and what does not work. Nothing is written in the old server.

`NAME` is a name you give the old server, and always the same one: it is how a later run knows what it
made. The old server is that of [the connection](../cli.md#the-connection). The new one is a server of the
configuration file; no flag nor variable `KMIP_...` is for it, `KMIP_PASSWORD` neither: write its
`password-file`, or it is asked for.

| Option | |
|---|---|
| `--to-server NAME` | The new server, of the configuration file. Required |
| `--journal FILE` | Where it writes what it did, to go on after a stop. It has identifiers and no key. Required |
| `--dry-run` | Says what would happen to each object, and changes nothing |
| `--wrapping-key-from ID`, `--wrapping-key-to ID` | The AES key that wraps the others on the way, as each server names it |
| `--allow-clear-material` | Lets secret keys pass in clear through the memory of this program |
| `--register-only` | *Register* also if the new server has *Import* |
| `--everything` | Every object that the user of the old server can see. This, or `--only`, is required (from 2.0.0 on: before, it was what was moved if nothing said what) |
| `--only LIST` | Only these objects, by their old identifiers, separated by commas |
| `--check-use` | Uses each key once in both servers |
| `--table FILE` | The old and new identifiers, as CSV. A table of an earlier run is replaced, once the new one is whole; another file is not, nor that of `--journal`. `--dry-run` does not write it |

```text
$ kmipkit transfer old-kms --everything --server old --to-server new --journal old-kms.journal \
    --wrapping-key-from 3f6c... --wrapping-key-to 88ab... --table identifiers.csv
transfer from old-kms: 2 objects, 1 moved, 1 not moved

9a1d... -> 9a1d...: moved (Symmetric Key, payments)
  way: import, material wrapped
  the same in both: Object Type; Cryptographic Algorithm; Cryptographic Length; ...
...
```

The exit status is 1 if an object was not moved, or is not the same in both, or if it stopped before
the end; the report is printed all the same. Run it again to go on: after a connection
that was lost it goes on where it was; a source that gave a key in clear, or that does
not list all of its objects, stops it again until that is mended.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `transfer` | `{"source", "dry_run", "complete", "stopped": why it did not get to the end, or null, "notes": [...], "objects": [{"source_id", "target_id", "object_type", "name", "outcome": "moved"/"already_there"/"would_move"/"differs"/"not_moved", "reason", "way": "import"/"register", "material": "wrapped"/"as_stored"/"public"/"clear", "lost": [...], "compared": [...], "not_compared": [...]}]}`; exit status 1 if not `complete` |
