# Files sealed with envelope encryption

The data are encrypted here, in this machine, with a data key that a key of the KMS encrypts:
any size, and only the data key travels ([Envelope encryption](../envelope.md)).

To have the server encrypt the data itself, for a program that decrypts them with KMIP, there is
[`kmipkit crypto encrypt`](crypto.md) (from 1.6.0 on): the data travel to it, and the IV and the tag have to be kept.
What it gives is opened with `kmipkit crypto decrypt`, and a sealed file with `kmipkit decrypt`.

## `kmipkit encrypt FILE`

Seals a file with [envelope encryption](../envelope.md): the KMS key
`--key-id ID` encrypts a data key, the data key encrypts the file here.
`--out FILE` is written whole or not at all, and **replaces a file of that name**
without asking. `--context TEXT` binds the data
to a text that must be given again to open it (a file name, a tenant).
`--suite 2` (from 1.5.0 on) writes the [suite](../envelope.md#the-two-suites) for programs that must use
approved cryptography; versions before 1.5.0 do not open it. The others
need no option: they read the suite from the file, and `rewrap` keeps it.

## `kmipkit decrypt FILE`

Opens a sealed file, if the KMS key `--key-id ID` sealed it, into `--out FILE`, which only its owner can read,
written only once the whole file is verified. It **replaces a file of that name**
without asking. To the terminal only with
`--show`, as it is: with `--json` too, and no `--out`, it is wrong usage (up to
1.3.0, `--json` did nothing there). With both `--out` and `--show`, only to the
file, and a line on standard error says so. `--context` as when it was sealed.

From 1.6.0 on `--key-id` is needed, or `--any-key` in its place, which opens the file with
whatever key it names, as `decrypt` did until 1.5. Who can write the file writes that name too, so
with `--any-key` a file that opens may be of anyone who can encrypt with some key that you
may decrypt with ([which keys it opens with](../envelope.md#which-keys-it-opens-with)).
[`inspect`](#kmipkit-inspect-file) says which key a file names.

## `kmipkit rewrap FILE`

Moves a sealed file from the KMS key `--from ID` to another, `--to ID`: encrypts its data key again,
without decrypting the data. It is what to do after rotating a KMS key. In place,
or into `--out FILE`.

`--from` is needed from 1.6.0 on, as in `rewrap-all`: a file that names another key is refused and
left as it was. [`inspect`](#kmipkit-inspect-file) says which key a file names.

```text
$ kmipkit rewrap q4.pdf.sealed --from 9a1d... --to 8b02...
q4.pdf.sealed: its data key is now encrypted with 8b02... (was 9a1d...)
```

## `kmipkit rewrap-all PATH...`

After a rotation of the KMS key (from 1.2.0 on): moves every sealed file of
the PATHs to the new key `--to ID`, in place, without decrypting the data.
A folder is walked with its subfolders. The header of each file is read,
every time: a file already under `--to` is left alone; any other must be
under `--from ID`. If the run stops (Ctrl-C, a reboot, the KMS down), run the
same command again. The file it was at is still whole, under the old key or
the new one; a hidden `.NAME.kmipkit-....tmp` may stay beside it, which the
next run leaves out and you can delete. A file keeps its permissions, its
owner and its group; one whose owner or group you may not set fails and is
left as it was: run the command as root or as the owner of the files
([more](../envelope.md#files)). An error that says that the file was replaced means
that it moved, and that only a power cut could undo it: the next run finds it done
or moves it again.

The exit status is 1 if anything may still be under the old key, and the
output says what:

- A file that failed (not sealed data, sealed with another key). The others
  still move.
- A link inside a folder, which is not followed. Give what it points to as a
  PATH too: a link into one of the PATHs is not counted. A link given as a
  PATH is followed.

```text
$ kmipkit rewrap-all invoices/ --from 3f6c... --to 8b02...
1520 rewrapped, 0 already under 8b02..., 1 failed, 1 links left out
invoices/notes.txt: (INTEGRITY) this is not sealed data KMIPKit can open: it does not start like sealed data
invoices/2025: a link, left out: give what it points to as a PATH too
```

The whole rotation, without stopping the programs that use the key:

1. `kmipkit key rotate OLD` makes the new key `NEW` (or `kmipkit policy
   rotate`, by a policy's recipe). `OLD` stays, so what it sealed still
   opens.
2. Programs seal with `NEW` and accept `OLD` (`Envelope::new(NEW).accept(OLD)`
   in Rust, [envelope.md](../envelope.md#rotating-the-kms-key)).
3. `kmipkit rewrap-all PATH... --from OLD --to NEW`, with every folder that
   holds sealed files, again until its exit status is 0.
4. The same command once more proves that nothing is left. It must say `0
   rewrapped`, `0 failed` and `0 links left out`. If it rewrapped a file, a
   program still seals with `OLD`: go back to step 2.
5. `kmipkit key revoke OLD --reason superseded` takes `OLD` out of use: it
   becomes *Deactivated*, which KMIP lets decrypt but never encrypt. Programs
   stop accepting it.
6. Before `kmipkit key destroy OLD`, repeat step 4: a file put back from a
   backup since then is under `OLD` again.

> [!WARNING]
> **What `OLD` sealed never opens again once it is destroyed.** Backups are not rewrapped: keep
> `OLD` while you may need one.

## `kmipkit inspect FILE`

What a sealed file says of itself, without a server: the KMS key (as the
file says it: verified only when it is opened) and its sizes.

```text
$ kmipkit inspect q4.pdf.sealed
q4.pdf.sealed: sealed with the KMS key 9a1d... (as the file says, not yet verified)
segments of 65536 bytes; 1049011 bytes sealed, 1048576 bytes of plaintext
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `encrypt`, `decrypt` | `{"file", "out", "key"}`; `decrypt --show --json` without `--out` is wrong usage |
| `rewrap` | `{"file", "out", "from", "to"}` |
| `rewrap-all` | `{"to", "from", "rewrapped", "already", "failed": [{"file", "kind", "message"}], "links_left_out": [path]}`; exit status 1 if `failed` or `links_left_out` is not empty |
| `inspect` | `{"file", "key", "segment_size", "header_size", "sealed_size", "plaintext_size"}` |
