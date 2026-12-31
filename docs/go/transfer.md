# Moving the keys of a server to another, in Go

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what
does not work are on the [page for every language](../transfer.md).
The file of the journal has to be of the user of the program alone, and no link
([why](../transfer.md#stopping-and-going-on); from 1.6.0 on).

`Transfer` takes a client of each server, a name for the source that you choose and keep,
the file of the journal and the options, and gives a report:

```go
func moveKeys(oldKMS, newKMS *kmipkit.Client) error {
	options := &kmipkit.TransferOptions{
		WrappingKeyInSource: kmipkit.TextID("kek-in-old"),
		WrappingKeyInTarget: kmipkit.TextID("kek-in-new"),
		Everything:          true, // All that the old client can see.
		DryRun:              true, // A rehearsal: it writes nothing.
	}
	rehearsal, err := kmipkit.Transfer(oldKMS, newKMS, "old-kms", "old-kms.journal", options)
	if err != nil {
		return err
	}
	fmt.Println(rehearsal.Text)

	options.DryRun = false
	report, err := kmipkit.Transfer(oldKMS, newKMS, "old-kms", "old-kms.journal", options)
	if err != nil {
		return err
	}
	for _, object := range report.Objects {
		if object.Reason != "" {
			fmt.Println(object.SourceID, object.Reason)
		}
	}
	if report.Stopped != "" {
		fmt.Println("stopped:", report.Stopped)
	}
	return nil
}
```

| `TransferOptions` | Default | |
|---|---|---|
| `DryRun` | `false` | A rehearsal: nothing is written in either server, nor in the journal |
| `Everything` | `false` | Every object the client can see. This or `Only` has to be given, and not both |
| `Only` | `nil`: none said | Only these objects, by their identifier in the source. A list that is empty and not nil moves none, and a note of the report says so |
| `WrappingKeyInSource`, `WrappingKeyInTarget` | `ID{}` | The AES key, in both servers, that wraps the others on the way: a `TextID`. An empty text is refused, and is not "no key" |
| `AllowClearMaterial` | `false` | Secret material may pass through the memory of this process in clear |
| `RegisterOnly` | `false` | *Register* also where the target has *Import* |
| `CheckUse` | `false` | Uses each key: the target encrypts or signs, the key of the source decrypts or verifies |

`TransferReport` has `Objects`, `Notes`, `Complete` and `Stopped`, and as text `Text`, `JSON`
and `CSV`, the table of identifiers. Of each `TransferredObject`:

| Field | Values |
|---|---|
| `Outcome` (`TransferOutcome`) | `TransferMoved`, `TransferAlreadyThere`, `TransferWouldMove`, `TransferDiffers`, `TransferNotMoved` |
| `Way` (`TransferWay`) | `TransferImport`, `TransferRegister` |
| `Material` (`TransferMaterial`) | `TransferWrapped`, `TransferAsStored`, `TransferPublic`, `TransferClear` |

A text there is not (`TargetID`, `Name`, `Reason`, `Stopped`) is empty. So is an identifier with a
zero byte, and `Reason` says so. An object whose *Name* is an
empty text looks the same as one with none: `JSON` has `null` for what there is not.

| `Kind` of the error | What happened |
|---|---|
| `StatusInvalidArgument` | Neither `Everything` nor `Only` is given, or both are; both clients are the same one; or only one identifier of the wrapping key is given. Nothing was sent |
| `StatusConfiguration` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another goroutine meanwhile.
[The example](../../bindings/go/examples/transfer/main.go) rehearses and moves a key:

```sh
cd bindings/go && KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID \
    KMIP_TARGET_WRAPPING_KEY=ID go run ./examples/transfer
```
