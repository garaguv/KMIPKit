# Moving the keys of a server to another, in Go

From 1.3.0 on. What is moved, what each way loses, the key that wraps the others and what
does not work are on the [page for every language](../transfer.md).

`Transfer` takes a client of each server, a name for the source that you choose and keep,
the file of the journal and the options, and gives a report:

```go
func moveKeys(oldKMS, newKMS *kmipkit.Client) error {
	options := &kmipkit.TransferOptions{
		WrappingKeyInSource: "kek-in-old",
		WrappingKeyInTarget: "kek-in-new",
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
| `Only` | `nil`: all the client can see | Only these objects, by their identifier in the source. An empty list that is not `nil` moves none, but a slice nothing was appended to is `nil` |
| `OnlyThese` | `false` | `Only` is the whole list, even if it is empty: `nil` moves none. Set it whenever the list is found or filtered. From 1.4.0 on |
| `WrappingKeyInSource`, `WrappingKeyInTarget` | `""` | The AES key, in both servers, that wraps the others on the way. Two empty texts are no key: check them if they come from a configuration. Without it, secret material moves only with `AllowClearMaterial` |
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

A text there is not (`TargetID`, `Name`, `Reason`, `Stopped`) is empty. An object whose *Name* is an
empty text looks the same as one with none: `JSON` has `null` for what there is not.

| `Kind` of the error | What happened |
|---|---|
| `StatusInvalidArgument` | Both clients are the same one, or only one identifier of the wrapping key is given. Nothing was sent |
| `StatusConfiguration` | The name, the journal or the wrapping key cannot be used, or the target makes no objects. Nothing was made |
| Another | The source could not be listed, or a connection was lost before the first object |

Neither client serves another goroutine meanwhile.
[The example](../../bindings/go/examples/transfer/main.go) rehearses and moves a key:

```sh
cd bindings/go && KMIP_TARGET_HOST=new-kms.example.com KMIP_WRAPPING_KEY=ID \
    KMIP_TARGET_WRAPPING_KEY=ID go run ./examples/transfer
```
