# The probe from Go

Part of the [Go guide](../go.md). The probe measures what a KMIP server
needs beyond the standard and writes it as a [profile](../profiles.md),
leaving nothing of its own on the server that can be used. [The guide of the
probe](../probe.md) says how it measures, what it leaves, what its account
needs and how its report is read; this page is how Go uses it.

There are two ways:

- the [command `kmipkit-probe`](#the-command), in `cmd/kmipkit-probe`;
- [`kmipkit.Probe`](#a-run), to measure from the program's own code.

Both need a library built with the probe, as those of the releases are. For
one built without it, the tag `kmipkit_no_probe` leaves them out
([build tags](install.md#the-build-tags)).

## The command

With the native library where the package finds it
([installing](install.md#the-native-library)):

```bash
export PKG_CONFIG_PATH=<archive>/lib/pkgconfig
export CGO_LDFLAGS="-Wl,-rpath,<archive>/lib"
go install github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-probe@latest
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

It is in every release from 0.3.0 on. From a clone, `go install
./cmd/kmipkit-probe` in `bindings/go`.

Its [options](../probe.md#options), its files, its output and its exit codes
are those of the command of every other language: all of it is in the
library. Give passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them.

Ctrl-C and SIGTERM, as many times as they come, stop the measuring: the
command destroys what it had made and ends with 1
([the rule](../probe.md#stopping-a-run)). If it has to be killed,
`--cleanup` [finishes](../probe.md#if-a-run-is-cut).

`kmipkit.ProbeCommand(ctx, arguments)` runs it inside a program and gives its
exit code; the end of `ctx` stops it as Ctrl-C does.

## A run

```go
func measure(ctx context.Context) error {
	result, err := kmipkit.Probe(ctx, &kmipkit.ProbeOptions{
		Connection: &kmipkit.Options{
			Host:            "kms.example.com",
			CAFile:          "ca.pem",
			CertificateFile: "client.pem",
			KeyFile:         "client.key",
		},
		Ledger: "kmipkit-probe.ledger",
	})
	if err != nil {
		return err
	}
	for _, found := range result.Findings {
		fmt.Println(found.Setting, found.Text)
	}
	if result.Profile == "" {
		return errors.New(strings.Join(result.Problems, "; "))
	}
	return kmipkit.LoadProfileText(result.Profile) // or write it to a file
}
```

It opens its own connections, so it takes options and not a `Client`, and
lasts from some seconds to minutes.
[`examples/probe`](../../bindings/go/examples/probe/main.go) is a whole
program.

**What is an error.** Only options that cannot be (`StatusInvalidArgument`,
before anything is sent) and the end of the context. A setting the server
refuses and a server that does not answer are results: `result.Exit` says
how it ended and `result.Problems` why.

### `ProbeOptions`

| Field | What it is | Zero value |
|---|---|---|
| `Connection` | `Options` with `Host`, the fields of TLS, the waiting (`Timeout`, `ConnectTimeout`, `ExchangeTimeout`), `MaxMessageSize`, `MaxDepth`, `Username`, `Password` and `Credentials`, `HTTPSPath`, `Connection` (`ConnectionPerRequest`, from 1.6.0 on, for a server that closes the connection after its answer), and in `Versions` the versions to measure. The probe decides everything else itself: any other field that is set is refused, by its name. | Required. |
| `TLSPort`, `HTTPSPort` | The ports of KMIP over TLS and over HTTPS. | 5696 both |
| `Transports` | Which ways of talking to the server to measure (`ProbeTransport`): `ProbeTransportTTLVTLS`, `ProbeTransportTTLVHTTPS`, `ProbeTransportJSONHTTPS`, `ProbeTransportXMLHTTPS`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `Vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None, and `extension_names` is not measured. |
| `Product`, `ProductVersion`, `ProductVendor` | What the profile says the product is, its version and who makes it. | What the server says. [If it does not say it](../probe.md#what-the-server-says-it-is), the run measures nothing and ends with `ProbeExitFailed`. |
| `Run` | The identifier of the run, in the names of its objects: letters and digits, at most 32. | A new one. |
| `Date` | The date of the notes of the profile, `YYYY-MM-DD`. | Today, in UTC. |
| `Ledger` | The file that lists the run's objects as it goes ([below](#if-the-process-ends-in-the-middle)). | None. |
| `ReadOnly` | Send nothing that creates or changes anything. | Objects are made where a setting needs one, and destroyed. |
| `Record` | Keep every exchange, without credentials or key material, in `result.Transcript`. | Not kept. |
| `Replay` | A transcript to play back instead of talking to a server, with the `Run` and the `Date` of its run. | Talk to the server. |
| `Progress` | A function told each request before it is sent: its number and what it asks. The goroutine that called `Probe` calls it; a panic of it is dropped. | Nobody is told. |

### `ProbeResult`

A copy in Go, with nothing to close. A text that is not there is `""`.

| Field | What it is |
|---|---|
| `Exit` | A `ProbeExit`: `ProbeExitDone` (0), `ProbeExitFailed` (1) or `ProbeExitNeedsPerson` (2), [the exit codes of the command](../probe.md#running-it). |
| `Stopped` | Whether the end of the context stopped it while it measured or cleaned up ([below](#stopping-it)). |
| `Run` | The identifier of the run. |
| `Problems` | Why it did not end with `ProbeExitDone`. |
| `VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion` | What the server said of itself. |
| `Findings` | A `ProbeFinding` for each setting. |
| `Observations` | A `ProbeObservation` for each thing it saw that no setting changes. |
| `Objects` | A `ProbeObject` for each object it made. |
| `Lost` | A `ProbeLost` where it cannot know whether an object is there: `Names` and `Why`. |
| `Profile` | The profile, as text; `""` if it could not be written. |
| `Report` | The report, in Markdown. |
| `Transcript` | The exchanges, if `Record` asked for them. |
| `ReplayMismatch` | Where a run played back differed from its transcript. |

`ProbeFinding` has the `Setting` by its name in a profile, the `Outcome`,
`Text` (the outcome in words), `Evidence` (the numbers of the requests that
show it in the report) and `Details` (what happened on each transport and
version):

| `ProbeOutcome` | Means |
|---|---|
| `ProbeOutcomeStandardWorks` | The form of the standard works. |
| `ProbeOutcomeNeeds` | The server needs `Value`. |
| `ProbeOutcomeNoValueWorks` | None does: for a person. |
| `ProbeOutcomeNotObserved` | No answer needed the setting. |
| `ProbeOutcomeNotProbed` | Not measured: `Why`. |
| `ProbeOutcomeConflict` | One transport or version needs what another refuses: `Why`. |

`ProbeObservation` is [something else it
looked at](../probe.md#what-else-it-looks-at): the `Subject` by its name in
KMIP (`Query Extension Map`), the `Transport` and the `Version` it was seen
in, what was seen in `Text`, the requests that show it in `Evidence`, and the
`Verdict`, a `ProbeVerdict`:

| `Verdict` | Means |
|---|---|
| `ProbeVerdictAsStandard` | It is as KMIP says. |
| `ProbeVerdictDeviates` | It departs from KMIP, and no setting changes it. |
| `ProbeVerdictNotSupported` | The server does not have it and says so, as KMIP allows. |
| `ProbeVerdictUnclear` | The answer does not tell. |

`ProbeObject` has the `UniqueIdentifier`, the `Name` and the `Kind` of the
object, what the server answered to *Destroy* (`Destroyed`), and what
`Remains` of it, in words in `RemainsText`:

| `ProbeRemains` | Means |
|---|---|
| `ProbeRemainsNothing` | The server knows nothing of it. |
| `ProbeRemainsRecord` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| `ProbeRemainsUnusable` | Nothing that can be used; the server does not say more. |
| `ProbeRemainsLeft` | It may still be usable: [clean up](#if-the-process-ends-in-the-middle). |

## Stopping it

Whatever ends the run, its objects are destroyed before `Probe` returns. It
can be asked at any moment:
[the rule is that of every language](../probe.md#stopping-a-run).

The end of the context stops it: what is under way is waited for (at most
`Connection.Timeout` without hearing from the server, and
`Connection.ExchangeTimeout` for a request and its whole answer), no other
request is sent but those of the cleanup, and
`Probe` returns **both** a result and an error, also if the context had ended
before the call, when nothing is sent. The error is the context's for
`errors.Is` (`context.Canceled`, `context.DeadlineExceeded`); the result has
`Stopped`, `ProbeExitFailed`, no profile, the settings that were not reached
as `ProbeOutcomeNotProbed`, and what remains of each object. If the progress
function ends the context, the request it was told of is not sent:

```go
func measureUntilCtrlC(options *kmipkit.ProbeOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := kmipkit.Probe(ctx, options)
	if result != nil {
		for _, object := range result.Objects {
			fmt.Println(object.Name, object.RemainsText)
		}
	}
	return err
}
```

**A Go program that does not catch a signal dies of it at once**, and the
objects of the run stay on the server until they are cleaned up:
`signal.NotifyContext` is what prevents it, and until its `stop` is called a
second signal does nothing: call it after `Probe`, as above. `os.Exit` and a panic in another
goroutine end the program at once too. Nothing is left running when `Probe`
returns.

## If the process ends in the middle

With `Ledger`, the run writes in that file the name of each object before it
asks for it, and its identifier when it has it. After the process was killed,
`kmipkit.ProbeCleanup` destroys what the file lists, and nothing else:

```go
func cleanUp(ctx context.Context, connection *kmipkit.Options) error {
	result, err := kmipkit.ProbeCleanup(ctx, &kmipkit.ProbeOptions{
		Connection: connection, // the server of the run
		Ledger:     "kmipkit-probe.ledger",
	})
	if err != nil {
		return err
	}
	fmt.Println(result.Exit, result.Report)
	return nil
}
```

The server and the ports must be those of the run. It can be repeated, and
nothing stops it once it has started: the context is looked at before.

**Without a ledger**, a process that is killed leaves nothing that says what
it had made. If the program knows the identifier of the run (it set `Run`
itself), `ProbeCleanup` with `Run` looks for the objects by their names,
which works only on a server that looks objects up by name and says the
*Name* of each. Without either, the objects have to be found with the tools
of the server: their names start with `kmipkit-probe-`.

The ledger is the only file `Probe` and `ProbeCleanup` write. The run needs a
path where there is no file yet: if it cannot make the file, it measures
nothing and ends with `ProbeExitFailed`. Once nothing is left the file can be
deleted; the library does not.
