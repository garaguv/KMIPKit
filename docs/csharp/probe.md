# The probe from C#

Part of the [C# guide](../csharp.md). The probe measures what a KMIP server
needs beyond standard KMIP and generates a ready-to-use [profile](../profiles.md),
leaving nothing of its own on the server that can be used. [The probe guide](../probe.md)
explains the methodology, cleanup guarantees, permissions needed, and report
format; this page covers the C# API.

There are two ways to run it from .NET:

- [`Probe.Run`](#a-run) and `Probe.Cleanup` directly from C# code;
- [`Probe.Command`](#the-command), invoking the embedded `kmipkit-probe` CLI.

Both require a `kmipkit_c` built with the `probe` feature (`Kmip.HasProbe`;
enabled in all release archives). Against a library built without it, they throw
`NotSupportedException`.

## The command

`Probe.Command(string[] arguments, CancellationToken cancellationToken = default)`
runs the `kmipkit-probe` CLI in-process and returns its exit code (`0`, `1`, or
`2`), writing to the process's stdout and stderr:

```csharp
int exitCode = Probe.Command(
    ["--host", "kms.example.com", "--ca", "ca.pem", "--cert", "client.pem", "--key", "client.key", "--out", "probe/"],
    cancellationToken);
```

All CLI flags, environment variables (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), output files, and exit codes match the
standalone [`kmipkit-probe`](../probe.md#options) command. Cancelling the
`CancellationToken` (or Ctrl-C, or process exit) triggers clean object destruction before
returning.

## A run

Program: [`ProbeExample.cs`](../../bindings/csharp/examples/ProbeExample.cs).

```csharp
static ProbeResult Measure(CancellationToken ct)
{
    var options = new ProbeOptions()
        .WithConnection(new ClientOptions("kms.example.com")
            .WithCaFile("ca.pem")
            .WithCertificateFile("client.pem")
            .WithKeyFile("client.key"))
        .WithLedger("kmipkit-probe.ledger")
        .WithProgress((n, what) => Console.Error.WriteLine($"[{n}] {what}"));

    ProbeResult result = Probe.Run(options, ct);
    foreach (ProbeFinding finding in result.Findings)
    {
        Console.WriteLine($"{finding.Setting}: {finding.Text}");
    }
    if (result.Profile is not null)
    {
        Profile.LoadText(result.Profile); // or write to a .yaml file
    }
    return result;
}
```

`Probe.Run` opens its own connections and may take seconds to minutes. Invalid
`ProbeOptions` throw `KmipLibraryException` (`ErrorKind.InvalidArgument`) before
anything is sent; server refusals, unreachable transports, or cancellation are
returned inside `ProbeResult` (`Exit` and `Problems`).

### `ProbeOptions`

| Property / fluent setter | Meaning | Default |
|---|---|---|
| `Connection` / `WithConnection(ClientOptions?)` | Connection options (`Host`, TLS, timeouts, `MaxMessageSize`, `MaxDepth`, `WithCredential` (once for each), `HttpsPath`, `Versions` and, from 1.6.0 on, `Connection`: `ConnectionMode.PerRequest` is for a server that closes the connection after its answer). Any other setting on `Connection` is refused because the probe controls it. | Required. |
| `TlsPort` / `WithTlsPort(int)`, `HttpsPort` / `WithHttpsPort(int)` | KMIP-over-TLS and HTTPS ports. | `5696` both |
| `Transports` / `WithTransports(params ProbeTransport[])` | Subset of `ProbeTransport.TtlvTls`, `TtlvHttps`, `JsonHttps`, `XmlHttps`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | All four. |
| `Vendor` / `WithVendor(string?)` | Vendor extension table name (e.g. `"cosmian"`) to probe `extension_names`. | `null` |
| `Product`, `ProductVersion`, `ProductVendor` (`With...`) | Override server identity fields written into the profile. | From server's *Query*. |
| `Run` / `WithRun(string?)` | Run identifier embedded in temporary object names (alphanumeric, max 32). | Generated. |
| `Date` / `WithDate(DateOnly?)` | Date stamped into profile notes. | Today UTC. |
| `Ledger` / `WithLedger(string?)` | Path to the crash-recovery ledger file ([below](#if-the-process-is-killed)). | `null` |
| `ReadOnly` / `WithReadOnly(bool)` | Send only read-only operations. | `false` |
| `Record` / `WithRecord(bool)` | Capture a redacted transcript in `ProbeResult.Transcript`. | `false` |
| `Replay` / `WithReplay(string?)` | Replay a previously recorded transcript instead of contacting a server. | `null` |
| `Progress` / `WithProgress(Action<ulong, string>?)` | Callback invoked before each probe request with `(number, description)`. Exceptions thrown by the callback are dropped. It must not call `Environment.Exit`, which would wait for the run, and the run for it: cancel the token. | `null` |

### `ProbeResult`

An immutable managed record with nothing to dispose:

| Property | Meaning |
|---|---|
| `Exit` | `ProbeExit.Done` (0), `ProbeExit.Failed` (1), or `ProbeExit.NeedsPerson` (2). |
| `Stopped` | `true` if stopped early via `CancellationToken` or process exit. |
| `Run` | Identifier of the run. |
| `Problems` | Reasons the run did not finish with `Done`. |
| `VendorIdentification`, `ServerName`, `ProductName`, `ServerVersion` | Server identity strings. |
| `Findings` | `IReadOnlyList<ProbeFinding>` (`Setting`, `Outcome` (`ProbeOutcome`), `Value`, `Why`, `Text`, `Evidence`, `Details`). |
| `Observations` | `IReadOnlyList<ProbeObservation>` (`Subject`, `Transport`, `Version`, `Verdict` (`ProbeVerdict`), `Text`, `Evidence`). |
| `Objects` | `IReadOnlyList<ProbeObject>` (`UniqueIdentifier`, `Name`, `Kind`, `Destroyed`, `Remains` (`ProbeRemains`), `RemainsText`). |
| `Lost` | `IReadOnlyList<ProbeLost>` (`Names`, `Why`) for objects whose final state could not be confirmed. |
| `Profile` | Generated YAML profile text, or `null`. |
| `Report` | Markdown report, or `null`. |
| `Transcript` | Recorded redacted transcript when `Record` was `true`. |
| `ReplayMismatch` | Details if a replayed run diverged from its transcript. |

Enums used in `ProbeResult`:

- `ProbeOutcome`: `StandardWorks`, `Needs`, `NoValueWorks`, `NotObserved`, `NotProbed`, `Conflict`.
- `ProbeVerdict`: `AsStandard`, `Deviates`, `NotSupported`, `Unclear`.
- `ProbeRemains`: `Nothing`, `Record`, `Unusable`, `Left`.

## Stopping it

Whatever stops a probe run cleanly, temporary objects are destroyed first
([stopping a run](../probe.md#stopping-a-run)):

- **`CancellationToken`**: `Probe.Run` and `Probe.Command` register the token
  against the native stop handle (`kmip_probe_stop_now`). When cancelled —
  including via `Console.CancelKeyPress` or a `CancellationTokenSource` timeout
  — the probe finishes any in-flight request, destroys all temporary objects it
  created, and returns a `ProbeResult` with `Stopped == true` and
  `Exit == ProbeExit.Failed` (it does **not** throw `OperationCanceledException`,
  so the cleanup report is preserved).
- **`AppDomain.CurrentDomain.ProcessExit`**: while a
  probe is running, `Probe` attaches a `ProcessExit` handler that triggers
  `kmip_probe_stop_now` and waits for cleanup to finish before the process exits.
- **Ctrl-C (`SIGINT`), `SIGTERM`, and on Windows closing the console**: while a probe
  is running, they stop it and wait for its cleanup; then the signal does what it
  would have done, which is to end the process. Windows gives a few seconds for it.
  If a handler that the program registered before the run cancels the signal
  (`e.Cancel = true` in `Console.CancelKeyPress`), the probe stops too and the
  process goes on, with a result whose `Stopped` is true. One registered during the
  run is asked first: if it cancels the signal, the probe goes on.
- A program that returns at once after `Run` may end with its own exit code, and not
  with that of the signal (143 for `SIGTERM`).

```csharp
using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
ProbeResult result = Probe.Run(new ProbeOptions().WithConnection(options), cts.Token);
foreach (ProbeObject obj in result.Objects)
{
    Console.WriteLine($"{obj.Name}: {obj.RemainsText}");
}
```

## If the process is killed

Hard termination (`kill -9`, power loss) prevents in-process cleanup. Pass
`.WithLedger("kmipkit-probe.ledger")` so every temporary object is recorded on
disk before creation, and clean up later with `Probe.Cleanup`:

```csharp
static void CleanUp(ClientOptions connection)
{
    ProbeResult result = Probe.Cleanup(new ProbeOptions()
        .WithConnection(connection)
        .WithLedger("kmipkit-probe.ledger"));
    Console.WriteLine($"{result.Exit}\n{result.Report}");
}
```

`Probe.Cleanup` can be retried safely and destroys only objects recorded by the
probe. Without a ledger, you can pass the original `.WithRun(runId)` to search
by name prefix (`kmipkit-probe-`) on servers that support *Locate* by *Name*.
Once nothing remains (`ProbeRemains.Left` is absent), you may delete the ledger
file.
