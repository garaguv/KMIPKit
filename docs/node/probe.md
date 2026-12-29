# The probe

Part of the [Node.js guide](../node.md). The probe measures what a KMIP server
needs beyond the standard and writes it as a [profile](../profiles.md),
leaving nothing usable on the server. [Its guide](../probe.md) says how it
measures, what its account needs and how its report is read; this page is how
Node.js uses it.

## The command

The package brings `kmipkit-probe`:

```bash
npx kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

Its [options](../probe.md#options), files, output and exit codes are those of
the command in every language. Give passwords in the environment
(`KMIPKIT_PROBE_PASSWORD`), where other users do not see them. Ctrl+C and
SIGTERM stop the measuring: it destroys what it made and ends
([the rule](../probe.md#stopping-a-run)).

`probe.command(args, { signal })` runs it inside a program and gives its exit
code. It writes on the file descriptors of the process, not on
`process.stdout`.

## A run

```ts
import { Profile, probe } from 'kmipkit';

const result = await probe.run({
  connection: options, // it opens its own connections
  ledger: 'kmipkit-probe.ledger', // must not be there: remove it when a run ends well
  progress: (request, what) => console.error(request, what),
  signal: AbortSignal.timeout(300_000),
});
for (const problem of result.problems) console.error(problem);
for (const found of result.findings) console.log(found.setting, found.text);
if (result.profile !== null) Profile.loadText(result.profile); // or write it to a file
```

`import { run } from 'kmipkit/probe'` is the same. It lasts from some seconds
to minutes, off the event loop.
[`probe.ts`](../../bindings/node/examples/probe.ts) is a whole program.

**What is an error**: only options that cannot be, before anything is sent. A
server that does not answer and a run that was stopped are results: `exit`
says how it ended and `problems` why.

### `ProbeOptions`

| Field | What it is | Default |
|---|---|---|
| `connection` | `Options` with the host, TLS, the times, `maxMessageSize`, `maxDepth`, the credentials, `httpsPath`, `connection` (`Connection.PER_REQUEST`, from 1.6.0 on, for a server that closes the connection after its answer), and in `versions` those to measure. Any other field is refused, by its name: the probe decides it. | Required |
| `tlsPort`, `httpsPort` | The ports of KMIP over TLS and over HTTPS | 5696 both |
| `transports` | Which ways to measure: `ProbeTransport.TTLV_TLS`, `TTLV_HTTPS`, `JSON_HTTPS`, `XML_HTTPS`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four |
| `vendor` | The [vendor tables](../vendors.md) of the product, `'cosmian'` | None |
| `product`, `productVersion`, `productVendor` | What the profile says the product is | What the server says |
| `run`, `date` | The identifier of the run, in the names of its objects, and the date of the notes | New, today |
| `ledger` | The file that lists the run's objects as it goes. It must not be there: if it is, nothing is measured and `exit` is `ProbeExit.FAILED`. The program removes it when a run ends well ([below](#if-the-process-ends-in-the-middle)) | None |
| `readOnly` | Send nothing that creates or changes anything | Off |
| `record`, `replay` | Keep every exchange, without secrets, in `result.transcript`; or play one back | Off |
| `progress` | A function told each request before it is sent | None |
| `signal` | An `AbortSignal` that stops the run: its objects are destroyed first | None |

### `ProbeResult`

| Field | What it is |
|---|---|
| `exit` | `ProbeExit.DONE`, `ProbeExit.FAILED` or `ProbeExit.NEEDS_PERSON` |
| `stopped`, `run`, `problems` | Whether it was stopped, its identifier, and why it did not end with `DONE` |
| `vendorIdentification`, `serverName`, `productName`, `serverVersion` | What the server said of itself |
| `findings` | A `ProbeFinding` for each setting: `setting`, `outcome`, `value`, `why`, `text`, `evidence`, `details` |
| `observations` | A `ProbeObservation` for what no setting changes: `subject`, `verdict`, `text`... |
| `objects`, `lost` | A `ProbeObject` for each object it made, with what `remains` of it; a `ProbeLost` where it cannot know |
| `profile`, `report` | The profile and the report (Markdown), as text |
| `transcript`, `replayMismatch` | The exchanges, and where a run played back differed |

| `outcome` | Means |
|---|---|
| `ProbeOutcome.STANDARD_WORKS` | The form of the standard works |
| `ProbeOutcome.NEEDS` | The server needs `value` |
| `ProbeOutcome.NO_VALUE_WORKS` | None does: for a person |
| `ProbeOutcome.NOT_OBSERVED`, `NOT_PROBED` | No answer needed the setting; it was not measured (`why`) |
| `ProbeOutcome.CONFLICT` | One transport or version needs what another refuses |

`verdict` is a `ProbeVerdict`: `AS_STANDARD`, `DEVIATES`, `NOT_SUPPORTED` or
`UNCLEAR`. `remains` is a `ProbeRemains`: `NOTHING`, `RECORD` (a record in the
state *Destroyed*, which KMIP cannot erase), `UNUSABLE`, or `LEFT`: it may
still be usable, clean up.

## If the process ends in the middle

A process that is killed leaves the objects of that moment. With `ledger`, or
with the `run` of its names, `cleanup` destroys them, and nothing else:

```ts
import { probe } from 'kmipkit';

const cleaned = await probe.cleanup({
  connection: options,
  ledger: 'kmipkit-probe.ledger',
});
console.log(cleaned.objects.length, 'objects looked for');
```
