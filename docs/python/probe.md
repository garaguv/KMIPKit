# The probe from Python

Part of the [Python guide](../python.md). The probe measures what a KMIP
server needs beyond the standard and writes it as a
[profile](../profiles.md), leaving nothing of its own on the server that can
be used. [The guide of the probe](../probe.md) says how it measures, what it
leaves, what its account needs and how its report is read; this page is how
Python uses it.

There are two ways:

- the [command `kmipkit-probe`](#the-command), which installing the package
  brings;
- [`kmipkit.probe.run`](#a-run), to measure from the program's own code.

Both need a library built with the probe, as the one inside a wheel is. With
one built without it they raise `RuntimeError` (`the KMIPKit library was
built without the probe`).

## The command

```bash
python -m pip install kmipkit
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

It is in every release from 0.3.0 on. The wheel has the library inside, so
nothing else is needed; with the sdist or a clone, `KMIPKIT_LIBRARY` names
the library, as for the package ([how the library is
found](install.md#how-the-library-is-found)).

Its [options](../probe.md#options), its files, its output and its exit codes
are those of the command of every other language: all of it is in the
library. Give passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them.

Ctrl-C and SIGTERM, as many times as they come, stop the measuring: the
command destroys what it had made and ends with 1
([the rule](../probe.md#stopping-a-run)). If it has to be killed,
`--cleanup` [finishes](../probe.md#if-a-run-is-cut).

`probe.command(arguments, stop)` runs it inside a program and gives its exit
code; it writes on the file descriptors of the process, not on
`sys.stdout`. `probe.main()` is the entry point of the command.

## A run

```python
from kmipkit import Options, ProbeOptions, Profile, probe

result = probe.run(
    ProbeOptions(
        connection=Options(
            host="kms.example.com",
            ca_file="ca.pem",
            certificate_file="client.pem",
            key_file="client.key",
        ),
        ledger="kmipkit-probe.ledger",
    )
)
for found in result.findings:
    print(found.setting, found.text)
if result.profile is not None:
    Profile.load_text(result.profile)  # or write it to a file
```

It opens its own connections, so it takes options and not a `Client`, and
lasts from some seconds to minutes.
[`probe.py`](../../bindings/python/examples/probe.py) is a whole program.

**What is an exception.** Only options that cannot be: `InvalidArgument`
before anything is sent, `TypeError` or `ValueError` for a value of another
type. A setting the server refuses, a server that does not answer and a run
that was stopped are results: `result.exit` says how it ended and
`result.problems` why.

### `ProbeOptions`

| Field | What it is | Default |
|---|---|---|
| `connection` | `Options` with `host`, the fields of TLS, the waiting (`timeout_ms`, `connect_timeout_ms`, `exchange_timeout_ms`), `max_message_size`, `max_depth`, `username`, `password` and `credentials`, `https_path`, `connection` (`Connection.PER_REQUEST`, from 1.6.0 on, for a server that closes the connection after its answer), and in `versions` the versions to measure. The probe decides everything else itself: any other field that is set is refused, by its name. | Required. |
| `tls_port`, `https_port` | The ports of KMIP over TLS and over HTTPS. | 5696 both |
| `transports` | Which ways of talking to the server to measure: `ProbeTransport.TTLV_TLS`, `ProbeTransport.TTLV_HTTPS`, `ProbeTransport.JSON_HTTPS`, `ProbeTransport.XML_HTTPS`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None, and `extension_names` is not measured. |
| `product`, `product_version`, `product_vendor` | What the profile says the product is, its version and who makes it. | What the server says. [If it does not say it](../probe.md#what-the-server-says-it-is), the run measures nothing and ends with `ProbeExit.FAILED`. |
| `run` | The identifier of the run, in the names of its objects: letters and digits, at most 32. | A new one. |
| `date` | The date of the notes of the profile, `YYYY-MM-DD`. | Today, in UTC. |
| `ledger` | The file that lists the run's objects as it goes ([below](#if-the-process-ends-in-the-middle)). | None. |
| `read_only` | Send nothing that creates or changes anything. | Objects are made where a setting needs one, and destroyed. |
| `record` | Keep every exchange, without credentials or key material, in `result.transcript`. | Not kept. |
| `replay` | A transcript to play back instead of talking to a server, with the `run` and the `date` of its run. | Talk to the server. |
| `progress` | A function told each request before it is sent: its number and what it asks. The thread that measures calls it, not the one that called `run`. An exception of it goes to `sys.unraisablehook` and stops nothing. | Nobody is told. |
| `stop` | A `ProbeStop` ([below](#stopping-it)). | Only Ctrl-C stops it. |

### `ProbeResult`

A frozen dataclass, as those inside it: copies, with nothing to close.

| Field | What it is |
|---|---|
| `exit` | `ProbeExit.DONE` (0), `ProbeExit.FAILED` (1) or `ProbeExit.NEEDS_PERSON` (2): [the exit codes of the command](../probe.md#running-it). |
| `stopped` | Whether it was stopped while it measured or cleaned up ([below](#stopping-it)). |
| `run` | The identifier of the run. |
| `problems` | Why it did not end with `DONE`. |
| `vendor_identification`, `server_name`, `product_name`, `server_version` | What the server said of itself, or `None`. |
| `findings` | A `ProbeFinding` for each setting. |
| `observations` | A `ProbeObservation` for each thing it saw that no setting changes. |
| `objects` | A `ProbeObject` for each object it made. |
| `lost` | A `ProbeLost` where it cannot know whether an object is there: `names` and `why`. |
| `profile` | The profile, as text; `None` if it could not be written. |
| `report` | The report, in Markdown. |
| `transcript` | The exchanges, if `record` asked for them. |
| `replay_mismatch` | Where a run played back differed from its transcript. |

`ProbeFinding` has the `setting` by its name in a profile, the `outcome`,
`text` (the outcome in words), `evidence` (the numbers of the requests that
show it in the report) and `details` (what happened on each transport and
version):

| `outcome` | Means |
|---|---|
| `ProbeOutcome.STANDARD_WORKS` | The form of the standard works. |
| `ProbeOutcome.NEEDS` | The server needs `value`. |
| `ProbeOutcome.NO_VALUE_WORKS` | None does: for a person. |
| `ProbeOutcome.NOT_OBSERVED` | No answer needed the setting. |
| `ProbeOutcome.NOT_PROBED` | Not measured: `why`. |
| `ProbeOutcome.CONFLICT` | One transport or version needs what another refuses: `why`. |

`ProbeObservation` is [something else it
looked at](../probe.md#what-else-it-looks-at): the `subject` by its name in
KMIP (`Query Extension Map`), the `transport` and the `version` it was seen
in, what was seen in `text`, the requests that show it in `evidence`, and the
`verdict`, a `ProbeVerdict`:

| `verdict` | Means |
|---|---|
| `AS_STANDARD` | It is as KMIP says. |
| `DEVIATES` | It departs from KMIP, and no setting changes it. |
| `NOT_SUPPORTED` | The server does not have it and says so, as KMIP allows. |
| `UNCLEAR` | The answer does not tell. |

`ProbeObject` has the `unique_identifier`, the `name` and the `kind` of the
object, what the server answered to *Destroy* (`destroyed`), and what
`remains` of it, in words in `remains_text`:

| `remains` | Means |
|---|---|
| `ProbeRemains.NOTHING` | The server knows nothing of it. |
| `ProbeRemains.RECORD` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| `ProbeRemains.UNUSABLE` | Nothing that can be used; the server does not say more. |
| `ProbeRemains.LEFT` | It may still be usable: [clean up](#if-the-process-ends-in-the-middle). |

A number a newer library gives and this package does not know stays a
number.

## Stopping it

Whatever ends the run, its objects are destroyed before `run` returns or
raises. It can be asked at any moment and as many times as wanted:
[the rule is that of every language](../probe.md#stopping-a-run).

**Ctrl-C.** The measuring is done by a thread of its own, so the one that
called `run` can be interrupted as anywhere in Python. What is under way is
waited for (at most `exchange_timeout_ms`), the cleanup runs, and then `run` raises
`ProbeInterrupted`, a `KeyboardInterrupt` whose `result` says what was found
and what remains:

```python
from kmipkit import ProbeInterrupted, ProbeOptions, probe

try:
    result = probe.run(ProbeOptions(connection=options))
except ProbeInterrupted as interrupted:
    for made in interrupted.result.objects:
        print(made.name, made.remains_text)
    raise
```

A program that does not catch it ends as with any `KeyboardInterrupt`. An
exception a signal handler of the program raises (for SIGTERM, or an alarm)
does the same, and is raised as it is. Another one, or another Ctrl-C, does
not cut the cleanup: it is waited for, and the first is the one raised. A
`KeyboardInterrupt` without a result is one that came before the run had
started: nothing was sent.

**The end of the program.** The thread that measures is not a daemon, so the
interpreter waits for the run before it exits, whichever thread called `run`.
To end it sooner, stop it.

**SIGTERM without a handler ends a Python program at once**, without the
cleanup: a program that can receive one needs a handler that raises or that
calls `stop.now()`. The command has it.

**From another thread**, `ProbeStop.now()`:

```python
import threading

from kmipkit import ProbeOptions, ProbeStop, probe

stop = ProbeStop()
threading.Timer(60, stop.now).start()
result = probe.run(ProbeOptions(connection=options, stop=stop))
```

`run` then returns: `result.stopped` is true, `result.exit` is
`ProbeExit.FAILED`, there is no profile, and the settings that were not reached are `NOT_PROBED`. A stop that was told
stays so; make one for each run, and tell it before if nothing is to be sent.
The progress function can call it too: the request it was told of is not
sent. With `asyncio`, run it in a thread
(`await asyncio.to_thread(probe.run, options)`) and stop it with
`ProbeStop`: cancelling the task does not reach the thread.

## If the process ends in the middle

With `ledger`, the run writes in that file the name of each object before it
asks for it, and its identifier when it has it. After the process was killed,
`probe.cleanup` destroys what the file lists, and nothing else:

```python
from kmipkit import ProbeOptions, probe

result = probe.cleanup(ProbeOptions(connection=options, ledger="kmipkit-probe.ledger"))
print(result.exit, result.report)
```

The server and the ports must be those of the run. It can be repeated, and
nothing stops it.

**Without a ledger**, a process that is killed leaves nothing that says what
it had made. If the program knows the identifier of the run (it set `run`
itself), `probe.cleanup` with `run` looks for the objects by their names,
which works only on a server that looks objects up by name and says the
*Name* of each. Without either, the objects have to be found with the tools
of the server: their names start with `kmipkit-probe-`.

The ledger is the only file `run` and `cleanup` write. The run needs a path
where there is no file yet: if it cannot make the file, it measures nothing
and ends with `ProbeExit.FAILED`. Once nothing is left the file can be deleted; the
library does not.
