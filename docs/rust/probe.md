# The probe from Rust

Part of the [Rust guide](../rust.md). The probe measures what a KMIP server
needs beyond the standard and writes it as a [profile](../profiles.md),
leaving nothing of its own on the server that can be used. [The guide of the
probe](../probe.md) says how it measures, what it leaves, what its account
needs and how its report is read; this page is how Rust uses it.

It is a crate of its own,
[`kmipkit-probe`](https://crates.io/crates/kmipkit-probe), over the public
API of `kmipkit`. There are two ways:

- the [command `kmipkit-probe`](#the-command);
- [`kmipkit_probe::run`](#a-run), to measure from the program's own code.

## The command

```bash
cargo install --locked kmipkit-probe
kmipkit-probe --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

Its [options](../probe.md#options), its files, its output and its exit codes
are those of the command of every other language, which is this one. Give
passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them.

Ctrl-C and SIGTERM, as many times as they come, stop the measuring: the
command destroys what it had made and ends with 1
([the rule](../probe.md#stopping-a-run)). If it has to be killed,
`--cleanup` [finishes](../probe.md#if-a-run-is-cut).

`kmipkit_probe::command::run(arguments, &stop)` runs it inside a program and
gives its exit code. It catches no signal: the program sets `stop`.

## A run

Add the crate next to `kmipkit`:

```toml
[dependencies]
kmipkit = "1"
# Without the feature `command`: the library alone, which catches no signal.
kmipkit-probe = { version = "1", default-features = false }
```

```rust,ignore
// Ignored by the check of the examples: it builds without `kmipkit-probe`.
use kmipkit::transport::tls::TlsConfig;
use kmipkit_probe::{Exit, Options, Verdict};

let mut options = Options::new("kms.example.com");
options.tls = TlsConfig::new()
    .ca_file("ca.pem")
    .identity_files("client.pem", "client.key");
options.ledger = Some("kmipkit-probe.ledger".into());

let probe = kmipkit_probe::run(&options);
for finding in &probe.findings {
    println!("{}: {}", finding.setting, finding.outcome.describe());
}
for seen in &probe.observations {
    if seen.verdict == Verdict::Deviates {
        println!("departs from KMIP: {}", seen.describe());
    }
}
if let Some(profile) = &probe.profile {
    std::fs::write("profile.yaml", profile)?;
}
std::fs::write("report.md", &probe.report)?;
if probe.exit != Exit::Done {
    for problem in &probe.problems {
        eprintln!("{problem}");
    }
}
```

It opens its own connections, so it takes options and not a `Client`, and
lasts from some seconds to minutes. It blocks the thread that calls it: from
`async` code, call it with `tokio::task::spawn_blocking`.
[`probe.rs`](../../crates/kmipkit-probe/examples/probe.rs) is a whole
program, which Ctrl-C stops.

**`run` never fails.** It gives a `Probe` and not a `Result`: options that
cannot be, a setting the server refuses, a server that does not answer and a
run that was stopped are in `probe.exit` and `probe.problems`.
`Options::validate` says what is wrong with the options without running.

The reference is on [docs.rs](https://docs.rs/kmipkit-probe).

### `Options`

`Options::new(host)` has the defaults; each field is public.

| Field | What it is | Default |
|---|---|---|
| `host` | The server. | Required. |
| `tls` | A `TlsConfig`: how the server is verified, who the client is, and the waiting. | The system's authorities, no certificate. |
| `credentials` | The `Credential`s for every request, in their order, as a client sends them. | None. |
| `tls_port`, `https_port`, `https_path` | Where KMIP is over TLS and over HTTPS. | 5696 both, `/kmip` |
| `channels` | Which ways of talking to the server to measure: `Channel::TtlvTls`, `TtlvHttps`, `JsonHttps`, `XmlHttps`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `versions` | The KMIP versions to measure. | Empty: every one the server answers in. |
| `vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None, and `extension_names` is not measured. |
| `product`, `product_version`, `product_vendor` | What the profile says the product is, its version and who makes it. | What the server says. [If it does not say it](../probe.md#what-the-server-says-it-is), the run measures nothing and ends with `Exit::Failed`. |
| `run_id` | The identifier of the run, in the names of its objects: letters and digits, at most 32. | A new one. |
| `date` | The date of the notes of the profile, `YYYY-MM-DD`. | Today, in UTC. |
| `ledger` | The file that lists the run's objects as it goes ([below](#if-the-process-ends-in-the-middle)). | None. |
| `read_only` | Send nothing that creates or changes anything. | Objects are made where a setting needs one, and destroyed. |
| `record` | Keep every exchange, [without credentials or key material](../probe.md#what-a-transcript-has), in `probe.transcript`. | Not kept. |
| `replay` | A `Transcript` to play back instead of talking to a server, with the `run_id` and the `date` of its run. | Talk to the server. |
| `progress` | A `Progress` with a function told each request before it is sent: its number and what it asks. | Nobody is told. |
| `stop` | An `Arc<AtomicBool>` ([below](#stopping-it)). | Nothing stops it. |
| `command` | The command line the report shows. | None. |

### `Probe`

| Field | What it is |
|---|---|
| `exit` | `Exit::Done` (0), `Exit::Failed` (1) or `Exit::NeedsPerson` (2): [the exit codes of the command](../probe.md#running-it). |
| `stopped` | Whether it was stopped while it measured or cleaned up ([below](#stopping-it)). |
| `run` | The identifier of the run. |
| `problems` | Why it did not end with `Done`. |
| `identity` | What the server said of itself: `vendor_identification`, `server_name`, `product_name`, `server_version`. |
| `findings` | A `Finding` for each setting: the `setting` by its name in a profile, the `outcome`, the numbers of the requests that show it in the report (`evidence`), and what happened on each channel and version (`details`). |
| `observations` | An `Observation` for each thing it saw that no setting changes: [what else it looks at](../probe.md#what-else-it-looks-at). Its `verdict` is `AsStandard`, `Deviates`, `NotSupported` or `Unclear`. |
| `objects` | A `Checked` for each object it made: which (`made`), what the server answered to *Destroy* (`destroy`) and what remains of it (`remains`). |
| `lost` | A `Lost` where it cannot know whether an object is there: `names` and `why`. |
| `profile` | The profile, as text; `None` if it could not be written. |
| `report` | The report, in Markdown. |
| `transcript` | The exchanges, if `record` asked for them. `Transcript::text` is what goes to a file, `Transcript::parse` reads it. |
| `replay_mismatch` | Where a run played back differed from its transcript. |

| `Outcome` | Means |
|---|---|
| `StandardWorks` | The form of the standard works. |
| `Needs(value)` | The server needs that value. |
| `NoValueWorks` | None does: for a person. |
| `NotObserved` | No answer needed the setting. |
| `NotProbed(why)` | Not measured. |
| `Conflict(why)` | One channel or version needs what another refuses. |

| `Remains` | Means |
|---|---|
| `Nothing` | The server knows nothing of it. |
| `DestroyedRecord(how)` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| `Unusable(how)` | Nothing that can be used; the server does not say more. |
| `Left(why)` | It may still be usable: [clean up](#if-the-process-ends-in-the-middle). |

## Stopping it

`stop` is a flag of the program's. When it becomes true, nothing more is
measured, what the run made is destroyed, and `run` returns:
`probe.stopped` is true, `probe.exit` is `Exit::Failed`, there is no
profile, and the settings that were not reached are `NotProbed`
([the rule is that of every language](../probe.md#stopping-a-run)).

```rust,ignore
// Ignored by the check of the examples: it builds without `kmipkit-probe`.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

let stop = Arc::new(AtomicBool::new(false));
options.stop = Some(Arc::clone(&stop));
let measuring = std::thread::spawn(move || kmipkit_probe::run(&options));
// From any thread, or from a signal handler:
stop.store(true, Ordering::SeqCst);
let probe = measuring.join().unwrap(); // after the cleanup
```

The library catches no signal. A program that is to clean up after Ctrl-C or
SIGTERM sets the flag from them, as the
[example](../../crates/kmipkit-probe/examples/probe.rs) does with the crate
`signal-hook`, and waits for `run` before it ends: Rust does not wait for a
thread when `main` returns.

## If the process ends in the middle

With `ledger`, the run writes in that file the name of each object before it
asks for it, and its identifier when it has it. After the process was killed,
`cleanup_run` destroys what the file lists, and nothing else:

```rust,ignore
// Ignored by the check of the examples: it builds without `kmipkit-probe`.
options.ledger = Some("kmipkit-probe.ledger".into());
let done = kmipkit_probe::cleanup_run(&options)?; // the error is a String
println!("{:?}\n{}", done.exit, done.report);
```

The server and the ports must be those of the run. It can be repeated, and
nothing stops it. It is an error only when there is nothing to start from:
the ledger cannot be read, or neither it nor `run_id` was given.

**Without a ledger**, a process that is killed leaves nothing that says what
it had made. If the program knows the identifier of the run (it set `run_id`
itself), `cleanup_run` with `run_id` looks for the objects by their names,
which works only on a server that looks objects up by name and says the
*Name* of each. Without either, the objects have to be found with the tools
of the server: their names start with `kmipkit-probe-`.

The ledger is the only file `run` and `cleanup_run` write. The run needs a
path where there is no file yet: if it cannot make the file, it measures
nothing and ends with `Exit::Failed`. Once nothing is left the file can be
deleted; the library does not.
