# The probe

Part of the [C++ guide](../cpp.md). Complete example:
[`bindings/cpp/examples/probe.cpp`](../../bindings/cpp/examples/probe.cpp). See
also [the profile probe](../probe.md).

`kmipkit::Probe` measures what a KMIP server supports and generates a profile
YAML and Markdown report without leaving test objects behind on the server.
`kmipkit::has_probe()` is false, and its functions throw `LibraryError`, only if
`kmipkit::cpp` was compiled with `KMIP_NO_PROBE` defined, as it must be for a
`kmipkit_c` [built without the probe](../c/building.md#without-the-asynchronous-pool-or-the-probe).
The releases have it.

## Running a probe programmatically

```cpp
using namespace kmipkit;

ProbeOptions opts{};
opts.connection.host = "kms.example.com";
opts.connection.ca_file = "/etc/kms/ca.pem";
opts.connection.certificate_file = "/etc/kms/client.pem";
opts.connection.key_file = "/etc/kms/client.key";
opts.tls_port = 5696;
opts.product = "Example KMS";
opts.product_version = "1.0.0";

auto report = Probe::run(opts);
std::cout << report.profile_yaml << '\n';
std::cout << report.report_markdown << '\n';

// Load the measured profile directly
auto profile = Profile::from_string(report.profile_yaml, opts.product_version.value());
```

The ports are `opts.tls_port` and `opts.https_port`. `opts.connection.port`
stays without a value, as `ProbeOptions` leaves it: `reset()` it if you assign the
whole `opts.connection`. It has no `trace` either: `Probe::run` refuses one.

To interrupt a long probe cleanly from another thread, give the address of a
`kmipkit::ProbeStop` in `opts.stop` and call its `stop()`. The request under
way is waited for and the objects of the run are destroyed before `Probe::run`
returns, with `report.stopped` true and no profile.

### The options

| Field of `ProbeOptions` | What it is | If not set |
|---|---|---|
| `connection` | The host, TLS, the waiting, `max_message_size`, `max_depth`, the credentials, `connection` (`ConnectionMode::PerRequest`, from 1.6.0 on, for a server that closes the connection after its answer), and in `versions` the versions to measure. | `host` is required. |
| `tls_port`, `https_port` | The ports of KMIP over TLS and over HTTPS. | 5696 both |
| `transports` | Which of `ProbeTransport` to measure. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None. |
| `product`, `product_version`, `product_vendor` | What the profile says the product is. | What the server says. |
| `run_id`, `date` | The identifier of the run, in the names of its objects; the date of the notes of the profile. | A new one; today. |
| `ledger` | A file, not there yet, that lists the objects of the run as it goes ([below](#if-the-process-ends-in-the-middle)). | None. |
| `read_only` | Send nothing that creates or changes anything. | `false` |
| `record` | Keep every exchange, without credentials or key material, in `report.transcript`. | `false` |
| `replay` | A transcript to play back instead of talking to a server, with the `run_id` and the `date` of its run. | Talk to the server. |
| `progress` | A function told the number and the text of each request before it is sent. | Nobody is told. |
| `stop` | The address of the `ProbeStop` that stops `Probe::run`. It must live until `run` returns. `Probe::cleanup` does not look at it: it runs to its end. | Nothing stops it. |

### The report

A setting the server refuses, or a server that does not answer, is a result and
not an exception: `report.exit` is `ProbeExit::Done`, `Failed` or `NeedsPerson`,
and `report.problems` says why. Besides the two texts above, `ProbeReport` has
`findings` (one `ProbeFinding` per setting), `observations` (what no setting
changes), `objects` (each object made, and what `remains` of it), `lost` (where
it cannot know whether an object is there), what the server said of itself
(`vendor_identification`, `server_name`, `product_name`, `server_version`) and
`replay_mismatch`, `run_id` and `transcript` (if `record` asked for it).
[The guide of the probe](../probe.md) says how to read them.

| Struct | Its fields |
|---|---|
| `ProbeFinding` | The `setting` by its name in a profile; the `outcome`; the `value` the server needs; `why` it was not measured or conflicts; the outcome in words (`text`); the numbers of the requests that show it in the report (`evidence`); what happened on each transport and version (`details`). |
| `ProbeObservation` | The `subject` by its name in KMIP; the `transport` and the `version` it was seen in; what was seen (`text`); `evidence`; the `verdict`. |
| `ProbeObject` | The `unique_identifier`, the `name` and the `kind` of the object; what the server answered to *Destroy* (`destroyed`); what `remains` of it, in words in `remains_text`. |
| `ProbeLost` | The `names` of the objects, and `why` it cannot know. |

| Enumeration | Value | Means |
|---|---|---|
| `ProbeOutcome` | `StandardWorks` | The form of the standard works. |
| | `Needs` | The server needs `value`. |
| | `NoValueWorks` | None does: for a person. |
| | `NotObserved` | No answer needed the setting. |
| | `NotProbed` | Not measured: `why`. |
| | `Conflict` | One transport or version needs what another refuses: `why`. |
| `ProbeVerdict` | `AsStandard` | It is as KMIP says. |
| | `Deviates` | It departs from KMIP, and no setting changes it. |
| | `NotSupported` | The server does not have it and says so, as KMIP allows. |
| | `Unclear` | The answer does not tell. |
| `ProbeRemains` | `Nothing` | The server knows nothing of it. |
| | `Record` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| | `Unusable` | Nothing that can be used; the server does not say more. |
| | `Left` | It may still be usable: [clean up](#if-the-process-ends-in-the-middle). |

### If the process ends in the middle

With `ledger`, `Probe::cleanup` destroys what a run that was killed left, and
nothing else:

```cpp
kmipkit::ProbeOptions left{};
left.connection.host = "kms.example.com"; // the server of the run, and its ports
left.connection.ca_file = "/etc/kms/ca.pem";
left.connection.certificate_file = "/etc/kms/client.pem";
left.connection.key_file = "/etc/kms/client.key";
left.ledger = "kmipkit-probe.ledger";
std::cout << kmipkit::Probe::cleanup(left).report_markdown << '\n';
```

It can be repeated. Without a ledger, `run_id` finds the objects by their names,
on a server that can look them up so.

## Running the CLI entry point

`kmipkit::Probe::command(args)` invokes the embedded `kmipkit-probe` CLI with
the same flags as the standalone binary (pass arguments without `argv[0]`):

```cpp
std::int32_t exit_code = kmipkit::Probe::command({"--help"});
```

A second argument, the address of a `ProbeStop`, lets another thread stop it.
