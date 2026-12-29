# The probe from C

Part of the [C guide](../c-abi.md). The probe measures what a KMIP server
needs beyond the standard and writes it as a [profile](../profiles.md),
leaving nothing of its own on the server that can be used. [The guide of the
probe](../probe.md) says how it measures, what it leaves, what its account
needs and how its report is read; this page is how a C program uses it.

There are two ways:

- [`kmip_probe_run`](#a-run), to measure from the program's own code;
- [`kmip_probe_command`](#the-command), the whole command `kmipkit-probe`,
  to give it to people.

Both are in a library built with its feature `probe`, which is on by default
([building](building.md#without-the-asynchronous-pool-or-the-probe)). A
program for a library without it defines `KMIP_NO_PROBE`.

## A run

[`probe.c`](../../crates/kmipkit-ffi/examples/probe.c) is a whole program.
The steps:

```c
kmip_options connection = KMIP_OPTIONS_INIT;
connection.host = "kms.example.com";
connection.ca_file = "ca.pem";
connection.certificate_file = "client.pem";
connection.key_file = "client.key";

kmip_probe_options options = KMIP_PROBE_OPTIONS_INIT;
options.connection = &connection;
options.ledger = "kmipkit-probe.ledger";

kmip_probe_result *result = NULL;
kmip_error *error = NULL;
if (kmip_probe_run(&options, &result, &error) != KMIP_STATUS_OK) {
    fprintf(stderr, "%s\n", kmip_error_message(error));
    kmip_error_free(error);
} else {
    if (kmip_probe_result_profile(result) != NULL) {
        puts(kmip_probe_result_profile(result));
    }
    /* Why it did not measure everything: a server that does not answer is here. */
    for (size_t i = 0; i < kmip_probe_result_problem_count(result); i++) {
        fprintf(stderr, "%s\n", kmip_probe_result_problem_at(result, i));
    }
    kmip_probe_result_free(result);
}
```

It opens its own connections, so it takes options and not a `kmip_client`,
and lasts from some seconds to minutes. Other threads can use the library
meanwhile. The probe works in a thread of the library's own, with a stack of
its own, while the thread that called waits: a caller with a small stack
cannot cut it.

**What is an error.** Options that cannot be
(`KMIP_STATUS_INVALID_ARGUMENT`), and a system that gives no thread
(`KMIP_STATUS_INTERNAL`): both before anything is sent. A setting the
server refuses, a server that does not answer and a run that was stopped are
results: `kmip_probe_result_exit` says how it ended and
`kmip_probe_result_problem_at` why.

### The options

`kmip_probe_options`, from `KMIP_PROBE_OPTIONS_INIT`:

| Field | What it is | If not set |
|---|---|---|
| `connection` | A `kmip_options` with `host`, the fields of TLS, the waiting (`timeout_ms`, `connect_timeout_ms`, `exchange_timeout_ms`), `max_message_size`, `max_depth`, `username`, `password` and `credentials`, `https_path`, `connection` (`KMIP_CONNECTION_PER_REQUEST`, from 1.6.0 on, for a server that closes the connection after its answer), and in `versions` the versions to measure. The probe decides everything else itself: any other field that is set is refused, by its name. | Required. |
| `tls_port`, `https_port` | The ports of KMIP over TLS and over HTTPS. | 5696 both |
| `transports` | Which ways of talking to the server to measure: `KMIP_PROBE_TRANSPORT_TTLV_TLS`, `KMIP_PROBE_TRANSPORT_TTLV_HTTPS`, `KMIP_PROBE_TRANSPORT_JSON_HTTPS`, `KMIP_PROBE_TRANSPORT_XML_HTTPS`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None, and `extension_names` is not measured. |
| `product`, `product_version`, `product_vendor` | What the profile says the product is, its version and who makes it. | What the server says. [If it does not say it](../probe.md#what-the-server-says-it-is), the run measures nothing and ends with `KMIP_PROBE_EXIT_FAILED`. |
| `run` | The identifier of the run, in the names of its objects: letters and digits, at most 32. | A new one. |
| `date` | The date of the notes of the profile, `YYYY-MM-DD`. | Today, in UTC. |
| `ledger` | The file that lists the run's objects as it goes ([below](#if-the-process-ends-in-the-middle)). | None. |
| `read_only` | Send nothing that creates or changes anything. | Objects are made where a setting needs one, and destroyed. |
| `record` | Keep every exchange, without credentials or key material, for `kmip_probe_result_transcript`. | Not kept. |
| `replay` | A transcript to play back instead of talking to a server, with the `run` and the `date` of its run. | Talk to the server. |
| `progress`, `progress_user` | A function (`kmip_probe_progress`) told each request before it is sent: its number and what it asks. It is called by the thread that called `kmip_probe_run`, and the request waits until it returns. | Nobody is told. |
| `stop` | A `kmip_probe_stop` ([below](#stopping-it)). | Nothing stops it. |

### The result

Everything a `kmip_probe_result` gives lives until `kmip_probe_result_free`.
A text that is not there is null.

| Function | What it gives |
|---|---|
| `kmip_probe_result_exit` | `KMIP_PROBE_EXIT_DONE` (0), `KMIP_PROBE_EXIT_FAILED` (1) or `KMIP_PROBE_EXIT_NEEDS_PERSON` (2): [the exit codes of the command](../probe.md#running-it). |
| `kmip_probe_result_stopped` | Whether it was [told to stop](#stopping-it), while it measured or cleaned up. |
| `kmip_probe_result_run` | The identifier of the run. |
| `kmip_probe_result_problem_count`, `kmip_probe_result_problem_at` | Why it did not end with `KMIP_PROBE_EXIT_DONE`. |
| `kmip_probe_result_vendor_identification`, `kmip_probe_result_server_name`, `kmip_probe_result_product_name`, `kmip_probe_result_server_version` | What the server said of itself. |
| `kmip_probe_result_finding_count`, `kmip_probe_result_finding_at` | A `kmip_probe_finding` for each setting. |
| `kmip_probe_result_observation_count`, `kmip_probe_result_observation_at` | A `kmip_probe_observation` for each thing it saw that no setting changes. |
| `kmip_probe_result_object_count`, `kmip_probe_result_object_at` | A `kmip_probe_object` for each object it made. |
| `kmip_probe_result_lost_count`, `kmip_probe_result_lost_at` | A `kmip_probe_lost` where it cannot know whether an object is there: `names` and `why`. |
| `kmip_probe_result_profile` | The profile, as text: for a file, or for `kmip_profile_load_text`. Null if it could not be written. |
| `kmip_probe_result_report` | The report, in Markdown. |
| `kmip_probe_result_transcript` | The exchanges, if `record` asked for them. |
| `kmip_probe_result_replay_mismatch` | Where a run played back differed from its transcript. |

`kmip_probe_finding` has the `setting` by its name in a profile, the
`outcome`, and with it:

| `outcome` | Means |
|---|---|
| `KMIP_PROBE_OUTCOME_STANDARD_WORKS` | The form of the standard works. |
| `KMIP_PROBE_OUTCOME_NEEDS` | The server needs `value`. |
| `KMIP_PROBE_OUTCOME_NO_VALUE_WORKS` | None does: for a person. |
| `KMIP_PROBE_OUTCOME_NOT_OBSERVED` | No answer needed the setting. |
| `KMIP_PROBE_OUTCOME_NOT_PROBED` | Not measured: `why`. |
| `KMIP_PROBE_OUTCOME_CONFLICT` | One transport or version needs what another refuses: `why`. |

`text` is the outcome in words, `evidence` the numbers of the requests that
show it in the report, and `details` what happened on each transport and
version.

`kmip_probe_observation` is [something else it
looked at](../probe.md#what-else-it-looks-at): the `subject` by its name in
KMIP (`Query Extension Map`), the `transport` and the `version`
(`KMIP_VERSION_*`) it was seen in, what was seen in `text`, the requests that
show it in `evidence`, and the `verdict`:

| `verdict` | Means |
|---|---|
| `KMIP_PROBE_VERDICT_AS_STANDARD` | It is as KMIP says. |
| `KMIP_PROBE_VERDICT_DEVIATES` | It departs from KMIP, and no setting changes it. |
| `KMIP_PROBE_VERDICT_NOT_SUPPORTED` | The server does not have it and says so, as KMIP allows. |
| `KMIP_PROBE_VERDICT_UNCLEAR` | The answer does not tell. |

`kmip_probe_object` has the `unique_identifier`, the `name` and the `kind` of
the object, what the server answered to *Destroy* (`destroyed`), and what
`remains` of it, in words in `remains_text`:

| `remains` | Means |
|---|---|
| `KMIP_PROBE_REMAINS_NOTHING` | The server knows nothing of it. |
| `KMIP_PROBE_REMAINS_RECORD` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| `KMIP_PROBE_REMAINS_UNUSABLE` | Nothing that can be used; the server does not say more. |
| `KMIP_PROBE_REMAINS_LEFT` | It may still be usable: [clean up](#if-the-process-ends-in-the-middle). |

## Stopping it

Whatever ends the run, its cleanup runs before the function returns: the end
of the measure, a failure, or a stop, at any moment
([the rule](../probe.md#stopping-a-run)). To stop it, give it a
`kmip_probe_stop` and call `kmip_probe_stop_now` from another thread or from a signal handler
(it only writes a flag):

```c
#include <signal.h>

static kmip_probe_stop *stop;

static void told_to_stop(int number)
{
    signal(number, told_to_stop); /* some systems forget it */
    kmip_probe_stop_now(stop);
}

static kmip_status measure(kmip_probe_options *options, kmip_probe_result **result,
                           kmip_error **error)
{
    stop = kmip_probe_stop_new();
    options->stop = stop;
    signal(SIGINT, told_to_stop);
    kmip_status status = kmip_probe_run(options, result, error);
    signal(SIGINT, SIG_DFL);
    kmip_probe_stop_free(stop);
    return status;
}
```

The connection or the request under way is waited for (at most `exchange_timeout_ms`),
the cleanup runs, and `kmip_probe_result_stopped` says it: the result has
`KMIP_PROBE_EXIT_FAILED`, no profile, and the settings that were not reached as
`KMIP_PROBE_OUTCOME_NOT_PROBED`. Told to stop before it starts, a run sends
nothing.

A program that ends (`exit`, the return of `main`) while another thread is in
`kmip_probe_run` cuts the run. Stop it and wait for that thread first.

The library catches no signal. **A program that does not catch them dies of a
Ctrl-C in the middle of a run**, and the objects of the run stay on the
server until they are cleaned up.

## If the process ends in the middle

With `ledger`, the run writes in that file the name of each object before it
asks for it, and its identifier when it has it. After the process was killed,
`kmip_probe_cleanup` destroys what the file lists, and nothing else:

```c
kmip_probe_options cleanup = KMIP_PROBE_OPTIONS_INIT;
cleanup.connection = &options; /* the server of the run */
cleanup.ledger = "kmipkit-probe.ledger";
kmip_probe_result *result = NULL;
if (kmip_probe_cleanup(&cleanup, &result, &error) == KMIP_STATUS_OK) {
    puts(kmip_probe_result_report(result));
    kmip_probe_result_free(result);
} else {
    fprintf(stderr, "%s\n", kmip_error_message(error)); /* the objects may still be there */
}
```

`result` has the objects, what remains of them and a report. The server, the
ports, `https_path`, `server_name` and `transports` must be those of the run.
Of the other options the function reads only `ledger`, `run` and `read_only`,
and it refuses a `read_only` that is set: a cleanup destroys objects. It can
be repeated, and nothing stops it. What the server
does not prove to be of the run [is not
touched](../probe.md#if-a-run-is-cut), and is in `kmip_probe_result_lost_at`.

**Without a ledger**, a process that is killed leaves nothing that says what
it had made. If the program knows the identifier of the run (it set `run`
itself), `kmip_probe_cleanup` with `run` looks for the objects by their
names, which works only on a server that looks objects up by name and says
the *Name* of each. Without either, the objects have to be found with the
tools of the server: their names start with `kmipkit-probe-`.

The ledger is the only file a run writes (`kmip_probe_command` writes the
files its options name), its owner's alone. The run needs a path where
there is no file yet: if it cannot make the file, it measures nothing and
ends with `KMIP_PROBE_EXIT_FAILED`. Once nothing is left the file can be deleted;
the library does not.

## The command

[`kmipkit_probe.c`](../../crates/kmipkit-ffi/examples/kmipkit_probe.c) is the
command `kmipkit-probe` in C. `kmip_probe_command` reads the
[options](../probe.md#options) from the list it is given and from the
variables `KMIPKIT_PROBE_*`, prints, writes the files and gives the exit
code; the program adds the signals:

<!-- c-example: crates/kmipkit-ffi/examples/kmipkit_probe.c -->
```c
/*
 * The command kmipkit-probe, from C: it measures what a KMIP server needs
 * beyond the standard and writes its profile and a report, leaving nothing
 * of its own on the server.
 *
 *   ./kmipkit_probe --help
 *   ./kmipkit_probe --host kms.example.com --ca ca.pem --cert client.pem \
 *       --key client.key --out results
 *
 * All of it is in the library (kmip_probe_command): the options, the files
 * and the exit code are those of the command of every other language
 * (docs/probe.md). What a program adds is the signals: Ctrl-C or SIGTERM
 * stops the measuring, and the library destroys what it had made before it
 * returns. A second one does not cut that.
 */

#include "common.h"

#include <signal.h>

static kmip_probe_stop *stop;

static void told_to_stop(int number)
{
    /* Only what a signal handler may do. */
    signal(number, told_to_stop); /* some systems forget it */
    kmip_probe_stop_now(stop);
}

int main(int count, char **arguments)
{
    stop = kmip_probe_stop_new();
    signal(SIGINT, told_to_stop);
    signal(SIGTERM, told_to_stop);
#ifdef SIGPIPE
    /* Nobody reads what it prints (kmipkit_probe | head): it goes on. */
    signal(SIGPIPE, SIG_IGN);
#endif
    const char *const *options = (const char *const *)(arguments + 1);
    int32_t code = EXIT_FAILURE;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_probe_command(options, count > 0 ? (size_t)(count - 1) : 0, stop, &code, &error);
    /* The stop is not freed: a signal may still come. */
    return status == KMIP_STATUS_OK ? code : common_report(status, error);
}
```

Give passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them.
