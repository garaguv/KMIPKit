# The probe from Java

Part of the [Java guide](../java.md). The probe measures what a KMIP server
needs beyond the standard and writes it as a [profile](../profiles.md),
leaving nothing of its own on the server that can be used. [The guide of the
probe](../probe.md) says how it measures, what it leaves, what its account
needs and how its report is read; this page is how Java uses it.

There are two ways:

- the [command](#the-command): the jar itself, with `java -jar`;
- [`Probe.run`](#a-run), to measure from the program's own code.

Both need a native library built with the probe, as those of the releases
are. With one built without it they fail with an
`UnsupportedOperationException` that names the function.

## The command

With the jar
([from a release's files](install.md#from-a-releases-files)):

```bash
java -jar kmipkit-VERSION.jar --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
```

It is in every release from 0.3.0 on. From 1.1.0 on the jar has the native
library inside; set `KMIPKIT_LIBRARY` to the path of one only to use another, or
with an older jar. `java -jar` needs no flag: its manifest allows the native access. On a class path
it is the class `io.github.kmipkit.Probe`.

Its [options](../probe.md#options), its files, its output and its exit codes
are those of the command of every other language: all of it is in the
library. Give passwords in the environment (`KMIPKIT_PROBE_PASSWORD`,
`KMIPKIT_PROBE_PKCS12_PASSWORD`), where other users do not see them.

Ctrl-C and SIGTERM, as many times as they come, stop the measuring: the
command destroys what it had made and ends with 1
([the rule](../probe.md#stopping-a-run)). If it has to be killed,
`--cleanup` [finishes](../probe.md#if-a-run-is-cut).

`Probe.command(arguments)` runs it inside a program and gives its exit code.
It writes on the standard output and error of the process, not on
`System.out`; interrupting the thread stops it as Ctrl-C does.

## A run

```java
static ProbeResult measure() {
    ProbeResult result = Probe.run(new ProbeOptions()
        .connection(new ClientOptions()
            .host("kms.example.com")
            .caFile(Path.of("ca.pem"))
            .certificateFile(Path.of("client.pem"))
            .keyFile(Path.of("client.key")))
        .ledger(Path.of("kmipkit-probe.ledger")));
    for (ProbeFinding found : result.findings()) {
        System.out.println(found.setting() + ": " + found.text());
    }
    if (result.profile() != null) {
        Profile.loadText(result.profile()); // or write it to a file
    }
    return result;
}
```

It opens its own connections, so it takes options and not a `Client`, and
lasts from some seconds to minutes.
[`ProbeExample.java`](../../bindings/java/examples/ProbeExample.java) is a
whole program.

**What is an exception.** Only options that cannot be: a `KmipException` of
kind `INVALID_ARGUMENT`, before anything is sent. A setting the server
refuses, a server that does not answer and a run that was interrupted are
results: `exit()` says how it ended and `problems()` why.

### `ProbeOptions`

| Setter | What it is | Default |
|---|---|---|
| `connection` | `ClientOptions` with `host`, the setters of TLS, the waiting (`timeout`, `connectTimeout`, `exchangeTimeout`), the limits of an answer (`maxMessageSize`, `maxDepth`), `credential` (once for each), `httpsPath`, `connection` (`ConnectionMode.PER_REQUEST`, from 1.6.0 on, for a server that closes the connection after its answer), and in `versions` the versions to measure. The probe decides everything else itself: any other that is set is refused, by its name. | Required. |
| `tlsPort`, `httpsPort` | The ports of KMIP over TLS and over HTTPS. | 5696 both |
| `transports` | Which ways of talking to the server to measure: `ProbeTransport.TTLV_TLS`, `TTLV_HTTPS`, `JSON_HTTPS`, `XML_HTTPS`. One in TTLV says more: JSON and XML are compared with it ([without it](../probe.md#without-ttlv)). | The four. |
| `vendor` | The [vendor tables](../vendors.md) of the product, `"cosmian"`. | None, and `extension_names` is not measured. |
| `product`, `productVersion`, `productVendor` | What the profile says the product is, its version and who makes it. | What the server says. [If it does not say it](../probe.md#what-the-server-says-it-is), the run measures nothing and ends with `FAILED`. |
| `run` | The identifier of the run, in the names of its objects: letters and digits, at most 32. | A new one. |
| `date` | The `LocalDate` of the notes of the profile. | Today, in UTC. |
| `ledger` | The file that lists the run's objects as it goes ([below](#if-the-jvm-is-killed)). | None. |
| `readOnly` | Send nothing that creates or changes anything. | `false`: objects are made where a setting needs one, and destroyed. |
| `record` | Keep every exchange, without credentials or key material, in `transcript()`. | `false` |
| `replay` | A transcript to play back instead of talking to a server, with the `run` and the `date` of its run. | Talk to the server. |
| `progress` | A `ProbeOptions.Progress`, told each request before it is sent: its number and what it asks. The thread that measures (`kmipkit-probe`) calls it, not the one that called `Probe.run`; what it throws is dropped. It must not call `System.exit`, which would wait for the run, and the run for it. | Nobody is told. |

### `ProbeResult`

A record: a copy in Java, with nothing to close. A text that is not there is
null; a list is never null.

| Component | What it is |
|---|---|
| `exit` | A `ProbeExit`: `DONE` (0), `FAILED` (1) or `NEEDS_PERSON` (2), [the exit codes of the command](../probe.md#running-it). |
| `stopped` | Whether it was stopped while it measured or cleaned up ([below](#stopping-it)). |
| `run` | The identifier of the run. |
| `problems` | Why it did not end with `DONE`. |
| `vendorIdentification`, `serverName`, `productName`, `serverVersion` | What the server said of itself. |
| `findings` | A `ProbeFinding` for each setting. |
| `observations` | A `ProbeObservation` for each thing it saw that no setting changes. |
| `objects` | A `ProbeObject` for each object it made. |
| `lost` | A `ProbeLost` where it cannot know whether an object is there: `names` and `why`. |
| `profile` | The profile, as text; null if it could not be written. |
| `report` | The report, in Markdown. |
| `transcript` | The exchanges, if `record` asked for them. |
| `replayMismatch` | Where a run played back differed from its transcript. |

`ProbeFinding` has the `setting` by its name in a profile, the `outcome`,
`text` (the outcome in words), `evidence` (the numbers of the requests that
show it in the report) and `details` (what happened on each transport and
version):

| `ProbeOutcome` | Means |
|---|---|
| `STANDARD_WORKS` | The form of the standard works. |
| `NEEDS` | The server needs `value`. |
| `NO_VALUE_WORKS` | None does: for a person. |
| `NOT_OBSERVED` | No answer needed the setting. |
| `NOT_PROBED` | Not measured: `why`. |
| `CONFLICT` | One transport or version needs what another refuses: `why`. |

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

`ProbeObject` has the `uniqueIdentifier`, the `name` and the `kind` of the
object, what the server answered to *Destroy* (`destroyed`), and what
`remains` of it, in words in `remainsText`:

| `ProbeRemains` | Means |
|---|---|
| `NOTHING` | The server knows nothing of it. |
| `RECORD` | A record in the state *Destroyed*, [which KMIP cannot erase](../probe.md#what-kmip-cannot-erase). |
| `UNUSABLE` | Nothing that can be used; the server does not say more. |
| `LEFT` | It may still be usable: [clean up](#if-the-jvm-is-killed). |

These and `ProbeExit` are not a Java `enum`: each constant is one object, which
`==` compares, and a number that a newer native library gives and this jar does
not know is kept, in `number()`.

## Stopping it

Whatever ends the run, its objects are destroyed first. It can be asked at
any moment and as many times as wanted:
[the rule is that of every language](../probe.md#stopping-a-run).

**Interrupting the thread** that called (`Thread.interrupt()`,
`Future.cancel(true)`, `ExecutorService.shutdownNow()`) stops it: the
measuring is done by a thread of its own, so the one that called can be told
while it waits. What is under way is waited for (at most the connection's
`exchangeTimeout`), no other request is sent but those of the cleanup, and
`Probe.run` returns a result with `stopped()`, `ProbeExit.FAILED`, no
profile, the settings that were not reached as `NOT_PROBED`, and what
remains of each object. It throws no `InterruptedException`, so that the
result is not lost, and the thread stays interrupted. One that was
interrupted before it called gets the same, and nothing is sent. From the
progress function, interrupt the thread that called, or the current one:
the request it was told of is not sent.

```java
static void measureForAMinute(ProbeOptions options) throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    Future<ProbeResult> run = executor.submit(() -> Probe.run(options));
    executor.shutdown();
    if (!executor.awaitTermination(1, java.util.concurrent.TimeUnit.MINUTES)) {
        executor.shutdownNow();                 // interrupts the thread of the run
    }
    for (ProbeObject object : run.get().objects()) {
        System.out.println(object.name() + ": " + object.remainsText());
    }
}
```

**The end of the JVM** (Ctrl-C, SIGTERM, `System.exit`) stops it too, and
waits for the cleanup: while it runs, the probe has a shutdown hook. Nothing
has to be done for it. The result is then lost with the JVM; the ledger
says what the run had made.

## If the JVM is killed

`kill -9`, `Runtime.halt` and a crash of the JVM leave no time for a
cleanup. With `ledger`, the run writes in that file the name of each object
before it asks for it, and its identifier when it has it; `Probe.cleanup`
then destroys what the file lists, and nothing else:

```java
static void cleanUp(ClientOptions connection) {
    ProbeResult result = Probe.cleanup(new ProbeOptions()
        .connection(connection)                 // the server of the run
        .ledger(Path.of("kmipkit-probe.ledger")));
    System.out.println(result.exit() + "\n" + result.report());
}
```

The server and the ports must be those of the run. It can be repeated, and
nothing stops it once it has started: an interruption waits, and so does the
end of the JVM.

**Without a ledger**, a JVM that is killed leaves nothing that says what the
run had made. If the program knows the identifier of the run (it set `run`
itself), `Probe.cleanup` with `run` looks for the objects by their names,
which works only on a server that looks objects up by name and says the
*Name* of each. Without either, the objects have to be found with the tools
of the server: their names start with `kmipkit-probe-`.

The ledger is the only file `Probe.run` and `Probe.cleanup` write. The run
needs a path where there is no file yet: if it cannot make the file, it
measures nothing and ends with `ProbeExit.FAILED`. Once nothing is left the file can be
deleted; the library does not.
