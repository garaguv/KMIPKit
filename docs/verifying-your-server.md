# Trying your KMS with KMIPKit

For the maker of a KMS, or for whoever is about to depend on one. The
programs of [`verifications/`](../verifications/README.md) send your server
what KMIP defines, and what KMIPKit does with it, and write what came back.

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.
> - The program of a language that does not know `--list-suites` yet **leaves the server
>   with none**, also if it had its own, and may lose its credential with *Re-Provision*. Its
>   README says so.

## If you make a KMS

Three things, each on its own. None needs the others, and the first needs
nothing from us:

1. **Verify it**: this page. The report is yours.
2. **Its profile**, if a connection has to do something that is not the default
   of KMIP to talk to it: `kmipkit-probe` measures it and writes the file
   ([adding a server](adding-a-server.md)). Any program loads it from the file.
3. **Its tables**, if it adds something to KMIP: tags, values of enumerations,
   operations, vendor attributes. With them your users write
   `Acme.Operation.TOKENIZE` instead of a number, in the eight languages
   ([adding a vendor](vendors.md#adding-a-vendor)). Any program loads them from
   the file too.

## Which suite

| You want to know | `--suite` |
|---|---|
| What of KMIP the server does | `kmip`, the default |
| Whether it is ready for post-quantum keys | `post-quantum` |
| Whether a program with KMIPKit works with it: policies, envelope encryption, signing, moving keys, pools | `agility`, `data`, `signing`, `transfer`, `client` |
| Everything but the load | `all` |

`--list-suites` says what each one tries, its parts, what it needs of the
server and its options. A part runs by itself: `--suite kmip:algorithms`.

```bash
cargo run -p kmipkit-verify -- --host kms.example.com --suite all \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

## How to read the result

Each suite has its own result, and they are not added: a KMS that does all of
KMIP and cannot be the key of an envelope has a good result and a bad one.

| Outcome | What it means |
|---|---|
| pass | The server did it, and what it gave is right, with KMIPKit as it is by default: what KMIP says. |
| pass, flexible only | Only with the options to adapt to a server that departs from KMIP. A program needs them too, or a [profile](profiles.md). |
| server refuses, wrong result, library error, transport error | It failed. The list at the end of the report has what was sent and what came back. |
| not run, not in this version | Nothing was tried, and the report says why. It is no failure and is in no total. |

If the server refuses with *Constraint Violation*, the line says that it is
of a constraint. With any other reason, look at the warning at the top.

## What to do with a failure

1. Run that row alone: `--only "Re-key"`, in the same suite.
2. Look at the section of KMIP the operation has, and at what was sent.
3. If the server is right and KMIPKit is not,
   [tell us](../CONTRIBUTING.md): the line of the report is enough.
