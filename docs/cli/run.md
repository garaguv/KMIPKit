# A program with secrets of the server

A program runs with secrets of the KMS in its environment ([Secrets in a program's
configuration](../config-secrets.md)).

## `kmipkit run`

`kmipkit run -- PROGRAM [ARGUMENT...]` runs a program with secrets of the KMS in
its environment (from 1.3.0 on). A variable whose value is `kmip@name=NAME`, or
`kmip@ID`, gets the value of that object; the rest of the environment goes as it
is.

```bash
export KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=app.pem KMIP_KEY=app.key
DB_PASSWORD=kmip@name=database-password kmipkit run -- ./server --port 80
```

It reads a *Secret Data*, an *Opaque Object* or a certificate, as text
([what is accepted](../config-secrets.md#what-it-may-be)). If one cannot be read, the
program does not run and the exit status is 1. It is the same if two objects have the name, if the server has
more objects with it than it gives, or if the server does not let `kmipkit` know whether it gave them all:
`kmip@ID` needs no search. After that, on Linux and macOS,
`kmipkit` *becomes* the program: the same process, with its signals and its exit
status. On Windows it waits for it and ends with its status. If no variable names
a secret, the program runs and the KMS is not asked. Write the `--`: without it,
the options of the program are taken for those of `kmipkit`.

**What an environment variable exposes.** It can be read by the same user and by
root while the program runs (`/proc/PID/environ`, `ps e`), every process the
program starts inherits it, and many tools print it: error pages, crash reports,
`env` in a script. It does not change until the program restarts. Prefer that the
program reads the secret [itself](../config-secrets.md), or a file only it can read
(`kmipkit key export ID --out FILE`, for a *Secret Data* or a key; not for an
*Opaque Object* or a certificate); use this for a program you cannot change
that takes only variables. The variables `KMIP_...` go to the program too: for the
password of the connection, use `--password-file`.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `run` | None: the output is the program's |
