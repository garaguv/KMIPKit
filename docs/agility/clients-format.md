# Who is given which policy: `clients.yaml`

The [central server](central-server.md) gives each program the policies
one line of `clients.yaml` names, and nothing else
([decision 0037](../decisions/0037-the-central-server-who-gets-what.md)).
A program is the **Common Name** (CN) of the certificate it connects with:
not something it says of itself, so a program cannot choose its own
policies. Whoever signs the certificates says who is who.

The file is in the server's folder (or where `--clients` says), next to the
policies, and is read again with them. It is required: without a valid one
the server does not start.

## The format

```yaml
format: 1
clients:
  - cn: pay-07                      # one program
    policies: [base, payments-pqc]
  - cn: [pay-*, billing-*]          # one pattern or several; * is any text
    policies: [base, payments]
  - cn: quiet                       # nothing, on purpose
    policies: []
  - cn: "*"                         # every other program
    policies: [base]
```

| Key | Required | What it is |
|---|---|---|
| `format` | yes | `1`: the version of this format. |
| `clients` | yes | The lines, in order. |
| `clients[].cn` | yes | A Common Name, or a list of them; `*` in one is any text, none included (`pay-*`, `*-eu`, `*`). Quote `"*"` alone: YAML reads a bare `*` as something else. |
| `clients[].policies` | yes | The names of the policies given (the `name:` inside each), one or a list, each once; `[]` for none. |

A key the format does not have is a mistake, as in a policy. An editor
checks the file as it is typed with its JSON Schema, named in its first
line ([editors](../editors.md)):

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-clients.schema.json
```

A whole folder, with its policies, is among the
[samples](samples.md): [`by-client/`](samples/by-client/clients.yaml).

## How a program's line is found

- **From the top, the first line whose `cn` matches decides, and only
  that one.** What a program is given is read off one line: nothing is
  added up or taken out.
- **To keep a policy from a program**, give it a line of its own, higher
  up, without that policy.
- **To give a program policies of its own**, a line of its own, higher up,
  with them.
- **`policies: []`** gives a program no policy, on purpose: its store
  applies nothing but its local floor.
- **A program that no line matches** is refused: every request but asking
  who the server is fails with *Permission Denied*, also one that cannot be read, and the
  connection is closed. Its store fails when it is first asked for a guard, and says
  why. The server logs it, and shows it among the clients, with no
  policies.
- **A certificate without a Common Name** matches no line, not even
  `"*"`: it is refused.
- Names are compared as they are written: `Pay-07` is not `pay-07`.

## When it changes

The server reads it again every `--every`, with the policies:

- **A policy given to a program that listens** is sent to it (*Put*), and
  its store puts it in force with the others.
- **A policy no longer given to it** is told (*Notify*): its store reads
  its set again and stops applying it (`Withdrawn`), or, if the program
  asks for signed policies, keeps it and says so (`Kept`): only a signed
  deprecation takes a signed policy away
  ([the policy format](policy-format.md#signed-policies)). It also keeps
  one that the others do not go together without (it fills in what another
  requires), until they no longer need it.
- **A program that only reads** gets the new assignments at its next
  read.
- **A program whose line is gone** is refused from then on, like one that
  never had one: its store can no longer read its policies, so it treats
  them as unavailable (`KeepLast` keeps those in force, `Refuse` refuses
  every request) and says so to the server, which shows them `kept`. To
  take policies away from a program, give it a line with fewer.

## Mistakes

A file that cannot be read, is not valid, or names a policy that is not
published (no file of the folder says it, or its file is not valid or not
signed) is not put in force: the server logs it once and keeps the last
valid assignments. A policy file removed, or broken, by mistake takes nothing
away: while the assignments in force name it, its last version stays
published, and new assignments may still name it. At start, the same mistakes keep the
server from starting, and it says the shortest assignments that would
do:

```text
the server could not start: /etc/kmipkit/policies/clients.yaml: No such file or directory (os error 2): the server does not start without valid assignments; the shortest gives every program every policy:

format: 1
clients:
  - cn: "*"
    policies: [base, payments]
```

## In Rust

`CentralBuilder::clients(path)` sets the file (`CLIENTS_FILE`,
`clients.yaml` in the folder, by default), and `CentralServer::clients()`
says, for each connection, the policies its line gives it
(`ClientReport::policies`; `None` if no line matched)
([in Rust](../rust/agility.md#a-central-server)).
