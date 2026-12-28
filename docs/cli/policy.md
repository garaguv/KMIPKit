# The keys of the server and the policies

What there is in the server, and the policies of [crypto-agility](../agility.md) over it.

## `kmipkit inventory`

Every key of the server, for who has no policies and wants to know what is in
the KMS ([without policies](../agility.md#without-policies)); from 1.4.0 on. Of each
key, what `key list` says and whether it resists a quantum computer. It reads
every page, and it changes nothing. A key that could not be read says why, in its
line. From 1.6.0 on it takes an hour at most, or what `--time-limit SECONDS` says
([what happens then](../agility.md#the-inventory)): so do `kmipkit policy inventory`,
`kmipkit policy rotate` and [`kmipkit certificate expiring`](certificate.md#kmipkit-certificate-expiring).
With `--certificates`, the list of the certificates has as much again.
It says nothing of policies: to compare the keys with them,
[`kmipkit policy inventory PATH`](#kmipkit-policy-inventory-path). The exit
status is 0 whatever keys there are, and 1 if they cannot be listed.

```text
$ kmipkit inventory
3f6c...  Symmetric Key  AES 256  Active  payments  quantum-safe: yes
51e2...  Private Key  RSA 2048  Active  legacy  quantum-safe: no
```

`--format` is that of [`policy inventory`](#kmipkit-policy-inventory-path):
`text`, `json`, `csv` or `cbom`. In the CSV the columns of the policies are
there, and empty. With `--certificates`, the CBOM has the certificates of the
server too ([what it says of each](../agility.md#the-certificates-in-the-cbom)):

```bash
kmipkit inventory --format csv > keys.csv
kmipkit inventory --format cbom --certificates > cbom.json
```

## `kmipkit policy validate PATH`

Checks a [policy](../agility/policy-format.md) file, or a folder of them,
without a server. Each problem with its file, line and column. A folder with
a `clients.yaml` is checked as the [central server](../agility/central-server.md)
would publish it. Exit status 3 when there is a problem.

```text
$ kmipkit policy validate policies/
policies/payments.yaml:14:17: line 14, column 17: rules[0].deny: ...
```

With no policy yet, start from [one for a standard](../agility/packs.md).

## `kmipkit policy check PATH`

Whether the KMS can make what each recipe of the policies asks
([Can the KMS do it](../agility.md#can-the-kms-do-it)): `yes`, `no` or
`unknown`, with why. Exit status 3 when one is not `yes`.

## `kmipkit policy inventory PATH`

Every key of the server against the policies
([the inventory](../agility.md#the-inventory)): under which policies it was
made, whether they allow it today, whether it is due to rotate. Exit status
3 when a key breaks them (a rule refuses it). `--time-limit` as [`inventory`](#kmipkit-inventory).

```text
$ kmipkit policy inventory policies/payments.yaml
3f6c...  payments  made under: in-force  today: allowed  due: no
51e2...  legacy  made under: unmarked  today: refused (Cryptographic Length 128 is not at least 256)  due: unknown
```

`--format` says how it is written (from 1.2.0 on): `text`, the default,
above; `json`, the same document as `--json`; `csv`, a header and a row per
key; `cbom`, a CycloneDX 1.6 CBOM in JSON. CSV and CBOM say, for each key,
whether it resists a quantum computer
([the formats](../agility.md#the-inventory)). The CSV has no place to say that
the inventory is not complete: a warning on standard error does. On standard output the CSV rows
end with LF, not CRLF. The exit status is the same in every format.

```bash
kmipkit policy inventory policies/ --format csv > inventory.csv
kmipkit policy inventory policies/ --format cbom > cbom.json
```

With `--format cbom`, `--certificates` puts the certificates of the server in
the CBOM too ([what it says of each](../agility.md#the-certificates-in-the-cbom));
from 1.4.0 on. With another format it is wrong usage. Without policies, the same
is [`kmipkit inventory`](#kmipkit-inventory).

## `kmipkit policy rotate PATH`

Rotates, by its recipe, every key that is due (its recipe's `rotate_every`
has passed). It says which first and asks; `--dry-run` only says. `--time-limit` is for
finding them, as [`inventory`](#kmipkit-inventory), and not for rotating them.

```text
$ kmipkit policy rotate policies/ --dry-run
due: payments (3f6c...), recipe payments-dek
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "quantum_safe": true/false/null, "error"}], "complete"}` |
| `policy validate` | `{"path", "valid", "problems": [{"file", "line", "column", "message"}]}`; `line` and `column` null for a problem with no place in the file; for a folder with a `clients.yaml`, `file` null too: `message` says which |
| `policy check` | `{"policies": [...]}`: per policy the report of the crate's `KmsReport::to_json`, with `"policy"` |
| `policy inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "made_under": "in-force"/"other"/"unmarked"/"unknown", "recipe", "today": "allowed"/"refused"/"unknown", "why", "due", "error", "quantum_safe": true/false/null}], "complete", "broken"}` |
| `policy rotate` | `{"due": [{"id", "name", "recipe"}], "unnamed": ["id", ...] (due keys without a Name, which a recipe cannot rotate: exit status 1), "rotated": [{"name", "replaced", "id", "problems"} or {"name", "replaced", "error"}]}`; a key rotated with `problems` leaves exit status **0**: look at them before the new key is used |
