# The names of a vendor

A product may add to KMIP tags, values and attributes of its own ([Vendor extensions](../vendors.md)). The library
knows those of some; the file of another is given with [`--vendor-file`](../cli.md#the-connection).

## `kmipkit vendor check FILE`

From 1.6.0 on. Checks the file with what a vendor's product adds to KMIP
([its format](../../vendors/README.md)), without a server: for who makes a KMS and
[adds it to KMIPKit](../vendors.md#adding-a-vendor), or loads it in a program. It says
all that is wrong at once, each with its line and an example of the right
thing. Exit status 3 when there is a problem.

```text
$ kmipkit vendor check vendor.yaml
vendor.yaml:5:14: tags[0].value: "420001" is not right; it must be six hexadecimal digits, from 540000 to 54FFFF: `value: "54A001"`
```

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `vendor check` | As [`policy validate`](policy.md#json), of one file |
