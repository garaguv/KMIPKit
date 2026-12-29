# The names of a vendor

A product may add to KMIP tags, values and attributes of its own ([Vendor extensions](../vendors.md)). The library
knows those of some; the file of another is given with [`--vendor-file`](../cli.md#the-connection).

The *Vendor Attributes* are not in these lists: any command that takes an attribute takes one of them, as
`VENDOR:NAME=VALUE`.

## `kmipkit vendor list`

From 1.6.0 on. The vendors the library knows, with the name that `--vendor` takes, and that of
`--vendor-file` if it is given. It needs no server.

```text
$ kmipkit vendor list --vendor-file vendor.yaml
cosmian  Cosmian KMS  1 tags, 26 values
example  Example KMS  1 tags, 0 values
```

## `kmipkit vendor show NAME`

From 1.6.0 on. What a product adds to KMIP, with its numbers: each tag with its type, and each value of an
enumeration or bit of a mask with the enumeration or the mask it is of. It says too the version of the product
from which it is there, or in which it was seen. It needs no server.

```text
$ kmipkit vendor show example --vendor-file vendor.yaml
Example KMS
tags:
  0x54a001  Example Tier  Text String
values:
```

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
| `vendor list` | `{"vendors": [{"name": what --vendor takes, "product", "tags": how many, "values": how many}]}` |
| `vendor show` | `{"name", "product", "tags": [{"number": "0x54a001", "name", "wire_name", "type", "since", "until"}], "values": [{"of": the enumeration or the mask, "mask": bool, "number", "name", "wire_name", "since", "until"}]}`; `wire_name`, its name in JSON and XML, null when it is written in hexadecimal; `since` and `until` null when nobody has said them |
| `vendor check` | As [`policy validate`](policy.md#json), of one file |
