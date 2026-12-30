# Server profiles

What each server product, at each version, needs from a client beyond what
KMIP says: the settings that make a connection work with it, each with the
reason. One directory per product, with one file, `profile.yaml`, in the
format of [`docs/profiles/format.md`](../docs/profiles/format.md).
`cargo xtask codegen` turns each into a function of `kmipkit::profiles`,
named after the directory with `_` for `-` (`cosmian-kms/` is
`profiles::cosmian_kms(version)`); the directory is the product's name in
lower case with `-` between its words. See
[`docs/profiles.md`](../docs/profiles.md) for how they are used, and
decisions [0022](../docs/decisions/0022-server-profiles-and-settings-precedence.md)
and [0031](../docs/decisions/0031-discovering-and-loading-server-profiles.md)
for why.

| Directory | Product | Versions |
|---|---|---|
| [`cosmian-kms/`](cosmian-kms/profile.yaml) | Cosmian KMS | 5.30.0 |
| [`keytend-kmip-server/`](keytend-kmip-server/profile.yaml) | keytend-kmip-server | 0.10.0 (measured in 0.10.0-rc.1): needs nothing beyond KMIP |
| [`pykmip/`](pykmip/profile.yaml) | PyKMIP | 0.11.0: needs nothing beyond KMIP |
| [`utimaco-eskm/`](utimaco-eskm/profile.yaml) | Utimaco ESKM | 8.50.0, 8.54.9 |

The same file can be loaded by a program at run time, without building the
library again (`Profile::from_file`, and its equivalent in every language):
a profile for a server the library does not have starts that way, written
by [`kmipkit-probe`](../docs/probe.md), and comes here when it is
contributed
([CONTRIBUTING](../CONTRIBUTING.md#contributing-a-server-profile)).

- `product`, `vendor` (a directory of [`vendors/`](../vendors/README.md),
  or absent), `identifies` (how the server names itself in its answer to
  *Query*), `versions` (those the profile was prepared for), `source`
  (where what it says was measured), and `settings`: one row per setting
  and range of versions, with `since`, `until` and the note (`date`,
  `change`, `reason`, `standard`, `evidence`).
- `setting` is the name of a setting of the client, and `value` one of its
  values, both in `snake_case`: `mask_names` and `number` for
  `MaskNames::Number`. The generator, which reads the file with the
  library's own loader, knows them all (`tag_names`, `enumeration_names`,
  `mask_names`, `extension_names`, `json_numbers`, `json_date_times`,
  `structure_types`, `xml_namespace`, `text_reading`,
  `unreadable_attributes`, `negotiation`) and refuses any other, and what a
  profile never sets (TLS, credentials, where the server is,
  `identifier_check`, `keep_unread_answer`).
- `since` is the first version of the product that needs the row, and is
  required; `until` is the last one, absent while the newest still does.
  Two rows may not set the same setting for one version.
- The note is the `INTEROP` note of [`docs/interop.md`](../docs/interop.md#marking-code-written-for-a-server),
  every field required: when it was seen, what the setting changes, what the
  server does, what the standard says, and the evidence (a test that runs
  without the server, or the request that measured it, by its number in the
  report of the probe). The server is the profile's product, at the row's
  versions.
- A row may say what the default already does (`text_reading` is `lenient`
  for Eviden KMS, formerly Cosmian KMS): the profile then keeps working if the default changes,
  and says why the server needs it.

A profile without rows (`settings: []`) says that the server was measured and
needs nothing beyond KMIP: it changes nothing in the client.

A version not in `versions` is an error of the function, never a guess:
adding one is measuring it (with [`kmipkit-probe`](../docs/probe.md), and
[`verifications/`](../verifications/README.md) for the rest of what it does)
and adding it here, with an `until` on the rows it no longer needs.

The generator also writes the JSON Schema of the format,
[`docs/schemas/kmip-profile.schema.json`](../docs/schemas/kmip-profile.schema.json),
for editors.
