Changed: c-agility

- Breaking: `kmip_agility_inventory`, `kmip_agility_certificates`, and their `_start`, take the options that only
  their `_with` took, a `kmip_agility_inventory_options` or null, in place of the size of the pages; and
  `kmip_agility_inventory_start` takes a guard, or null, before them. The four `_with` are gone.
- Silent: Breaking: `kmip_agility_inventory` with a null guard compares the keys with no policy: before, it was an error.
  A program that may have no guard, and wants to know it, looks at it before.
