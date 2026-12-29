Added: c-agility

- `kmip_agility_log_set` and `kmip_agility_log_level`: where the logs of this library go, said by the
  program, as `kmip_log_set` does with those of the core
  ([the library's logs](../../docs/diagnostics.md#the-librarys-logs)). The first line that
  `KMIPKIT_LOG` turns on has the target `kmipkit::agility`, as the rest.
