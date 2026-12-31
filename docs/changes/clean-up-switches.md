Changed: cli

- `--allow-common-name` and `--disable-tls-session-reuse` need no `true` behind them, as `--insecure`: `true`
  and `false` are read as before.
