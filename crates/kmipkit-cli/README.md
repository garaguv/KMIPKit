# kmipkit-cli: the command line `kmipkit`

`kmipkit` manages keys on any KMIP server from a terminal or a script:
keys, certificates, secrets and their attributes, from the first day to the
last; files encrypted here with envelope encryption, or by the server with its
own keys; signatures and tokens; the administration of the server; and the
policies of crypto-agility: checked, signed, served, and followed by the keys.
Output for people, or `--json`.

```bash
cargo install --locked kmipkit-cli      # Rust 1.94+, OpenSSL 3 with its headers
kmipkit config check --host kms.example.com --ca ca.pem --cert me.pem --key me.key
kmipkit key create --name payments --activate
kmipkit encrypt report.pdf --key-id <ID> --out report.pdf.sealed
```

Programs for Linux, macOS and Windows are in the
[GitHub release](https://github.com/garaguv/KMIPKit/releases/latest). The guide, with every command, the configuration file, the
JSON shapes and the exit status:
[docs/cli.md](https://github.com/garaguv/KMIPKit/blob/main/docs/cli.md).

Licensed under Apache-2.0.
