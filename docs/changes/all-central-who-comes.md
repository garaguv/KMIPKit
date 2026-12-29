Added: c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- A central server inside a program looks for the certificates of its clients in revocation lists
  (`crl_file`, `crl_files`, `crl_pem`, in the form of each language), takes its authorities from several
  files (`ca_files`), lets in only those for the names it is
  given (`server_names`), and says how many items a message of theirs may have
  (`max_message_items`). Rust and the program `kmipkit-agility-server` had the lists already
  ([configuration](../../docs/configuration.md#crypto-agility-a-package-of-its-own)).
