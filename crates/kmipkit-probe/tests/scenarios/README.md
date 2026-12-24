# The scenarios of the probe's tests

Each `.txt` file here is one run of the probe against the fake server, and
what it must give: the same in Rust, C, Java, C#, C++, Python, Go and
Node.js, whose tests all read these files. The Rust test (`crates/kmipkit-probe/tests/scenarios.rs`)
writes the second half:

```sh
KMIPKIT_WRITE_SCENARIOS=1 cargo test -p kmipkit-probe --test scenarios
```

Read what changed before committing it.

## What is asked

The lines before `expect`. Every run has the identifier `ab12cd34` and the
date `2026-12-10`.

| Line | Meaning |
| --- | --- |
| `server WORDS` | The server, as the line `probe WORDS` asks for it to `kmipkit-test-server`: its deviations, then `lose-create` (the answer to the first *Create* is lost) `left` (a run was killed there before, and left one key), and `vendor-only` or `anonymous` (it says of itself who makes it and nothing else, or nothing at all). It has two keys that are not of the run. |
| `vendor NAME` | The option `vendor`. |
| `product NAME`, `product-version X.Y.Z`, `product-vendor NAME` | The options of the same name. |
| `read-only` | The option `read_only`. |
| `transports N,N` | The option `transports`, by the numbers of `kmipkit.h`. |
| `stop TEXT` | The run is told to stop when the progress says a request that starts with `TEXT`. |
| `cleanup` | Not a run: a cleanup, with the identifier of the run and no ledger. |

## What it must give

The lines after `expect`, in this order. The parts of a line are separated by
tabs; what the result does not have is an empty part. The version of the
probe (`kmipkit-probe 0.1.0`) is written `kmipkit-probe X.Y.Z`.

| Line | Parts |
| --- | --- |
| `exit` | The exit code. |
| `stopped` | `yes` if the run was told to stop before it had measured everything, else `no`. |
| `run` | The identifier of the run. |
| `problem` | One line for each problem. |
| `identity` | Vendor Identification, Server Name, Product Name, Server Version. |
| `finding` | Setting, outcome (its number in `kmipkit.h`), value, why, text, the numbers of the requests separated by commas, the details separated by ` / `. |
| `observation` | What was looked at, the transport (its number in `kmipkit.h`), the version, the verdict (likewise), the numbers of the requests separated by commas, what was seen. |
| `object` | Unique Identifier, name, kind, what remains (its number in `kmipkit.h`), the same in words, what *Destroy* answered. |
| `lost` | The names separated by commas, why. |
| `server` | What `kmipkit-test-server` answers to `state PORT`: whether the keys that are not of the run are `untouched`, how many others can be used, how many records of destroyed objects there are, and the operations the server was asked for. |
| `profile` | Nothing more on the line: the profile follows, to the end of the file. Absent if there is none. |
