# PKCS#11 (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

For programs that speak PKCS#11 to a module that is behind a KMIP
server. The request has the number of the function and its parameters as
bytes, encoded as the *PKCS#11 profile* of KMIP says; the answer, the
output as bytes and the return code. The library carries them and does
not read them.

The number of each function and of each return code is a constant of the
library. In JSON and XML both are written as that number, in hexadecimal,
and read by their name in PKCS#11 too: `C_Initialize`, `OK`.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.pkcs11` |
| Request | `Pkcs11Request` |
| Response | `Pkcs11Response` |

<!-- /generated -->

## Basic example

This calls `C_Initialize`, the first function of PKCS#11, and reads its return
code. A function is named by its place in the list of functions of PKCS#11,
which starts at 1: `Pkcs11Function` has them all.

```rust
use kmipkit::spec::{Enumeration, Pkcs11Function};

const CKR_OK: u32 = 0;

// Its parameter is one byte: the version of the encoding.
let answer = client.pkcs11(Pkcs11Function::CInitialize.value()).input([1u8]).send()?;
if answer.return_code != CKR_OK {
    return Err(format!("C_Initialize returned {:#x}", answer.return_code).into());
}
```

The call succeeds when the server ran the function. The function itself may
have failed: look at the return code.

## Advanced example

An answer may bring a *Correlation Value*: it goes back in the next request,
so that the server knows the calls belong together. This starts a session,
reads the version of the module and ends it.

```rust
use kmipkit::spec::{Enumeration, Pkcs11Function};

let [initialize, get_info, finalize] = [
    Pkcs11Function::CInitialize,
    Pkcs11Function::CGetInfo,
    Pkcs11Function::CFinalize,
]
.map(Pkcs11Function::value);

fn check(function: &str, return_code: u32) -> Result<(), String> {
    match return_code {
        0 => Ok(()),
        code => Err(format!("{function} returned {code:#x}")),
    }
}

let started = client.pkcs11(initialize).input([1u8]).send()?;
check("C_Initialize", started.return_code)?;
let session = started.correlation_value.ok_or("no Correlation Value")?;

let info = client.pkcs11(get_info).correlation_value(session.clone()).send()?;
check("C_GetInfo", info.return_code)?;
if let Some(output) = &info.output_parameters {
    // CK_INFO starts with the version of Cryptoki: two bytes.
    if let [major, minor, ..] = output[..] {
        println!("Cryptoki {major}.{minor}");
    }
}

let ended = client.pkcs11(finalize).correlation_value(session).send()?;
check("C_Finalize", ended.return_code)?;
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface` | `Option<String>` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `u32` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `input_parameters` | `Option<Secret<Vec<u8>>>` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface` | `Option<String>` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `u32` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `output_parameters` | `Option<Secret<Vec<u8>>>` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `return_code` | `u32` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->
