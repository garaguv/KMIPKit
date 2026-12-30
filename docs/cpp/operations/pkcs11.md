# PKCS#11 (C++)

<!-- generated: about -->

Part of the [C++ guide](../../cpp.md): [every operation](../operations.md).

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
| Request | `PKCS11Request` |
| Response | `PKCS11Response` |

<!-- /generated -->

## Basic example

Invoke a PKCS#11 function through the KMIP server:

```cpp
kmipkit::PKCS11Request req{};
req.function = static_cast<std::uint32_t>(kmipkit::spec::PKCS11Function::CInitialize);
auto res = client.pkcs11(req);
std::cout << "PKCS#11 return code: " << res.return_code << '\n';
```

## Advanced example

Pass an explicit interface name and input parameter buffer to a PKCS#11 call and wipe sensitive output:

```cpp
kmipkit::PKCS11Request req{};
req.interface_ = "PKCS 11";
req.function = static_cast<std::uint32_t>(kmipkit::spec::PKCS11Function::CGetInfo);
req.input_parameters = kmipkit::Secret(data);

auto res = client.pkcs11(req);
res.wipe();
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface_` | `std::optional<std::string>` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `std::uint32_t` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `input_parameters` | `std::optional<Secret>` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface_` | `std::optional<std::string>` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `std::uint32_t` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlation_value` | `std::optional<std::vector<std::uint8_t>>` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `output_parameters` | `std::optional<Secret>` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `return_code` | `std::uint32_t` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->
