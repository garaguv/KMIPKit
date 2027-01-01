# Signature Verify (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The answer has a *Validity Indicator*: valid, invalid or unknown. That
is the result. The operation succeeds also when the signature is not
valid.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.signature_verify` |
| Request | `SignatureVerifyRequest` |
| Response | `SignatureVerifyResponse` |

<!-- /generated -->

## Basic example

This checks a signature. A signature that does not match is not an error: the
answer says it in the *Validity Indicator*.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{CryptographicAlgorithm, HashingAlgorithm, ValidityIndicator};

let ecdsa = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
    .hashing_algorithm(HashingAlgorithm::Sha256);
let answer = client
    .signature_verify(&public_key, b"pay 100 to Ana", signature)
    .parameters(ecdsa)
    .send()?;
let valid = answer.validity_indicator == Some(ValidityIndicator::Valid.into());
println!("valid: {valid}");
```

## Advanced example

This verifies an RSA-PSS signature of a digest that the program computed, as
in the advanced example of [Sign](sign.md#advanced-example). It treats
separately a signature that is wrong, one that the server cannot judge, and a
request that failed.

```rust
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::SignatureVerifyRequest;
use kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod, ValidityIndicator,
};

let digest = openssl::sha::sha256(&std::fs::read("release.tar.gz")?);
let request = {
    let mut made = SignatureVerifyRequest::default();
    made.unique_identifier = Some(public_key);
    made.cryptographic_parameters = Some(
        CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Pss)
            .hashing_algorithm(HashingAlgorithm::Sha256)
            .salt_length(32) // that of the digest
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(HashingAlgorithm::Sha256),
    );
    made.digested_data = Some(digest.to_vec());
    made.signature_data = Some(std::fs::read("release.tar.gz.sig")?);
    made
};
match client.send(&request) {
    Ok(answer) => match answer.validity_indicator {
        Some(Enumerated::Known(ValidityIndicator::Valid)) => println!("install it"),
        Some(Enumerated::Known(ValidityIndicator::Invalid)) => {
            return Err("the file or the signature was changed".into());
        }
        other => return Err(format!("the server could not decide: {other:?}").into()),
    },
    Err(error) => return Err(format!("not verified: {error}").into()),
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* that was signed. |
| `digested_data` | `Option<Vec<u8>>` | *Digested Data*: the digest of the data, instead of the data. |
| `signature_data` | `Option<Vec<u8>>` | *Signature Data*: the signature to verify. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validity_indicator` | `Option<Enumerated<ValidityIndicator>>` | *Validity Indicator*: valid, invalid or unknown. |
| `data` | `Option<Secret<Vec<u8>>>` | *Data* recovered from the signature, for signature schemes with recovery. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid signature is a successful answer that says *Invalid*.
- **The parameters are not those it was signed with**: the answer is *Invalid*, with nothing that says why.
- **The key given is the private one**: it is verified with the public key.

## Related

[Sign](sign.md), [Create Key Pair](create-key-pair.md), [Validate](validate.md).

<!-- /generated -->
