# Sign (Rust)

<!-- generated: about -->

Part of the [Rust guide](../../rust.md): [every operation](../operations.md).

The program sends the data, or its digest, and gets the signature. The
algorithm is in the *Cryptographic Parameters*: the *Digital Signature
Algorithm*, or the padding and the hash.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.sign` |
| Request | `SignRequest` |
| Response | `SignResponse` |

<!-- /generated -->

## Basic example

This signs data with an elliptic curve key, ECDSA with SHA-256. The server
computes the digest.

```rust
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{CryptographicAlgorithm, HashingAlgorithm};

let ecdsa = CryptographicParameters::new()
    .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
    .hashing_algorithm(HashingAlgorithm::Sha256);
let signed = client.sign(&private_key, b"pay 100 to Ana").parameters(ecdsa).send()?;
let signature = signed.signature_data.ok_or("no signature")?;
println!("{} bytes", signature.len());
```

## Advanced example

For a large file, the program computes the digest and sends only that, in
*Digested Data*. This signs it with RSA-PSS. The digest is computed with the
`openssl` crate.

```rust
use std::fs::File;
use std::io::Read;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::SignRequest;
use kmipkit::spec::{CryptographicAlgorithm, HashingAlgorithm, MaskGenerator, PaddingMethod};
use openssl::sha::Sha256;

let mut file = File::open("release.tar.gz")?;
let mut hasher = Sha256::new();
let mut chunk = vec![0; 64 * 1024];
loop {
    let size = file.read(&mut chunk)?;
    if size == 0 {
        break;
    }
    hasher.update(&chunk[..size]);
}

let request = SignRequest::default().with(|made| {
    made.unique_identifier = Some(private_key);
    made.cryptographic_parameters = Some(
        CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Pss)
            .hashing_algorithm(HashingAlgorithm::Sha256)
            .salt_length(32)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(HashingAlgorithm::Sha256),
    ); // that of the digest
    made.digested_data = Some(hasher.finish().to_vec());
});
let signature = client.send(&request)?.signature_data.ok_or("no signature")?;
std::fs::write("release.tar.gz.sig", signature)?;
```

The *Hashing Algorithm* must be the one that made the digest.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key. `None`, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographic_parameters` | `Option<CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. |
| `data` | `Option<Data>` | *Data* to sign. |
| `digested_data` | `Option<Vec<u8>>` | *Digested Data*: the digest of the data, instead of the data. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `init_indicator` | `Option<bool>` | *Init Indicator*: this is the first request of a multi-part operation. |
| `final_indicator` | `Option<bool>` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `Option<Identifier>` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `signature_data` | `Option<Vec<u8>>` | *Signature Data*: the signature. |
| `correlation_value` | `Option<Vec<u8>>` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **The key is not Active**, or its *Cryptographic Usage Mask* does not have *Sign*.
- **Data and digest are different fields**: a digest given as data is hashed again, and the signature is valid for something else.
- **PSS with only its padding and its hash**: KMIP then has SHA-1 for the mask and a salt of 64 bytes, and most programs expect the hash of the data and a salt as long as its digest. Say the *Mask Generator*, the *Mask Generator Hashing Algorithm* and the *Salt Length* too.
- **The verifier uses other parameters**: PSS and PKCS#1 v1.5 do not verify each other. Say which one in the request.

## Related

[Signature Verify](signature-verify.md), [Create Key Pair](create-key-pair.md), [Hash](hash.md), [Certify](certify.md).

<!-- /generated -->
