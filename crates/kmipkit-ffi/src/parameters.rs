//! *Cryptographic Parameters* that are right as they come, and the
//! post-quantum algorithms by their security category: the functions of
//! `kmipkit::protocol::attributes::CryptographicParameters` and of
//! `kmipkit::spec::CryptographicAlgorithm`, one by one. What each says is
//! decided there.

use std::ptr;

use kmipkit::Version;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::{self, Item as _};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, Tag};

use crate::item::kmip_item;
use crate::memory::kmip_bytes;
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// An enumeration the caller has to give, of those KMIP has.
pub(crate) fn known<T: Enumeration>(value: u32, field: &str) -> Result<T, Failure> {
    T::from_value(value).ok_or_else(|| {
        Failure::argument(match value {
            0 => format!("{field} is required"),
            other => format!("{field}: KMIP has no value {other:#010X} of this kind"),
        })
    })
}

/// Bytes that may be left out.
fn bytes(given: &kmip_bytes, field: &str) -> Result<Vec<u8>, Failure> {
    // SAFETY: the promise of the caller of each function here.
    let read = unsafe { given.read() }.map_err(|failure| failure.at(field))?;
    Ok(read.unwrap_or_default())
}

/// Puts in `parameters` what `made` gives, as the item that a request takes;
/// null if it fails.
///
/// # Safety
/// `parameters` is null or a place for an item.
unsafe fn give(
    parameters: *mut *mut kmip_item,
    made: impl FnOnce() -> Result<CryptographicParameters, Failure>,
) -> Result<(), Failure> {
    if parameters.is_null() {
        return Err(Failure::argument("parameters is required"));
    }
    // SAFETY: the caller's promise.
    unsafe { parameters.write(ptr::null_mut()) };
    let item = made()?.encode(Tag::CryptographicParameters, Version::LATEST)?;
    // SAFETY: the caller's promise.
    unsafe { parameters.write(Box::into_raw(Box::new(item))) };
    Ok(())
}

/// Puts in `algorithm` the value of what `made` gives; 0 if it fails.
///
/// # Safety
/// As [`give`], of a number.
unsafe fn give_algorithm(
    algorithm: *mut u32,
    made: impl FnOnce() -> Result<CryptographicAlgorithm, protocol::Error>,
) -> Result<(), Failure> {
    if algorithm.is_null() {
        return Err(Failure::argument("algorithm is required"));
    }
    // SAFETY: the caller's promise.
    unsafe { algorithm.write(0) };
    let made = made()?;
    // SAFETY: the caller's promise.
    unsafe { algorithm.write(made.value()) };
    Ok(())
}

/// *Cryptographic Parameters* of AES-GCM with an IV of 96 bits and a tag of 16
/// bytes. `random_iv` asks the server to make the IV, which it returns with the
/// data: `true` to encrypt, `false` to decrypt or if the program gives the IV,
/// which must never be the same twice with a key.
///
/// This and the functions below, `kmip_parameters_*`, put a new item in
/// `parameters`, which is the caller's. A request only points to it
/// (`cryptographic_parameters`), and it is freed with `kmip_item_free` after the
/// request is sent. A list of attributes takes it (`kmip_attributes_add_item`),
/// also when that fails, and it is then not freed.
/// `kmip_cryptographic_parameters_from_item` reads its fields. They need no
/// client and send nothing.
///
/// ```c
/// kmip_item *gcm = NULL;
/// kmip_parameters_aes_gcm(true, &gcm, &error);
/// kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
/// encrypt.cryptographic_parameters = gcm;
/// ```
///
/// They fail with `KMIP_STATUS_INVALID_ARGUMENT` if `parameters` is null or an
/// enumeration is not one of KMIP, and with `KMIP_STATUS_INVALID_REQUEST` if the
/// algorithm does not take what it is given; `parameters` is then null.
///
/// # Safety
/// `parameters` is null or a place for an item, and `error` null or a place for
/// an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_aes_gcm(
    random_iv: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give(parameters, || {
                Ok(CryptographicParameters::aes_gcm(random_iv))
            })
        }
    })
}

/// The same of AES-CCM (NIST SP 800-38C) for data of `data_length` bytes, with
/// a nonce of `iv_length` bits (56 to 104, in whole bytes) and a tag of
/// `tag_length` bytes (4 to 16, even). Fails if a length is another, or if the
/// data are too long for the nonce: with one of 104 bits CCM takes less than
/// 64 KiB, and with one of 96 bits, less than 16 MiB.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_aes_ccm(
    data_length: u64,
    iv_length: i32,
    tag_length: i32,
    random_iv: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let ccm =
                CryptographicParameters::aes_ccm(data_length, iv_length, tag_length, random_iv)?;
            Ok(ccm)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of AES-CBC with the padding of PKCS#5. CBC does not notice data
/// that somebody changed: for new data, use `kmip_parameters_aes_gcm`.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_aes_cbc_pkcs5(
    random_iv: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give(parameters, || {
                Ok(CryptographicParameters::aes_cbc_pkcs5(random_iv))
            })
        }
    })
}

/// The same of AES-CTR with a counter block of 128 bits (the *IV Length*, which
/// KMIP requires for this mode), whose last `counter_length` bits are the
/// counter. `initial_counter_value` is where it starts, or null if the IV says
/// it: 1, with a counter of 32 bits, is RFC 3686. CTR does not notice data that
/// somebody changed, and a counter block used twice with a key gives the data
/// away. Fails if the counter is not of 1 to 128 bits, or cannot start there; and
/// if the server is to make the IV and a counter of 128 bits that starts at a
/// given value leaves it nothing to choose.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`; `initial_counter_value` is null or points to a
/// number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_aes_ctr(
    counter_length: i32,
    initial_counter_value: *const i32,
    random_iv: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            // SAFETY: the caller's promise.
            let start = unsafe { initial_counter_value.as_ref() }.copied();
            Ok(CryptographicParameters::aes_ctr(
                counter_length,
                start,
                random_iv,
            )?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with
/// `with_padding` that of RFC 5649 (*AESKeyWrapPadding*), which takes a key of
/// any number of bytes. For the *Key Information* of a key that wraps another.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_aes_key_wrap(
    with_padding: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give(parameters, || {
                Ok(CryptographicParameters::aes_key_wrap(with_padding))
            })
        }
    })
}

/// The same of ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of
/// 16 bytes. `random_iv` asks the server to make the nonce: only of a server that
/// never repeats one, since 96 bits at random are too few for many messages with
/// a key (RFC 8439, section 2.6). If that is not known, the program gives one of
/// its own each time, a counter for example.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_chacha20_poly1305(
    random_iv: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give(parameters, || {
                Ok(CryptographicParameters::chacha20_poly1305(random_iv))
            })
        }
    })
}

/// The same of RSA-OAEP with the hash `hashing_algorithm`
/// (`KMIP_HASHING_ALGORITHM_*`), and `mask_hashing_algorithm` in its mask
/// (MGF1). Both are said, since other programs do not agree on the second: KMIP
/// takes SHA-1 if it is left out. `p_source` is the label, empty in almost every
/// program, and then left out. Fails if a hash is not SHA-1 or one of SHA-2 and
/// SHA-3.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`; `p_source` are bytes of the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_rsa_oaep(
    hashing_algorithm: u32,
    mask_hashing_algorithm: u32,
    p_source: kmip_bytes,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            Ok(CryptographicParameters::rsa_oaep(
                known(hashing_algorithm, "hashing_algorithm")?,
                known(mask_hashing_algorithm, "mask_hashing_algorithm")?,
                bytes(&p_source, "p_source")?,
            )?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of RSA-PSS with the hash `hashing_algorithm`, the same in its mask
/// (MGF1), and a salt of `salt_length` bytes: the size of the hash (32 for
/// SHA-256) is what most programs use. Fails if it is negative, or if the hash is
/// not SHA-1 or one of SHA-2 and SHA-3.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_rsa_pss(
    hashing_algorithm: u32,
    salt_length: i32,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let hash = known(hashing_algorithm, "hashing_algorithm")?;
            Ok(CryptographicParameters::rsa_pss(hash, salt_length)?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of RSA with the padding of PKCS#1 v1.5, to sign and to verify, never
/// to encrypt. Fails if the hash is not SHA-224, SHA-256, SHA-384, SHA-512,
/// SHA3-256, SHA3-384 or SHA3-512.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_rsa_pkcs1_v15(
    hashing_algorithm: u32,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let hash = known(hashing_algorithm, "hashing_algorithm")?;
            Ok(CryptographicParameters::rsa_pkcs1_v15(hash)?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of ECDSA with the hash `hashing_algorithm`. Fails if it is not
/// SHA-224, SHA-256, SHA-384 or SHA-512, the ones this takes.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_ecdsa(
    hashing_algorithm: u32,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let hash = known(hashing_algorithm, "hashing_algorithm")?;
            Ok(CryptographicParameters::ecdsa(hash)?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of HMAC with the hash `hashing_algorithm`, for *MAC* and *MAC
/// Verify*. Fails if it is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an
/// HMAC for (224, 256, 384 and 512 bits).
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_hmac(
    hashing_algorithm: u32,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let hash = known(hashing_algorithm, "hashing_algorithm")?;
            Ok(CryptographicParameters::hmac(hash)?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of CMAC (NIST SP 800-38B) with the block cipher `algorithm`
/// (`KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`, `_3DES`), for *MAC* and *MAC Verify*.
/// Fails if it is another.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_cmac(
    algorithm: u32,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let algorithm = known(algorithm, "algorithm")?;
            Ok(CryptographicParameters::cmac(algorithm)?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of ML-DSA (FIPS 204) of the whole message, with `algorithm`
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_DSA_44`, `_65` or `_87`
/// (`kmip_algorithm_ml_dsa` gives it by its category). KMIP 3.0.
///
/// `context` is a text of the program that whoever verifies has to give too, of
/// 255 bytes at most; empty is none. `deterministic` makes the same signature
/// each time for the same message; `false` is what FIPS 204 prefers. Fails if
/// the algorithm is another, or the context is longer.
///
/// # Safety
/// As `kmip_parameters_aes_gcm`; `context` are bytes of the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_ml_dsa(
    algorithm: u32,
    context: kmip_bytes,
    deterministic: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let algorithm = known(algorithm, "algorithm")?;
            let context = bytes(&context, "context")?;
            Ok(CryptographicParameters::ml_dsa(
                algorithm,
                context,
                deterministic,
            )?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of HashML-DSA (FIPS 204, section 5.4), which signs the hash of the
/// message: `algorithm` is
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_HASH_ML_DSA_44_WITH_SHA512` or that of 65 or
/// 87. The rest is as in `kmip_parameters_ml_dsa`. A signature of the one is not
/// valid for the other. KMIP 3.0.
///
/// # Safety
/// As `kmip_parameters_ml_dsa`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_hash_ml_dsa(
    algorithm: u32,
    context: kmip_bytes,
    deterministic: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let algorithm = known(algorithm, "algorithm")?;
            let context = bytes(&context, "context")?;
            Ok(CryptographicParameters::hash_ml_dsa(
                algorithm,
                context,
                deterministic,
            )?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The same of SLH-DSA (FIPS 205), of the message or of its hash as `algorithm`
/// says, one of the 24 of KMIP (`kmip_algorithm_slh_dsa` gives it by its
/// category). The rest is as in `kmip_parameters_ml_dsa`. KMIP 3.0.
///
/// # Safety
/// As `kmip_parameters_ml_dsa`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_parameters_slh_dsa(
    algorithm: u32,
    context: kmip_bytes,
    deterministic: bool,
    parameters: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = || {
            let algorithm = known(algorithm, "algorithm")?;
            let context = bytes(&context, "context")?;
            Ok(CryptographicParameters::slh_dsa(
                algorithm,
                context,
                deterministic,
            )?)
        };
        // SAFETY: the caller's promise.
        unsafe { give(parameters, made) }
    })
}

/// The ML-KEM (FIPS 203) of a security category of NIST, as a
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_*` in `algorithm`: 1 is ML-KEM-512, 3
/// ML-KEM-768 and 5 ML-KEM-1024. It has no other: they fail with
/// `KMIP_STATUS_INVALID_REQUEST`, and `algorithm` is 0. KMIP 3.0.
///
/// # Safety
/// `algorithm` is null or a place for a number, and `error` null or a place for
/// an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_algorithm_ml_kem(
    category: i32,
    algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe { give_algorithm(algorithm, || CryptographicAlgorithm::ml_kem(category)) }
    })
}

/// The ML-DSA (FIPS 204) of a security category, as `kmip_algorithm_ml_kem`: 2
/// is ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87. With `pre_hash`, the one that signs
/// the hash of the message (Hash-ML-DSA-65-with-SHA512).
///
/// # Safety
/// As `kmip_algorithm_ml_kem`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_algorithm_ml_dsa(
    category: i32,
    pre_hash: bool,
    algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give_algorithm(algorithm, || {
                CryptographicAlgorithm::ml_dsa(category, pre_hash)
            })
        }
    })
}

/// The SLH-DSA (FIPS 205) of a security category (1, 3 or 5), as
/// `kmip_algorithm_ml_kem`, made of SHA-2 or, with `shake`, of SHAKE. With
/// `fast` it signs sooner and its signatures are longer (SLH-DSA-SHA2-128f, and
/// not -128s). With `pre_hash`, the one that signs the hash of the message.
///
/// # Safety
/// As `kmip_algorithm_ml_kem`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_algorithm_slh_dsa(
    category: i32,
    shake: bool,
    fast: bool,
    pre_hash: bool,
    algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            give_algorithm(algorithm, || {
                CryptographicAlgorithm::slh_dsa(category, shake, fast, pre_hash)
            })
        }
    })
}
