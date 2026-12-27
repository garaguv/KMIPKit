//! Bring your own key: a key of the KMS wrapped by the KMS in the form that
//! AWS KMS, Azure Key Vault and Google Cloud KMS import (`kmipkit::byok`,
//! docs/byok.md, which has the commands of each cloud before and after).

use std::ffi::c_char;

use kmipkit::byok::{self, Cloud};

use crate::client::kmip_client;
use crate::convert::get::given_id;
use crate::convert::kmip_id;
use crate::envelope::lent;
use crate::memory::{kmip_buffer, text};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// AWS KMS: the encrypted key material of `aws kms import-key-material`.
pub const KMIP_CLOUD_AWS: u32 = 1;
/// Azure Key Vault and Managed HSM: the key transfer blob of
/// `az keyvault key import --byok-file`.
pub const KMIP_CLOUD_AZURE: u32 = 2;
/// Google Cloud KMS: the wrapped key of `gcloud kms keys versions import`.
pub const KMIP_CLOUD_GOOGLE: u32 = 3;

/// Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, one of
/// `KMIP_CLOUD_*`, with the public key the cloud gave. `wrapped` receives the
/// bytes of the file the cloud imports. The key is never in clear here.
///
/// `wrapping_key` is that public key, in PEM or DER (SubjectPublicKeyInfo).
/// `kek_id` is its key identifier in Azure (`kid`), with its version:
/// `https://VAULT.vault.azure.net/keys/NAME/VERSION`; null for the others.
///
/// AWS and Google get a symmetric key wrapped with RSA-OAEP and SHA-256, and a
/// private key with RSA AES key wrap and SHA-256; Azure, both with RSA AES key
/// wrap and SHA-1. The cloud has to be told the same.
///
/// A key that the cloud does not import, and a wrapping key that is not one of
/// it, fail with `KMIP_STATUS_CONFIGURATION`, and nothing was made in the KMS.
/// After that it registers the public key and may create an AES key, and
/// destroys both at the end, also after an error; if it cannot, the message of
/// the error names them. What the KMS refuses is `KMIP_STATUS_SERVER`, and the
/// hint says what it lacks. A key that comes without being wrapped is
/// `KMIP_STATUS_INVALID_RESPONSE`, and is not given.
///
/// # Safety
/// `client` is of this library; `key` an identifier, and `kek_id` C text or
/// null;
/// `wrapping_key` null (with a length of 0) or as long as its length says;
/// `wrapped` a buffer of the caller (`KMIP_BUFFER_INIT`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_byok_wrap(
    client: *mut kmip_client,
    key: *const kmip_id,
    cloud: u32,
    wrapping_key: *const u8,
    wrapping_key_len: usize,
    kek_id: *const c_char,
    wrapped: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises, here and below.
        unsafe { kmip_buffer::check(wrapped) }?;
        let client = unsafe { kmip_client::of(client) }?;
        let key = given_id(key, "key")?;
        let wrapping_key = unsafe { lent(wrapping_key, wrapping_key_len, "wrapping_key") }?;
        let kek_id = unsafe { text(kek_id) }.map_err(|failure| failure.at("kek_id"))?;
        let cloud = match (cloud, &kek_id) {
            (KMIP_CLOUD_AWS, None) => Cloud::Aws,
            (KMIP_CLOUD_AZURE, Some(kek_id)) => Cloud::Azure { kek_id },
            (KMIP_CLOUD_GOOGLE, None) => Cloud::Google,
            (KMIP_CLOUD_AZURE, None) => {
                return Err(Failure::argument("kek_id is required for Azure"));
            }
            (KMIP_CLOUD_AWS | KMIP_CLOUD_GOOGLE, Some(_)) => {
                return Err(Failure::argument("kek_id is only for Azure"));
            }
            _ => return Err(Failure::argument("cloud is not one of KMIP_CLOUD_*")),
        };
        let made = byok::wrap(client, key, cloud, wrapping_key)?;
        // SAFETY: the caller's buffer, checked above.
        unsafe { kmip_buffer::give(wrapped, made) }
    })
}
