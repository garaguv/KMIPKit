//! Signed policies (decision 0036, point 4): optional, and off by default.
//! The fingerprint of a policy says that it changed; its signature says who
//! changed it.
//!
//! The signature is the last line of the policy:
//!
//! ```text
//! # kmipkit-signature: <the signature, in base64>
//! # kmipkit-signature: sha256:<the signature, in base64>
//! ```
//!
//! and it signs the exact bytes before that line. A YAML reader takes the
//! line for a comment, so a signed policy is still a policy; the file or
//! the object holds both, so they never get out of step. Any key OpenSSL
//! verifies with is taken (decision 0037): the policy says what it says.
//! The keys that sign a digest of the text (RSA, RSA-PSS, ECDSA, DSA, SM2)
//! name it before the signature, by the name OpenSSL knows it by (SHA-2 and
//! SHA-3 of 256 bits or more, and SM3); SHA-256 when the line names none.
//! The others (Ed25519, Ed448, ML-DSA, SLH-DSA) sign the text itself, and the
//! line names no digest.

use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::sign::{Signer, Verifier};

/// What starts the last line of a signed policy, before the signature.
pub const SIGNATURE_PREFIX: &str = "# kmipkit-signature: ";

/// Why a key could not be read, or a text could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(String);

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignatureError {}

/// The digest a key of type `id` signs when none is named: SHA-256 for
/// the keys that sign a digest, none for those that sign the text itself
/// (Ed25519, Ed448, and the keys of a provider, ML-DSA and SLH-DSA, to
/// which OpenSSL gives no type).
fn default_digest(id: Id) -> Option<&'static str> {
    [Id::RSA, Id::RSA_PSS, Id::EC, Id::DSA, Id::SM2]
        .contains(&id)
        .then_some("sha256")
}

/// The digests a policy is signed with. The line that names one is written
/// by whoever supplies the policy, and OpenSSL knows others that prove
/// nothing today (MD5, SHA-1).
const DIGESTS: [Nid; 7] = [
    Nid::SHA256,
    Nid::SHA384,
    Nid::SHA512,
    Nid::SHA3_256,
    Nid::SHA3_384,
    Nid::SHA3_512,
    Nid::SM3,
];

/// The digest named `name`, or none if `name` is `None`.
fn digest(name: Option<&str>) -> Result<Option<MessageDigest>, SignatureError> {
    name.map(|name| {
        let digest = MessageDigest::from_name(name).ok_or_else(|| {
            SignatureError(format!("{name:?} is not a digest this OpenSSL knows"))
        })?;
        if DIGESTS.contains(&digest.type_()) {
            Ok(digest)
        } else {
            Err(SignatureError(format!(
                "{name:?} is not a digest a policy is signed with: sha256, sha384, sha512, \
                 sha3-256, sha3-384, sha3-512 or sm3"
            )))
        }
    })
    .transpose()
}

fn verifier<'a>(
    key: &'a PKey<Public>,
    digest: Option<MessageDigest>,
) -> Result<Verifier<'a>, openssl::error::ErrorStack> {
    match digest {
        Some(digest) => Verifier::new(digest, key),
        None => Verifier::new_without_digest(key),
    }
}

/// A public key whose signatures a [`Store`](crate::Store) accepts
/// ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by)).
#[derive(Clone)]
pub struct TrustedKey {
    key: PKey<Public>,
    id: String,
}

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TrustedKey").field(&self.key.id()).finish()
    }
}

impl TrustedKey {
    /// The public key in `pem` (`-----BEGIN PUBLIC KEY-----`).
    pub fn from_pem(pem: &[u8]) -> Result<TrustedKey, SignatureError> {
        let key = PKey::public_key_from_pem(pem)
            .map_err(|error| SignatureError(format!("not a public key in PEM: {error}")))?;
        // A key that cannot verify (X25519, ML-KEM) would refuse every
        // policy: said now, not at the first one.
        verifier(&key, digest(default_digest(key.id()))?)
            .or_else(|error| match key.id() {
                // An RSA-PSS key may be restricted to another digest
                // (SHA-384): it then verifies with the one it names.
                Id::RSA_PSS => verifier(&key, None),
                _ => Err(error),
            })
            .map_err(|error| {
                SignatureError(format!("this key does not verify signatures: {error}"))
            })?;
        let id = key
            .public_key_to_der()
            .map_err(|error| error.to_string())
            .and_then(|der| crate::store::sha256(&der))
            .map_err(|error| SignatureError(format!("this key cannot be named: {error}")))?;
        Ok(TrustedKey {
            key,
            id: crate::store::hex(&id),
        })
    }

    /// What names it beside a serial seen under it: the SHA-256 of its
    /// *SubjectPublicKeyInfo*, in hexadecimal.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Whether `signature` of `text` is this key's, with the digest named
    /// `digest`, or the key's default.
    fn verifies(&self, digest_name: Option<&str>, signature: &[u8], text: &[u8]) -> bool {
        let Ok(digest) = digest(digest_name.or(default_digest(self.key.id()))) else {
            return false;
        };
        verifier(&self.key, digest)
            .and_then(|mut verifier| verifier.verify_oneshot(signature, text))
            .unwrap_or(false)
    }
}

/// A private key that signs policies, for whoever administers them: the
/// program that only follows policies needs none.
pub struct SigningKey(PKey<Private>);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// The private key in `pem` (`-----BEGIN PRIVATE KEY-----`), not
    /// encrypted.
    pub fn from_pem(pem: &[u8]) -> Result<SigningKey, SignatureError> {
        // A password asked for is refused: OpenSSL would otherwise ask
        // for it on the terminal, and wait.
        let key =
            PKey::private_key_from_pem_callback(pem, |_| Err(openssl::error::ErrorStack::get()))
                .map_err(|error| {
                    SignatureError(format!(
                        "not a private key in PEM, or an encrypted one: {error}"
                    ))
                })?;
        Ok(SigningKey(key))
    }

    /// Its public key.
    pub(crate) fn trusted(&self) -> Result<TrustedKey, SignatureError> {
        self.0
            .public_key_to_pem()
            .map_err(|error| SignatureError(format!("no public key: {error}")))
            .and_then(|pem| TrustedKey::from_pem(&pem))
    }

    /// `text` signed: its lines, without a signature line it had and
    /// without blank lines at its end, each ending as the text's lines end
    /// (`\r\n` if it has any), and then the signature line. A key that
    /// signs a digest signs the SHA-256 of the text, and the line says
    /// `sha256:`; [`sign_with`](SigningKey::sign_with) names another.
    pub fn sign(&self, text: &str) -> Result<String, SignatureError> {
        self.sign_again(text, None)
    }

    /// As [`sign`](SigningKey::sign), with the digest named `digest`, that of
    /// the signature `text` had, if this key signs one.
    pub(crate) fn sign_again(
        &self,
        text: &str,
        digest: Option<&str>,
    ) -> Result<String, SignatureError> {
        let default = default_digest(self.0.id());
        self.sign_with(text, default.map(|default| digest.unwrap_or(default)))
    }

    /// As [`sign`](SigningKey::sign), with the digest named `digest`
    /// (`"sha256"`, `"sha384"`, `"sha512"`, `"sha3-256"`, `"sha3-384"`,
    /// `"sha3-512"` or `"sm3"`; no other is accepted), or none: for a
    /// key that signs the text itself.
    pub fn sign_with(
        &self,
        text: &str,
        digest_name: Option<&str>,
    ) -> Result<String, SignatureError> {
        if let Some(name) = digest_name
            && !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(SignatureError(format!(
                "{name:?} is not the name of a digest"
            )));
        }
        let message_digest = digest(digest_name)?;
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let body = split(trimmed)
            .map_or(trimmed, |(body, _)| body)
            .trim_end_matches(['\r', '\n']);
        let body = if body.is_empty() {
            String::new()
        } else {
            format!("{body}{newline}")
        };
        let signature = match message_digest {
            Some(message_digest) => Signer::new(message_digest, &self.0),
            None => Signer::new_without_digest(&self.0),
        }
        .and_then(|mut signer| signer.sign_oneshot_to_vec(body.as_bytes()))
        .map_err(|error| SignatureError(format!("cannot sign: {error}")))?;
        let named = digest_name
            .map(|name| format!("{name}:"))
            .unwrap_or_default();
        Ok(format!(
            "{body}{SIGNATURE_PREFIX}{named}{}{newline}",
            openssl::base64::encode_block(&signature)
        ))
    }
}

/// `text` cut before its last line, and that line's signature, if the
/// last line is a signature line: the prefix, a digest's name and `:` if
/// any, base64, and at most a `\r` and a `\n` after it, nothing else.
pub(crate) fn split(text: &str) -> Option<(&str, Signature<'_>)> {
    let lines = text.strip_suffix('\n').unwrap_or(text);
    let lines = lines.strip_suffix('\r').unwrap_or(lines);
    let start = lines.rfind('\n').map_or(0, |newline| newline + 1);
    let line = lines[start..].strip_prefix(SIGNATURE_PREFIX)?;
    let (digest, base64) = match line.split_once(':') {
        Some((digest, base64)) => (Some(digest), base64),
        None => (None, line),
    };
    let named = digest.is_none_or(|digest| {
        !digest.is_empty()
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    let encoded = !base64.is_empty()
        && base64
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    (named && encoded).then_some((&text[..start], Signature { digest, base64 }))
}

/// The signature of a signed policy's last line.
pub(crate) struct Signature<'a> {
    /// The digest it names, if any.
    pub(crate) digest: Option<&'a str>,
    base64: &'a str,
}

/// The part of `text` a key of `keys` signed, and that key; or why there is
/// none.
pub(crate) fn verified<'a, 'k>(
    text: &'a str,
    keys: &'k [TrustedKey],
) -> Result<(&'a str, &'k TrustedKey), String> {
    let (body, signature) = split(text).ok_or_else(|| {
        format!("the policy is not signed: its last line is not \"{SIGNATURE_PREFIX}...\"")
    })?;
    digest(signature.digest).map_err(|error| format!("the signature line: {error}"))?;
    let bytes = openssl::base64::decode_block(signature.base64)
        .map_err(|_| "the signature is not base64".to_string())?;
    let mut keys = keys.iter();
    keys.find(|key| key.verifies(signature.digest, &bytes, body.as_bytes()))
        .map(|key| (body, key))
        .ok_or_else(|| {
            "the signature is not one of a trusted key, or the policy changed after it was signed"
                .into()
        })
}
