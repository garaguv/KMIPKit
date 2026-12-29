//! What the provider does with a key of the KMS: finds it, says its public half,
//! and signs. It is the module's own (`module.rs`), without its functions of C.

use std::ffi::{CStr, CString};
use std::sync::Arc;

use cryptoki_sys::*;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::PointConversionForm;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Public};
use zeroize::Zeroizing;

use super::file::{self, Address};
use crate::memory::{Mechanism, Output, Parameter, Rv};
use crate::module::{Module, append};
use crate::operation::{Job, Operation};
use crate::process::{Inside, OPENSSL};
use crate::token::{self, Object};

/// What a key is for OpenSSL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rsa,
    Ec,
}

/// A value of a key, that OpenSSL asks for by its name.
#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Integer(u32),
    /// A big number, from its most significant byte.
    Natural(Vec<u8>),
    Text(CString),
    Bytes(Vec<u8>),
}

/// A setting of a signature, as OpenSSL gives it.
#[derive(Clone, Copy, Debug)]
pub enum Setting<'a> {
    Number(i64),
    Text(&'a str),
    /// In a type that no setting here is read in.
    Other,
}

/// The module of the provider, made when it is first used, and again in a child
/// of the process.
fn module(inside: &Inside) -> Rv<&Module> {
    (inside.module(&OPENSSL)).or_else(|_| match OPENSSL.initialize() {
        // Another thread was first.
        Ok(()) | Err(CKR_CRYPTOKI_ALREADY_INITIALIZED) => inside.module(&OPENSSL),
        Err(why) => Err(why),
    })
}

/// A private key of the KMS.
pub struct Key {
    pub kind: Kind,
    /// The longest signature.
    pub size: usize,
    /// What OpenSSL may ask of it.
    values: Vec<(&'static CStr, Value)>,
    /// Its place among the servers of the configuration.
    slot: usize,
    object: Arc<Object>,
}

/// Whether `keys`, a setting of the configuration of OpenSSL, lets the provider use
/// the key of `address`: it has the addresses of those it may use, with commas
/// between them, or is `*`, for all that the KMS shows. Who writes the file of a key
/// chooses the key, and may not be who the KMS gave it to. `slot` is the server that
/// an address names, if there is one.
fn may_use(
    keys: Option<&CStr>,
    address: &Address,
    slot: impl Fn(&Address) -> Option<usize>,
) -> Result<(), String> {
    const WHERE: &str = "the section of the configuration of OpenSSL that names the module";
    let Some(keys) = keys else {
        return Err(format!(
            "no key may be used: {WHERE} has no keys = with the addresses of those that may, or * for any (docs/pkcs11.md)"
        ));
    };
    let keys = keys.to_str().map_err(|_| "keys = is not UTF-8")?;
    if keys.trim() == "*" {
        return Ok(());
    }
    for (number, one) in (1..).zip(keys.split(',')) {
        // It is not repeated: it may have a PIN.
        let one = file::read(one.trim())
            .map_err(|why| format!("keys =, address number {number}: {why}"))?;
        // What it says is the same in the address, which may say more.
        let same = |mine: &Option<String>, its: &Option<String>| mine.is_none() || mine == its;
        if same(&one.object, &address.object)
            && same(&one.id, &address.id)
            && slot(&one).is_some_and(|of_one| slot(address) == Some(of_one))
        {
            return Ok(());
        }
    }
    Err(format!(
        "{} is not one that may be used: it is not in keys =, in {WHERE} (docs/pkcs11.md)",
        named(address)
    ))
}

/// The key of an address, for an error.
fn named(address: &Address) -> String {
    let what = address.object.as_ref().or(address.id.as_ref());
    format!("the private key {:?}", what.map_or("", String::as_str))
}

impl Key {
    /// Finds the key, if it is one of `keys` ([`may_use`]). The error is for whoever
    /// wrote the file.
    pub fn open(address: &Address, keys: Option<&CStr>) -> Result<Key, String> {
        let inside = Inside::enter();
        let module = module(&inside)
            .map_err(|_| "the configuration that KMIP_CONFIG names cannot be used")?;
        let slot = |address: &Address| match &address.token {
            None => Some(0),
            Some(name) => module.tokens.iter().position(|token| token.name == *name),
        };
        may_use(keys, address, slot)?;
        let slot = slot(address).ok_or_else(|| {
            let name = address.token.as_deref().unwrap_or_default();
            format!("the configuration has no server {name:?}")
        })?;
        let token = &module.tokens[slot];
        if token.locked() {
            return Err(format!(
                "the server {:?} asks for a PIN, and nobody can give it here: write password-file in its configuration",
                token.name
            ));
        }
        let mut wanted = vec![(CKA_CLASS, CKO_PRIVATE_KEY.to_ne_bytes().to_vec())];
        for (attribute, value) in [(CKA_LABEL, &address.object), (CKA_ID, &address.id)] {
            wanted.extend(
                value
                    .iter()
                    .map(|value| (attribute, value.clone().into_bytes())),
            );
        }
        let what = named(address);
        let found = token.find(&wanted).map_err(|code| {
            format!("the KMS did not say which is {what} (error {code:#x} of PKCS#11)")
        })?;
        let object = match found[..] {
            [handle] => token.object(handle),
            [] => return Err(format!("the KMS has not {what}, or not its public key")),
            _ => {
                return Err(format!(
                    "the KMS has {} of {what}: say which with id=",
                    found.len()
                ));
            }
        };
        let object = object.ok_or_else(|| format!("{what} is gone"))?;
        if !object.may(Job::Sign) {
            return Err(format!(
                "{what} does not sign: it is not Active, or its Cryptographic Usage Mask has no Sign"
            ));
        }
        Key::new(slot, object)
            .map_err(|why| why.to_string())?
            .ok_or_else(|| format!("{what} is not of RSA nor of EC"))
    }

    fn new(slot: usize, object: Arc<Object>) -> Result<Option<Key>, ErrorStack> {
        let (kind, public, own) = match &object.kind {
            token::Kind::Rsa(public) => (Kind::Rsa, public, of_rsa(public)?),
            token::Kind::Ec(public, _) => (Kind::Ec, public, of_ec(public)?),
            _ => return Ok(None),
        };
        let mut values = vec![
            (c"bits", Value::Integer(public.bits())),
            (c"security-bits", Value::Integer(public.security_bits())),
            (c"max-size", Value::Integer(public.size() as u32)),
            (c"default-digest", Value::Text(c"SHA256".into())),
        ];
        let size = public.size();
        values.extend(own);
        Ok(Some(Key {
            kind,
            size,
            values,
            slot,
            object,
        }))
    }

    /// The value of that name.
    pub fn value(&self, name: &CStr) -> Option<&Value> {
        let mut all = self.values.iter();
        all.find_map(|(known, value)| (*known == name).then_some(value))
    }

    /// The names and the values that make the public key.
    pub fn public(&self) -> impl Iterator<Item = (&'static CStr, &Value)> {
        let names = match self.kind {
            Kind::Rsa => [c"n", c"e"],
            Kind::Ec => [c"group", c"pub"],
        };
        let all = self.values.iter();
        all.filter(move |(name, _)| names.contains(name))
            .map(|(name, value)| (*name, value))
    }

    /// Whether they are the same public key.
    pub fn same(&self, other: &Key) -> bool {
        self.kind == other.kind && self.public().eq(other.public())
    }

    /// The signature of the message, which the module has checked.
    fn sign(&self, hash: Hash, pss: bool, message: &[u8]) -> Result<Vec<u8>, String> {
        let (kind, parameter) = match (self.kind, pss) {
            (Kind::Ec, _) => (hash.ecdsa, Parameter::None),
            (Kind::Rsa, false) => (hash.rsa, Parameter::None),
            (Kind::Rsa, true) => (
                hash.pss,
                Parameter::Pss(CK_RSA_PKCS_PSS_PARAMS {
                    hashAlg: hash.kind,
                    mgf: hash.mask,
                    sLen: hash.size as CK_ULONG,
                }),
            ),
        };
        let signed = || {
            let inside = Inside::enter();
            let module = module(&inside)?;
            let token = module.token(self.slot as CK_SLOT_ID)?;
            let mechanism = Mechanism { kind, parameter };
            let operation = Operation::new(Job::Sign, mechanism, self.object.clone())?;
            match operation.end(token, message, Some(self.object.size()))? {
                Output::Bytes(signature) => Ok(signature),
                Output::Size(_) => Err(CKR_FUNCTION_FAILED),
            }
        };
        let signature = signed().map_err(|code| {
            format!(
                "the KMS did not sign with the key {:?} (error {code:#x} of PKCS#11; KMIPKIT_LOG=warn says more)",
                self.object.uid
            )
        })?;
        match self.kind {
            Kind::Rsa => Ok(signature.to_vec()),
            Kind::Ec => in_der(&signature).map_err(|why| why.to_string()),
        }
    }
}

type Values = Vec<(&'static CStr, Value)>;

fn of_rsa(public: &PKey<Public>) -> Result<Values, ErrorStack> {
    let rsa = public.rsa()?;
    Ok(vec![
        (c"n", Value::Natural(rsa.n().to_vec())),
        (c"e", Value::Natural(rsa.e().to_vec())),
    ])
}

fn of_ec(public: &PKey<Public>) -> Result<Values, ErrorStack> {
    let ec = public.ec_key()?;
    let group = ec.group();
    let curve = group
        .curve_name()
        .map_or(Ok(""), |curve| curve.short_name())?;
    let mut context = BigNumContext::new()?;
    let form = PointConversionForm::UNCOMPRESSED;
    let point = ec.public_key().to_bytes(group, form, &mut context)?;
    Ok(vec![
        (
            c"group",
            Value::Text(CString::new(curve).unwrap_or_default()),
        ),
        (c"point-format", Value::Text(c"uncompressed".into())),
        (c"pub", Value::Bytes(point.clone())),
        (c"encoded-pub-key", Value::Bytes(point)),
    ])
}

/// `r` and `s`, that PKCS#11 has one after the other, as TLS has them.
fn in_der(signature: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let (r, s) = signature.split_at(signature.len() / 2);
    EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der()
}

/// A hash, and the mechanisms of PKCS#11 that sign with it.
#[derive(Clone, Copy, Debug)]
struct Hash {
    /// The names OpenSSL has for it.
    names: [&'static str; 3],
    size: usize,
    kind: CK_MECHANISM_TYPE,
    mask: CK_RSA_PKCS_MGF_TYPE,
    rsa: CK_MECHANISM_TYPE,
    pss: CK_MECHANISM_TYPE,
    ecdsa: CK_MECHANISM_TYPE,
}

impl PartialEq for Hash {
    fn eq(&self, other: &Hash) -> bool {
        self.kind == other.kind
    }
}

const SHA256: Hash = Hash {
    names: ["SHA2-256", "SHA256", "SHA-256"],
    size: 32,
    kind: CKM_SHA256,
    mask: CKG_MGF1_SHA256,
    rsa: CKM_SHA256_RSA_PKCS,
    pss: CKM_SHA256_RSA_PKCS_PSS,
    ecdsa: CKM_ECDSA_SHA256,
};
const HASHES: [Hash; 3] = [
    SHA256,
    Hash {
        names: ["SHA2-384", "SHA384", "SHA-384"],
        size: 48,
        kind: CKM_SHA384,
        mask: CKG_MGF1_SHA384,
        rsa: CKM_SHA384_RSA_PKCS,
        pss: CKM_SHA384_RSA_PKCS_PSS,
        ecdsa: CKM_ECDSA_SHA384,
    },
    Hash {
        names: ["SHA2-512", "SHA512", "SHA-512"],
        size: 64,
        kind: CKM_SHA512,
        mask: CKG_MGF1_SHA512,
        rsa: CKM_SHA512_RSA_PKCS,
        pss: CKM_SHA512_RSA_PKCS_PSS,
        ecdsa: CKM_ECDSA_SHA512,
    },
];

fn hash(name: &str) -> Option<Hash> {
    let mut all = HASHES.into_iter();
    all.find(|hash| {
        hash.names
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
    })
}

/// A signature that is being made: how, and of what.
#[derive(Clone)]
pub struct Signing {
    hash: Hash,
    pss: bool,
    /// The salt that was asked for, in bytes. None, or -1: that of the hash.
    salt: Option<i64>,
    /// The hash of the mask, if it was said.
    mask: Option<Hash>,
    /// What came in parts.
    message: Zeroizing<Vec<u8>>,
}

/// `RSA_PKCS1_PADDING` and `RSA_PKCS1_PSS_PADDING`.
const PKCS1: i64 = 1;
const PSS: i64 = 6;

/// With the hash that every key says.
impl Default for Signing {
    fn default() -> Signing {
        Signing {
            hash: SHA256,
            pss: false,
            salt: None,
            mask: None,
            message: Zeroizing::default(),
        }
    }
}

impl Signing {
    /// Starts one with that hash, if it is known.
    pub fn new(name: Option<&str>) -> Option<Signing> {
        Some(Signing {
            hash: name.map_or(Some(SHA256), hash)?,
            ..Signing::default()
        })
    }

    /// Takes a setting. A value that is not known is refused: a signature made
    /// otherwise than asked would be worse. (OpenSSL knows which names there are.)
    pub fn set(&mut self, name: &str, value: Setting<'_>) -> bool {
        match (name, value) {
            ("digest", Setting::Text(name)) => match hash(name) {
                Some(hash) => self.hash = hash,
                None => return false,
            },
            ("mgf1-digest", Setting::Text(name)) => match hash(name) {
                Some(hash) => self.mask = Some(hash),
                None => return false,
            },
            ("pad-mode", Setting::Number(PKCS1) | Setting::Text("pkcs1")) => self.pss = false,
            ("pad-mode", Setting::Number(PSS) | Setting::Text("pss")) => self.pss = true,
            ("saltlen", Setting::Number(length)) => self.salt = Some(length),
            ("saltlen", Setting::Text("digest")) => self.salt = Some(-1),
            ("saltlen", Setting::Text(length)) => match length.parse() {
                Ok(length) => self.salt = Some(length),
                Err(_) => return false,
            },
            ("digest" | "mgf1-digest" | "pad-mode" | "saltlen", _) => return false,
            _ => {}
        }
        true
    }

    /// Adds a part of the message, if the module takes as many.
    pub fn add(&mut self, part: &[u8]) -> bool {
        let fits = self.message.len().saturating_add(part.len()) <= crate::operation::MOST;
        if fits {
            append(&mut self.message, part);
        }
        fits
    }

    /// The signature of the message, or of what came in parts.
    pub fn sign(&self, key: &Key, message: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let salt = self.salt.unwrap_or(-1);
        let fits = (salt == -1 || salt == self.hash.size as i64)
            && self.mask.is_none_or(|mask| mask == self.hash);
        if self.pss && !fits {
            return Err(
                "PSS is only with a salt as long as the hash, and the same hash for the mask"
                    .into(),
            );
        }
        key.sign(self.hash, self.pss, message.unwrap_or(&self.message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_made_as_it_was_asked_or_not_at_all() {
        let mut signing = Signing::new(Some("sha2-384")).unwrap();
        assert_eq!(signing.hash.size, 48);
        for (name, value, taken) in [
            ("pad-mode", Setting::Number(PSS), true),
            ("pad-mode", Setting::Text("oaep"), false),
            ("pad-mode", Setting::Number(3), false),
            ("saltlen", Setting::Text("digest"), true),
            ("saltlen", Setting::Text("long"), false),
            ("mgf1-digest", Setting::Text("SHA1"), false),
            ("digest", Setting::Text("MD5"), false),
            ("digest", Setting::Number(1), false),
            ("mgf1-digest", Setting::Other, false),
            ("pad-mode", Setting::Other, false),
            ("saltlen", Setting::Other, false),
            ("properties", Setting::Other, true),
            // As the `properties` of a hash, which choose nothing here.
            ("properties", Setting::Text(""), true),
        ] {
            assert_eq!(signing.set(name, value), taken, "{name} {value:?}");
        }
        assert!(signing.pss);
        assert!(Signing::new(Some("SHA1")).is_none());
    }

    #[test]
    fn only_the_keys_of_the_list_are_used() {
        // The servers are `eu`, the default one, and `us`.
        let slot = |address: &Address| match address.token.as_deref() {
            None | Some("eu") => Some(0),
            Some("us") => Some(1),
            _ => None,
        };
        let may =
            |keys: Option<&CStr>, address: &str| may_use(keys, &file::read(address).unwrap(), slot);
        let keys = c"pkcs11:object=web, pkcs11:token=us;id=a%2Cb;type=private";
        for (address, taken) in [
            ("pkcs11:object=web", true),
            ("pkcs11:token=eu;object=web;type=private", true),
            ("pkcs11:object=web;id=7", true),
            ("pkcs11:token=us;id=a%2cb", true),
            ("pkcs11:token=us;object=web", false),
            ("pkcs11:token=none;object=web", false),
            ("pkcs11:object=web2", false),
            ("pkcs11:id=web", false),
            ("pkcs11:id=a%2Cb", false),
        ] {
            assert_eq!(may(Some(keys), address).is_ok(), taken, "{address}");
            assert!(may(Some(c" * "), address).is_ok());
            // Nobody said, or not as it is written.
            for keys in [
                None,
                Some(c""),
                Some(c"web"),
                Some(c"pkcs11:"),
                Some(c"\xff"),
            ] {
                assert!(may(keys, address).is_err(), "{keys:?} {address}");
            }
        }
        // A list with something wrong in it lets no more than what comes before.
        assert!(may(Some(c"pkcs11:object=a,*"), "pkcs11:object=b").is_err());
        // The error goes to the log and to the program: it says which, and not what.
        let keys = c"pkcs11:object=a, pkcs11:object=web?pin-value=1234";
        let why = may(Some(keys), "pkcs11:object=b").unwrap_err();
        assert!(why.contains("number 2") && !why.contains("1234"), "{why}");
        // A server that is not there is nobody's.
        let keys = Some(c"pkcs11:token=none;object=web");
        assert!(may(keys, "pkcs11:token=none;object=web").is_err());
    }

    #[test]
    fn a_message_in_parts_has_an_end() {
        let mut signing = Signing::new(None).unwrap();
        assert!(signing.add(b"one"));
        assert!(!signing.add(&vec![0; crate::operation::MOST]));
        // It is erased when it grows, and when it or a copy of it ends.
        let message: Zeroizing<Vec<u8>> = signing.clone().message;
        assert_eq!(message[..], b"one"[..]);
    }

    #[test]
    fn the_two_numbers_of_ecdsa_are_written_in_der() {
        let der = in_der(&[0, 1, 0x80, 0]).unwrap();
        assert_eq!(der, [0x30, 8, 2, 1, 1, 2, 3, 0, 0x80, 0]);
    }
}
