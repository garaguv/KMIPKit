//! What a program asks of post-quantum keys: one by its seed, and one that says for
//! how long it has to protect.

use super::{Call, CallFor, for_both_clients};
use crate::Secret;
use crate::client::{Client, Error, UnreadableAttributes, WithAttributes};
use crate::protocol::attributes::Attribute;
use crate::protocol::operations::{
    CreateKeyPairRequest, CreateRequest, DeriveKeyRequest, GetAttributesRequest, GetRequest,
    ImportRequest, RegisterRequest,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{CryptographicAlgorithm, CryptographicUsageMask, ProtectionLevel, Tag};

for_both_clients! {
    /// *Register*: a private key of ML-KEM or ML-DSA by its seed
    /// ([`RegisterRequest::private_key_seed`]). KMIP 3.0.
    ///
    /// > **Warning**: the seed is the private key.
    ///
    /// The key is *Pre-Active*, and does nothing until it is activated: `.active()` makes
    /// it ready to use in this one request.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn register_private_key_seed(
        &mut self,
        algorithm: CryptographicAlgorithm,
        seed: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let made = RegisterRequest::private_key_seed(algorithm, seed, usage);
        Ok(Call::new(self, made.map_err(Error::InvalidRequest)?))
    }

    /// *Import*: the same as
    /// [`register_private_key_seed`](Self::register_private_key_seed), with the
    /// identifier that the key has to have ([`ImportRequest::private_key_seed`]). More
    /// servers take the *Register*.
    ///
    /// > **Warning**: the seed is the private key.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn import_private_key_seed(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        algorithm: CryptographicAlgorithm,
        seed: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, ImportRequest, Self>, Error> {
        let made = ImportRequest::private_key_seed(unique_identifier, algorithm, seed, usage);
        Ok(Call::new(self, made.map_err(Error::InvalidRequest)?))
    }

    /// *Get*: takes the seed of a private key of ML-KEM or ML-DSA out of the server.
    /// `None` is that the server gave the key without it. KMIP 3.0.
    ///
    /// > **Warning**: the seed is the private key: once it is out, the server protects
    /// > it no more. It is erased from memory when it is dropped.
    pub fn get_private_key_seed(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> CallFor<'_, GetRequest, Option<Secret<Vec<u8>>>, Self> {
        let request = GetRequest::private_key_seed(unique_identifier);
        CallFor::new(self, request, |answer| {
            answer.object.private_key_seed().map_err(Error::InvalidResponse)
        })
    }
}

for_both_clients! {
    /// *Get Attributes*: what the server keeps of
    /// [`protected_for`](Call::protected_for), which may be nothing. A server may make the
    /// key and drop what it was told: this is how a program knows. What it says and
    /// cannot be read is in [`unread`](Protection::unread), and does not make the call fail.
    pub fn get_protection(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> CallFor<'_, GetAttributesRequest, Protection, Self> {
        let request = GetAttributesRequest {
            unique_identifier: Some(unique_identifier.into()),
            attribute_references: PROTECTION.map(Into::into).to_vec(),
        };
        let call = CallFor::new(self, request, |answer| {
            let there = |tag: &Tag| answer.unread_attributes.iter().any(|item| item.tag == *tag);
            let mut kept = Protection {
                unread: PROTECTION.into_iter().filter(there).collect(),
                ..Protection::default()
            };
            for attribute in answer.attributes {
                match attribute {
                    Attribute::ProtectionPeriod(period) => kept.period = Some(period),
                    Attribute::ProtectionLevel(level) => kept.level = Some(level),
                    Attribute::QuantumSafe(safe) => kept.quantum_safe = Some(safe),
                    _ => {}
                }
            }
            Ok(kept)
        });
        call.call(|call| call.unreadable_attributes(UnreadableAttributes::Keep))
    }
}

/// The attributes of [`Protection`].
const PROTECTION: [Tag; 3] = [
    Tag::ProtectionPeriod,
    Tag::ProtectionLevel,
    Tag::QuantumSafe,
];

/// What a server keeps of how long and how well an object has to protect
/// (`client.get_protection`). `None` is that it does not say it, unless it is in `unread`. That it says it is not
/// that it does something with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Protection {
    /// *Protection Period*, in seconds. A year of `protected_for` has 31,557,600.
    pub period: Option<u32>,
    /// *Protection Level*.
    pub level: Option<Enumerated<ProtectionLevel>>,
    /// *Quantum Safe*.
    pub quantum_safe: Option<bool>,
    /// Those of the three that the server gave and could not be read, since they are not
    /// of the type that KMIP says. *Get Attributes* has them as they came.
    pub unread: Vec<Tag>,
}

macro_rules! calls_that_protect {
    ($($request:ident),*) => {$(
        impl<C> Call<'_, $request, C> {
            /// Says for how many years, 1 to 136, what the new key protects has to be
            /// safe, and how well, also against a quantum computer: the attributes
            /// *Protection Period*, *Protection Level* and *Quantum Safe*
            /// ([`Attribute::protection`]). Of a pair, of both keys.
            ///
            /// KMIP does not say what the server does with them: it may refuse the key,
            /// which is its error as it came, keep them, or drop them.
            /// `client.get_protection` says what it kept.
            pub fn protected_for(self, years: i32, level: ProtectionLevel) -> Result<Self, Error> {
                let made = Attribute::protection(years, level).map_err(Error::InvalidRequest)?;
                Ok(made.into_iter().fold(self, |call, own| WithAttributes::attribute(call, own)))
            }
        }
    )*};
}

calls_that_protect!(
    CreateRequest,
    CreateKeyPairRequest,
    RegisterRequest,
    DeriveKeyRequest,
    ImportRequest
);
