//! What the calls that programs use most need of a server ([`server`]): AES-GCM
//! and ChaCha20-Poly1305, HKDF and PBKDF2 for real, a key that comes wrapped, a
//! certificate for a request, and what *Query* says of post-quantum
//! cryptography; and the ways in which a server does each of them badly.

use kmipkit::protocol::operations::{
    CapabilityInformation, DeriveKeyRequest, DeriveKeyResponse, ProfileInformation,
};
use kmipkit::spec::{CryptographicUsageMask, DerivationMethod, HashingAlgorithm, ProfileName};
use openssl::error::ErrorStack;
use openssl::pkey::Id;
use openssl::pkey_ctx::PkeyCtx;

use super::jose::{md, refused};
use super::*;

/// What a server of these leaves out of its answer to *Encrypt*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeavesOut {
    Iv,
    Tag,
    /// The end of the tag.
    HalfTheTag,
    /// The *Data* of a *Decrypt*.
    Decrypted,
}

/// What a server that does not keep how long a key has to protect does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoProtection {
    Dropped,
    Refused,
}

/// A server that does all of it, and then what each of `words` says, which are
/// separated by commas: `plain` (nothing), `3.0` (it speaks KMIP 3.0, and 2.1 if
/// it is not said), `no-iv`, `no-tag`, `half-tag`, `no-data`, `in-clear`,
/// `another-key` and `another-way` (it wraps a key so), `one-alone` (a *Locate* gives one object at
/// most, and says how many there are), `none-given` (it gives none), `safe` and
/// `not-safe` (what it says of itself), `profile` (it says it with the profile),
/// `drops-protection` and `refuses-protection` (how long a key has to protect),
/// `another-type` (it says the *Protection Period* as a *Long Integer*),
/// `post-quantum` (its keys are post-quantum too, `post_quantum.rs`, and it speaks KMIP
/// 3.0).
pub fn server(words: &str) -> FakeServer {
    let version = match words
        .split(',')
        .any(|word| matches!(word, "3.0" | "post-quantum"))
    {
        true => Version::V3_0,
        false => Version::V2_1,
    };
    let mut server = FakeServer::new(&[version]);
    (server.computes, server.issues) = (true, true);
    server.derives = true;
    server.sends_unreadable_attribute = false;
    server.moves = moving::Moves::ExportAndImport;
    (server.repeats_names, server.keeps_identifiers) = (true, true);
    for word in words.split(',') {
        match word {
            "plain" | "3.0" => {}
            "post-quantum" => server.post_quantum = true,
            "no-iv" => server.leaves_out = Some(LeavesOut::Iv),
            "no-tag" => server.leaves_out = Some(LeavesOut::Tag),
            "half-tag" => server.leaves_out = Some(LeavesOut::HalfTheTag),
            "no-data" => server.leaves_out = Some(LeavesOut::Decrypted),
            "in-clear" => server.wraps = wrapping::Wraps::InClear,
            "another-key" => server.wraps = wrapping::Wraps::WithAnotherKey,
            "another-way" => server.wraps = wrapping::Wraps::AnotherWay,
            "one-alone" => server.longest_page = 1,
            "none-given" => server.longest_page = 0,
            "safe" => server.quantum_safe = Some(true),
            "not-safe" => server.quantum_safe = Some(false),
            "drops-protection" => server.protection = Some(NoProtection::Dropped),
            "refuses-protection" => server.protection = Some(NoProtection::Refused),
            "another-type" => server.garbles = vec![Tag::ProtectionPeriod],
            "profile" => server.quantum_safe_profile = true,
            _ => panic!("no server of the shortcuts is {word}"),
        }
    }
    server
}

impl FakeServer {
    /// What it says of post-quantum cryptography, to who asks.
    pub(super) fn says_quantum_safe(&self, response: &mut QueryResponse, asked: [bool; 2]) {
        let [capabilities, profiles] = asked;
        if capabilities && self.quantum_safe.is_some() {
            response.capability_information = vec![CapabilityInformation {
                quantum_safe_capability: self.quantum_safe,
                ..CapabilityInformation::default()
            }];
        }
        if profiles && self.quantum_safe_profile {
            response.profile_information = vec![ProfileInformation {
                profile_name: ProfileName::QuantumSafeServer.into(),
                profile_version: None,
                server_uri: None,
                server_port: None,
            }];
        }
    }

    /// How long the new key has to protect, dropped or refused.
    pub(super) fn protects(&self, attributes: &mut Vec<Attribute>) -> Result<(), Failure> {
        let says = |attribute: &Attribute| {
            matches!(
                attribute,
                Attribute::ProtectionPeriod(_)
                    | Attribute::ProtectionLevel(_)
                    | Attribute::QuantumSafe(_)
            )
        };
        match self.protection {
            Some(NoProtection::Refused) if attributes.iter().any(says) => {
                Err((ResultReason::GeneralFailure, "not so safe".into()))
            }
            Some(NoProtection::Dropped) => {
                attributes.retain(|attribute| !says(attribute));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// An answer to *Encrypt* without what this server leaves out.
    pub(super) fn left_out(&self, mut answer: EncryptResponse) -> EncryptResponse {
        match self.leaves_out {
            Some(LeavesOut::Iv) => answer.iv_counter_nonce = None,
            Some(LeavesOut::Tag) => answer.authenticated_encryption_tag = None,
            Some(LeavesOut::HalfTheTag) => {
                let tag = answer.authenticated_encryption_tag.as_mut();
                tag.expect("an authenticated encryption").truncate(8);
            }
            Some(LeavesOut::Decrypted) | None => {}
        }
        answer
    }

    /// *Derive Key* with HKDF (RFC 5869) and PBKDF2 (RFC 8018), from one object.
    pub(super) fn derive_key(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DeriveKeyRequest::decode(fields, version).map_err(invalid)?;
        let field = |why: &str| (ResultReason::InvalidField, why.to_string());
        let [from] = &request.unique_identifiers[..] else {
            return Err(field("one object to derive from"));
        };
        let id = self.target(Some(from.clone()))?;
        let secret = self.usable(&id, CryptographicUsageMask::DERIVE_KEY)?;
        let bits = length_of(&request.attributes)
            .filter(|bits| *bits > 0 && bits % 8 == 0)
            .ok_or_else(|| field("the Cryptographic Length is missing"))?;
        let algorithm = algorithm_of(&request.attributes)
            .ok_or_else(|| field("the Cryptographic Algorithm is missing"))?;
        let mut key = vec![0; bits as usize / 8];
        let given = request.derivation_parameters;
        let hash = (given.cryptographic_parameters)
            .and_then(|parameters| parameters.hashing_algorithm?.known());
        let salt = given.salt.unwrap_or_default();
        let data: Vec<u8> = given
            .derivation_data
            .iter()
            .flat_map(|d| d.to_vec())
            .collect();
        match request.derivation_method.known() {
            Some(DerivationMethod::Hkdf) => {
                let hash = hash.unwrap_or(HashingAlgorithm::Sha256);
                let derive = |out: &mut [u8]| -> Result<usize, ErrorStack> {
                    let mut context = PkeyCtx::new_id(Id::HKDF)?;
                    context.derive_init()?;
                    context.set_hkdf_md(md(hash))?;
                    context.set_hkdf_key(&secret)?;
                    context.set_hkdf_salt(&salt)?;
                    context.add_hkdf_info(&data)?;
                    context.derive(Some(out))
                };
                derive(&mut key).map_err(refused)?;
            }
            Some(DerivationMethod::Pbkdf2) => {
                if !data.is_empty() {
                    return Err(field("a password and Derivation Data"));
                }
                let rounds = (given.iteration_count).filter(|count| *count > 0);
                let rounds = rounds.ok_or_else(|| field("the Iteration Count is missing"))?;
                if salt.is_empty() {
                    return Err(field("the Salt is missing"));
                }
                // SHA-1 if it is not said (RFC 8018).
                let hash = md(hash.unwrap_or(HashingAlgorithm::Sha1));
                let hash = openssl::hash::MessageDigest::from_nid(hash.type_()).expect("a digest");
                openssl::pkcs5::pbkdf2_hmac(&secret, &salt, rounds as usize, hash, &mut key)
                    .map_err(refused)?;
            }
            _ => return Err(field("only HKDF and PBKDF2")),
        }
        self.free(&request.attributes, "")?;
        let key = KeyBlock::raw(key, algorithm, bits);
        let id = self.store(ManagedObject::SymmetricKey(key), request.attributes);
        let response = DeriveKeyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }
}
