//! What a server does with the parts of a split key and with a chain of
//! certificates, if [`FakeServer::keeps`]: *Create Split Key* and *Join Split
//! Key* by XOR, and *Validate* by the dates alone.

use kmipkit::Version;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SplitKey};
use kmipkit::protocol::operations::{
    CreateSplitKeyRequest, CreateSplitKeyResponse, JoinSplitKeyRequest, JoinSplitKeyResponse,
    Payload, ValidateRequest, ValidateResponse,
};
use kmipkit::spec::{CryptographicAlgorithm, ResultReason, SplitKeyMethod, ValidityIndicator};
use kmipkit::ttlv::Ttlv;
use openssl::asn1::Asn1Time;
use openssl::x509::X509;

use super::{Failure, FakeServer, invalid, length_of, real, today};

fn xor(one: &[u8], other: &[u8]) -> Vec<u8> {
    one.iter().zip(other).map(|(a, b)| a ^ b).collect()
}

impl FakeServer {
    pub(super) fn split(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateSplitKeyRequest::decode(fields, version).map_err(invalid)?;
        let parts = request.split_key_parts;
        if request.split_key_method != SplitKeyMethod::Xor || parts != request.split_key_threshold {
            let why = "this server only splits by XOR";
            return Err((ResultReason::BadCryptographicParameters, why.into()));
        }
        let mut last = match request.unique_identifier {
            Some(id) => {
                let id = self.target(Some(id))?;
                let key = self.object(&id)?.object.key_bytes().map(<[u8]>::to_vec);
                key.ok_or((ResultReason::InvalidObjectType, format!("{id} is no key")))?
            }
            None => real::random_key(length_of(&request.attributes).unwrap_or(256)),
        };
        let length = last.len() as i32 * 8;
        let mut ids = Vec::new();
        for part in 1..=parts {
            let bytes = match part == parts {
                true => last.clone(),
                false => real::random_key(length),
            };
            last = xor(&last, &bytes);
            let split = SplitKey {
                split_key_parts: parts,
                key_part_identifier: part,
                split_key_threshold: parts,
                split_key_method: SplitKeyMethod::Xor.into(),
                prime_field_size: None,
                key_block: KeyBlock::raw(bytes, CryptographicAlgorithm::Aes, length),
            };
            let object = ManagedObject::SplitKey(split);
            ids.push(self.store(object, request.attributes.clone()).into());
        }
        let response = CreateSplitKeyResponse {
            unique_identifiers: ids,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn join(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = JoinSplitKeyRequest::decode(fields, version).map_err(invalid)?;
        let mut key = Vec::new();
        for id in &request.unique_identifiers {
            let id = self.target(Some(id.clone()))?;
            let ManagedObject::SplitKey(part) = &self.object(&id)?.object else {
                return Err((ResultReason::InvalidObjectType, format!("{id} is no part")));
            };
            if part.split_key_threshold as usize > request.unique_identifiers.len() {
                return Err((ResultReason::InvalidField, "parts are missing".into()));
            }
            let bytes = part
                .key_block
                .key_material()
                .map(|material| match material {
                    kmipkit::protocol::objects::KeyMaterial::Bytes(bytes) => bytes.to_vec(),
                    _ => Vec::new(),
                });
            let bytes = bytes.unwrap_or_default();
            key = match key.is_empty() {
                true => bytes,
                false => xor(&key, &bytes),
            };
        }
        let length = key.len() as i32 * 8;
        let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, length);
        let attributes = request.attributes.unwrap_or_default();
        let id = self.store(ManagedObject::SymmetricKey(key), attributes);
        let response = JoinSplitKeyResponse {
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

    pub(super) fn validate(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = ValidateRequest::decode(fields, version).map_err(invalid)?;
        let mut all: Vec<Vec<u8>> = (request.certificates.into_iter())
            .map(|its| its.certificate_value)
            .collect();
        for id in request.unique_identifiers {
            let id = self.target(Some(id))?;
            let ManagedObject::Certificate(its) = &self.object(&id)?.object else {
                let why = format!("{id} is not a certificate");
                return Err((ResultReason::InvalidObjectType, why));
            };
            all.push(its.certificate_value.clone());
        }
        let at = Asn1Time::from_unix(request.validity_date.unwrap_or_else(today)).unwrap();
        let valid = all.iter().all(|der| {
            X509::from_der(der).is_ok_and(|one| one.not_before() <= at && one.not_after() >= at)
        });
        let response = ValidateResponse {
            validity_indicator: match valid {
                true => ValidityIndicator::Valid,
                false => ValidityIndicator::Invalid,
            }
            .into(),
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
