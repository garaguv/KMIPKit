//! What the fake server does if it is told to ([`FakeServer::hashes`] and
//! [`FakeServer::streams`]): MAC (HMAC-SHA-256), MAC Verify, Hash, RNG Retrieve
//! and RNG Seed, of which it uses half; and data in several parts (KMIP 2.1
//! §6.1), of which it gives what an Encrypt has so far with each part, and the
//! rest at the end.

use super::*;

/// An operation in several parts that has not ended: the fields of its first
/// request, its data so far and how many bytes it has answered with.
pub(super) struct Stream {
    fields: Vec<Ttlv>,
    data: Vec<u8>,
    given: usize,
}

fn bytes(fields: &[Ttlv], tag: Tag) -> Option<Vec<u8>> {
    let field = fields.iter().find(|field| field.tag == tag)?;
    match &field.value {
        Value::ByteString(bytes) => Some(bytes.clone()),
        _ => None,
    }
}

fn field(tag: Tag, bytes: Vec<u8>) -> Ttlv {
    Ttlv::new(tag, Value::ByteString(bytes))
}

impl FakeServer {
    /// Every stream that has not ended is of nothing from now on.
    pub fn forget_streams(&mut self) {
        self.parts.clear();
    }

    /// The answer to a request that is a part of several; `None` if it is not.
    pub(super) fn part(
        &mut self,
        item: &RequestBatchItem,
        version: Version,
    ) -> Option<ResponseBatchItem> {
        let fields = &item.payload;
        let says = |tag: Tag| fields.iter().any(|field| field.tag == tag);
        let id = match bytes(fields, Tag::CorrelationValue) {
            Some(id) => id,
            None if says(Tag::InitIndicator) => {
                let id = vec![self.parts.len() as u8 + 1];
                let own = |field: &&Ttlv| field.tag != Tag::Data && field.tag != Tag::InitIndicator;
                let stream = Stream {
                    fields: fields.iter().filter(own).cloned().collect(),
                    data: Vec::new(),
                    given: 0,
                };
                self.parts.insert(id.clone(), stream);
                id
            }
            None => return None,
        };
        let Some(mut stream) = self.parts.remove(&id) else {
            let why = (ResultReason::InvalidCorrelationValue, "of nothing".into());
            return Some(failure(item.operation.known(), why));
        };
        stream
            .data
            .extend(bytes(fields, Tag::Data).unwrap_or_default());
        let last = says(Tag::FinalIndicator);
        if !last && item.operation != Operation::Encrypt {
            self.parts.insert(id.clone(), stream);
            let payload = vec![field(Tag::CorrelationValue, id)];
            return Some(ResponseBatchItem::success(item.operation, payload));
        }
        let mut whole = item.clone();
        whole.payload = stream.fields.clone();
        // Where KMIP has it: after the parameters.
        let after = |field: &Ttlv| {
            field.tag == Tag::UniqueIdentifier || field.tag == Tag::CryptographicParameters
        };
        let at = whole
            .payload
            .iter()
            .take_while(|field| after(field))
            .count();
        whole
            .payload
            .insert(at, field(Tag::Data, stream.data.clone()));
        let mut answer = self.answer_to(&whole, version);
        if let (Some(payload), true) = (&mut answer.payload, item.operation == Operation::Encrypt) {
            if let Some(mut data) = bytes(payload, Tag::Data) {
                // Of a cipher with padding, that is of the end: only the whole blocks.
                if !last && data.len() > stream.data.len() {
                    data.truncate(stream.data.len() / 16 * 16);
                }
                payload.retain(|field| field.tag != Tag::Data);
                payload.insert(1, field(Tag::Data, data[stream.given..].to_vec()));
                stream.given = data.len();
            }
            if !last {
                let end = |field: &Ttlv| {
                    field.tag != Tag::IvCounterNonce && field.tag != Tag::AuthenticatedEncryptionTag
                };
                payload.retain(end);
                payload.push(field(Tag::CorrelationValue, id.clone()));
                self.parts.insert(id, stream);
            }
        }
        Some(answer)
    }

    pub(super) fn hash(
        &mut self,
        operation: Operation,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let data = bytes(fields, Tag::Data).unwrap_or_default();
        if operation == Operation::Hash {
            let request = HashRequest::decode(fields, version).map_err(invalid)?;
            let hash = request.cryptographic_parameters.hashing_algorithm;
            let hash = hash.and_then(|hash| hash.known());
            let digest = jose::digest(hash.unwrap_or(spec::HashingAlgorithm::Sha256));
            let digest = openssl::hash::hash(digest, &data).map_err(jose::refused)?;
            return Ok(vec![field(Tag::Data, digest.to_vec())]);
        }
        if operation == Operation::RngRetrieve {
            let length = fields.iter().find_map(|field| match field.value {
                Value::Integer(length) => Some(length),
                _ => None,
            });
            let data = real::random_key(length.unwrap_or_default() * 8);
            return Ok(vec![field(Tag::Data, data)]);
        }
        if operation == Operation::RngSeed {
            let used = Value::Integer(data.len() as i32 / 2);
            return Ok(vec![Ttlv::new(Tag::DataLength, used)]);
        }
        let id = fields
            .iter()
            .find(|field| field.tag == Tag::UniqueIdentifier);
        let id = id.cloned().ok_or_else(|| not_found("a key"))?;
        let name = match &id.value {
            Value::TextString(name) | Value::Identifier(name) => name.clone(),
            _ => return Err(not_found("a key")),
        };
        let code = post_quantum::hmac(self.active(&name)?, &data);
        Ok(vec![
            id,
            match operation {
                Operation::Mac => field(Tag::MacData, code),
                _ => {
                    let validity = match bytes(fields, Tag::MacData) == Some(code) {
                        true => spec::ValidityIndicator::Valid,
                        false => spec::ValidityIndicator::Invalid,
                    };
                    let validity = Enumerated::from(validity).value();
                    Ttlv::new(Tag::ValidityIndicator, Value::Enumeration(validity))
                }
            },
        ])
    }
}
