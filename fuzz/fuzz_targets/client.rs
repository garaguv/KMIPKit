//! The whole client against a hostile server: a call is made and the server
//! answers with the fuzzer's bytes, either as they are or as the payload of
//! a response that is otherwise what the client expects, so that the
//! fuzzer does not have to guess a header to reach the payload. Every call
//! must end in a response or an error; a batch too.
#![no_main]

use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, QueryFunction};
use kmipkit::transport::{Error, Transport};
use kmipkit::{Client, Version, ttlv};
use libfuzzer_sys::fuzz_target;

/// A server that says the same to every request.
struct Hostile {
    answer: Vec<u8>,
    /// Whether the answer is only the payload of the response.
    as_payload: bool,
}

impl Transport for Hostile {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.as_payload {
            return Ok(self.answer.clone());
        }
        let wrapped = || {
            let request = RequestMessage::decode(&ttlv::decode(request).ok()?).ok()?;
            let payload = ttlv::decode(&self.answer).ok()?;
            let version = request.header.version;
            let response = ResponseMessage {
                header: ResponseHeader::new(version, 0),
                batch_items: request
                    .batch_items
                    .iter()
                    .map(|item| {
                        let mut answer =
                            ResponseBatchItem::success(item.operation, payload.children().to_vec());
                        answer.unique_batch_item_id = item.unique_batch_item_id.clone();
                        answer
                    })
                    .collect(),
            };
            ttlv::encode(&response.encode().ok()?).ok()
        };
        Ok(wrapped().unwrap_or_else(|| self.answer.clone()))
    }
}

fuzz_target!(|data: &[u8]| {
    let [choice, call, answer @ ..] = data else {
        return;
    };
    let version = Version::ALL[usize::from(choice & 3) % Version::ALL.len()];
    let server = Hostile {
        answer: answer.to_vec(),
        as_payload: choice & 4 != 0,
    };
    let mut client = Client::over(server, version);
    let id = "id";
    match call % 24 {
        0 => drop(
            client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .map(|create| create.send()),
        ),
        1 => drop(
            client
                .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
                .map(|create| create.send()),
        ),
        2 => drop(client.get(id).send()),
        3 => drop(client.get_attributes(id).send()),
        4 => drop(client.get_attribute_list(id).send()),
        5 => drop(client.locate().send()),
        6 => drop(client.query([QueryFunction::QueryOperations]).send()),
        7 => drop(client.discover_versions().send()),
        8 => drop(client.encrypt(id, &b"data"[..]).send()),
        9 => drop(client.decrypt(id, &b"data"[..]).send()),
        10 => drop(client.sign(id, &b"data"[..]).send()),
        11 => drop(client.mac(id, &b"data"[..]).send()),
        12 => drop(client.rng_retrieve(16).send()),
        13 => drop(client.export(id).send()),
        14 => drop(client.check(id).send()),
        15 => drop(client.re_key(id).send()),
        16 => drop(client.activate(id).send()),
        17 => drop(client.destroy(id).send()),
        18 => drop(client.poll(&b"later"[..]).send()),
        19 => drop(client.query_asynchronous_requests().send()),
        20 => drop(client.get_constraints().send()),
        21 => drop(client.validate().send()),
        22 => drop(client.login().send()),
        _ => {
            let Ok(create) = client.create_aes_key(256, KeyPurpose::Encrypt) else {
                return;
            };
            let create = create.into_request();
            let get = client.get(id).into_request();
            let mut batch = client.batch();
            let (Ok(created), Ok(read)) = (batch.add(&create), batch.add(&get)) else {
                return;
            };
            if let Ok(results) = batch.send() {
                let _ = results.get(&created);
                let _ = results.get(&read);
            }
        }
    }
});
