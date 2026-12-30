//! A server whose answers a test changes: for what no server should say.

use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::spec::{Operation, Tag};
use kmipkit::transport::{Error, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};

/// A transport, usually the fake server, whose every answer the function changes.
pub struct Changed<T, F>(pub T, pub F);

impl<T, F> Transport for Changed<T, F>
where
    T: Transport,
    F: FnMut(&RequestMessage, &mut ResponseMessage) + Send + Sync,
{
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let answer = self.0.exchange(request)?;
        let asked = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let mut answer = ResponseMessage::decode(&ttlv::decode(&answer).unwrap()).unwrap();
        (self.1)(&asked, &mut answer);
        Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
    }
}

/// The fields of the answer to `operation`, if it is that.
pub fn fields_of(answer: &mut ResponseMessage, operation: Operation) -> Option<&mut Vec<Ttlv>> {
    let item = &mut answer.batch_items[0];
    match item.operation {
        Some(own) if own == operation => item.payload.as_mut(),
        _ => None,
    }
}

/// The first item of the tag `tag` in `items`, however deep.
pub fn find(items: &mut [Ttlv], tag: Tag) -> Option<&mut Ttlv> {
    items.iter_mut().find_map(|item| {
        if item.tag == tag {
            return Some(item);
        }
        match &mut item.value {
            Value::Structure(children) => find(children, tag),
            _ => None,
        }
    })
}
