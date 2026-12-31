//! The server's response as it arrived, kept beside the typed response.

use std::fmt;
use std::sync::Arc;

use crate::Secret;

/// A whole response message as the server sent it: header and every batch
/// item, in one encoding.
///
/// Every response type has three, one per encoding: the fields `raw_ttlv`,
/// `raw_json` and `raw_xml`. The client fills the one of the encoding the
/// connection uses, with exactly the bytes received, and leaves the other
/// two empty. They are there for what the typed fields do not give: logging
/// or storing what the server said, reading the message header, or looking
/// at an item this library has no field for.
///
/// - The responses of a batch share one message, so they have the same
///   `Raw` (it is shared, not copied).
/// - A response can carry a key, so the bytes are erased from memory when
///   the last response that holds them is dropped, like a [`Secret`];
///   `Debug` shows only their length.
/// - It is where a response came from, not part of what it says: two
///   responses with the same fields are equal whatever their raw messages,
///   and encoding a response ignores them. A response built in code has
///   them empty ([`Raw::default`]).
///
/// ```no_run
/// # fn example(client: &mut kmipkit::Client) -> Result<(), Box<dyn std::error::Error>> {
/// use kmipkit::protocol::operations::KeyPurpose;
///
/// let created = client.create_aes_key(256, KeyPurpose::Encrypt)?.send()?;
/// // Over TTLV, the default:
/// let message = kmipkit::ttlv::decode(created.raw_ttlv.bytes())?;
/// // Over JSON or XML, the text the server wrote:
/// if let Some(text) = created.raw_json.text() {
///     println!("{text}");
/// }
/// # let _ = message;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Raw(Arc<Secret<Vec<u8>>>);

impl Raw {
    /// Takes the bytes of a response message.
    pub fn new(message: impl Into<Secret<Vec<u8>>>) -> Raw {
        Raw(Arc::new(message.into()))
    }

    /// The message. Empty if the response did not arrive in this encoding,
    /// or did not come from a server.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The message as text, for the JSON and XML ones. `None` if there is
    /// no message or it is not text (a TTLV one).
    pub fn text(&self) -> Option<&str> {
        match std::str::from_utf8(&self.0) {
            Ok(text) if !text.is_empty() => Some(text),
            _ => None,
        }
    }

    /// Whether there is no message in this encoding.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialEq for Raw {
    /// Always true: see the type's documentation.
    fn eq(&self, _other: &Raw) -> bool {
        true
    }
}

impl Eq for Raw {}

impl fmt::Debug for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Raw({} bytes)", self.0.len())
    }
}

/// The three raw messages of a response: what the `raw_ttlv`, `raw_json`
/// and `raw_xml` fields are set from.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct RawMessages {
    /// The message in TTLV.
    pub ttlv: Raw,
    /// The message in JSON.
    pub json: Raw,
    /// The message in XML.
    pub xml: Raw,
}

made! { RawMessages }
