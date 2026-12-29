//! An answer of the server that arrived whole and could not be read, kept
//! for whoever must see what the server sent.

use std::fmt::{self, Write as _};

use super::Encoding;
use crate::Secret;

/// The start of an answer of the server that arrived whole and could not be
/// read: TTLV that is not valid ([`Error::Decode`](crate::Error::Decode)), or
/// JSON or XML that is not KMIP in that encoding
/// ([`Error::DecodeText`](crate::Error::DecodeText)). The error of a call
/// has one only if the call was told to keep it
/// ([`ClientBuilder::keep_unread_answer`](crate::client::ClientBuilder::keep_unread_answer)),
/// and only as many bytes as it was told.
///
/// **It can hold secrets.** The answer is the server's message as it
/// arrived, with every key, password and plaintext in it, which nothing
/// hides: keep it only while finding out why a server's answer is not read,
/// and do not write it to a log that others read. It is erased from memory
/// when dropped, like a [`Secret`]; a copy taken out of it
/// ([`bytes`](UnreadAnswer::bytes)`.to_vec()`) is the caller's to erase.
///
/// Neither `Debug` nor the `Display` of the error shows it: `Debug` gives
/// its encoding and sizes only, and the trace, the hint and the message of
/// the error never have it. Only its methods give what it holds.
///
/// ```
/// use kmipkit::client::UnreadAnswer;
///
/// // The most a call keeps, whatever it is told: 1 MiB.
/// assert_eq!(UnreadAnswer::MAX, 1 << 20);
/// ```
#[derive(Clone)]
pub struct UnreadAnswer {
    encoding: Encoding,
    /// The first bytes of the answer, as many as were to be kept.
    bytes: Secret<Vec<u8>>,
    /// The length of the whole answer.
    length: usize,
}

impl UnreadAnswer {
    /// The most bytes of an answer that are kept, whatever a call is told:
    /// 1 MiB. A larger limit keeps this much.
    pub const MAX: usize = 1 << 20;

    /// The start of `answer`, up to [`MAX`](UnreadAnswer::MAX) bytes, for a
    /// [`Transport`](super::Transport) of a program's own to put in the
    /// [`transport::Error::DecodeText`](super::Error::DecodeText) of an
    /// answer it could not read, as the transports of the library do. The
    /// bytes are copied: `answer` is the caller's to erase. A client keeps
    /// them only if it was told to, and as many as it was told.
    pub fn new(encoding: Encoding, answer: &[u8]) -> UnreadAnswer {
        UnreadAnswer::keep(encoding, answer, UnreadAnswer::MAX).expect("the maximum is not 0")
    }

    /// The first `limit` bytes of `answer` (never more than
    /// [`MAX`](UnreadAnswer::MAX)), or `None` if `limit` is 0. They are
    /// copied: `answer` is the caller's to erase.
    pub(crate) fn keep(encoding: Encoding, answer: &[u8], limit: usize) -> Option<UnreadAnswer> {
        let kept = answer.len().min(limit).min(UnreadAnswer::MAX);
        (limit > 0).then(|| UnreadAnswer {
            encoding,
            bytes: Secret::from(&answer[..kept]),
            length: answer.len(),
        })
    }

    /// The same answer with no more than `limit` bytes kept, or `None` if
    /// `limit` is 0. What is let go is erased.
    pub(crate) fn within(self, limit: usize) -> Option<UnreadAnswer> {
        if limit > 0 && limit >= self.bytes.len() {
            return Some(self);
        }
        UnreadAnswer::keep(self.encoding, &self.bytes[..limit], limit).map(|kept| UnreadAnswer {
            length: self.length,
            ..kept
        })
    }

    /// The encoding of the connection the answer arrived on.
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// The first bytes of the answer, exactly as they arrived: the whole of
    /// it unless [`is_truncated`](UnreadAnswer::is_truncated).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The length of the whole answer, in bytes, of which
    /// [`bytes`](UnreadAnswer::bytes) is the start.
    pub fn length(&self) -> usize {
        self.length
    }

    /// Whether only the start of the answer was kept: it was longer than the
    /// limit the call was given.
    pub fn is_truncated(&self) -> bool {
        self.bytes.len() < self.length
    }

    /// The answer as text for a person: JSON and XML as they are (a byte
    /// that is not UTF-8, and a zero, which a text of C ends at, become
    /// U+FFFD), TTLV in hexadecimal (`42007B01...`).
    /// If only its start was kept, a line at the end says so:
    /// `[truncated: 64 of 1500 bytes kept]`.
    ///
    /// ```
    /// # use kmipkit::client::UnreadAnswer;
    /// # fn example(answer: &UnreadAnswer) {
    /// // For a person diagnosing a server, never for a log others read.
    /// eprintln!("the server answered:\n{}", answer.text().as_str());
    /// # }
    /// ```
    pub fn text(&self) -> Secret<String> {
        // Written once into a string of its final size: a string that grows
        // leaves copies behind.
        let marker = self.is_truncated().then(|| {
            format!(
                "\n[truncated: {} of {} bytes kept]",
                self.bytes.len(),
                self.length
            )
        });
        let marker = marker.unwrap_or_default();
        let room = match self.encoding {
            Encoding::Ttlv => 2 * self.bytes.len(),
            // A byte that is not UTF-8, or a zero, becomes three.
            Encoding::Json | Encoding::Xml => 3 * self.bytes.len(),
        };
        let mut secret = Secret::new(String::with_capacity(room + marker.len()));
        // Reserved whole above: the text never grows past it.
        let text = secret.value_mut();
        match self.encoding {
            Encoding::Ttlv => {
                for byte in self.bytes.iter() {
                    let _ = write!(text, "{byte:02X}");
                }
            }
            Encoding::Json | Encoding::Xml => {
                for chunk in self.bytes.utf8_chunks() {
                    let without = |c| {
                        if c == '\0' {
                            char::REPLACEMENT_CHARACTER
                        } else {
                            c
                        }
                    };
                    text.extend(chunk.valid().chars().map(without));
                    if !chunk.invalid().is_empty() {
                        text.push(char::REPLACEMENT_CHARACTER);
                    }
                }
            }
        }
        text.push_str(&marker);
        secret
    }
}

/// Its encoding and sizes: never what it holds.
impl fmt::Debug for UnreadAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnreadAnswer")
            .field("encoding", &self.encoding)
            .field("length", &self.length)
            .field("kept", &self.bytes.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_kept_without_a_limit_and_never_more_than_the_maximum() {
        assert!(UnreadAnswer::keep(Encoding::Json, b"{}", 0).is_none());
        let whole = UnreadAnswer::keep(Encoding::Json, b"{\"a\":1}", 100).unwrap();
        assert_eq!(whole.bytes(), b"{\"a\":1}");
        assert!(!whole.is_truncated());
        assert_eq!(whole.text().as_str(), "{\"a\":1}");

        let large = vec![b' '; UnreadAnswer::MAX + 10];
        let capped = UnreadAnswer::keep(Encoding::Xml, &large, usize::MAX).unwrap();
        assert_eq!(capped.bytes().len(), UnreadAnswer::MAX);
        assert_eq!(capped.length(), UnreadAnswer::MAX + 10);
    }

    #[test]
    fn a_truncated_answer_says_so_and_ttlv_is_hexadecimal() {
        let start = UnreadAnswer::keep(Encoding::Json, b"{\"secret\":\"x\"}", 4).unwrap();
        assert_eq!(start.bytes(), b"{\"se");
        assert!(start.is_truncated());
        assert_eq!(
            start.text().as_str(),
            "{\"se\n[truncated: 4 of 14 bytes kept]"
        );
        let ttlv = UnreadAnswer::keep(Encoding::Ttlv, &[0x42, 0x00, 0x7B, 0x01], 8).unwrap();
        assert_eq!(ttlv.text().as_str(), "42007B01");
        let broken = UnreadAnswer::keep(Encoding::Xml, b"<A>\xFF</A>", 8).unwrap();
        assert_eq!(broken.text().as_str(), "<A>\u{FFFD}</A>");
        let zeros = UnreadAnswer::keep(Encoding::Json, b"\0{\0}\0", 8).unwrap();
        assert_eq!(zeros.text().as_str(), "\u{FFFD}{\u{FFFD}}\u{FFFD}");

        let fewer = start.within(2).unwrap();
        assert_eq!((fewer.bytes(), fewer.length()), (&b"{\""[..], 14));
        assert!(fewer.within(0).is_none());
        let empty = UnreadAnswer::new(Encoding::Json, b"");
        assert!(empty.within(0).is_none());
    }

    #[test]
    fn debug_shows_the_sizes_only() {
        let answer = UnreadAnswer::keep(Encoding::Json, b"{\"password\":\"hunter2\"}", 9).unwrap();
        let debug = format!("{answer:?}");
        assert_eq!(
            debug,
            "UnreadAnswer { encoding: Json, length: 22, kept: 9, bytes: <redacted> }"
        );
    }
}
