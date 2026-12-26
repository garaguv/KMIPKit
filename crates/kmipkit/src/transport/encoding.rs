//! The three encodings of a KMIP message and where a text message ends.
//!
//! A [`Transport`](super::Transport) is given, and returns, messages in TTLV:
//! the encoding the rest of the library works in. A transport set to another
//! [`Encoding`] translates on the way out and on the way back, with
//! [`codec`](crate::codec), so that nothing above it changes.

use std::io::{self, BufRead, Read};

use zeroize::{Zeroize, Zeroizing};

use super::{Error, Received, UnreadAnswer};
use crate::codec::{self, Naming};
use crate::ttlv::{self, Limits};

/// How messages are written on the connection. Every KMIP server speaks TTLV;
/// JSON and XML are optional profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Encoding {
    /// The binary encoding of the specification (*Message Encoding*).
    #[default]
    Ttlv,
    /// The JSON encoding of the KMIP profiles (*JSON Profiles*).
    Json,
    /// The XML encoding of the KMIP profiles (*XML Profiles*).
    Xml,
}

impl Encoding {
    /// The name of this encoding in messages for people: `TTLV`, `JSON`,
    /// `XML`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Encoding::Ttlv => "TTLV",
            Encoding::Json => "JSON",
            Encoding::Xml => "XML",
        }
    }

    /// The HTTP `Content-Type` of a message in this encoding (*HTTPS
    /// Profiles*).
    pub fn content_type(self) -> &'static str {
        match self {
            Encoding::Ttlv => "application/octet-stream",
            Encoding::Json => "application/json",
            Encoding::Xml => "text/xml",
        }
    }

    /// Writes a TTLV message in this encoding.
    ///
    /// The result is erased when dropped: it holds whatever secrets the
    /// message does.
    ///
    /// `names` says how the items of vendors are written in JSON and XML.
    /// The limits of the connection are about what is received, not this.
    #[doc(hidden)]
    pub fn write(self, message: &[u8], names: &Naming) -> Result<Zeroizing<Vec<u8>>, Error> {
        let name = self.name();
        let text = |encode: fn(&ttlv::Ttlv, &Naming) -> Result<String, codec::Error>| {
            let unwritable = |error: &dyn std::fmt::Display| {
                Error::Encoding(super::with_detail(
                    format!("{name} cannot hold it as it is"),
                    error,
                ))
            };
            let limits = Limits {
                max_message_size: usize::MAX,
                ..Limits::default()
            };
            let tree = ttlv::decode_with(message, &limits).map_err(|e| unwritable(&e))?;
            crate::logging::log_line!(
                trace,
                crate::logging::TRANSPORT,
                "writing {} bytes of TTLV in {name}",
                message.len()
            );
            let text = encode(&tree, names).map_err(|e| unwritable(&e))?;
            Ok(Zeroizing::new(text.into_bytes()))
        };
        match self {
            Encoding::Ttlv => Ok(Zeroizing::new(message.to_vec())),
            Encoding::Json => text(codec::json::encode_naming),
            Encoding::Xml => text(codec::xml::encode_naming),
        }
    }

    /// Reads a message in this encoding and returns it in TTLV.
    /// The text of a JSON or XML message is erased here; the TTLV returned
    /// is the caller's to erase.
    #[doc(hidden)]
    pub fn read(
        self,
        message: Zeroizing<Vec<u8>>,
        limits: &Limits,
        names: &Naming,
    ) -> Result<Vec<u8>, Error> {
        // What the other end sent is not kept in the error: it is a request
        // of the server, which no setting of a client is about.
        let received =
            self.read_keeping_text(message, limits, names)
                .map_err(|error| match error {
                    Error::DecodeText {
                        encoding, error, ..
                    } => Error::DecodeText {
                        encoding,
                        error,
                        answer: None,
                    },
                    error => error,
                })?;
        drop(received.text.map(|(_, text)| Zeroizing::new(text)));
        Ok(received.ttlv)
    }

    /// Like [`Encoding::read`], also returning the text of a JSON or XML
    /// message. It is erased here only if it cannot be read; then its start,
    /// up to [`UnreadAnswer::MAX`](super::UnreadAnswer::MAX) bytes, is in
    /// the error, for the client to keep or erase as its setting says.
    #[doc(hidden)]
    pub fn read_keeping_text(
        self,
        mut message: Zeroizing<Vec<u8>>,
        limits: &Limits,
        names: &Naming,
    ) -> Result<Received, Error> {
        type Decode = fn(&str, &Limits, &Naming) -> Result<ttlv::Ttlv, codec::Error>;
        let decode: Decode = match self {
            Encoding::Ttlv => {
                // The buffer moves to the caller, who erases it.
                return Ok(Received {
                    ttlv: std::mem::take(&mut *message),
                    text: None,
                });
            }
            Encoding::Json => codec::json::decode_naming,
            Encoding::Xml => codec::xml::decode_naming,
        };
        crate::logging::log_line!(
            trace,
            crate::logging::TRANSPORT,
            "reading {} bytes of {} into TTLV",
            message.len(),
            self.name()
        );
        // The message arrived whole: what fails here is what it says, not
        // the exchange.
        let invalid = |error: codec::Error| Error::DecodeText {
            encoding: self,
            error,
            answer: Some(UnreadAnswer::new(self, &message)),
        };
        let whole = |message: String| codec::Error {
            path: String::new(),
            message,
        };
        let text =
            std::str::from_utf8(&message).map_err(|e| invalid(whole(format!("not UTF-8: {e}"))))?;
        let tree = decode(text, limits, names).map_err(invalid)?;
        // The limits that read it: the default's 64 levels would refuse a
        // message the limits allow.
        let ttlv = ttlv::encode_within(&tree, limits).map_err(|e| invalid(whole(e.to_string())))?;
        Ok(Received {
            ttlv,
            text: Some((self, std::mem::take(&mut *message))),
        })
    }

    /// The error of a message of `len` bytes that was not even read, for
    /// `limits` allow fewer.
    #[doc(hidden)]
    pub fn over_limit(self, len: usize, limits: &Limits) -> Error {
        Error::DecodeText {
            encoding: self,
            error: codec::Error {
                path: String::new(),
                message: format!(
                    "a message of {len} bytes is larger than {} bytes",
                    limits.max_message_size
                ),
            },
            answer: None,
        }
    }

    /// The error of a request of the server that is over `limits`: that of
    /// one that comes over TLS. The one of an answer is
    /// [`over_limit`](Encoding::over_limit), after which the connection goes
    /// on.
    #[doc(hidden)]
    pub fn request_over_limit(self, limits: &Limits) -> Error {
        Error::Framing(ttlv::DecodeError {
            offset: match self {
                // Where its header says the length.
                Encoding::Ttlv => 4,
                _ => limits.max_message_size,
            },
            kind: ttlv::DecodeErrorKind::TooLarge,
        })
    }

    /// Reads one message in this encoding, and nothing after it, from a
    /// stream that has nothing else to say where the message ends (TLS
    /// without HTTP).
    ///
    /// A TTLV message carries its length. A JSON or XML message ends where
    /// its outermost object or element closes.
    ///
    /// The message is erased when dropped, also when reading it fails half
    /// way.
    pub(super) fn read_from(
        self,
        stream: &mut impl BufRead,
        limits: &Limits,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Encoding::Ttlv => {
                let mut header = [0; ttlv::HEADER_LEN];
                stream.read_exact(&mut header)?;
                let length = ttlv::message_length(&header, limits).map_err(Error::Framing)?;
                let mut message = Zeroizing::new(Vec::with_capacity(length.min(CHUNK)));
                message.extend_from_slice(&header);
                read_growing(stream, &mut message, length - ttlv::HEADER_LEN)?;
                Ok(message)
            }
            Encoding::Json => read_document(stream, limits, JsonEnd::default()),
            Encoding::Xml => read_document(stream, limits, XmlEnd::default()),
        }
    }

    /// Like [`Encoding::read_from`], for a stream the other end may have
    /// closed instead of sending a message: `None` then, also if white
    /// space came first (the line break after the previous document).
    pub(super) fn read_from_or_end(
        self,
        stream: &mut impl BufRead,
        limits: &Limits,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let mut first = [0];
        let mut blank = 0;
        loop {
            match stream.read(&mut first) {
                Ok(0) => return Ok(None),
                Ok(_) if self == Encoding::Ttlv || !first[0].is_ascii_whitespace() => break,
                Ok(_) if blank == limits.max_message_size => {
                    return Err(Error::Framing(ttlv::DecodeError {
                        offset: blank,
                        kind: ttlv::DecodeErrorKind::TooLarge,
                    }));
                }
                Ok(_) => blank += 1,
                Err(error) if super::tls::closed_without_notice(&error) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        self.read_from(&mut first.as_slice().chain(stream), limits)
            .map(Some)
    }

    /// What finds the end of a document in this encoding on a stream that
    /// says nothing else about it; `None` for TTLV, which carries its
    /// length.
    pub(super) fn document_end(self) -> Option<Box<dyn DocumentEnd + Send>> {
        match self {
            Encoding::Ttlv => None,
            Encoding::Json => Some(Box::new(JsonEnd::default())),
            Encoding::Xml => Some(Box::new(XmlEnd::default())),
        }
    }

    /// Whether `bytes`, which came after a message, can: the line break that
    /// may end a text, and nothing after TTLV.
    pub(super) fn may_follow(self, bytes: &[u8]) -> bool {
        bytes.is_empty() || self != Encoding::Ttlv && bytes.trim_ascii().is_empty()
    }

    /// Whether `message` is a whole one, by what it says itself of where it
    /// ends, with nothing but white space after a document: for what was
    /// read until a connection that may have been cut.
    pub(super) fn is_whole(self, message: &[u8]) -> bool {
        match self.document_end() {
            None => message.first_chunk().is_some_and(|header| {
                let limits = Limits {
                    max_message_size: message.len(),
                    ..Limits::default()
                };
                ttlv::message_length(header, &limits) == Ok(message.len())
            }),
            Some(mut end) => message
                .iter()
                .position(|byte| end.ends_with(*byte))
                .is_some_and(|last| message[last + 1..].trim_ascii().is_empty()),
        }
    }
}

/// What was read from a connection beyond the message it was read for: the
/// start of the next one, if the other end sent them together.
#[derive(Default)]
pub(super) struct Ahead {
    /// The bytes last read; those before `at` were taken, and erased once
    /// all were.
    buffer: Zeroizing<Vec<u8>>,
    at: usize,
}

/// How many bytes are read from a connection at once.
const CHUNK: usize = 8192;

impl Ahead {
    /// What was read ahead.
    pub(super) fn bytes(&self) -> &[u8] {
        &self.buffer[self.at..]
    }

    /// Reads from `stream`, the connection, after what was read of it ahead.
    pub(super) fn over<'a, S: Read>(&'a mut self, stream: &'a mut S) -> Buffered<'a, S> {
        Buffered {
            ahead: self,
            stream,
        }
    }

    /// Erases what was read ahead.
    pub(super) fn forget(&mut self) {
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
        self.at = 0;
    }
}

/// A connection read through its [`Ahead`].
pub(super) struct Buffered<'a, S> {
    ahead: &'a mut Ahead,
    stream: &'a mut S,
}

impl<S: Read> BufRead for Buffered<'_, S> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let Ahead { buffer, at } = &mut *self.ahead;
        if buffer.is_empty() {
            buffer.resize(CHUNK, 0);
            let read = self.stream.read(buffer);
            buffer.truncate(*read.as_ref().unwrap_or(&0));
            read?;
        }
        Ok(&buffer[*at..])
    }

    fn consume(&mut self, amount: usize) {
        self.ahead.at += amount;
        if self.ahead.at >= self.ahead.buffer.len() {
            self.ahead.forget();
        }
    }
}

impl<S: Read> Read for Buffered<'_, S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // A long message goes straight to its place.
        if self.ahead.buffer.is_empty() && out.len() >= CHUNK {
            return self.stream.read(out);
        }
        let read = self.fill_buf()?.read(out)?;
        self.consume(read);
        Ok(read)
    }
}

/// Reads `length` more bytes to the end of `message`, which grows as they
/// arrive, without leaving copies behind: a length somebody announced and
/// did not send costs no memory. Each step at most doubles what arrived.
pub(super) fn read_growing(
    stream: &mut impl Read,
    message: &mut Zeroizing<Vec<u8>>,
    length: usize,
) -> io::Result<()> {
    let end = message.len() + length;
    while message.len() < end {
        let range = grow_towards(message, end);
        stream.read_exact(&mut message[range])?;
    }
    Ok(())
}

/// Makes room in `message` for its next bytes, up to `end`: at most as many
/// as arrived.
pub(super) fn grow_towards(message: &mut Zeroizing<Vec<u8>>, end: usize) -> std::ops::Range<usize> {
    let step = (end - message.len()).min(message.len().max(CHUNK));
    super::https::grow(message, step)
}

/// Finds the end of a document as its bytes arrive.
pub(super) trait DocumentEnd {
    /// Takes the next byte; true if it is the last one of the document.
    fn ends_with(&mut self, byte: u8) -> bool;
}

/// Reads from `stream` until `end` sees the last byte of a document. The
/// document is erased, and what follows it is left in `stream`.
fn read_document(
    stream: &mut impl BufRead,
    limits: &Limits,
    mut end: impl DocumentEnd,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut document = Zeroizing::new(Vec::new());
    loop {
        let read = stream.fill_buf()?;
        let length = read.len();
        let last = document_ends(&mut document, read, &mut end, limits)?;
        stream.consume(last.unwrap_or(length));
        if last.is_some() {
            return Ok(document);
        }
    }
}

/// Adds to `document` the bytes just read from a stream, up to the last one
/// of the document if it is among them: how many they are, then. Reading
/// nothing means
/// the stream ended before the document did. The document grows without
/// leaving copies of itself behind.
pub(super) fn document_ends(
    document: &mut Zeroizing<Vec<u8>>,
    read: &[u8],
    end: &mut (impl DocumentEnd + ?Sized),
    limits: &Limits,
) -> Result<Option<usize>, Error> {
    if read.is_empty() {
        return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    let last = read.iter().position(|byte| end.ends_with(*byte));
    let read = last.map_or(read, |last| &read[..=last]);
    // Where a message ends on the stream is the framing's to say, as the
    // length of a TTLV message is.
    if document.len().saturating_add(read.len()) > limits.max_message_size {
        return Err(Error::Framing(ttlv::DecodeError {
            offset: limits.max_message_size,
            kind: ttlv::DecodeErrorKind::TooLarge,
        }));
    }
    super::append_erasing(document, read);
    let Some(last) = last else {
        return Ok(None);
    };
    // White space before the document is not part of it: the line break a
    // peer may send after the previous one, when it arrives on its own. It
    // counted against the limit all the same. The bytes move within the
    // buffer, which is erased whole.
    let blank = document
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    document.drain(..blank);
    Ok(Some(last + 1))
}

/// The end of a JSON document: the bracket that closes the first one opened,
/// outside strings.
#[derive(Default)]
struct JsonEnd {
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl DocumentEnd for JsonEnd {
    fn ends_with(&mut self, byte: u8) -> bool {
        if self.in_string {
            match byte {
                _ if self.escaped => self.escaped = false,
                b'\\' => self.escaped = true,
                b'"' => self.in_string = false,
                _ => {}
            }
            return false;
        }
        match byte {
            b'"' => self.in_string = true,
            b'{' | b'[' => self.depth += 1,
            b'}' | b']' => {
                self.depth = self.depth.saturating_sub(1);
                return self.depth == 0;
            }
            _ => {}
        }
        false
    }
}

/// The end of an XML document: the tag that closes the first element opened.
/// Declarations (`<?xml ...?>`), comments and a document type declaration
/// (`<!DOCTYPE ...>`, with its internal subset) before it are skipped, and
/// so is a `<![CDATA[...]]>` section: a `>` or a tag inside any of them ends
/// nothing. The decoder refuses a document type declaration and text that
/// is not white space; the scanner only has to find where the document
/// ends, so that the next one is read from where it starts.
#[derive(Default)]
struct XmlEnd {
    depth: usize,
    state: XmlState,
}

#[derive(Default)]
enum XmlState {
    /// Between tags.
    #[default]
    Text,
    /// After `<`.
    Open,
    /// After `<!`.
    Bang,
    /// Inside `<?...?>`, `<!--...-->` or `<![CDATA[...]]>`: until `end`,
    /// of which `matched` bytes have just been seen.
    Until { end: &'static [u8], matched: usize },
    /// Inside `<!DOCTYPE ...>`: until a `>` outside its quoted literals and
    /// its internal subset (`[...]`), which is `Some` while it is read.
    Doctype {
        quote: Option<u8>,
        subset: Option<Subset>,
    },
    /// Inside the tag of an element.
    Tag {
        closing: bool,
        /// The quote that opened the attribute value being read.
        quote: Option<u8>,
        /// The previous byte outside attribute values.
        last: u8,
    },
}

impl DocumentEnd for XmlEnd {
    fn ends_with(&mut self, byte: u8) -> bool {
        let until = |end| XmlState::Until { end, matched: 0 };
        let tag = |closing| XmlState::Tag {
            closing,
            quote: None,
            last: byte,
        };
        match &mut self.state {
            XmlState::Text => {
                if byte == b'<' {
                    self.state = XmlState::Open;
                }
            }
            XmlState::Open => {
                self.state = match byte {
                    b'?' => until(b"?>"),
                    b'!' => XmlState::Bang,
                    b'/' => tag(true),
                    _ => tag(false),
                }
            }
            XmlState::Bang => {
                self.state = match byte {
                    b'-' => until(b"-->"),
                    b'[' => until(b"]]>"),
                    _ => XmlState::Doctype {
                        quote: None,
                        subset: None,
                    },
                }
            }
            XmlState::Until { end, matched } => {
                if until_ends(end, matched, byte) {
                    self.state = XmlState::Text;
                }
            }
            XmlState::Doctype { quote, subset } => match (subset.as_mut(), *quote) {
                (Some(inside), _) => {
                    if inside.ends_with(byte) {
                        *subset = None;
                    }
                }
                (None, Some(open)) => {
                    if byte == open {
                        *quote = None;
                    }
                }
                (None, None) => match byte {
                    b'"' | b'\'' => *quote = Some(byte),
                    b'[' => *subset = Some(Subset::default()),
                    b'>' => self.state = XmlState::Text,
                    _ => {}
                },
            },
            XmlState::Tag {
                closing,
                quote,
                last,
            } => match (*quote, byte) {
                (Some(open), _) => {
                    if byte == open {
                        *quote = None;
                    }
                }
                (None, b'"' | b'\'') => *quote = Some(byte),
                (None, b'>') => {
                    let (closing, empty) = (*closing, *last == b'/');
                    self.state = XmlState::Text;
                    if closing {
                        self.depth = self.depth.saturating_sub(1);
                    } else if !empty {
                        self.depth += 1;
                    }
                    return self.depth == 0;
                }
                (None, _) => *last = byte,
            },
        }
        false
    }
}

/// One more byte of a section that ends with `end`, of which `matched`
/// bytes have just been seen: true if it is the last. A run longer than
/// the start of `end` still ends it: `--->` ends a comment, `]]]>` a CDATA
/// section.
fn until_ends(end: &[u8], matched: &mut usize, byte: u8) -> bool {
    if byte == end[*matched] {
        *matched += 1;
    } else if !(*matched == 2 && end[0] == end[1] && byte == end[0]) {
        *matched = usize::from(byte == end[0]);
    }
    *matched == end.len()
}

/// Where the internal subset of a document type declaration is: between
/// its declarations, or inside one. Each kind of markup is skipped as XML
/// says it ends, so that a `]` or a `>` inside it ends nothing.
#[derive(Default)]
enum Subset {
    /// Between declarations (white space, parameter-entity references).
    #[default]
    Between,
    /// After `<`.
    Open,
    /// After `<!`.
    Bang,
    /// Inside `<?...?>` or `<!--...-->`.
    Until { end: &'static [u8], matched: usize },
    /// Inside `<!ENTITY ...>` and the like, with its quoted literals.
    Declaration { quote: Option<u8> },
}

impl Subset {
    /// Takes the next byte; true if it is the `]` that ends the subset.
    fn ends_with(&mut self, byte: u8) -> bool {
        match self {
            Subset::Between => match byte {
                b']' => return true,
                b'<' => *self = Subset::Open,
                _ => {}
            },
            Subset::Open => {
                *self = match byte {
                    b'?' => Subset::Until {
                        end: b"?>",
                        matched: 0,
                    },
                    b'!' => Subset::Bang,
                    _ => Subset::Between,
                }
            }
            Subset::Bang => {
                *self = match byte {
                    b'-' => Subset::Until {
                        end: b"-->",
                        matched: 0,
                    },
                    _ => Subset::Declaration { quote: None },
                }
            }
            Subset::Until { end, matched } => {
                if until_ends(end, matched, byte) {
                    *self = Subset::Between;
                }
            }
            Subset::Declaration { quote } => match (*quote, byte) {
                (Some(open), _) => {
                    if byte == open {
                        *quote = None;
                    }
                }
                (None, b'"' | b'\'') => *quote = Some(byte),
                (None, b'>') => *self = Subset::Between,
                (None, _) => {}
            },
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message as a transport reads it.
    fn text(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(bytes.to_vec())
    }

    /// Where the document ends in `text`, if it does.
    fn end(mut scanner: impl DocumentEnd, text: &str) -> Option<usize> {
        text.bytes().position(|byte| scanner.ends_with(byte))
    }

    #[test]
    fn json_ends_where_the_outermost_bracket_closes() {
        let document = r#" {"tag":"A","value":[{"x":"}\"]"},{"y":[1,2]}]}"#;
        assert_eq!(end(JsonEnd::default(), document), Some(document.len() - 1));
        let two = format!("{document}\n{document}");
        assert_eq!(end(JsonEnd::default(), &two), Some(document.len() - 1));
        assert_eq!(end(JsonEnd::default(), r#"{"a":"}""#), None);
        assert_eq!(end(JsonEnd::default(), r#"{"a":"\\"}"#), Some(9));
    }

    #[test]
    fn xml_ends_where_the_outermost_element_closes() {
        let document = concat!(
            "<?xml version=\"1.0\"?>\n<!-- a > comment --->\n",
            "<A><B type=\"TextString\" value=\"1 > 0 </A>\"/><C a='\"/>'>x</C></A>"
        );
        assert_eq!(end(XmlEnd::default(), document), Some(document.len() - 1));
        let two = format!("{document}\n<A/>");
        assert_eq!(end(XmlEnd::default(), &two), Some(document.len() - 1));
        assert_eq!(end(XmlEnd::default(), "<A><B/>"), None);
        assert_eq!(end(XmlEnd::default(), "<?xml?><A x=\"1\"/>"), Some(16));
    }

    /// A `>` or a tag inside a CDATA section or a document type
    /// declaration ends nothing.
    #[test]
    fn xml_cdata_and_doctype_are_skipped_whole() {
        for document in [
            "<A><![CDATA[ > </A> ]]><B/></A>",
            "<A><![CDATA[ > <C> ]]></A>",
            "<A><![CDATA[]]]]></A>",
            "<!DOCTYPE A><A/>",
            "<!DOCTYPE A SYSTEM \"a>b.dtd\"><A/>",
            concat!(
                "<!DOCTYPE A [\n",
                "  <!ENTITY e \"x > ] y\">\n",
                "  <!-- it's a ] > comment -->\n",
                "  <?pi ] > ?>\n",
                "  %p;\n",
                "]><A>&e;</A>"
            ),
        ] {
            assert_eq!(
                end(XmlEnd::default(), document),
                Some(document.len() - 1),
                "{document}"
            );
        }
    }

    #[test]
    fn documents_are_read_from_a_stream_up_to_the_limit() {
        let limits = Limits::default();
        let mut stream = &b"<A><B/></A>\n"[..];
        let document = Encoding::Xml.read_from(&mut stream, &limits).unwrap();
        assert_eq!(*document, b"<A><B/></A>");
        // The line break after the previous document is not this one's.
        let mut stream = &b"\r\n {\"a\":1}"[..];
        let document = Encoding::Json.read_from(&mut stream, &limits).unwrap();
        assert_eq!(*document, b"{\"a\":1}");

        let mut cut = &b"{\"a\":["[..];
        assert!(matches!(
            Encoding::Json.read_from(&mut cut, &limits),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));

        let small = Limits {
            max_message_size: 16,
            ..limits
        };
        let mut endless = io::BufReader::new(std::io::repeat(b' ').take(1 << 20));
        assert!(matches!(
            Encoding::Json.read_from(&mut endless, &small),
            Err(Error::Framing(ttlv::DecodeError {
                kind: ttlv::DecodeErrorKind::TooLarge,
                ..
            }))
        ));
        // Also when the document ends in what was just read, and whatever of
        // it is white space.
        for over in ["{\"a\":[1,2,3,4,5]}", "                {}"] {
            let read = Encoding::Json.read_from(&mut over.as_bytes(), &small);
            assert!(matches!(read, Err(Error::Framing(_))), "{over:?}");
        }
    }

    /// Gives what it has, then nothing, and keeps the most it was asked for.
    struct Announced<'a> {
        sent: &'a [u8],
        most: usize,
    }

    impl Read for Announced<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.most = self.most.max(out.len());
            self.sent.read(out)
        }
    }

    /// The room for a message is made as it arrives: a header that says 16
    /// MiB, and nothing after it, is not given them.
    #[test]
    fn an_announced_length_reserves_nothing_before_it_arrives() {
        let limits = Limits::default();
        let length = limits.max_message_size - ttlv::HEADER_LEN;
        let mut message = vec![0x42, 0x00, 0x78, 0x01];
        message.extend_from_slice(&u32::try_from(length).unwrap().to_be_bytes());
        for arrived in [0, 100_000] {
            message.resize(ttlv::HEADER_LEN + arrived, 7);
            let mut stream = Announced {
                sent: &message,
                most: 0,
            };
            let mut ahead = Ahead::default();
            let read = Encoding::Ttlv.read_from(&mut ahead.over(&mut stream), &limits);
            assert!(
                matches!(&read, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof),
                "{:?}",
                read.err()
            );
            assert!(
                stream.most <= arrived.max(CHUNK) * 2,
                "asked for {} bytes when {arrived} had arrived",
                stream.most
            );
        }
        // One that does arrive is read whole.
        message.resize(limits.max_message_size, 7);
        let read = Encoding::Ttlv
            .read_from(&mut &message[..], &limits)
            .unwrap();
        assert!(*read == message);
    }

    /// Two messages the other end sent together are two, whatever it takes
    /// to read each.
    #[test]
    fn what_follows_a_message_is_left_for_the_next_read() {
        let limits = Limits::default();
        let long = format!("{{\"a\":\"{}\"}}", "x".repeat(CHUNK));
        let sent = format!("{{\"a\":1}}\n{long}{{\"b\":2}}");
        let (mut stream, mut ahead) = (sent.as_bytes(), Ahead::default());
        for document in ["{\"a\":1}", &long, "{\"b\":2}"] {
            let read = Encoding::Json
                .read_from_or_end(&mut ahead.over(&mut stream), &limits)
                .unwrap();
            assert_eq!(**read.as_ref().unwrap(), document.as_bytes());
        }
        let end = Encoding::Json.read_from_or_end(&mut ahead.over(&mut stream), &limits);
        assert!(end.unwrap().is_none());
    }

    /// What arrived whole and is not KMIP in its encoding is said apart
    /// from a message that could not be written.
    #[test]
    fn a_message_that_cannot_be_read_is_not_one_that_cannot_be_written() {
        let limits = Limits::default();
        let unread =
            Encoding::Json.read_keeping_text(text(b"{\"tag\":1}"), &limits, &Naming::default());
        match unread {
            Err(Error::DecodeText {
                encoding: Encoding::Json,
                error,
                answer: Some(answer),
            }) => {
                assert!(!error.message.is_empty());
                // For the client, which keeps it only if told to.
                assert_eq!(answer.bytes(), b"{\"tag\":1}");
            }
            other => panic!("{other:?}"),
        }
        // A request of the server keeps nothing.
        let read = Encoding::Json.read(text(b"{\"tag\":1}"), &limits, &Naming::default());
        assert!(
            matches!(read, Err(Error::DecodeText { answer: None, .. })),
            "{read:?}"
        );
        let not_utf8 = Encoding::Xml.read_keeping_text(text(&[0xFF]), &limits, &Naming::default());
        assert!(
            matches!(&not_utf8, Err(Error::DecodeText { encoding: Encoding::Xml, error, .. }) if error.message.contains("UTF-8")),
            "{not_utf8:?}"
        );

        let control = ttlv::Ttlv::new(
            crate::spec::Tag::Name,
            ttlv::Value::TextString("\u{1}".into()),
        );
        let message = ttlv::encode(&control).unwrap();
        let unwritten = Encoding::Xml.write(&message, &Naming::default());
        assert!(matches!(unwritten, Err(Error::Encoding(_))));
        let not_ttlv = Encoding::Json.write(b"not TTLV", &Naming::default());
        assert!(matches!(not_ttlv, Err(Error::Encoding(_))));
    }

    /// The line break after a document may arrive after it was read: it is
    /// not the start of another.
    #[test]
    fn a_line_break_after_the_last_document_is_the_end() {
        let limits = Limits {
            max_message_size: 8,
            ..Limits::default()
        };
        let read = |encoding: Encoding, bytes: &[u8]| {
            encoding
                .read_from_or_end(&mut &bytes[..], &limits)
                .map(|message| message.map(|message| message.to_vec()))
        };
        for encoding in [Encoding::Json, Encoding::Xml] {
            assert_eq!(read(encoding, b"\r\n").unwrap(), None);
            assert!(matches!(read(encoding, &[b' '; 9]), Err(Error::Framing(_))));
        }
        assert_eq!(read(Encoding::Json, b"\n{}").unwrap().unwrap(), b"{}");
        assert!(read(Encoding::Ttlv, b"\n").is_err());
    }

    /// A JSON or XML message is read as deep as the limits allow, beyond
    /// the 64 levels of the default: its TTLV is made with the same limits.
    #[test]
    fn a_text_message_is_read_as_deep_as_the_limits_allow() {
        let depth = 100;
        let limits = Limits {
            max_depth: depth,
            ..Limits::default()
        };
        let json = format!(
            "{}{}",
            r#"{"tag":"ProtocolVersion","value":["#.repeat(depth),
            "]}".repeat(depth)
        );
        let xml = format!(
            "{}{}",
            "<ProtocolVersion>".repeat(depth),
            "</ProtocolVersion>".repeat(depth)
        );
        for (encoding, message) in [(Encoding::Json, json), (Encoding::Xml, xml)] {
            let read = encoding
                .read_keeping_text(text(message.as_bytes()), &limits, &Naming::default())
                .unwrap_or_else(|e| panic!("{encoding:?}: {e}"));
            let tree = ttlv::decode_with(&read.ttlv, &limits).unwrap();
            let mut item = &tree;
            let mut levels = 1;
            while let ttlv::Value::Structure(children) = &item.value {
                let Some(child) = children.first() else { break };
                item = child;
                levels += 1;
            }
            assert_eq!(levels, depth, "{encoding:?}");
            // One level more than the limits allow is refused.
            let deeper = Limits {
                max_depth: depth - 1,
                ..limits
            };
            let refused = encoding.read_keeping_text(
                text(&read.text.as_ref().unwrap().1),
                &deeper,
                &Naming::default(),
            );
            assert!(
                matches!(refused, Err(Error::DecodeText { .. })),
                "{encoding:?}"
            );
        }
    }
}
