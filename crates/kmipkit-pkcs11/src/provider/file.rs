//! The file that has the address of a key: a block of PEM with an address of
//! PKCS#11 (RFC 7512), which is what the project pkcs11-provider reads too. It
//! comes from outside, and has no secret. (Also built by `fuzz/`.)

/// The label of the block, and the words inside.
const BEGIN: &[u8] = b"-----BEGIN PKCS#11 PROVIDER URI-----";
const END: &[u8] = b"-----END ";
const INSIDE: &[u8] = b"PKCS#11 Provider URI v1.0";
/// More than any address needs.
const MOST: usize = 64 * 1024;

/// Which key it is.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Address {
    /// The server of the configuration. None: the default one.
    pub token: Option<String>,
    /// Its *Name*.
    pub object: Option<String>,
    /// Its *Unique Identifier*.
    pub id: Option<String>,
}

/// Reads a block of PEM, to the end of its last line and not further, since
/// others may follow. `line` leaves the next line, or a part of it, and says
/// how long it is. Nothing, if there is no block or it is too long.
pub fn block(mut line: impl FnMut(&mut [u8]) -> usize) -> Option<Vec<u8>> {
    let mut found = Vec::new();
    let mut room = [0; 512];
    let mut fits = true;
    let mut begins = true;
    loop {
        let part = match line(&mut room) {
            0 => return None,
            length => room.get(..length)?,
        };
        let ends = begins && part.starts_with(END);
        begins = part.ends_with(b"\n");
        fits &= found.len() + part.len() <= MOST;
        if fits {
            found.extend_from_slice(part);
        }
        if ends {
            return fits.then_some(found);
        }
    }
}

/// The address in a block of PEM. Nothing if it is of something else, and an
/// error if it is one that cannot be used.
pub fn address(block: &[u8]) -> Option<Result<Address, String>> {
    let at = |text: &[u8], what: &[u8]| text.windows(what.len()).position(|part| part == what);
    let body = &block[at(block, BEGIN)? + BEGIN.len()..];
    let body = &body[..at(body, END)?];
    Some(match uri(body) {
        Some(uri) => read(&uri),
        None => Err("the file of the key is damaged: it is not as docs/pkcs11.md says".into()),
    })
}

/// What the block has inside: SEQUENCE { VisibleString, UTF8String }, in DER.
fn uri(body: &[u8]) -> Option<String> {
    let text: String = std::str::from_utf8(body)
        .ok()?
        .split_ascii_whitespace()
        .collect();
    let der = openssl::base64::decode_block(&text).ok()?;
    let (0x30, inside, _) = element(&der)? else {
        return None;
    };
    let (0x1a, INSIDE, rest) = element(inside)? else {
        return None;
    };
    let (0x0c, uri, _) = element(rest)? else {
        return None;
    };
    String::from_utf8(uri.to_vec()).ok()
}

/// The first element of some DER: its tag, what it holds, and what follows.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, first], rest) = der.split_first_chunk()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&length, rest) = rest.split_first()?;
            (usize::from(length), rest)
        }
        0x82 => {
            let (&length, rest) = rest.split_first_chunk()?;
            (usize::from(u16::from_be_bytes(length)), rest)
        }
        _ => return None,
    };
    let (held, rest) = rest.split_at_checked(length)?;
    Some((tag, held, rest))
}

/// Reads an address. What is not used here is refused, and not passed over: the
/// key might be another.
pub fn read(uri: &str) -> Result<Address, String> {
    let path = uri
        .strip_prefix("pkcs11:")
        .ok_or("the address of the key does not begin with pkcs11:")?;
    // Its text is not repeated: it may have a PIN.
    if path.contains('?') {
        return Err(
            "the address of the key has a part after ?, which is not used: the PIN goes in the configuration, as password-file".into(),
        );
    }
    let mut address = Address::default();
    for part in path.split(';').filter(|part| !part.is_empty()) {
        let (name, value) =
            (part.split_once('=')).ok_or("the address of the key has a part without =")?;
        let value = decoded(value).ok_or_else(|| {
            format!("the address of the key has a {name:?} that is not percent-encoded UTF-8")
        })?;
        let place = match name {
            "token" => &mut address.token,
            "object" => &mut address.object,
            "id" => &mut address.id,
            "type" if value == "private" => continue,
            _ => {
                return Err(format!(
                    "the address of the key has {name:?}: it takes token, object, id and type=private"
                ));
            }
        };
        if value.is_empty() || place.replace(value).is_some() {
            return Err(format!(
                "the address of the key has {name:?} empty or twice"
            ));
        }
    }
    match address.object.is_some() || address.id.is_some() {
        true => Ok(address),
        false => Err("the address of the key has neither object nor id".into()),
    }
}

/// A value of an address, whose bytes may be written as `%2F`.
fn decoded(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        rest = after;
        if first == b'%' {
            let (digits, after) = rest.split_first_chunk::<2>()?;
            let digit = |at: usize| char::from(digits[at]).to_digit(16);
            bytes.push((digit(0)? * 16 + digit(1)?) as u8);
            rest = after;
        } else {
            bytes.push(first);
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address `pkcs11:token=default;object=web;type=private`, made as
    /// docs/pkcs11.md says.
    const FILE: &str = "-----BEGIN PKCS#11 PROVIDER URI-----
MEkaGVBLQ1MjMTEgUHJvdmlkZXIgVVJJIHYxLjAMLHBrY3MxMTp0b2tlbj1kZWZh
dWx0O29iamVjdD13ZWI7dHlwZT1wcml2YXRl
-----END PKCS#11 PROVIDER URI-----
";

    fn lines(text: &str) -> impl FnMut(&mut [u8]) -> usize {
        let mut rest = text.as_bytes();
        move |room| {
            let line = rest.iter().position(|byte| *byte == b'\n');
            let length = line.map_or(rest.len(), |at| at + 1).min(room.len());
            room[..length].copy_from_slice(&rest[..length]);
            rest = &rest[length..];
            length
        }
    }

    #[test]
    fn a_file_has_an_address() {
        let block = block(lines(FILE)).unwrap();
        let address = address(&block).unwrap().unwrap();
        assert_eq!(address.token.as_deref(), Some("default"));
        assert_eq!(address.object.as_deref(), Some("web"));
        assert_eq!(address.id, None);
    }

    #[test]
    fn only_one_block_is_read_and_others_are_let_be() {
        let other = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let text = format!("words\n{other}{FILE}");
        let mut lines = lines(&text);
        let first = block(&mut lines).unwrap();
        assert!(first.ends_with(b"-----END CERTIFICATE-----\n"));
        assert_eq!(address(&first), None);
        let second = block(&mut lines).unwrap();
        assert!(address(&second).unwrap().is_ok());
        assert_eq!(block(&mut lines), None);
    }

    #[test]
    fn a_block_that_is_too_long_is_passed_over() {
        let long = format!("-----BEGIN X-----\n{}-----END X-----\n", "A\n".repeat(MOST));
        let text = format!("{long}{FILE}");
        let mut lines = lines(&text);
        assert_eq!(block(&mut lines), None);
        assert!(address(&block(&mut lines).unwrap()).unwrap().is_ok());
    }

    #[test]
    fn a_damaged_file_is_an_error() {
        let cut = FILE.replace("dWx0O29iamVjdD13ZWI7dHlwZT1wcml2YXRl\n", "");
        assert!(address(cut.as_bytes()).unwrap().is_err());
    }

    #[test]
    fn an_address_says_which_key_and_nothing_else() {
        let of = |object: Option<&str>, id: Option<&str>| Address {
            token: None,
            object: object.map(String::from),
            id: id.map(String::from),
        };
        assert_eq!(
            read("pkcs11:object=a%20b%C3%B1"),
            Ok(of(Some("a b\u{f1}"), None))
        );
        assert_eq!(
            read("pkcs11:id=%31-2;type=private;"),
            Ok(of(None, Some("1-2")))
        );
        for wrong in [
            "object=web",
            "pkcs11:",
            "pkcs11:token=default",
            "pkcs11:object=",
            "pkcs11:object",
            "pkcs11:object=a;object=b",
            "pkcs11:object=web;type=public",
            "pkcs11:object=web;serial=1",
            "pkcs11:object=%2",
            "pkcs11:object=%+1",
            "pkcs11:object=%FF",
        ] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
        for secret in ["object=web?pin-value=1234", "object=web;pin-value:1234"] {
            let why = read(&format!("pkcs11:{secret}")).unwrap_err();
            assert!(!why.contains("1234"), "{why}");
        }
    }
}
