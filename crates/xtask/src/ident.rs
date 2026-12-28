//! Turns specification names into Rust identifiers.
//!
//! - Words are the runs of ASCII letters and digits; everything else separates
//!   words (`"Re-key"` → `Re`, `key`; `"GF (2^8)"` → `GF`, `2`, `8`).
//! - Types and variants are `UpperCamelCase`. A word written in capitals is
//!   treated as an acronym (`"AES"` → `Aes`); other words keep their inner
//!   capitals (`"ChaCha20"` → `ChaCha20`).
//! - Two adjacent numbers are kept apart with `_` (`"SHA3-256"` → `Sha3_256`).
//! - Constants (mask bits) are `SCREAMING_SNAKE_CASE`.
//!
//! Names that cannot become an identifier this way (one starting with a
//! digit) need an entry in [`OVERRIDES`].

/// Explicit identifiers for names the rules cannot handle:
/// `(table, specification name, identifier)`.
const OVERRIDES: &[(&str, &str, &str)] = &[("Cryptographic Algorithm", "3DES", "TripleDes")];

fn words(name: &str) -> Vec<&str> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect()
}

/// `UpperCamelCase` identifier for a type or enum variant.
pub fn camel(table: &str, name: &str) -> Result<String, String> {
    if let Some((_, _, ident)) = OVERRIDES.iter().find(|(t, n, _)| *t == table && *n == name) {
        return Ok((*ident).to_string());
    }
    let mut out = String::new();
    for word in words(name) {
        if out.ends_with(|c: char| c.is_ascii_digit())
            && word.starts_with(|c: char| c.is_ascii_digit())
        {
            out.push('_');
        }
        let is_acronym = word.chars().any(|c| c.is_ascii_alphabetic())
            && !word.chars().any(|c| c.is_ascii_lowercase());
        let mut chars = word.chars();
        let first = chars.next().expect("words are non-empty");
        out.push(first.to_ascii_uppercase());
        if is_acronym {
            out.extend(chars.map(|c| c.to_ascii_lowercase()));
        } else {
            out.extend(chars);
        }
    }
    validate(table, name, out)
}

/// The name of a value of an enumeration in a language that keeps the words in
/// capitals as they are (`AES`), which `keeping` does. The names of the return
/// codes of PKCS#11 are macros of C, all capitals and no acronyms:
/// `HOST_MEMORY` is `HostMemory`.
pub fn member(
    table: &str,
    name: &str,
    keeping: fn(&str) -> Result<String, String>,
) -> Result<String, String> {
    match table {
        "PKCS#11 Return Code" => camel(table, name),
        _ => keeping(name),
    }
}

/// `SCREAMING_SNAKE_CASE` identifier for a constant.
pub fn screaming(table: &str, name: &str) -> Result<String, String> {
    let ident = words(name)
        .iter()
        .map(|w| w.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("_");
    validate(table, name, ident)
}

fn validate(table: &str, name: &str, ident: String) -> Result<String, String> {
    const RESERVED: &[&str] = &["Self", "SELF", "Super", "Crate"];
    if ident.is_empty()
        || ident.starts_with(|c: char| c.is_ascii_digit())
        || RESERVED.contains(&ident.as_str())
    {
        return Err(format!(
            "{table}: cannot make an identifier from {name:?}; add an entry to OVERRIDES in crates/xtask/src/ident.rs"
        ));
    }
    Ok(ident)
}

/// The normalized "CamelCase" name used by the XML and JSON encodings
/// (KMIP Profiles 2.0, 2.1 and 3.0, §5.4.1.1 and §5.5.1.1, *Normalizing
/// Names*). The rules are applied in the order the Profiles give them:
///
/// 1. Replace round brackets with spaces.
/// 2. A non-word character (not a letter, digit or underscore) followed by a
///    letter and then a lower-case letter becomes a space.
/// 3. Remaining non-word characters, except whitespace, become underscores.
/// 4. If the first word begins with digits, move them to the end of that word.
/// 5. Capitalize the first letter of each word.
/// 6. Join the words without spaces.
///
/// `"Re-key"` → `ReKey`, `"SHA-256"` → `SHA_256`, `"3DES"` → `DES3`,
/// `"Polynomial Sharing GF (2^8)"` → `PolynomialSharingGF2_8`.
pub fn wire_name(name: &str) -> String {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // Rule 1.
    let chars: Vec<char> = name
        .chars()
        .map(|c| if c == '(' || c == ')' { ' ' } else { c })
        .collect();
    // Rules 2 and 3.
    let mut text = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if is_word(c) || c.is_whitespace() {
            text.push(c);
        } else if chars.get(i + 1).is_some_and(|n| n.is_ascii_alphabetic())
            && chars.get(i + 2).is_some_and(char::is_ascii_lowercase)
        {
            text.push(' ');
        } else {
            text.push('_');
        }
    }
    let mut words: Vec<String> = text.split_whitespace().map(str::to_string).collect();
    // Rule 4.
    if let Some(first) = words.first_mut() {
        let digits: String = first.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            *first = format!("{}{digits}", &first[digits.len()..]);
        }
    }
    // Rules 5 and 6.
    words
        .iter()
        .map(|w| {
            let mut chars = w.chars();
            chars.next().map_or_else(String::new, |f| {
                f.to_uppercase().chain(chars).collect::<String>()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_follow_the_profiles_rules() {
        // Expected values are the spellings used by the OASIS test vectors.
        assert_eq!(wire_name("Symmetric Key"), "SymmetricKey");
        assert_eq!(wire_name("Re-key"), "ReKey");
        assert_eq!(wire_name("3DES"), "DES3");
        assert_eq!(wire_name("PKCS#11 Function"), "PKCS_11Function");
        assert_eq!(
            wire_name("X.509 Certificate Identifier"),
            "X_509CertificateIdentifier"
        );
        assert_eq!(
            wire_name("Polynomial Sharing GF (2^8)"),
            "PolynomialSharingGF2_8"
        );
        assert_eq!(wire_name("SHA-256"), "SHA_256");
        assert_eq!(wire_name("Pre-Active"), "PreActive");
        assert_eq!(
            wire_name("uninterpreted text string"),
            "UninterpretedTextString"
        );
    }

    #[test]
    fn camel_case_rules() {
        let c = |n| camel("T", n).unwrap();
        assert_eq!(c("Object Type"), "ObjectType");
        assert_eq!(c("AES"), "Aes");
        assert_eq!(c("Re-key"), "ReKey");
        assert_eq!(c("PKCS#12 Certificate Link"), "Pkcs12CertificateLink");
        assert_eq!(c("SHA3-256"), "Sha3_256");
        assert_eq!(c("Polynomial Sharing GF (2^16)"), "PolynomialSharingGf2_16");
        assert_eq!(c("ChaCha20"), "ChaCha20");
        assert_eq!(c("Pre-Active"), "PreActive");
    }

    #[test]
    fn a_return_code_of_pkcs11_has_no_acronyms() {
        let keeping = |name: &str| Ok(name.replace(' ', ""));
        let member = |table, name| member(table, name, keeping).unwrap();
        assert_eq!(member("PKCS#11 Return Code", "HOST_MEMORY"), "HostMemory");
        assert_eq!(member("Cryptographic Algorithm", "AES"), "AES");
    }

    #[test]
    fn screaming_case_rules() {
        assert_eq!(screaming("T", "MAC Generate").unwrap(), "MAC_GENERATE");
        assert_eq!(screaming("T", "Sign").unwrap(), "SIGN");
    }

    #[test]
    fn leading_digits_need_an_override() {
        assert_eq!(
            camel("Cryptographic Algorithm", "3DES").unwrap(),
            "TripleDes"
        );
        assert!(camel("Other", "3DES").is_err());
    }
}
