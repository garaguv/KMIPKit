//! The attributes of the keys of tapes, as the *Tape Library Client* profile
//! of KMIP writes them (KMIP Profiles, section 5.12, the same in KMIP 2.0,
//! 2.1 and 3.0).
//!
//! A tape says which key it is encrypted with in its *Key Associated Data*
//! (KAD), two fields of bytes of the tape's format: one unauthenticated and
//! one authenticated. The KMS keeps them as a text, the *Application Data* of
//! an *Application Specific Information*, and by it the key is found. The
//! barcode of the cartridge goes in an *Alternative Name*, for the people who
//! administer the KMS.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::protocol::operations::KeyPurpose;
//! use kmipkit::spec::CryptographicUsageMask;
//! use kmipkit::tape::{self, TapeFormat};
//!
//! // What the program writes on the tape: here, 12 bytes that name the key.
//! let kad = b"backup-00042";
//! let attributes = tape::attributes_to_create(TapeFormat::Lto6, kad, &[], "XXA012L6")?;
//! let key = client
//!     .create_aes_key(256, KeyPurpose::Encrypt).unwrap()
//!     .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
//!     .with(|create| create.attributes.extend(attributes))
//!     .send()?;
//!
//! // Later, with the KAD that was read from the tape:
//! let attributes = tape::attributes_to_locate(TapeFormat::Lto6, kad, &[])?;
//! let found = client
//!     .locate()
//!     .with(|locate| locate.attributes.extend(attributes))
//!     .send()?;
//! assert_eq!(found.unique_identifiers, [key.unique_identifier]);
//! # Ok(()) }
//! ```
//!
//! Nothing here asks the KMS: these functions make attributes, which the
//! program adds to the request it sends. [`docs/tape.md`] says what is left to
//! the program. From 1.6.0 on.
//!
//! [`docs/tape.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/tape.md

use crate::Error;
use crate::protocol;
use crate::protocol::attributes::{AlternativeName, ApplicationSpecificInformation, Attribute};
use crate::protocol::fields::no_zero_in;
use crate::spec::{AlternativeNameType, Tag};

/// The format of a tape: which *Application Namespace* its key is in, and how
/// long its KAD can be. A later version may have more.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TapeFormat {
    /// `LIBRARY-LTO`: any format. The profile gives it no limits.
    Lto,
    /// `LIBRARY-LTO4`: at most 32 unauthenticated and 12 authenticated bytes.
    Lto4,
    /// `LIBRARY-LTO5`: at most 32 unauthenticated and 60 authenticated bytes.
    Lto5,
    /// `LIBRARY-LTO6`: at most 32 unauthenticated and 60 authenticated bytes.
    Lto6,
    /// `LIBRARY-LTO7`. The profile gives it no limits.
    Lto7,
}

impl TapeFormat {
    /// Its *Application Namespace*, and N(u) and N(a), the most bytes of its
    /// unauthenticated and authenticated KAD, for those that the profile gives.
    fn terms(self) -> (&'static str, Option<(usize, usize)>) {
        match self {
            TapeFormat::Lto => ("LIBRARY-LTO", None),
            TapeFormat::Lto4 => ("LIBRARY-LTO4", Some((32, 12))),
            TapeFormat::Lto5 => ("LIBRARY-LTO5", Some((32, 60))),
            TapeFormat::Lto6 => ("LIBRARY-LTO6", Some((32, 60))),
            TapeFormat::Lto7 => ("LIBRARY-LTO7", None),
        }
    }
}

/// The key identifier of a tape: its KAD as a text, two hexadecimal digits in
/// upper case for each byte, first those of the unauthenticated KAD and then
/// those of the authenticated one. It is the *Application Data* of the key.
///
/// Give each KAD with the length it has on the tape, not filled up to its
/// maximum: other bytes are another key. One of the two can be empty.
///
/// # Errors
///
/// [`Error::InvalidRequest`] if a KAD is longer than the format allows, or if
/// both are empty.
///
/// ```
/// use kmipkit::tape::{self, TapeFormat};
///
/// let identifier = tape::key_identifier(TapeFormat::Lto4, &[0x01, 0xab], &[0xff])?;
/// assert_eq!(identifier, "01ABFF");
/// # Ok::<(), kmipkit::Error>(())
/// ```
pub fn key_identifier(
    format: TapeFormat,
    unauthenticated_kad: &[u8],
    authenticated_kad: &[u8],
) -> Result<String, Error> {
    let (namespace, limits) = format.terms();
    if let Some((unauthenticated, authenticated)) = limits {
        for (which, kad, most) in [
            ("unauthenticated", unauthenticated_kad, unauthenticated),
            ("authenticated", authenticated_kad, authenticated),
        ] {
            if kad.len() > most {
                return Err(invalid(
                    Tag::ApplicationData,
                    format!(
                        "the {which} KAD of {namespace} has at most {most} bytes, not {}",
                        kad.len()
                    ),
                ));
            }
        }
    }
    if unauthenticated_kad.is_empty() && authenticated_kad.is_empty() {
        return Err(invalid(
            Tag::ApplicationData,
            "both KADs of the tape are empty, and identify no key".into(),
        ));
    }
    let bytes = unauthenticated_kad.iter().chain(authenticated_kad);
    Ok(bytes.map(|byte| format!("{byte:02X}")).collect())
}

/// The attributes to add to the *Create*, or the *Register*, of the key of a
/// tape: the *Alternative Name* with its `barcode`, and those of
/// [`attributes_to_locate`]. The algorithm, the length, the usage and a *Name*
/// are for the program to give.
///
/// # Errors
///
/// [`Error::InvalidRequest`] as [`key_identifier`], and if `barcode` is empty
/// or has a zero byte.
pub fn attributes_to_create(
    format: TapeFormat,
    unauthenticated_kad: &[u8],
    authenticated_kad: &[u8],
    barcode: &str,
) -> Result<Vec<Attribute>, Error> {
    let identifier = attributes_to_locate(format, unauthenticated_kad, authenticated_kad)?;
    if barcode.is_empty() {
        return Err(invalid(
            Tag::AlternativeNameValue,
            "the barcode of the tape is empty".into(),
        ));
    }
    no_zero_in(Tag::AlternativeNameValue, barcode).map_err(Error::InvalidRequest)?;
    let mut attributes = vec![Attribute::AlternativeName(AlternativeName {
        value: barcode.into(),
        name_type: AlternativeNameType::UninterpretedTextString.into(),
    })];
    attributes.extend(identifier);
    Ok(attributes)
}

/// The attributes to add to the *Locate* that finds the key of a tape: only
/// the *Application Specific Information*. The barcode is not one of them: the
/// profile forbids to look for the key by it, since two keys can have the same.
///
/// # Errors
///
/// [`Error::InvalidRequest`] as [`key_identifier`].
pub fn attributes_to_locate(
    format: TapeFormat,
    unauthenticated_kad: &[u8],
    authenticated_kad: &[u8],
) -> Result<Vec<Attribute>, Error> {
    Ok(vec![Attribute::ApplicationSpecificInformation(
        ApplicationSpecificInformation {
            namespace: format.terms().0.into(),
            data: Some(key_identifier(
                format,
                unauthenticated_kad,
                authenticated_kad,
            )?),
        },
    )])
}

fn invalid(tag: Tag, reason: String) -> Error {
    Error::InvalidRequest(protocol::Error::Invalid {
        tag: tag.into(),
        reason,
    })
}
