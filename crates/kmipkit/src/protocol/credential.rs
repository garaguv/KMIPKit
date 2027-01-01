//! Credentials: how a request identifies its sender.
//!
//! A request header may carry an *Authentication* structure with one or more
//! *Credential* structures, each a *Credential Type* and a *Credential Value*
//! whose layout depends on the type.
//!
//! Specification: KMIP 2.0, 2.1 and 3.0, *Message Data Structures*,
//! *Credential* (the six layouts are the same in the three versions). KMIP 3.0
//! adds the *Password* and *Certificate* credential types without giving them
//! a *Credential Value* layout. [`Credential::Password`] and
//! [`Credential::Certificate`] give them the fields of the objects that hold
//! the same: *Password Credential*, "for the Credential Type of Password",
//! and *Certificate*, the other object *Create Credential* takes. One that
//! says something else, and a vendor's type, are kept as
//! [`Credential::Other`].
//!
//! `Debug` output never shows passwords, hashes or ticket values.

use crate::Secret;
use std::fmt;

use super::fields::{self, Item, Reader, Result, Writer};
use super::objects::{Certificate, PasswordCredential};
use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{AttestationType, CredentialType, HashingAlgorithm, Tag, TicketType};
use crate::ttlv::{Ttlv, Value};

/// One credential of a request: who the client says it is, besides (or
/// instead of) its TLS certificate.
///
/// Given to [`ClientBuilder::credential`](crate::client::ClientBuilder::credential),
/// it is sent with every request.
///
/// ```no_run
/// use kmipkit::Client;
/// use kmipkit::protocol::credential::Credential;
///
/// let mut client = Client::builder("kms.example.com")
///     .credential(Credential::username_and_password("ana", Some("the password".into())))
///     .connect()?;
/// # let _ = &mut client;
/// # Ok::<(), kmipkit::Error>(())
/// ```
///
/// Passwords and ticket values are [`Secret`]s: erased from memory when
/// dropped, and not shown by `{:?}`, by a preview or by a trace.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credential {
    /// *Username and Password*.
    #[non_exhaustive]
    UsernameAndPassword {
        /// *Username*.
        username: String,
        /// *Password*.
        password: Option<Secret<String>>,
    },
    /// *Device*: identifies a device rather than a person.
    #[non_exhaustive]
    Device {
        /// *Device Serial Number*.
        device_serial_number: Option<String>,
        /// *Password*.
        password: Option<Secret<String>>,
        /// *Device Identifier*.
        device_identifier: Option<String>,
        /// *Network Identifier*.
        network_identifier: Option<String>,
        /// *Machine Identifier*.
        machine_identifier: Option<String>,
        /// *Media Identifier*.
        media_identifier: Option<String>,
    },
    /// *Attestation*: proof of the state of the client's platform.
    #[non_exhaustive]
    Attestation {
        /// The *Nonce* received from the server.
        nonce: Nonce,
        /// *Attestation Type*.
        attestation_type: Enumerated<AttestationType>,
        /// *Attestation Measurement*.
        attestation_measurement: Option<Vec<u8>>,
        /// *Attestation Assertion*.
        attestation_assertion: Option<Vec<u8>>,
    },
    /// *One Time Password*.
    #[non_exhaustive]
    OneTimePassword {
        /// *Username*.
        username: String,
        /// *Password*.
        password: Option<Secret<String>>,
        /// *One Time Password*.
        one_time_password: Secret<String>,
    },
    /// *Hashed Password*.
    #[non_exhaustive]
    HashedPassword {
        /// *Username*.
        username: String,
        /// *Timestamp*, in microseconds since the Unix epoch. The
        /// specification's tag table has no *Timestamp* tag, so it is written
        /// with the *Time Stamp* tag, as a Date Time Extended.
        timestamp: i64,
        /// *Hashing Algorithm*; SHA-256 if absent.
        hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
        /// *Hashed Password*.
        hashed_password: Secret<Vec<u8>>,
    },
    /// *Ticket*: a ticket obtained from a previous *Login*.
    Ticket(Ticket),
    /// *Password*: a password alone, in the clear or salted. KMIP 3.0, which
    /// names the type and gives its value no layout: these are the fields of
    /// the *Password Credential* object. Either the password or the salted
    /// password is required.
    Password(PasswordCredential),
    /// *Certificate*: the certificate of who sends the request. KMIP 3.0,
    /// which names the type and gives its value no layout: these are the
    /// fields of the *Certificate* object.
    Certificate(Certificate),
    /// A credential type whose value this library does not model. `value` is
    /// the whole *Credential Value* item.
    #[non_exhaustive]
    Other {
        /// *Credential Type*.
        credential_type: Enumerated<CredentialType>,
        /// *Credential Value*.
        value: Ttlv,
    },
}

/// A *Ticket*, returned by the *Login* operation.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    /// *Ticket Type*.
    pub ticket_type: Enumerated<TicketType>,
    /// *Ticket Value*.
    pub ticket_value: Secret<Vec<u8>>,
}

made! { Ticket { ticket_type: Enumerated<TicketType>, ticket_value: Secret<Vec<u8>>, } [] [] }

/// A *Nonce*: issued by the server in a response header and returned by the
/// client in an attestation credential.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nonce {
    /// *Nonce ID*.
    pub id: Vec<u8>,
    /// *Nonce Value*.
    pub value: Vec<u8>,
}

made! { Nonce { id: Vec<u8>, value: Vec<u8>, } [] [] }

/// A credential of each type whose value has fields. A later KMIP may add one to it:
/// it is made with these, and a pattern of one ends in `..`.
impl Credential {
    /// *Username and Password*.
    pub fn username_and_password(
        username: impl Into<String>,
        password: Option<Secret<String>>,
    ) -> Credential {
        Credential::UsernameAndPassword {
            username: username.into(),
            password,
        }
    }

    /// *Device*, in the order of KMIP: the serial number, the password, and the
    /// identifiers of the device, of its network, of the machine and of the media.
    pub fn device(
        device_serial_number: Option<String>,
        password: Option<Secret<String>>,
        device_identifier: Option<String>,
        network_identifier: Option<String>,
        machine_identifier: Option<String>,
        media_identifier: Option<String>,
    ) -> Credential {
        Credential::Device {
            device_serial_number,
            password,
            device_identifier,
            network_identifier,
            machine_identifier,
            media_identifier,
        }
    }

    /// *Attestation*, with its measurement or its assertion.
    pub fn attestation(
        nonce: Nonce,
        attestation_type: impl Into<Enumerated<AttestationType>>,
        attestation_measurement: Option<Vec<u8>>,
        attestation_assertion: Option<Vec<u8>>,
    ) -> Credential {
        Credential::Attestation {
            nonce,
            attestation_type: attestation_type.into(),
            attestation_measurement,
            attestation_assertion,
        }
    }

    /// *One Time Password*.
    pub fn one_time_password(
        username: impl Into<String>,
        password: Option<Secret<String>>,
        one_time_password: impl Into<Secret<String>>,
    ) -> Credential {
        Credential::OneTimePassword {
            username: username.into(),
            password,
            one_time_password: one_time_password.into(),
        }
    }

    /// *Hashed Password*, whose `timestamp` is in microseconds since the Unix epoch.
    pub fn hashed_password(
        username: impl Into<String>,
        timestamp: i64,
        hashing_algorithm: Option<Enumerated<HashingAlgorithm>>,
        hashed_password: impl Into<Secret<Vec<u8>>>,
    ) -> Credential {
        Credential::HashedPassword {
            username: username.into(),
            timestamp,
            hashing_algorithm,
            hashed_password: hashed_password.into(),
        }
    }

    /// One of another type: `value` is the whole *Credential Value*.
    pub fn other(
        credential_type: impl Into<Enumerated<CredentialType>>,
        value: Ttlv,
    ) -> Credential {
        Credential::Other {
            credential_type: credential_type.into(),
            value,
        }
    }

    /// The *Credential Type* of this credential.
    pub fn credential_type(&self) -> Enumerated<CredentialType> {
        match self {
            Credential::UsernameAndPassword { .. } => CredentialType::UsernameAndPassword.into(),
            Credential::Device { .. } => CredentialType::Device.into(),
            Credential::Attestation { .. } => CredentialType::Attestation.into(),
            Credential::OneTimePassword { .. } => CredentialType::OneTimePassword.into(),
            Credential::HashedPassword { .. } => CredentialType::HashedPassword.into(),
            Credential::Ticket(_) => CredentialType::Ticket.into(),
            Credential::Password(_) => CredentialType::Password.into(),
            Credential::Certificate(_) => CredentialType::Certificate.into(),
            Credential::Other {
                credential_type, ..
            } => *credential_type,
        }
    }

    /// Writes the *Credential* structure.
    pub fn encode(&self, version: Version) -> Result<Ttlv> {
        let mut credential = Writer::new(Tag::Credential, version)?;
        credential.put_enumeration(Tag::CredentialType, self.credential_type())?;
        let mut value = Writer::new(Tag::CredentialValue, version)?;
        let text = |text: &str| Value::TextString(text.to_string());
        let optional_bytes = |bytes: &Option<Vec<u8>>| bytes.clone().map(Value::ByteString);
        match self {
            Credential::UsernameAndPassword { username, password } => {
                value.put(Tag::Username, text(username))?;
                value.put_optional(Tag::Password, password.as_deref().map(|p| text(p)))?;
            }
            Credential::Device {
                device_serial_number,
                password,
                device_identifier,
                network_identifier,
                machine_identifier,
                media_identifier,
            } => {
                value.put_optional(
                    Tag::DeviceSerialNumber,
                    device_serial_number.as_deref().map(text),
                )?;
                value.put_optional(Tag::Password, password.as_deref().map(|p| text(p)))?;
                value.put_optional(
                    Tag::DeviceIdentifier,
                    device_identifier.as_deref().map(text),
                )?;
                value.put_optional(
                    Tag::NetworkIdentifier,
                    network_identifier.as_deref().map(text),
                )?;
                value.put_optional(
                    Tag::MachineIdentifier,
                    machine_identifier.as_deref().map(text),
                )?;
                value.put_optional(Tag::MediaIdentifier, media_identifier.as_deref().map(text))?;
            }
            Credential::Attestation {
                nonce,
                attestation_type,
                attestation_measurement,
                attestation_assertion,
            } => {
                value.put_item(nonce.encode(version)?);
                value.put_enumeration(Tag::AttestationType, *attestation_type)?;
                value.put_optional(
                    Tag::AttestationMeasurement,
                    optional_bytes(attestation_measurement),
                )?;
                value.put_optional(
                    Tag::AttestationAssertion,
                    optional_bytes(attestation_assertion),
                )?;
            }
            Credential::OneTimePassword {
                username,
                password,
                one_time_password,
            } => {
                value.put(Tag::Username, text(username))?;
                value.put_optional(Tag::Password, password.as_deref().map(|p| text(p)))?;
                value.put(Tag::OneTimePassword, text(one_time_password))?;
            }
            Credential::HashedPassword {
                username,
                timestamp,
                hashing_algorithm,
                hashed_password,
            } => {
                value.put(Tag::Username, text(username))?;
                value.put(Tag::TimeStamp, Value::DateTimeExtended(*timestamp))?;
                value.put_optional_enumeration(Tag::HashingAlgorithm, *hashing_algorithm)?;
                value.put(
                    Tag::HashedPassword,
                    Value::ByteString(hashed_password.to_vec()),
                )?;
            }
            Credential::Ticket(ticket) => value.put_item(ticket.encode(version)?),
            Credential::Password(password) => {
                if !says_a_password(password) {
                    return Err(Error::Missing {
                        parent: Tag::CredentialValue.into(),
                        tag: Tag::Password,
                    });
                }
                let value = password.encode(Tag::CredentialValue, version)?;
                fields::no_zero(value.children())?;
                credential.put_item(value);
                return Ok(credential.finish());
            }
            Credential::Certificate(certificate) => {
                credential.put_item(certificate.encode(Tag::CredentialValue, version)?);
                return Ok(credential.finish());
            }
            Credential::Other { value: raw, .. } => {
                if raw.tag != Tag::CredentialValue {
                    return Err(Error::WrongTag {
                        expected: Tag::CredentialValue,
                        found: raw.tag,
                    });
                }
                credential.put_item(raw.clone());
                return Ok(credential.finish());
            }
        }
        let value = value.finish();
        fields::no_zero(value.children())?;
        credential.put_item(value);
        Ok(credential.finish())
    }

    /// Reads a *Credential* structure.
    pub fn decode(item: &Ttlv, version: Version) -> Result<Credential> {
        let mut credential = Reader::new(item, Tag::Credential, version)?;
        let credential_type =
            fields::enumeration::<CredentialType>(credential.required(Tag::CredentialType)?)?;
        let raw = credential.required(Tag::CredentialValue)?;
        credential.finish()?;
        let as_it_came = || Credential::Other {
            credential_type,
            value: raw.clone(),
        };
        // Written from its fields, one with a zero byte would be refused.
        let has_zero = fields::no_zero(raw.children()).is_err();

        // Only for the first ones does KMIP say what the value is, a structure.
        // It does not for the next two, and what is not a password or a
        // certificate is kept as it came, whatever its type; so is the value
        // of any other type.
        let known = match credential_type {
            Enumerated::Known(
                known @ (CredentialType::UsernameAndPassword
                | CredentialType::Device
                | CredentialType::Attestation
                | CredentialType::OneTimePassword
                | CredentialType::HashedPassword
                | CredentialType::Ticket),
            ) => known,
            other => {
                let read = match other {
                    Enumerated::Known(CredentialType::Password) => {
                        PasswordCredential::decode(raw, Tag::CredentialValue, version)
                            .ok()
                            .filter(|read| says_a_password(read) && !has_zero)
                            .map(Credential::Password)
                    }
                    Enumerated::Known(CredentialType::Certificate) => {
                        Certificate::decode(raw, Tag::CredentialValue, version)
                            .ok()
                            .map(Credential::Certificate)
                    }
                    _ => None,
                };
                return Ok(read.unwrap_or_else(as_it_came));
            }
        };
        let mut value = Reader::new(raw, Tag::CredentialValue, version)?;
        let decoded = match known {
            CredentialType::UsernameAndPassword => Credential::UsernameAndPassword {
                username: fields::text(value.required(Tag::Username)?)?,
                password: value
                    .optional(Tag::Password)
                    .map(fields::text)
                    .transpose()?,
            },
            CredentialType::Device => {
                let password = value
                    .optional(Tag::Password)
                    .map(fields::text)
                    .transpose()?;
                let mut optional_text = |tag| value.optional(tag).map(fields::text).transpose();
                Credential::Device {
                    device_serial_number: optional_text(Tag::DeviceSerialNumber)?,
                    password,
                    device_identifier: optional_text(Tag::DeviceIdentifier)?,
                    network_identifier: optional_text(Tag::NetworkIdentifier)?,
                    machine_identifier: optional_text(Tag::MachineIdentifier)?,
                    media_identifier: optional_text(Tag::MediaIdentifier)?,
                }
            }
            CredentialType::Attestation => Credential::Attestation {
                nonce: Nonce::decode(value.required(Tag::Nonce)?, version)?,
                attestation_type: fields::enumeration(value.required(Tag::AttestationType)?)?,
                attestation_measurement: value
                    .optional(Tag::AttestationMeasurement)
                    .map(fields::bytes)
                    .transpose()?,
                attestation_assertion: value
                    .optional(Tag::AttestationAssertion)
                    .map(fields::bytes)
                    .transpose()?,
            },
            CredentialType::OneTimePassword => Credential::OneTimePassword {
                username: fields::text(value.required(Tag::Username)?)?,
                password: value
                    .optional(Tag::Password)
                    .map(fields::text)
                    .transpose()?,
                one_time_password: fields::text(value.required(Tag::OneTimePassword)?)?,
            },
            CredentialType::HashedPassword => Credential::HashedPassword {
                username: fields::text(value.required(Tag::Username)?)?,
                timestamp: fields::date_time_extended(value.required(Tag::TimeStamp)?)?,
                hashing_algorithm: value
                    .optional(Tag::HashingAlgorithm)
                    .map(fields::enumeration)
                    .transpose()?,
                hashed_password: fields::bytes(value.required(Tag::HashedPassword)?)?,
            },
            CredentialType::Ticket => {
                Credential::Ticket(Ticket::decode(value.required(Tag::Ticket)?, version)?)
            }
            // Chosen above: none comes here.
            _ => return Ok(as_it_came()),
        };
        value.finish()?;
        Ok(if has_zero { as_it_came() } else { decoded })
    }
}

/// Whether a *Password* credential has a password, in either form.
fn says_a_password(credential: &PasswordCredential) -> bool {
    credential.password.is_some() || credential.salted_password.is_some()
}

impl Ticket {
    /// Writes the *Ticket* structure.
    pub fn encode(&self, version: Version) -> Result<Ttlv> {
        let mut ticket = Writer::new(Tag::Ticket, version)?;
        ticket.put_enumeration(Tag::TicketType, self.ticket_type)?;
        ticket.put(
            Tag::TicketValue,
            Value::ByteString(self.ticket_value.to_vec()),
        )?;
        Ok(ticket.finish())
    }

    /// Reads a *Ticket* structure.
    pub fn decode(item: &Ttlv, version: Version) -> Result<Ticket> {
        let mut ticket = Reader::new(item, Tag::Ticket, version)?;
        let decoded = Ticket {
            ticket_type: fields::enumeration(ticket.required(Tag::TicketType)?)?,
            ticket_value: fields::bytes(ticket.required(Tag::TicketValue)?)?,
        };
        ticket.finish()?;
        Ok(decoded)
    }
}

impl Item for Ticket {
    fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
        Ticket::encode(self, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<Ticket> {
        Ticket::decode(item, version)
    }
}

impl Nonce {
    /// Writes the *Nonce* structure.
    pub fn encode(&self, version: Version) -> Result<Ttlv> {
        let mut nonce = Writer::new(Tag::Nonce, version)?;
        nonce.put(Tag::NonceId, Value::ByteString(self.id.clone()))?;
        nonce.put(Tag::NonceValue, Value::ByteString(self.value.clone()))?;
        Ok(nonce.finish())
    }

    /// Reads a *Nonce* structure.
    pub fn decode(item: &Ttlv, version: Version) -> Result<Nonce> {
        let mut nonce = Reader::new(item, Tag::Nonce, version)?;
        let decoded = Nonce {
            id: fields::bytes(nonce.required(Tag::NonceId)?)?,
            value: fields::bytes(nonce.required(Tag::NonceValue)?)?,
        };
        nonce.finish()?;
        Ok(decoded)
    }
}

impl Item for Nonce {
    fn encode(&self, _tag: Tag, version: Version) -> Result<Ttlv> {
        Nonce::encode(self, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, version: Version) -> Result<Nonce> {
        Nonce::decode(item, version)
    }
}

pub(super) use crate::secret::REDACTED;

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret = |present: bool| if present { Some(REDACTED) } else { None };
        match self {
            Credential::UsernameAndPassword { username, password } => f
                .debug_struct("UsernameAndPassword")
                .field("username", username)
                .field("password", &secret(password.is_some()))
                .finish(),
            Credential::Device {
                device_serial_number,
                password,
                device_identifier,
                network_identifier,
                machine_identifier,
                media_identifier,
            } => f
                .debug_struct("Device")
                .field("device_serial_number", device_serial_number)
                .field("password", &secret(password.is_some()))
                .field("device_identifier", device_identifier)
                .field("network_identifier", network_identifier)
                .field("machine_identifier", machine_identifier)
                .field("media_identifier", media_identifier)
                .finish(),
            Credential::Attestation {
                nonce,
                attestation_type,
                ..
            } => f
                .debug_struct("Attestation")
                .field("nonce", nonce)
                .field("attestation_type", attestation_type)
                .finish_non_exhaustive(),
            Credential::OneTimePassword {
                username, password, ..
            } => f
                .debug_struct("OneTimePassword")
                .field("username", username)
                .field("password", &secret(password.is_some()))
                .field("one_time_password", &REDACTED)
                .finish(),
            Credential::HashedPassword {
                username,
                timestamp,
                hashing_algorithm,
                ..
            } => f
                .debug_struct("HashedPassword")
                .field("username", username)
                .field("timestamp", timestamp)
                .field("hashing_algorithm", hashing_algorithm)
                .field("hashed_password", &REDACTED)
                .finish(),
            Credential::Ticket(ticket) => f.debug_tuple("Ticket").field(ticket).finish(),
            Credential::Password(password) => f.debug_tuple("Password").field(password).finish(),
            Credential::Certificate(certificate) => {
                f.debug_tuple("Certificate").field(certificate).finish()
            }
            Credential::Other {
                credential_type, ..
            } => f
                .debug_struct("Other")
                .field("credential_type", credential_type)
                .field("value", &REDACTED)
                .finish(),
        }
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("ticket_type", &self.ticket_type)
            .field("ticket_value", &REDACTED)
            .finish()
    }
}
