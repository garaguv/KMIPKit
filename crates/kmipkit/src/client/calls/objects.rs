//! Calls that create, store, fetch and retire managed objects.

use super::{Call, calls_on_one_object, calls_with_attributes, for_both_clients};
use crate::Secret;
use crate::client::{Client, Error};
use crate::protocol::attributes::{
    Attribute, DeactivationReason, Name, RevocationReason, WithAttributes,
};
use crate::protocol::objects::{Certificate, CertificateRequest, ManagedObject};
use crate::protocol::operations::{
    ActivateRequest, ArchiveRequest, CertifyRequest, CheckRequest, CreateCredentialRequest,
    CreateGroupRequest, CreateKeyPairRequest, CreateRequest, CreateSplitKeyRequest,
    CreateUserRequest, DeactivateRequest, DecapsulateRequest, DerivationParameters,
    DeriveKeyRequest, DestroyRequest, EncapsulateRequest, ExportRequest, GetRequest,
    GetUsageAllocationRequest, ImportRequest, JoinSplitKeyRequest, KeyPurpose,
    KeyWrappingSpecification, LocateRequest, NotifyRequest, ObliterateRequest, ObtainLeaseRequest,
    PutRequest, ReCertifyRequest, ReKeyKeyPairRequest, ReKeyRequest, ReProvisionRequest,
    RecoverRequest, RegisterRequest, RevokeRequest, ValidateRequest,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{
    CertificateRequestType, CredentialType, CryptographicAlgorithm, CryptographicUsageMask,
    DerivationMethod, HashingAlgorithm, KeyCompressionType, KeyFormatType, KeyWrapType,
    ObjectClassMask, ObjectGroupMember, ObjectType, ProtectionStorageMask, PutFunction,
    RecommendedCurve, SecretDataType, SplitKeyMethod, StorageStatusMask, Tag,
};

calls_on_one_object! {
    /// *Destroy*: destroys the key material of an object.
    destroy => DestroyRequest,
    /// *Activate*: makes an object usable for cryptography.
    activate => ActivateRequest,
    /// *Archive*: lets the server move an object to offline storage.
    archive => ArchiveRequest,
    /// *Recover*: brings an archived object back online.
    recover => RecoverRequest,
    /// *Obtain Lease*: asks how long the client may keep using its copy of
    /// an object.
    obtain_lease => ObtainLeaseRequest,
}

for_both_clients! {
    /// *Create*: generates an object of `object_type` on the server. Give
    /// its attributes with the methods of the call.
    pub fn create(&mut self, object_type: ObjectType) -> Call<'_, CreateRequest, Self> {
        Call::new(self, CreateRequest {
            object_type: object_type.into(),
            attributes: Vec::new(),
            protection_storage_masks: None,
        })
    }

    /// *Create*: generates an AES key of 128, 192 or 256 bits that can only do
    /// what `purpose` needs, to encrypt or to wrap
    /// ([`CreateRequest::aes_key`]). What is not so is
    /// [`Error::InvalidRequest`], as in those that follow.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let key = client
    ///     .create_aes_key(256, KeyPurpose::Encrypt)?
    ///     .name("payments")
    ///     .active()
    ///     .send()?;
    /// # let _ = key;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn create_aes_key(
        &mut self,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateRequest, Self>, Error> {
        let request = CreateRequest::aes_key(length, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create*: generates a key of any symmetric algorithm, `length` bits long, to
    /// encrypt or to wrap: for what has no function of its own, as Camellia. The
    /// server says whether there is such a key ([`CreateRequest::symmetric_key`]).
    pub fn create_symmetric_key(
        &mut self,
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateRequest, Self>, Error> {
        let request = CreateRequest::symmetric_key(algorithm, length, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create*: generates a key of `length` bits, 112 or more, to make and
    /// verify HMAC codes with a hash ([`CreateRequest::hmac_key`]).
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn create_hmac_key(
        &mut self,
        hashing_algorithm: HashingAlgorithm,
        length: i32,
    ) -> Result<Call<'_, CreateRequest, Self>, Error> {
        let request = CreateRequest::hmac_key(hashing_algorithm, length);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create Key Pair*: generates an RSA pair of 2048 bits or more, each of
    /// whose keys can only do its part of `purpose`: to sign, to encrypt or to
    /// wrap ([`CreateKeyPairRequest::rsa`]).
    ///
    /// The server decides whether the private key may be taken out of it;
    /// `.private_key_attribute(Attribute::Sensitive(true))` lets it out only wrapped,
    /// and `Attribute::Extractable(false)` never.
    pub fn create_rsa_key_pair(
        &mut self,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest, Self>, Error> {
        let request = CreateKeyPairRequest::rsa(length, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create Key Pair*: generates a pair of an elliptic curve, to sign or to
    /// agree on a secret, with the length of the curve
    /// ([`CreateKeyPairRequest::ec`]).
    ///
    /// The server decides whether the private key may be taken out of it;
    /// `.private_key_attribute(Attribute::Sensitive(true))` lets it out only wrapped,
    /// and `Attribute::Extractable(false)` never.
    pub fn create_ec_key_pair(
        &mut self,
        curve: RecommendedCurve,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest, Self>, Error> {
        let request = CreateKeyPairRequest::ec(curve, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create Key Pair*: generates a pair of any algorithm, `length` bits long,
    /// each of whose keys can only do its part of `purpose`: for what has no
    /// function of its own, as DSA. The server says whether there is such a pair
    /// ([`CreateKeyPairRequest::key_pair`]).
    pub fn create_key_pair(
        &mut self,
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest, Self>, Error> {
        let request = CreateKeyPairRequest::key_pair(algorithm, length, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create Key Pair*: generates a pair of an algorithm whose name says all:
    /// Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA, ML-KEM and the hybrids of
    /// ML-KEM ([`CreateKeyPairRequest::of`]).
    ///
    /// The server decides whether the private key may be taken out of it;
    /// `.private_key_attribute(Attribute::Sensitive(true))` lets it out only wrapped,
    /// and `Attribute::Extractable(false)` never.
    pub fn create_key_pair_of(
        &mut self,
        algorithm: CryptographicAlgorithm,
    ) -> Result<Call<'_, CreateKeyPairRequest, Self>, Error> {
        let request = CreateKeyPairRequest::of(algorithm);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Register*: stores on the server an object the client has.
    pub fn register(&mut self, object: ManagedObject) -> Call<'_, RegisterRequest, Self> {
        Call::new(self, RegisterRequest {
            object_type: object.object_type().into(),
            attributes: Vec::new(),
            object,
            protection_storage_masks: None,
        })
    }

    /// *Register*: stores a symmetric key from its bytes, for `usage`
    /// ([`RegisterRequest::symmetric_key`]).
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn register_symmetric_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        key: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let request = RegisterRequest::symmetric_key(algorithm, key, usage)?;
        Ok(Call::new(self, request))
    }

    /// *Register*: stores a private key that a file has in PEM or DER, for
    /// `usage` ([`RegisterRequest::private_key`]). `passphrase` opens one that is
    /// encrypted: without it that is an error, and nobody is asked for it.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), Box<dyn std::error::Error>> {
    /// use kmipkit::spec::CryptographicUsageMask;
    ///
    /// let file = std::fs::read("signer.pem")?;
    /// let id = client
    ///     .register_private_key(&file, CryptographicUsageMask::SIGN, None)?
    ///     .name("signer")
    ///     .active()
    ///     .send()?
    ///     .unique_identifier;
    /// # let _ = id;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn register_private_key(
        &mut self,
        key: &[u8],
        usage: CryptographicUsageMask,
        passphrase: Option<&str>,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let request = RegisterRequest::private_key(key, usage, passphrase)?;
        Ok(Call::new(self, request))
    }

    /// *Register*: stores a public key that a file has in PEM or DER, for
    /// `usage` ([`RegisterRequest::public_key`]).
    pub fn register_public_key(
        &mut self,
        key: &[u8],
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let request = RegisterRequest::public_key(key, usage)?;
        Ok(Call::new(self, request))
    }

    /// *Register*: stores an X.509 certificate that a file has in PEM or DER,
    /// whose key is for `usage`, with the attributes that KMIP requires of one
    /// ([`RegisterRequest::certificate`]).
    pub fn register_certificate(
        &mut self,
        certificate: &[u8],
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let request = RegisterRequest::certificate(certificate, usage)?;
        Ok(Call::new(self, request))
    }

    /// *Import*: stores an object exported from another server, under the
    /// unique identifier it had there.
    pub fn import(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        object: ManagedObject,
    ) -> Call<'_, ImportRequest, Self> {
        Call::new(self, ImportRequest {
            unique_identifier: unique_identifier.into(),
            object_type: object.object_type().into(),
            replace_existing: None,
            key_wrap_type: None,
            attributes: Vec::new(),
            object,
        })
    }

    /// *Get*: returns an object.
    pub fn get(&mut self, unique_identifier: impl Into<Identifier>) -> Call<'_, GetRequest, Self> {
        Call::new(self, GetRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..GetRequest::default()
        })
    }

    /// *Export*: returns an object with all its attributes, to import it
    /// into another server.
    pub fn export(&mut self, unique_identifier: impl Into<Identifier>) -> Call<'_, ExportRequest, Self> {
        Call::new(self, ExportRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..ExportRequest::default()
        })
    }

    /// *Locate*: finds the objects that have the attributes given with the
    /// methods of the call; all objects, if none is given.
    pub fn locate(&mut self) -> Call<'_, LocateRequest, Self> {
        Call::new(self, LocateRequest {
            maximum_items: None,
            offset_items: None,
            storage_status_mask: None,
            object_group_member: None,
            object_class_mask: None,
            attributes: Vec::new(),
        })
    }

    /// *Check*: asks whether an object may be used as the methods of the
    /// call describe, without using it.
    pub fn check(&mut self, unique_identifier: impl Into<Identifier>) -> Call<'_, CheckRequest, Self> {
        Call::new(self, CheckRequest {
            unique_identifier: Some(unique_identifier.into()),
            usage_limits_count: None,
            cryptographic_usage_mask: None,
            lease_time: None,
        })
    }

    /// *Get Usage Allocation*: reserves `count` units of the usage limits of
    /// an object.
    pub fn get_usage_allocation(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        count: i64,
    ) -> Call<'_, GetUsageAllocationRequest, Self> {
        Call::new(self, GetUsageAllocationRequest {
            unique_identifier: Some(unique_identifier.into()),
            usage_limits_count: count,
        })
    }

    /// *Revoke*: declares that an object must no longer be used, and why.
    pub fn revoke(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        reason: RevocationReason,
    ) -> Call<'_, RevokeRequest, Self> {
        Call::new(self, RevokeRequest {
            unique_identifier: Some(unique_identifier.into()),
            revocation_reason: Some(reason),
            compromise_occurrence_date: None,
        })
    }

    /// *Deactivate*: ends the active life of an object. KMIP 3.0.
    pub fn deactivate(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, DeactivateRequest, Self> {
        Call::new(self, DeactivateRequest {
            unique_identifier: unique_identifier.into(),
            deactivation_reason: None,
            deactivation_date: None,
        })
    }

    /// *Put*: gives an object to the other side, new to it. A server sends
    /// it: this is for a program that acts as one. To replace an object,
    /// change `put_function` and `replaced_unique_identifier` of the request
    /// ([`with`](Call::with)). KMIP 2.0 and newer.
    pub fn put(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        object: ManagedObject,
    ) -> Call<'_, PutRequest, Self> {
        Call::new(self, PutRequest {
            unique_identifier: unique_identifier.into(),
            put_function: PutFunction::New.into(),
            replaced_unique_identifier: None,
            object,
            attributes: None,
        })
    }

    /// *Notify*: tells the other side that `attributes` of an object have
    /// these values now. A server sends it: this is for a program that acts
    /// as one. Those that were deleted go in `deleted_attributes` of the
    /// request ([`with`](Call::with)). KMIP 2.0 and newer.
    pub fn notify(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attributes: impl IntoIterator<Item = Attribute>,
    ) -> Call<'_, NotifyRequest, Self> {
        let attributes: Vec<_> = attributes.into_iter().collect();
        Call::new(self, NotifyRequest {
            unique_identifier: unique_identifier.into(),
            attributes: (!attributes.is_empty()).then_some(attributes),
            deleted_attributes: Vec::new(),
        })
    }

    /// *Obliterate*: removes every trace of a destroyed object. KMIP 3.0.
    pub fn obliterate(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, ObliterateRequest, Self> {
        Call::new(self, ObliterateRequest {
            unique_identifier: unique_identifier.into(),
        })
    }

    /// *Re-key*: replaces a symmetric key with a new one that has the same
    /// attributes.
    pub fn re_key(&mut self, unique_identifier: impl Into<Identifier>) -> Call<'_, ReKeyRequest, Self> {
        Call::new(self, ReKeyRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..ReKeyRequest::default()
        })
    }

    /// *Re-key Key Pair*: replaces a key pair, named by its private key, with
    /// a new one that has the same attributes.
    pub fn re_key_key_pair(
        &mut self,
        private_key_unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, ReKeyKeyPairRequest, Self> {
        Call::new(self, ReKeyKeyPairRequest {
            private_key_unique_identifier: Some(private_key_unique_identifier.into()),
            ..ReKeyKeyPairRequest::default()
        })
    }

    /// *Certify*: asks the server to issue a certificate for a public key or
    /// a certificate request object.
    pub fn certify(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, CertifyRequest, Self> {
        Call::new(self, CertifyRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..CertifyRequest::default()
        })
    }

    /// *Re-certify*: renews a certificate.
    pub fn re_certify(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, ReCertifyRequest, Self> {
        Call::new(self, ReCertifyRequest {
            unique_identifier: Some(unique_identifier.into()),
            ..ReCertifyRequest::default()
        })
    }

    /// *Derive Key*: derives a symmetric key or secret data (`object_type`)
    /// from an object the server holds. Its attributes, the length among
    /// them, are given with the methods of the call.
    pub fn derive_key(
        &mut self,
        object_type: ObjectType,
        unique_identifier: impl Into<Identifier>,
        method: DerivationMethod,
        parameters: DerivationParameters,
    ) -> Call<'_, DeriveKeyRequest, Self> {
        Call::new(self, DeriveKeyRequest {
            object_type: object_type.into(),
            unique_identifiers: vec![unique_identifier.into()],
            derivation_method: method.into(),
            derivation_parameters: parameters,
            attributes: Vec::new(),
        })
    }

    /// *Create Split Key*: generates a key split into `parts` parts, any
    /// `threshold` of which rebuild it.
    pub fn create_split_key(
        &mut self,
        parts: i32,
        threshold: i32,
        method: SplitKeyMethod,
    ) -> Call<'_, CreateSplitKeyRequest, Self> {
        Call::new(self, CreateSplitKeyRequest {
            object_type: ObjectType::SplitKey.into(),
            unique_identifier: None,
            split_key_parts: parts,
            split_key_threshold: threshold,
            split_key_method: method.into(),
            prime_field_size: None,
            attributes: Vec::new(),
            protection_storage_masks: None,
        })
    }

    /// *Join Split Key*: rebuilds an object of `object_type` from the parts
    /// of a split key.
    pub fn join_split_key<I>(
        &mut self,
        object_type: ObjectType,
        parts: impl IntoIterator<Item = I>,
    ) -> Call<'_, JoinSplitKeyRequest, Self>
    where
        I: Into<Identifier>,
    {
        Call::new(self, JoinSplitKeyRequest {
            object_type: object_type.into(),
            unique_identifiers: parts.into_iter().map(Into::into).collect(),
            secret_data_type: None,
            attributes: None,
            protection_storage_masks: None,
        })
    }

    /// *Validate*: asks the server to validate a certificate chain, given
    /// with [`Call::with`] as certificates or as the identifiers of
    /// certificate objects.
    pub fn validate(&mut self) -> Call<'_, ValidateRequest, Self> {
        Call::new(self, ValidateRequest::default())
    }

    /// *Re-provision*: replaces the client's own credential, given with
    /// [`Call::with`] as a certificate request or a certificate.
    pub fn re_provision(&mut self) -> Call<'_, ReProvisionRequest, Self> {
        Call::new(self, ReProvisionRequest::default())
    }

    /// *Create User*: creates a user. KMIP 3.0.
    pub fn create_user(&mut self) -> Call<'_, CreateUserRequest, Self> {
        Call::new(self, CreateUserRequest {
            attributes: Vec::new(),
        })
    }

    /// *Create Group*: creates a group of users. KMIP 3.0.
    pub fn create_group(&mut self) -> Call<'_, CreateGroupRequest, Self> {
        Call::new(self, CreateGroupRequest {
            attributes: Vec::new(),
        })
    }

    /// *Create Credential*: stores a credential a user can authenticate
    /// with: a password, device, hashed password or one-time password
    /// credential object, or a certificate. KMIP 3.0.
    pub fn create_credential(
        &mut self,
        credential_type: CredentialType,
        credential: ManagedObject,
    ) -> Call<'_, CreateCredentialRequest, Self> {
        Call::new(self, CreateCredentialRequest {
            credential_type: credential_type.into(),
            attributes: Vec::new(),
            credential,
        })
    }
}

/// Adds what a program says of a new object. An object has one *Cryptographic
/// Usage Mask* and one *Activation Date*: the last one said takes the place of
/// the one there is, as after `create_aes_key` or `active`.
fn say(attributes: &mut Vec<Attribute>, attribute: Attribute) {
    let only_one = matches!(
        attribute,
        Attribute::CryptographicUsageMask(_)
            | Attribute::ActivationDate(_)
            | Attribute::ProtectionPeriod(_)
            | Attribute::ProtectionLevel(_)
            | Attribute::QuantumSafe(_)
    );
    let there = attributes
        .iter_mut()
        .find(|own| only_one && own.tag() == attribute.tag());
    match there {
        Some(own) => *own = attribute,
        None => attributes.push(attribute),
    }
}

/// Adds what an object that is looked for has: two dates are a range.
fn look_for(attributes: &mut Vec<Attribute>, attribute: Attribute) {
    attributes.push(attribute);
}

calls_with_attributes!(required look_for: LocateRequest);
calls_with_attributes!(required say:
    CreateRequest, RegisterRequest, ImportRequest, DeriveKeyRequest,
    CreateSplitKeyRequest, CreateUserRequest, CreateGroupRequest, CreateCredentialRequest
);
calls_with_attributes!(optional:
    ReKeyRequest, CertifyRequest, ReCertifyRequest, JoinSplitKeyRequest,
    EncapsulateRequest, DecapsulateRequest, PutRequest, NotifyRequest
);

/// Declares `usage` for the calls that create an object with attributes.
macro_rules! calls_with_usage {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Says what the new object may be used for, for example
                /// `CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT`.
                pub fn usage(self, usage: CryptographicUsageMask) -> Self {
                    self.attribute(Attribute::CryptographicUsageMask(usage))
                }
            }
        )*
    };
}

calls_with_usage!(CreateRequest, RegisterRequest, DeriveKeyRequest);

/// Declares `active` for the calls that make an object to use at once.
macro_rules! calls_that_can_activate {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Makes the new object *Active*, ready to use, in this one
                /// request, without an *Activate*: its *Activation Date* is one
                /// that has passed ([`Attribute::already_active`]). Of a pair,
                /// both keys.
                ///
                /// The answer does not have the state. If a server does not take
                /// the date as one that has passed, the object is there and is
                /// *Pre-Active*: its attribute *State* says so, and
                /// [`Client::activate`] activates it.
                /// A server may refuse the date instead, as PyKMIP 0.11.0 does
                /// (Invalid Field): nothing is made then, and the program asks
                /// again without it and sends an Activate.
                pub fn active(self) -> Self {
                    self.attribute(Attribute::already_active())
                }
            }
        )*
    };
}

calls_that_can_activate!(
    CreateRequest,
    CreateKeyPairRequest,
    RegisterRequest,
    DeriveKeyRequest,
    ImportRequest
);

/// A method for each attribute, for both keys: see `calls_with_attributes`.
impl<C> WithAttributes for Call<'_, CreateKeyPairRequest, C> {
    fn attribute(self, attribute: impl Into<Attribute>) -> Self {
        Call::<'_, CreateKeyPairRequest, C>::attribute(self, attribute)
    }
}

impl<C> WithAttributes for Call<'_, ReKeyKeyPairRequest, C> {
    fn attribute(self, attribute: impl Into<Attribute>) -> Self {
        Call::<'_, ReKeyKeyPairRequest, C>::attribute(self, attribute)
    }
}

/// Takes the usage out of the attributes of one key of a pair.
fn without_usage(attributes: &mut Option<Vec<Attribute>>) {
    if let Some(own) = attributes {
        own.retain(|each| each.tag() != Tag::CryptographicUsageMask);
        if own.is_empty() {
            *attributes = None;
        }
    }
}

macro_rules! key_pair_attribute_methods {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Adds an attribute for both keys. A *Cryptographic Usage Mask* takes
                /// the place of those that each key has, which would win over it.
                pub fn attribute(mut self, attribute: impl Into<Attribute>) -> Self {
                    let attribute = attribute.into();
                    if attribute.tag() == Tag::CryptographicUsageMask {
                        without_usage(&mut self.request.private_key_attributes);
                        without_usage(&mut self.request.public_key_attributes);
                    }
                    let attributes = &mut self.request.common_attributes;
                    say(attributes.get_or_insert_default(), attribute);
                    self
                }

                /// Adds an attribute for the private key.
                pub fn private_key_attribute(mut self, attribute: impl Into<Attribute>) -> Self {
                    let attributes = &mut self.request.private_key_attributes;
                    say(attributes.get_or_insert_default(), attribute.into());
                    self
                }

                /// Adds an attribute for the public key.
                pub fn public_key_attribute(mut self, attribute: impl Into<Attribute>) -> Self {
                    let attributes = &mut self.request.public_key_attributes;
                    say(attributes.get_or_insert_default(), attribute.into());
                    self
                }

                /// Gives each key a name. In KMIP a name is of one object only, so the
                /// two are different, and one name for both is not taken.
                pub fn name(self, private: impl Into<String>, public: impl Into<String>) -> Self {
                    self.private_key_attribute(Attribute::Name(Name::new(private)))
                        .public_key_attribute(Attribute::Name(Name::new(public)))
                }

                /// Says what each key may be used for: for example,
                /// `CryptographicUsageMask::SIGN` and `CryptographicUsageMask::VERIFY`.
                pub fn usage(
                    self,
                    private: CryptographicUsageMask,
                    public: CryptographicUsageMask,
                ) -> Self {
                    self.private_key_attribute(Attribute::CryptographicUsageMask(private))
                        .public_key_attribute(Attribute::CryptographicUsageMask(public))
                }
            }
        )*
    };
}

key_pair_attribute_methods!(CreateKeyPairRequest, ReKeyKeyPairRequest);

impl<C> Call<'_, PutRequest, C> {
    /// Marks this *Put* as replacing an existing object (`PutFunction::Replace`)
    /// and sets *Replaced Unique Identifier*.
    pub fn replacing(mut self, replaced_unique_identifier: impl Into<Identifier>) -> Self {
        self.request.put_function = PutFunction::Replace.into();
        self.request.replaced_unique_identifier = Some(replaced_unique_identifier.into());
        self
    }
}

impl<C> Call<'_, NotifyRequest, C> {
    /// Records one attribute as deleted in this *Notify* request.
    pub fn deleted_attribute(
        mut self,
        attribute: impl Into<crate::protocol::operations::AttributeReference>,
    ) -> Self {
        self.request.deleted_attributes.push(attribute.into());
        self
    }

    /// Records multiple attributes as deleted in this *Notify* request.
    pub fn deleted_attributes<A>(mut self, attributes: impl IntoIterator<Item = A>) -> Self
    where
        A: Into<crate::protocol::operations::AttributeReference>,
    {
        self.request
            .deleted_attributes
            .extend(attributes.into_iter().map(Into::into));
        self
    }
}

/// Declares the methods that say how a key should be returned.
macro_rules! calls_that_return_keys {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Asks for the key in this format.
                pub fn key_format(mut self, format: impl Into<Enumerated<KeyFormatType>>) -> Self {
                    self.request.key_format_type = Some(format.into());
                    self
                }

                /// Asks for a key that was registered wrapped either as
                /// registered or unwrapped.
                pub fn key_wrap_type(
                    mut self,
                    wrap_type: impl Into<Enumerated<KeyWrapType>>,
                ) -> Self {
                    self.request.key_wrap_type = Some(wrap_type.into());
                    self
                }

                /// Asks for an elliptic curve public key with this
                /// compression.
                pub fn key_compression(
                    mut self,
                    compression: impl Into<Enumerated<KeyCompressionType>>,
                ) -> Self {
                    self.request.key_compression_type = Some(compression.into());
                    self
                }

                /// Asks the server to wrap the key before returning it.
                pub fn wrapped_with(mut self, specification: KeyWrappingSpecification) -> Self {
                    self.request.key_wrapping_specification = Some(specification);
                    self
                }
            }
        )*
    };
}

calls_that_return_keys!(GetRequest, ExportRequest);

impl<C> Call<'_, ImportRequest, C> {
    /// Replaces the object that already has this unique identifier, if any.
    pub fn replace_existing(mut self) -> Self {
        self.request.replace_existing = Some(true);
        self
    }

    /// Sets *Key Wrap Type* when importing a wrapped key.
    pub fn key_wrap_type(mut self, wrap_type: impl Into<Enumerated<KeyWrapType>>) -> Self {
        self.request.key_wrap_type = Some(wrap_type.into());
        self
    }
}

impl<C> Call<'_, LocateRequest, C> {
    /// Returns at most this many identifiers.
    pub fn maximum_items(mut self, maximum: i32) -> Self {
        self.request.maximum_items = Some(maximum);
        self
    }

    /// Skips this many matches first.
    pub fn offset_items(mut self, offset: i32) -> Self {
        self.request.offset_items = Some(offset);
        self
    }

    /// Filters by *Storage Status Mask* (on-line and/or archival storage).
    pub fn storage_status_mask(mut self, mask: StorageStatusMask) -> Self {
        self.request.storage_status_mask = Some(mask);
        self
    }

    /// Filters by *Object Group Member* (KMIP 2.x only).
    pub fn object_group_member(mut self, member: impl Into<Enumerated<ObjectGroupMember>>) -> Self {
        self.request.object_group_member = Some(member.into());
        self
    }

    /// Filters by *Object Class Mask* (KMIP 3.0 only).
    pub fn object_class_mask(mut self, mask: ObjectClassMask) -> Self {
        self.request.object_class_mask = Some(mask);
        self
    }
}

impl<C> Call<'_, CheckRequest, C> {
    /// Asks whether the object may be used for all of `usage`.
    pub fn usage(mut self, usage: CryptographicUsageMask) -> Self {
        self.request.cryptographic_usage_mask = Some(usage);
        self
    }

    /// Checks whether at least `count` usage units remain.
    pub fn usage_limits_count(mut self, count: i64) -> Self {
        self.request.usage_limits_count = Some(count);
        self
    }

    /// Checks whether a lease of `seconds` may be obtained (Check does not grant one).
    pub fn lease_time(mut self, seconds: u32) -> Self {
        self.request.lease_time = Some(seconds);
        self
    }
}

impl<C> Call<'_, RevokeRequest, C> {
    /// Says when the object was compromised, in seconds since the Unix
    /// epoch.
    pub fn compromised_at(mut self, date: i64) -> Self {
        self.request.compromise_occurrence_date = Some(date);
        self
    }
}

impl<C> Call<'_, DeactivateRequest, C> {
    /// Sets *Deactivation Reason* (KMIP 3.0).
    pub fn reason(mut self, reason: DeactivationReason) -> Self {
        self.request.deactivation_reason = Some(reason);
        self
    }

    /// Sets *Deactivation Date* in seconds since the Unix epoch (KMIP 3.0).
    pub fn deactivation_date(mut self, date: i64) -> Self {
        self.request.deactivation_date = Some(date);
        self
    }
}

macro_rules! calls_with_protection_storage_masks {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Sets *Protection Storage Masks* (ordered alternatives of storage bitmasks).
                pub fn protection_storage_masks(
                    mut self,
                    masks: impl IntoIterator<Item = ProtectionStorageMask>,
                ) -> Self {
                    self.request.protection_storage_masks = Some(masks.into_iter().collect());
                    self
                }
            }
        )*
    };
}

calls_with_protection_storage_masks!(
    CreateRequest,
    RegisterRequest,
    CertifyRequest,
    ReCertifyRequest,
    ReKeyRequest,
    CreateSplitKeyRequest,
    JoinSplitKeyRequest
);

macro_rules! key_pair_protection_masks {
    ($($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Sets *Common Protection Storage Masks* for both keys of the pair.
                pub fn common_protection_storage_masks(
                    mut self,
                    masks: impl IntoIterator<Item = ProtectionStorageMask>,
                ) -> Self {
                    self.request.common_protection_storage_masks =
                        Some(masks.into_iter().collect());
                    self
                }

                /// Sets *Private Protection Storage Masks* for the private key.
                pub fn private_protection_storage_masks(
                    mut self,
                    masks: impl IntoIterator<Item = ProtectionStorageMask>,
                ) -> Self {
                    self.request.private_protection_storage_masks =
                        Some(masks.into_iter().collect());
                    self
                }

                /// Sets *Public Protection Storage Masks* for the public key.
                pub fn public_protection_storage_masks(
                    mut self,
                    masks: impl IntoIterator<Item = ProtectionStorageMask>,
                ) -> Self {
                    self.request.public_protection_storage_masks =
                        Some(masks.into_iter().collect());
                    self
                }
            }
        )*
    };
}

key_pair_protection_masks!(CreateKeyPairRequest, ReKeyKeyPairRequest);

impl<C> Call<'_, CreateKeyPairRequest, C> {
    /// The pair comes from `seed`, and the same seed makes the same pair: of 32 bytes for
    /// ML-DSA; of 64 for ML-KEM, *d* and then *z*; and of 48, 72 or 96 for SLH-DSA,
    /// *SK.seed*, *SK.prf* and *PK.seed*. One of another size is refused before it is
    /// sent. KMIP 3.0.
    ///
    /// > **Warning**: the seed is the private key. Who has it has the key, wherever the
    /// > server keeps it.
    pub fn seed(mut self, seed: impl Into<Secret<Vec<u8>>>) -> Self {
        self.request.seed = Some(seed.into());
        self
    }
}

macro_rules! calls_with_a_certificate_request {
    ($($request:ident),*) => {$(
        impl<C> Call<'_, $request, C> {
            /// Sets *Certificate Request Type* (required when sending an inline CSR).
            pub fn certificate_request_type(
                mut self,
                request_type: impl Into<Enumerated<CertificateRequestType>>,
            ) -> Self {
                self.request.certificate_request_type = Some(request_type.into());
                self
            }

            /// Sets *Certificate Request Value* (inline CSR bytes).
            pub fn certificate_request_value(mut self, value: impl Into<Vec<u8>>) -> Self {
                self.request.certificate_request_value = Some(value.into());
                self
            }
        }
    )*};
}

calls_with_a_certificate_request!(CertifyRequest, ReCertifyRequest);

impl<C> Call<'_, ReCertifyRequest, C> {
    /// Sets *Certificate Request Unique Identifier* of an existing CSR object.
    pub fn certificate_request_unique_identifier(mut self, id: impl Into<Identifier>) -> Self {
        self.request.certificate_request_unique_identifier = Some(id.into());
        self
    }

    /// Sets *Offset* in seconds for the renewed certificate's activation date.
    pub fn offset(mut self, seconds: u32) -> Self {
        self.request.offset = Some(seconds);
        self
    }
}

impl<C> Call<'_, ReKeyRequest, C> {
    /// Sets *Offset* in seconds for the replacement key's lifecycle dates.
    pub fn offset(mut self, seconds: u32) -> Self {
        self.request.offset = Some(seconds);
        self
    }
}

impl<C> Call<'_, ReKeyKeyPairRequest, C> {
    /// Sets *Offset* in seconds for the replacement key pair's lifecycle dates.
    pub fn offset(mut self, seconds: u32) -> Self {
        self.request.offset = Some(seconds);
        self
    }
}

impl<C> Call<'_, DeriveKeyRequest, C> {
    /// Appends another source *Unique Identifier* (for ECDH or multi-object
    /// derivation).
    pub fn source(mut self, unique_identifier: impl Into<Identifier>) -> Self {
        self.request
            .unique_identifiers
            .push(unique_identifier.into());
        self
    }

    /// Appends multiple source *Unique Identifier*s in order.
    pub fn unique_identifiers<I: Into<Identifier>>(
        mut self,
        ids: impl IntoIterator<Item = I>,
    ) -> Self {
        self.request
            .unique_identifiers
            .extend(ids.into_iter().map(Into::into));
        self
    }
}

impl<C> Call<'_, JoinSplitKeyRequest, C> {
    /// Sets *Secret Data Type* when joining parts into a *Secret Data* object.
    pub fn secret_data_type(
        mut self,
        secret_data_type: impl Into<Enumerated<SecretDataType>>,
    ) -> Self {
        self.request.secret_data_type = Some(secret_data_type.into());
        self
    }
}

impl<C> Call<'_, ReProvisionRequest, C> {
    /// Sets *Certificate Request* for server-side certificate issuance.
    pub fn certificate_request(mut self, request: CertificateRequest) -> Self {
        self.request.certificate_request = Some(request);
        self
    }

    /// Sets *Certificate* directly for re-provisioning.
    pub fn certificate(mut self, certificate: Certificate) -> Self {
        self.request.certificate = Some(certificate);
        self
    }
}

impl<C> Call<'_, ValidateRequest, C> {
    /// Appends an inline *Certificate* to the chain being validated.
    pub fn certificate(mut self, certificate: Certificate) -> Self {
        self.request.certificates.push(certificate);
        self
    }

    /// Appends multiple inline *Certificate*s to the chain.
    pub fn certificates(mut self, certificates: impl IntoIterator<Item = Certificate>) -> Self {
        self.request.certificates.extend(certificates);
        self
    }

    /// Appends a stored certificate *Unique Identifier* to the chain.
    pub fn unique_identifier(mut self, id: impl Into<Identifier>) -> Self {
        self.request.unique_identifiers.push(id.into());
        self
    }

    /// Appends multiple stored certificate *Unique Identifier*s to the chain.
    pub fn unique_identifiers<I: Into<Identifier>>(
        mut self,
        ids: impl IntoIterator<Item = I>,
    ) -> Self {
        self.request
            .unique_identifiers
            .extend(ids.into_iter().map(Into::into));
        self
    }

    /// Sets *Validity Date* in seconds since the Unix epoch.
    pub fn validity_date(mut self, seconds: i64) -> Self {
        self.request.validity_date = Some(seconds);
        self
    }
}

impl<C> Call<'_, CreateSplitKeyRequest, C> {
    /// Sets *Prime Field Size* (for Polynomial Sharing Prime Field).
    pub fn prime_field_size(mut self, prime_field_size: impl Into<Vec<u8>>) -> Self {
        self.request.prime_field_size = Some(prime_field_size.into());
        self
    }
    /// Splits this existing key instead of generating a new one.
    pub fn of(mut self, unique_identifier: impl Into<Identifier>) -> Self {
        self.request.unique_identifier = Some(unique_identifier.into());
        self
    }
}
