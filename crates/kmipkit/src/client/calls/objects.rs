//! Calls that create, store, fetch and retire managed objects.

use super::{Call, calls_on_one_object, calls_with_attributes, for_both_clients};
use crate::client::{Client, Error};
use crate::protocol::attributes::{Attribute, Name, RevocationReason, WithAttributes};
use crate::protocol::objects::ManagedObject;
use crate::protocol::operations::{
    ActivateRequest, ArchiveRequest, CertifyRequest, CheckRequest, CreateCredentialRequest,
    CreateGroupRequest, CreateKeyPairRequest, CreateRequest, CreateSplitKeyRequest,
    CreateUserRequest, DeactivateRequest, DerivationParameters, DeriveKeyRequest, DestroyRequest,
    ExportRequest, GetRequest, GetUsageAllocationRequest, ImportRequest, JoinSplitKeyRequest,
    KeyPurpose, KeyWrappingSpecification, LocateRequest, NotifyRequest, ObliterateRequest,
    ObtainLeaseRequest, PutRequest, ReCertifyRequest, ReKeyKeyPairRequest, ReKeyRequest,
    ReProvisionRequest, RecoverRequest, RegisterRequest, RevokeRequest, ValidateRequest,
};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{
    CredentialType, CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod,
    HashingAlgorithm, KeyCompressionType, KeyFormatType, KeyWrapType, ObjectType, PutFunction,
    RecommendedCurve, SplitKeyMethod,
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

    /// *Create*: generates a symmetric key for `algorithm`, `length` bits
    /// long.
    pub fn create_symmetric_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        length: i32,
    ) -> Call<'_, CreateRequest, Self> {
        self.create(ObjectType::SymmetricKey)
            .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
            .attribute(Attribute::CryptographicLength(length))
    }

    /// *Create*: generates an AES key of 128, 192 or 256 bits.
    pub fn create_aes_key(&mut self, length: i32) -> Call<'_, CreateRequest, Self> {
        self.create_symmetric_key(CryptographicAlgorithm::Aes, length)
    }

    /// *Create Key Pair*: generates a public and private key pair for
    /// `algorithm`, `length` bits long.
    pub fn create_key_pair(
        &mut self,
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        length: i32,
    ) -> Call<'_, CreateKeyPairRequest, Self> {
        Call::new(self, CreateKeyPairRequest::default())
            .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
            .attribute(Attribute::CryptographicLength(length))
    }

    /// *Create*: generates an AES key of 128, 192 or 256 bits that can only do
    /// what `purpose` needs, to encrypt or to wrap
    /// ([`CreateRequest::aes_key_for`]). What is not so is
    /// [`Error::InvalidRequest`], as in the four that follow.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let key = client
    ///     .create_aes_key_for(256, KeyPurpose::Encrypt)?
    ///     .name("payments")
    ///     .active()
    ///     .send()?;
    /// # let _ = key;
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_aes_key_for(
        &mut self,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateRequest, Self>, Error> {
        let request = CreateRequest::aes_key_for(length, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create*: generates a key of `length` bits, 112 or more, to make and
    /// verify HMAC codes with a hash ([`CreateRequest::hmac_key`]).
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
    pub fn create_ec_key_pair(
        &mut self,
        curve: RecommendedCurve,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest, Self>, Error> {
        let request = CreateKeyPairRequest::ec(curve, purpose);
        Ok(Call::new(self, request.map_err(Error::InvalidRequest)?))
    }

    /// *Create Key Pair*: generates a pair of an algorithm whose name says all:
    /// Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA, ML-KEM and the hybrids of
    /// ML-KEM ([`CreateKeyPairRequest::of`]).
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
/// the one there is, as after `create_aes_key_for` or `active`.
fn say(attributes: &mut Vec<Attribute>, attribute: Attribute) {
    let only_one = matches!(
        attribute,
        Attribute::CryptographicUsageMask(_) | Attribute::ActivationDate(_)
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
    ReKeyRequest, CertifyRequest, ReCertifyRequest, JoinSplitKeyRequest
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

calls_that_can_activate!(CreateRequest, CreateKeyPairRequest, RegisterRequest);

/// A method for each attribute, for both keys: see `calls_with_attributes`.
impl<C> WithAttributes for Call<'_, CreateKeyPairRequest, C> {
    fn attribute(self, attribute: impl Into<Attribute>) -> Self {
        Call::<'_, CreateKeyPairRequest, C>::attribute(self, attribute)
    }
}

impl<C> Call<'_, CreateKeyPairRequest, C> {
    /// Adds an attribute for both keys.
    pub fn attribute(mut self, attribute: impl Into<Attribute>) -> Self {
        let attributes = &mut self.request.common_attributes;
        say(attributes.get_or_insert_default(), attribute.into());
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
    pub fn usage(self, private: CryptographicUsageMask, public: CryptographicUsageMask) -> Self {
        self.private_key_attribute(Attribute::CryptographicUsageMask(private))
            .public_key_attribute(Attribute::CryptographicUsageMask(public))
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
}

impl<C> Call<'_, CheckRequest, C> {
    /// Asks whether the object may be used for all of `usage`.
    pub fn usage(mut self, usage: CryptographicUsageMask) -> Self {
        self.request.cryptographic_usage_mask = Some(usage);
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

impl<C> Call<'_, CreateSplitKeyRequest, C> {
    /// Splits this existing key instead of generating a new one.
    pub fn of(mut self, unique_identifier: impl Into<Identifier>) -> Self {
        self.request.unique_identifier = Some(unique_identifier.into());
        self
    }
}
