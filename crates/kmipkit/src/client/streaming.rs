//! Multi-part streaming sessions for KMIP cryptographic operations.
//!
//! Covers all 7 streaming-capable operations in KMIP 2.0, 2.1 and 3.0:
//! *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify*
//! and *Hash*.
//!
//! Each stream automatically sets *Cryptographic Usage* indicators
//! (`init_indicator = true` on the first part, `correlation_value` on
//! subsequent parts, and `final_indicator = true` on the final part) and
//! prevents misuse after the final chunk has been processed.

use crate::client::{Client, Error};
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::operations::{
    DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, HashRequest, HashResponse,
    MacRequest, MacResponse, MacVerifyRequest, MacVerifyResponse, SignRequest, SignResponse,
    SignatureVerifyRequest, SignatureVerifyResponse,
};
use crate::protocol::{self, Identifier};
use crate::spec::Tag;

#[derive(Debug, Clone)]
enum StreamState {
    Initial,
    Active(Vec<u8>),
    Finished,
}

impl StreamState {
    fn ensure_open(&self) -> Result<(), Error> {
        if matches!(self, Self::Finished) {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CorrelationValue.into(),
                reason: "streaming cryptographic session has already finished".into(),
            }));
        }
        Ok(())
    }

    fn take_correlation(&self) -> Result<Option<Vec<u8>>, Error> {
        match self {
            Self::Initial => Ok(None),
            Self::Active(corr) => Ok(Some(corr.clone())),
            Self::Finished => Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CorrelationValue.into(),
                reason: "streaming cryptographic session has already finished".into(),
            })),
        }
    }

    fn record_init(&mut self, correlation_value: Option<&Vec<u8>>) -> Result<(), Error> {
        let Some(corr) = correlation_value else {
            return Err(Error::UnexpectedResponse(
                "server did not return a Correlation Value for multi-part init".into(),
            ));
        };
        *self = Self::Active(corr.clone());
        Ok(())
    }
}

/// Multi-part *Encrypt* session.
#[derive(Debug)]
pub struct EncryptStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    iv: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
    state: StreamState,
}

impl<'c> EncryptStream<'c> {
    /// Sets the *IV/Counter/Nonce* before the first part is sent.
    pub fn iv(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.iv = Some(iv.into());
        self
    }

    /// Sets *Authenticated Encryption Additional Data* before the first part is sent.
    pub fn additional_data(mut self, aad: impl Into<Vec<u8>>) -> Self {
        self.aad = Some(aad.into());
        self
    }

    /// Encrypts one chunk of plaintext. The first call sends `init_indicator = true`.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<EncryptResponse, Error> {
        self.state.ensure_open()?;
        let mut req = EncryptRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..EncryptRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.iv_counter_nonce = self.iv.clone();
                req.authenticated_encryption_additional_data = self.aad.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => {
                req.correlation_value = Some(corr.clone());
            }
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Completes the encryption session with an optional final plaintext chunk.
    pub fn finish(mut self, last_chunk: Option<Vec<u8>>) -> Result<EncryptResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = EncryptRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            final_indicator: Some(true),
            ..EncryptRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.iv_counter_nonce = self.iv.clone();
                req.authenticated_encryption_additional_data = self.aad.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => {
                req.correlation_value = Some(c);
            }
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *Decrypt* session.
#[derive(Debug)]
pub struct DecryptStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    iv: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
    state: StreamState,
}

impl<'c> DecryptStream<'c> {
    /// Sets the *IV/Counter/Nonce* before the first part is sent.
    pub fn iv(mut self, iv: impl Into<Vec<u8>>) -> Self {
        self.iv = Some(iv.into());
        self
    }

    /// Sets *Authenticated Encryption Additional Data* before the first part is sent.
    pub fn additional_data(mut self, aad: impl Into<Vec<u8>>) -> Self {
        self.aad = Some(aad.into());
        self
    }

    /// Sets the *Authenticated Encryption Tag* (sent on the final part or single-shot).
    pub fn tag(mut self, tag: impl Into<Vec<u8>>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Decrypts one chunk of ciphertext.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<DecryptResponse, Error> {
        self.state.ensure_open()?;
        let mut req = DecryptRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..DecryptRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.iv_counter_nonce = self.iv.clone();
                req.authenticated_encryption_additional_data = self.aad.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => {
                req.correlation_value = Some(corr.clone());
            }
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Completes the decryption session with an optional final ciphertext chunk.
    pub fn finish(mut self, last_chunk: Option<Vec<u8>>) -> Result<DecryptResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = DecryptRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            authenticated_encryption_tag: self.tag.clone(),
            final_indicator: Some(true),
            ..DecryptRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.iv_counter_nonce = self.iv.clone();
                req.authenticated_encryption_additional_data = self.aad.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => {
                req.correlation_value = Some(c);
            }
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *Sign* session.
#[derive(Debug)]
pub struct SignStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    state: StreamState,
}

impl<'c> SignStream<'c> {
    /// Feeds one chunk of data to sign.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<SignResponse, Error> {
        self.state.ensure_open()?;
        let mut req = SignRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..SignRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => req.correlation_value = Some(corr.clone()),
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Finalizes the signature over all chunks plus `last_chunk`.
    pub fn finish(mut self, last_chunk: Option<Vec<u8>>) -> Result<SignResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = SignRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            final_indicator: Some(true),
            ..SignRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => req.correlation_value = Some(c),
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *Signature Verify* session.
#[derive(Debug)]
pub struct SignatureVerifyStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    state: StreamState,
}

impl<'c> SignatureVerifyStream<'c> {
    /// Feeds one chunk of signed data.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<SignatureVerifyResponse, Error> {
        self.state.ensure_open()?;
        let mut req = SignatureVerifyRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..SignatureVerifyRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => req.correlation_value = Some(corr.clone()),
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Finalizes signature verification against `signature`.
    pub fn finish(
        mut self,
        last_chunk: Option<Vec<u8>>,
        signature: impl Into<Vec<u8>>,
    ) -> Result<SignatureVerifyResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = SignatureVerifyRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            signature_data: Some(signature.into()),
            final_indicator: Some(true),
            ..SignatureVerifyRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => req.correlation_value = Some(c),
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *MAC* session.
#[derive(Debug)]
pub struct MacStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    state: StreamState,
}

impl<'c> MacStream<'c> {
    /// Feeds one chunk into the MAC calculation.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<MacResponse, Error> {
        self.state.ensure_open()?;
        let mut req = MacRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..MacRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => req.correlation_value = Some(corr.clone()),
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Finalizes the MAC calculation.
    pub fn finish(mut self, last_chunk: Option<Vec<u8>>) -> Result<MacResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = MacRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            final_indicator: Some(true),
            ..MacRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => req.correlation_value = Some(c),
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *MAC Verify* session.
#[derive(Debug)]
pub struct MacVerifyStream<'c> {
    client: &'c mut Client,
    key: Identifier,
    parameters: Option<CryptographicParameters>,
    state: StreamState,
}

impl<'c> MacVerifyStream<'c> {
    /// Feeds one chunk into the MAC verification.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<MacVerifyResponse, Error> {
        self.state.ensure_open()?;
        let mut req = MacVerifyRequest {
            unique_identifier: Some(self.key.clone()),
            data: Some(chunk.into().into()),
            ..MacVerifyRequest::default()
        };
        match &self.state {
            StreamState::Initial => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            StreamState::Active(corr) => req.correlation_value = Some(corr.clone()),
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Finalizes MAC verification against `mac`.
    pub fn finish(
        mut self,
        last_chunk: Option<Vec<u8>>,
        mac: impl Into<Vec<u8>>,
    ) -> Result<MacVerifyResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = MacVerifyRequest {
            unique_identifier: Some(self.key.clone()),
            data: last_chunk.map(Into::into),
            mac_data: Some(mac.into()),
            final_indicator: Some(true),
            ..MacVerifyRequest::default()
        };
        match corr {
            None => {
                req.cryptographic_parameters = self.parameters.clone();
                req.init_indicator = Some(true);
            }
            Some(c) => req.correlation_value = Some(c),
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

/// Multi-part *Hash* session.
#[derive(Debug)]
pub struct HashStream<'c> {
    client: &'c mut Client,
    parameters: CryptographicParameters,
    state: StreamState,
}

impl<'c> HashStream<'c> {
    /// Feeds one chunk into the hash calculation.
    pub fn update(&mut self, chunk: impl Into<Vec<u8>>) -> Result<HashResponse, Error> {
        self.state.ensure_open()?;
        let mut req = HashRequest {
            cryptographic_parameters: self.parameters.clone(),
            data: Some(chunk.into().into()),
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        match &self.state {
            StreamState::Initial => req.init_indicator = Some(true),
            StreamState::Active(corr) => req.correlation_value = Some(corr.clone()),
            StreamState::Finished => unreachable!(),
        }
        let resp = self.client.send(&req)?;
        if matches!(self.state, StreamState::Initial) {
            self.state.record_init(resp.correlation_value.as_ref())?;
        }
        Ok(resp)
    }

    /// Finalizes the hash calculation.
    pub fn finish(mut self, last_chunk: Option<Vec<u8>>) -> Result<HashResponse, Error> {
        let corr = self.state.take_correlation()?;
        let mut req = HashRequest {
            cryptographic_parameters: self.parameters.clone(),
            data: last_chunk.map(Into::into),
            correlation_value: None,
            init_indicator: None,
            final_indicator: Some(true),
        };
        match corr {
            None => req.init_indicator = Some(true),
            Some(c) => req.correlation_value = Some(c),
        }
        self.state = StreamState::Finished;
        self.client.send(&req)
    }
}

impl Client {
    /// Starts a multi-part *Encrypt* session.
    pub fn encrypt_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> EncryptStream<'_> {
        EncryptStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            iv: None,
            aad: None,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *Decrypt* session.
    pub fn decrypt_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> DecryptStream<'_> {
        DecryptStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            iv: None,
            aad: None,
            tag: None,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *Sign* session.
    pub fn sign_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> SignStream<'_> {
        SignStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *Signature Verify* session.
    pub fn signature_verify_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> SignatureVerifyStream<'_> {
        SignatureVerifyStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *MAC* session.
    pub fn mac_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> MacStream<'_> {
        MacStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *MAC Verify* session.
    pub fn mac_verify_stream(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        parameters: Option<CryptographicParameters>,
    ) -> MacVerifyStream<'_> {
        MacVerifyStream {
            client: self,
            key: unique_identifier.into(),
            parameters,
            state: StreamState::Initial,
        }
    }

    /// Starts a multi-part *Hash* session.
    pub fn hash_stream(&mut self, parameters: CryptographicParameters) -> HashStream<'_> {
        HashStream {
            client: self,
            parameters,
            state: StreamState::Initial,
        }
    }
}
