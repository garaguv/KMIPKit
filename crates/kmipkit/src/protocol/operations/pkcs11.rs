//! *PKCS#11*: calls a function of the PKCS#11 API on the server.
//!
//! Specification: *PKCS#11* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The same payloads in the three versions. The functions, their
//! parameters and the return codes are those of the PKCS#11 specification;
//! this library carries them as numbers and bytes.

use crate::Secret;
use crate::protocol::layout::{
    ByteString, ExtensionEnumeration, Optional, Required, SecretByteString, TextString,
};

payload! {
    /// The request payload of *PKCS#11*.
    ///
    /// In `new`, a number written alone says its type: `Pkcs11Request::new(1_u32)`.
    pub struct Pkcs11Request in RequestPayload {
        /// *PKCS#11 Interface*: the name of the interface (the default one of
        /// PKCS#11 3.0, if absent).
        pub interface: Option<String> = Optional<TextString>[Pkcs11Interface],
        /// *PKCS#11 Function*: the function, by its place in the list of
        /// functions of PKCS#11 3.0, from 1.
        pub function: u32 = Required<ExtensionEnumeration>[Pkcs11Function],
        /// *Correlation Value*: the one an earlier response had, if any; it
        /// must be sent back.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
        /// *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says.
        pub input_parameters: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Pkcs11InputParameters],
    }
}

operation!(Pkcs11Request, Pkcs11, Pkcs11Response);

payload! {
    /// The response payload of *PKCS#11*.
    pub struct Pkcs11Response in ResponsePayload {
        /// *PKCS#11 Interface*: the name of the interface (the default one of
        /// PKCS#11 3.0, if absent).
        pub interface: Option<String> = Optional<TextString>[Pkcs11Interface],
        /// *PKCS#11 Function*: the function, by its place in the list of
        /// functions of PKCS#11 3.0, from 1.
        pub function: u32 = Required<ExtensionEnumeration>[Pkcs11Function],
        /// *Correlation Value*: a value of the server's, which the next
        /// request must send back.
        pub correlation_value: Option<Vec<u8>> = Optional<ByteString>[CorrelationValue],
        /// *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says.
        pub output_parameters: Option<Secret<Vec<u8>>> = Optional<SecretByteString>[Pkcs11OutputParameters],
        /// *PKCS#11 Return Code*: a `CK_RV` value.
        pub return_code: u32 = Required<ExtensionEnumeration>[Pkcs11ReturnCode],
    }
}
