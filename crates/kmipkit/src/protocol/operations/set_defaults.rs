//! *Set Defaults*: replaces the attributes the server gives to new objects
//! when the client does not.
//!
//! Specification: *Set Defaults* in *Client-to-Server Operations* (KMIP 2.1
//! and 3.0).

use super::DefaultsInformation;
use crate::protocol::layout::{Optional, Typed};

payload! {
    /// The request payload of *Set Defaults*.
    #[derive(Default)]
    pub struct SetDefaultsRequest in RequestPayload {
        /// *Defaults Information*: the new defaults. If absent, the server
        /// removes every default it had.
        pub defaults_information: Option<DefaultsInformation> = Optional<Typed<DefaultsInformation>>[DefaultsInformation],
    }
}

operation!(SetDefaultsRequest, SetDefaults, SetDefaultsResponse);

payload! {
    /// The response payload of *Set Defaults*: empty.
    #[derive(Default)]
    pub struct SetDefaultsResponse in ResponsePayload {}
}
