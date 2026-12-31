//! *Discover Versions*: asks which KMIP versions the server supports.
//!
//! Specification: *Discover Versions* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0); the same payloads in the three versions, and the same
//! operation in the server-to-client direction.

use crate::Version;
use crate::protocol::layout::{Integer, Repeated, Required, Typed};

structure! {
    /// A *Protocol Version*: any version of KMIP, including those this
    /// library does not support (a server may list KMIP 1.x).
    #[derive(Copy)]
    pub struct ProtocolVersion {
        /// *Protocol Version Major*.
        pub major: i32 = Required<Integer>[ProtocolVersionMajor],
        /// *Protocol Version Minor*.
        pub minor: i32 = Required<Integer>[ProtocolVersionMinor],
    }
}

impl ProtocolVersion {
    /// The version, if this library supports it.
    pub fn supported(self) -> Option<Version> {
        Version::from_parts(self.major, self.minor)
    }
}

/// The version as people write it: `2.1`.
///
/// ```
/// use kmipkit::Version;
/// use kmipkit::protocol::operations::ProtocolVersion;
///
/// assert_eq!(ProtocolVersion::from(Version::V2_1).to_string(), "2.1");
/// assert_eq!(ProtocolVersion::new(1, 4).to_string(), "1.4");
/// ```
impl std::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl From<Version> for ProtocolVersion {
    fn from(version: Version) -> ProtocolVersion {
        ProtocolVersion {
            major: version.major(),
            minor: version.minor(),
        }
    }
}

payload! {
    /// The request payload of *Discover Versions*.
    #[derive(Default)]
    pub struct DiscoverVersionsRequest in RequestPayload {
        /// *Protocol Version*: the versions the sender supports, the
        /// preferred one first. If empty, the receiver answers with all of
        /// its own.
        pub protocol_versions: Vec<ProtocolVersion> = Repeated<Typed<ProtocolVersion>>[ProtocolVersion],
    }
}

operation!(
    DiscoverVersionsRequest,
    DiscoverVersions,
    DiscoverVersionsResponse
);

payload! {
    /// The response payload of *Discover Versions*.
    #[derive(Default)]
    pub struct DiscoverVersionsResponse in ResponsePayload {
        /// *Protocol Version*: the versions the receiver supports among
        /// those asked for, its preferred one first.
        pub protocol_versions: Vec<ProtocolVersion> = Repeated<Typed<ProtocolVersion>>[ProtocolVersion],
    }
}
