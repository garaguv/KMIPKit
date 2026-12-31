//! *Obtain Lease*: asks for how long the client may keep using its copy of
//! an object.
//!
//! Specification: *Obtain Lease* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use crate::protocol::Identifier;
use crate::protocol::layout::{DateTime, Interval, Required, Target, Typed};

payload! {
    /// The request payload of *Obtain Lease*.
    #[derive(Default)]
    pub struct ObtainLeaseRequest in RequestPayload {
        /// *Unique Identifier* of the object to lease. `None`, only in KMIP
        /// 2.x, means the ID Placeholder.
        pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
    }
}

operation!(ObtainLeaseRequest, ObtainLease, ObtainLeaseResponse);

payload! {
    /// The response payload of *Obtain Lease*.
    pub struct ObtainLeaseResponse in ResponsePayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Lease Time*: how long the client may use the object, in
        /// seconds.
        pub lease_time: u32 = Required<Interval>[LeaseTime],
        /// *Last Change Date*: when the object or its attributes last
        /// changed, in seconds since the Unix epoch.
        pub last_change_date: i64 = Required<DateTime>[LastChangeDate],
    }
}
