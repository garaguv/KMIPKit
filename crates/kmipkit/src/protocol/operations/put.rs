//! *Put*: a server pushes a managed object to a client.
//!
//! Specification: *Put* in *Server-to-Client Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions. Only servers send it; this
//! library answers it (see [`s2c`](crate::s2c)).

use crate::protocol::attributes::Attribute;
use crate::protocol::layout::{AnyObject, Attributes, Enumerate, Optional, Required, Typed};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Identifier};
use crate::spec::PutFunction;

payload! {
    /// The request payload of *Put*.
    pub struct PutRequest in RequestPayload {
        /// *Unique Identifier* of the object.
        pub unique_identifier: Identifier = Required<Typed<Identifier>>[UniqueIdentifier],
        /// *Put Function*: whether the object is new or replaces another.
        pub put_function: Enumerated<PutFunction> = Required<Enumerate<PutFunction>>[PutFunction],
        /// *Replaced Unique Identifier* of the object this one replaces. If the
        /// client does not have that object, this one is new to it.
        pub replaced_unique_identifier: Option<Identifier> = Optional<Typed<Identifier>>[ReplacedUniqueIdentifier],
        /// The object.
        pub object: ManagedObject = AnyObject,
        /// *Attributes* the server sends with the object.
        pub attributes: Option<Vec<Attribute>> = Optional<Attributes>[Attributes],
    }
}

operation!(PutRequest, Put, PutResponse);

payload! {
    /// The response payload of *Put*: empty.
    #[derive(Default)]
    pub struct PutResponse in ResponsePayload {}
}
