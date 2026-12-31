//! What a call of several requests did before it stopped, and what it left.

use std::fmt;

use super::Error;
use crate::protocol::Identifier;
use crate::spec::{ObjectType, Operation};

/// A call of several requests that stopped after one of them did something, or
/// may have ([`Error::Interrupted`]), or, of wrapping a key for a cloud, at any but
/// the first, and of a [`purge`](super::Client::purge), at any of its steps, to say at
/// which: what was done, what is left in the server,
/// and whether to make the call again. From 2.0.0 on.
#[derive(Debug)]
#[non_exhaustive]
pub struct Interrupted {
    /// The request that did not go well.
    pub during: Operation,
    /// What was done to objects of the program, in order.
    pub done: Vec<Done>,
    /// What the call made and is in the server, or may be. Empty: nothing.
    pub left: Vec<Left>,
    /// The *Asynchronous Correlation Value* of a request the server has not
    /// answered yet.
    pub correlation_value: Option<Vec<u8>>,
    /// Whether making the same call again can do nothing twice.
    pub may_repeat: bool,
    /// What happened and how to go on, in words.
    pub message: String,
    /// Why: what failed.
    pub error: Box<Error>,
    /// What it means, if there is more to say than of `error` alone. It is the
    /// [`Error::hint`].
    pub(crate) hint: Option<String>,
}

/// Something a call did to an object of the program ([`Interrupted::done`]).
/// From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Done {
    /// What was asked for.
    pub operation: Operation,
    /// The object, if it is of one.
    pub object: Option<Identifier>,
    /// False: it was asked for and its answer did not come.
    pub sure: bool,
}

/// Something a call made and could not take away ([`Interrupted::left`]). From
/// 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Left {
    /// `None`: its identifier is not known, and it is looked for by its name.
    pub object: Option<Identifier>,
    /// Its *Name*, if the call gave it one.
    pub name: Option<String>,
    /// What it is.
    pub object_type: ObjectType,
    /// False: it may exist, now or in a while.
    pub sure: bool,
    /// Why it was not taken away.
    pub why: String,
}

impl Done {
    /// An operation of no object, whose answer came. For the crates of this library.
    #[doc(hidden)]
    pub fn new(operation: Operation) -> Done {
        Done {
            operation,
            object: None,
            sure: true,
        }
    }
}

impl Left {
    /// Something of this type that is there, with no identifier nor name. For the
    /// crates of this library.
    #[doc(hidden)]
    pub fn new(object_type: ObjectType, why: impl Into<String>) -> Left {
        Left {
            object: None,
            name: None,
            object_type,
            sure: true,
            why: why.into(),
        }
    }
}

impl Interrupted {
    /// Nothing done nor left, for the request `during` that failed with `error`,
    /// of a call that may be made again. For the crates of this library.
    #[doc(hidden)]
    pub fn new(during: Operation, message: impl Into<String>, error: Error) -> Interrupted {
        let correlation_value = match error.cause() {
            Error::Pending(value) => Some(value.clone()),
            _ => None,
        };
        Interrupted {
            during,
            done: Vec::new(),
            left: Vec::new(),
            correlation_value,
            may_repeat: true,
            message: message.into(),
            error: Box::new(error),
            hint: None,
        }
    }
}

impl From<Interrupted> for Error {
    fn from(interrupted: Interrupted) -> Error {
        Error::Interrupted(Box::new(interrupted))
    }
}

/// `this one`, or `this one, named so`: how a message names what is left.
impl fmt::Display for Left {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.object, &self.name) {
            (Some(object), _) => super::Quoted(&object.to_string()).fmt(f),
            (None, Some(name)) => write!(f, "an object named {name}"),
            (None, None) => f.write_str("an object without a name"),
        }
    }
}

/// Whether a request that failed with `error` may have been done all the same: it
/// was not refused, and it left. For the crates of this library.
#[doc(hidden)]
pub fn may_have_been_done(error: &Error) -> bool {
    !error.is_refusal() && !error.nothing_was_sent()
}
