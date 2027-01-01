//! The C ABI of KMIPKit: everything the Rust library does, behind the
//! header `include/kmipkit.h`.
//!
//! The shape is one function per operation that takes a structure with the
//! request and fills one with the response; a handle only where a structure
//! cannot do (a connection, a list of attributes, a batch, an item of a
//! message). `docs/c-abi.md` is the guide; `docs/decisions/0019-the-c-abi.md`
//! says why it is like this.
//!
//! This crate adds no behaviour: each function converts what C gives into
//! the types of `kmipkit`, calls it, and converts the answer back. The
//! structures of the operations and their conversions are generated from the
//! Rust source of the payloads (`cargo xtask ffi`).
//!
//! # Safety
//!
//! Every `extern "C"` function trusts the caller to keep the rules of the
//! header: a pointer is null (where the header allows it) or points to what
//! the header says, alive for the whole call; text ends with a zero byte;
//! an object is not used after it is freed, nor by two threads at once.

#![allow(non_camel_case_types)]
// The safety contract of each function is the header's, stated once above.
#![allow(clippy::missing_safety_doc)]

#[cfg(feature = "async")]
pub mod aio;
pub mod attributes;
pub mod batch;
pub mod blind_index;
pub mod byok;
pub mod client;
pub mod convert;
pub mod daily;
pub mod detect;
pub mod encoded;
pub mod envelope;
#[rustfmt::skip]
pub mod generated;
#[cfg(test)]
#[path = "../../kmipkit/tests/common/mod.rs"]
mod common;
pub mod item;
pub mod jws;
pub mod kem;
pub(crate) mod loaded;
pub mod logs;
pub mod memory;
pub(crate) mod mirror;
#[cfg(test)]
mod operation_samples;
pub mod operations;
pub mod parameters;
pub mod parts;
#[cfg(feature = "probe")]
pub mod probe;
pub mod purge;
pub mod relay;
pub mod rotate;
#[cfg(test)]
#[rustfmt::skip]
mod samples;
pub mod seeds;
pub mod serve;
pub mod shortcuts;
pub mod signing;
pub mod stack;
pub mod status;
pub mod structures;
pub mod tape;
pub mod transfer;
pub mod types;
pub mod wait;
