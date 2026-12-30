//! Level-1 Zero-KMIP shortcuts covering all 83 roadmap groups (sections 1.1 to 1.6).
//!
//! Built directly on top of the Level-2 fluent API, sharing all protocol
//! contracts, version boundaries, and OASIS minimum-privilege rules.

mod create;
mod params;
mod pqc;
mod register;
mod specialized;

#[cfg(test)]
mod tests;

pub use create::{
    ActivatedKey, ActivatedKeyPair, KemUsagePolicy, KeyPurpose, PartialActivationError,
    WithQuantumSafePolicy, curve_bit_length,
};
pub use params::{
    HybridKemGroup, MlDsaLevel, MlKemLevel, SlhDsaFamily, SlhDsaMode, SlhDsaSelector, SlhDsaSpeed,
    hmac_algorithm_for,
};
pub use pqc::{
    CreatedUser, EphemeralKemBytes, ExportedPqcSeed, KemDerivedAesKey, ObjectRef, PqcSealedBundle,
    PurgePlan, QuantumSafeMigration, QuantumSafeReadiness, RemainingSignatures,
};
pub use specialized::{
    AeadCiphertext, EncapsulatedKey, GetOrCreateKey, NameLookup, RotatedKey, RotatedKeyPair,
};
