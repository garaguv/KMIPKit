//! KMIP protocol versions supported by this library.
//!
//! Every version-dependent rule in the crate is expressed in terms of
//! [`Version`] and [`VersionSet`]. See [`docs/versioning.md`] for where each kind
//! of version difference is allowed to live.
//!
//! [`docs/versioning.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/versioning.md

use std::fmt;

/// A KMIP protocol version supported by this library.
///
/// Versions are ordered chronologically, so `Version::V2_0 < Version::V3_0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Version {
    /// KMIP 2.0 (OASIS Standard).
    V2_0,
    /// KMIP 2.1 (OASIS Standard).
    V2_1,
    /// KMIP 3.0 (draft; support follows the draft in `KMIP-Docs/3.0`).
    V3_0,
}

impl Version {
    /// All supported versions, oldest first.
    pub const ALL: &[Version] = &[Version::V2_0, Version::V2_1, Version::V3_0];

    /// The newest supported version.
    pub const LATEST: Version = Version::V3_0;

    /// The value carried in the `Protocol Version Major` field.
    pub const fn major(self) -> i32 {
        match self {
            Version::V2_0 | Version::V2_1 => 2,
            Version::V3_0 => 3,
        }
    }

    /// The value carried in the `Protocol Version Minor` field.
    pub const fn minor(self) -> i32 {
        match self {
            Version::V2_0 | Version::V3_0 => 0,
            Version::V2_1 => 1,
        }
    }

    /// Returns the supported version with the given major and minor numbers,
    /// or `None` if this library does not support it.
    pub const fn from_parts(major: i32, minor: i32) -> Option<Version> {
        match (major, minor) {
            (2, 0) => Some(Version::V2_0),
            (2, 1) => Some(Version::V2_1),
            (3, 0) => Some(Version::V3_0),
            _ => None,
        }
    }

    /// Position of this version in [`Version::ALL`]; used as a bit index by
    /// [`VersionSet`].
    const fn index(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major(), self.minor())
    }
}

/// A set of KMIP versions.
///
/// Generated spec tables attach a `VersionSet` to every tag, enumeration value
/// and mask bit, recording the versions in which it is defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VersionSet(u8);

impl VersionSet {
    /// The empty set.
    pub const EMPTY: VersionSet = VersionSet(0);

    /// Every supported version.
    pub const ALL: VersionSet = VersionSet::EMPTY
        .with(Version::V2_0)
        .with(Version::V2_1)
        .with(Version::V3_0);

    /// A set containing only `version`.
    pub const fn only(version: Version) -> VersionSet {
        VersionSet::EMPTY.with(version)
    }

    /// The versions from `first` to `last`, both included.
    pub const fn range(first: Version, last: Version) -> VersionSet {
        let mut set = VersionSet::EMPTY;
        let mut i = 0;
        while i < Version::ALL.len() {
            let v = Version::ALL[i];
            if v.index() >= first.index() && v.index() <= last.index() {
                set = set.with(v);
            }
            i += 1;
        }
        set
    }

    /// `version` and every later version.
    pub const fn since(version: Version) -> VersionSet {
        VersionSet::range(version, Version::LATEST)
    }

    /// This set with `version` added.
    #[must_use]
    pub const fn with(self, version: Version) -> VersionSet {
        VersionSet(self.0 | (1 << version.index()))
    }

    /// Whether `version` is in this set.
    pub const fn contains(self, version: Version) -> bool {
        self.0 & (1 << version.index()) != 0
    }

    /// Whether this set contains no version.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The versions in this set, oldest first.
    pub fn iter(self) -> impl Iterator<Item = Version> {
        Version::ALL
            .iter()
            .copied()
            .filter(move |v| self.contains(*v))
    }
}

impl fmt::Display for VersionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        f.write_str("{")?;
        for v in self.iter() {
            if !first {
                f.write_str(", ")?;
            }
            write!(f, "{v}")?;
            first = false;
        }
        f.write_str("}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list with its length in its type breaks a program when it grows.
    #[test]
    fn the_lists_have_no_length() {
        let _: &'static [Version] = Version::ALL;
        let _: &'static [crate::ErrorKind] = crate::ErrorKind::ALL;
        let _: &'static [&str] = crate::logging::TARGETS;
        let _: &'static [crate::spec::Operation] = crate::s2c::OPERATIONS;
        let _: &'static [&crate::profiles::Table] = crate::profiles::ALL;
        let _: &'static [&crate::vendors::Vendor] = crate::vendors::ALL;
    }

    #[test]
    fn versions_round_trip_through_major_minor() {
        for &v in Version::ALL {
            assert_eq!(Version::from_parts(v.major(), v.minor()), Some(v));
        }
        assert_eq!(Version::from_parts(1, 4), None);
    }

    #[test]
    fn versions_are_ordered_chronologically() {
        assert!(Version::V2_0 < Version::V2_1);
        assert!(Version::V2_1 < Version::V3_0);
    }

    #[test]
    fn version_set_ranges() {
        let since_21 = VersionSet::since(Version::V2_1);
        assert!(!since_21.contains(Version::V2_0));
        assert!(since_21.contains(Version::V2_1));
        assert!(since_21.contains(Version::V3_0));

        let up_to_21 = VersionSet::range(Version::V2_0, Version::V2_1);
        assert_eq!(
            up_to_21.iter().collect::<Vec<_>>(),
            [Version::V2_0, Version::V2_1]
        );

        assert_eq!(VersionSet::ALL.iter().count(), 3);
        assert!(VersionSet::EMPTY.is_empty());
        assert_eq!(VersionSet::only(Version::V3_0).to_string(), "{3.0}");
    }
}
