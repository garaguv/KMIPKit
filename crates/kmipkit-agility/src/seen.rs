//! The serials seen of a policy, the highest under each key that signed it: what
//! the file of serials of a [`Store`](crate::Store) and the journal of a central
//! server remember. Only those of the keys trusted now count, so that a key that
//! is trusted no more says nothing of the versions of the others; it is not
//! forgotten, and counts again if the key is trusted again.

use crate::signature::TrustedKey;

/// A version of a policy.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Seen {
    /// The key that signed it ([`TrustedKey::id`]). `None`: nobody wrote which,
    /// as before 1.6.0, or it was not signed: it counts whoever is trusted.
    pub(crate) key: Option<String>,
    pub(crate) serial: u64,
    /// What tells it from another of its serial: the SHA-256 of its text, or
    /// its *Unique Identifier*.
    pub(crate) version: String,
    pub(crate) deprecated: bool,
}

/// Puts `one` in `all`, in the place of what its key had, unless that is higher.
pub(crate) fn see(all: &mut Vec<Seen>, one: Seen) {
    match all.iter_mut().find(|known| known.key == one.key) {
        Some(known) if known.serial > one.serial => {}
        Some(known) => *known = one,
        None => all.push(one),
    }
}

/// Those of `all` that count for who trusts the keys `trusted`.
pub(crate) fn counted<'a>(all: &'a [Seen], trusted: &[TrustedKey]) -> Vec<&'a Seen> {
    let counts = |one: &&Seen| match &one.key {
        Some(key) => trusted.iter().any(|trusted| trusted.id() == key),
        None => true,
    };
    all.iter().filter(counts).collect()
}

/// The last version of those `counted`.
pub(crate) fn last<'a>(counted: &[&'a Seen]) -> Option<&'a Seen> {
    counted.iter().copied().max_by_key(|one| one.serial)
}

/// The last version of those `counted`, if the one of `serial` and `version`
/// may not come after it: its serial is below, or the same and `version` is
/// none of theirs.
pub(crate) fn not_after<'a>(counted: &[&'a Seen], serial: u64, version: &str) -> Option<&'a Seen> {
    let last = last(counted)?;
    let seen = |one: &&Seen| one.serial == serial && one.version == version;
    let after = serial > last.serial || (serial == last.serial && counted.iter().any(seen));
    (!after).then_some(last)
}

/// What to log of `name` if the highest serial seen of it is of a key that is
/// not among the `trusted`.
pub(crate) fn passed_over(name: &str, all: &[Seen], trusted: &[TrustedKey]) -> Option<String> {
    let counted = counted(all, trusted);
    let highest = all.iter().max_by_key(|one| one.serial)?.serial;
    let last = last(&counted).map(|last| last.serial);
    (last.is_none_or(|last| last < highest)).then(|| {
        format!(
            "policy {name:?}: its serial {highest} was signed with a key that is not trusted now, and does not count; {}",
            last.map_or("no other is remembered".to_string(), |last| format!(
                "the last that does is {last}"
            ))
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> TrustedKey {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap()
    }

    fn of(key: Option<&TrustedKey>, serial: u64, version: &str) -> Seen {
        Seen {
            key: key.map(|key| key.id().to_string()),
            serial,
            version: version.to_string(),
            deprecated: false,
        }
    }

    #[test]
    fn a_key_counts_while_it_is_trusted() {
        let (one, other) = (key(), key());
        let mut all = Vec::new();
        for seen in [
            of(Some(&other), 9, "o9"),
            of(Some(&one), 10, "a10"),
            of(Some(&one), 40, "a40"),
            of(Some(&one), 11, "a11"), // lower: the key keeps its highest
        ] {
            see(&mut all, seen);
        }
        assert_eq!(all.len(), 2);
        let refused = |trusted: &[TrustedKey], serial, version: &str| {
            not_after(&counted(&all, trusted), serial, version).map(|last| last.serial)
        };
        let both = [one.clone(), other.clone()];
        for trusted in [&both[..], std::slice::from_ref(&one)] {
            assert_eq!(refused(trusted, 39, "a39"), Some(40));
            assert_eq!(refused(trusted, 40, "another"), Some(40));
            assert_eq!(refused(trusted, 40, "a40"), None);
            assert_eq!(refused(trusted, 41, "a41"), None);
            assert_eq!(passed_over("p", &all, trusted), None);
        }
        // The first is trusted no more: the other keeps its own.
        let trusted = std::slice::from_ref(&other);
        assert_eq!(refused(trusted, 8, "o8"), Some(9));
        assert_eq!(refused(trusted, 9, "o9"), None);
        assert_eq!(refused(trusted, 10, "o10"), None);
        let line = passed_over("p", &all, trusted).unwrap();
        assert!(
            line.contains("serial 40") && line.contains("does is 9"),
            "{line}"
        );
        // A third key has seen nothing.
        assert_eq!(refused(&[key()], 0, "x"), None);
        // One whose key nobody wrote counts for all.
        see(&mut all, of(None, 12, "k12"));
        let last = |trusted: &[TrustedKey]| last(&counted(&all, trusted)).unwrap().serial;
        assert_eq!((last(trusted), last(&[key()]), last(&both)), (12, 12, 40));
    }
}
