//! Whether a response is about the object its request named
//! ([`IdentifierCheck`](super::IdentifierCheck)).
//!
//! KMIP gives a message of one request nothing that ties its response to it
//! but what the response says: for the operations that act on one object,
//! the *Unique Identifier* of that object. This compares the two, on the
//! trees as they travel, so that it is the same for every operation and
//! every version.

use super::Error;
use crate::spec::{Enumeration, Operation, Tag};
use crate::ttlv::{Ttlv, Value};

/// Whether the *Unique Identifier* of the response to `operation` is the
/// one its request named: the operations whose response payload says "The
/// Unique Identifier of the object" or "of the Managed Cryptographic Object
/// that is the key used" (KMIP 2.0, 2.1 and 3.0). The others either name a
/// new object (*Create*, *Register*, *Re-key*, *Certify*, *Re-certify*,
/// *Derive Key*, *Import*, *Join Split Key*, *Encapsulate*...) or none.
fn echoes_identifier(operation: Operation) -> bool {
    use Operation as O;
    matches!(
        operation,
        O::Activate
            | O::AddAttribute
            | O::AdjustAttribute
            | O::Archive
            | O::Check
            | O::Deactivate
            | O::Decrypt
            | O::DeleteAttribute
            | O::Destroy
            | O::Encrypt
            | O::Export
            | O::Get
            | O::GetAttributeList
            | O::GetAttributes
            | O::GetUsageAllocation
            | O::Mac
            | O::MacVerify
            | O::ModifyAttribute
            | O::ObtainLease
            | O::Recover
            | O::Revoke
            | O::SetAttribute
            | O::Sign
            | O::SignatureVerify
    )
}

/// What a request says of the object its response must name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Named {
    /// That object, by its identifier.
    Id(String),
    /// An object an earlier request of the batch was answered with: no
    /// identifier (the *ID Placeholder*), a *Unique Identifier* enumeration
    /// or an index.
    Earlier,
    /// Nothing to compare: an operation whose response names another
    /// object or none, several identifiers, a reference or a name of KMIP
    /// 3.0, or no identifier in a request that goes on with a multi-part
    /// operation (its *Correlation Value* says which).
    Nothing,
}

/// The identifier `item` carries as text: a Text String (KMIP 2.x), or an
/// Identifier or a Reference (3.0). A Name Reference is not one: a name may
/// pass to another object.
fn text(item: &Ttlv) -> Option<&str> {
    match &item.value {
        Value::TextString(id) | Value::Identifier(id) | Value::Reference(id) => Some(id),
        _ => None,
    }
}

/// The *Unique Identifier* items among `fields`, the top-level fields of a
/// payload.
fn identifiers(fields: &[Ttlv]) -> impl Iterator<Item = &Ttlv> {
    fields
        .iter()
        .filter(|field| field.tag.known() == Some(Tag::UniqueIdentifier))
}

/// What the request of `operation` with the payload `fields` says of the
/// object its response must name.
pub(crate) fn named(operation: Option<Operation>, fields: &[Ttlv]) -> Named {
    if !operation.is_some_and(echoes_identifier) {
        return Named::Nothing;
    }
    let mut named = identifiers(fields);
    match (named.next(), named.next()) {
        // A request that goes on with a multi-part operation (KMIP 2.x,
        // "On subsequent requests: Provide the Correlation Value") may omit
        // the identifier: its key is the one of the operation it continues,
        // which need not be an earlier request's object.
        (None, _) if continues_an_operation(fields) => Named::Nothing,
        (None, _) => Named::Earlier,
        (Some(only), None) => match &only.value {
            Value::TextString(id) | Value::Identifier(id) => Named::Id(id.clone()),
            Value::Enumeration(_) | Value::Integer(_) => Named::Earlier,
            _ => Named::Nothing,
        },
        (Some(_), Some(_)) => Named::Nothing,
    }
}

/// Whether the payload `fields` of a request has a *Correlation Value*: it
/// goes on with a multi-part cryptographic operation begun by an earlier
/// request, maybe of another batch.
fn continues_an_operation(fields: &[Ttlv]) -> bool {
    fields
        .iter()
        .any(|field| field.tag.known() == Some(Tag::CorrelationValue))
}

/// The one identifier the payload of a response names as text, if it names
/// one.
fn answered(fields: &[Ttlv]) -> Option<&str> {
    let mut answered = identifiers(fields);
    match (answered.next(), answered.next()) {
        (Some(only), None) => text(only),
        _ => None,
    }
}

/// Every identifier the payload of a response gives as text: the objects a
/// later request of its batch may name by the *ID Placeholder*. A key pair
/// is named by its *Private Key Unique Identifier*, and a Locate by each
/// object it found.
pub(crate) fn given(fields: &[Ttlv]) -> impl Iterator<Item = &str> {
    fields
        .iter()
        .filter(|field| {
            matches!(
                field.tag.known(),
                Some(
                    Tag::UniqueIdentifier
                        | Tag::PrivateKeyUniqueIdentifier
                        | Tag::PublicKeyUniqueIdentifier
                )
            )
        })
        .filter_map(text)
}

/// What the identifiers of the payload of a response say: their text, or
/// only the type of one that is something else.
fn shown(fields: &[Ttlv]) -> String {
    let shown: Vec<_> = identifiers(fields)
        .map(|item| match &item.value {
            Value::NameReference(id) => id,
            value => text(item).unwrap_or_else(|| value.item_type().name()),
        })
        .collect();
    shown.join(", ")
}

/// Checks that the payload `fields` of a successful response is about the
/// object `named`. One named by its identifier must be answered with that
/// identifier, once and as text; an answer without any is not compared: the
/// typed response refuses it where KMIP requires one, and a *Check* that is
/// denied has none. `earlier` gives the identifiers the earlier requests of
/// the batch were answered with: what a request named by the *ID
/// Placeholder* may be answered with. When there are none to compare with
/// (a request alone, a batch whose earlier answers name nothing), nothing is
/// compared.
pub(crate) fn same_object<'a>(
    named: &Named,
    fields: &[Ttlv],
    earlier: impl FnOnce() -> Vec<&'a str>,
) -> Result<(), Error> {
    let mismatch = |requested: String| Error::IdentifierMismatch {
        requested,
        answered: shown(fields),
    };
    match named {
        Named::Id(id) => {
            let mut all = identifiers(fields);
            match (all.next(), all.next()) {
                (None, _) => Ok(()),
                (Some(only), None) if text(only) == Some(id) => Ok(()),
                _ => Err(mismatch(id.clone())),
            }
        }
        Named::Earlier => {
            let Some(answer) = answered(fields) else {
                return Ok(());
            };
            let earlier = earlier();
            if earlier.is_empty() || earlier.contains(&answer) {
                Ok(())
            } else {
                Err(mismatch(earlier.join(", ")))
            }
        }
        Named::Nothing => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::UniqueIdentifier;

    fn id(text: &str) -> Ttlv {
        Ttlv::new(Tag::UniqueIdentifier, Value::TextString(text.into()))
    }

    #[test]
    fn only_the_operations_whose_response_names_the_request_s_object_are_compared() {
        let get = named(Some(Operation::Get), &[id("a")]);
        assert_eq!(get, Named::Id("a".into()));
        assert!(same_object(&get, &[id("a")], Vec::new).is_ok());
        let other = same_object(&get, &[id("b")], Vec::new).unwrap_err();
        assert!(
            matches!(&other, Error::IdentifierMismatch { requested, answered }
                if requested == "a" && answered == "b"),
            "{other:?}"
        );
        assert!(other.hint().unwrap().contains("identifier_check"));
        // Re-key answers with the new key; Create names none in its request.
        assert_eq!(named(Some(Operation::ReKey), &[id("a")]), Named::Nothing);
        assert_eq!(named(Some(Operation::Create), &[]), Named::Nothing);
        assert_eq!(named(None, &[id("a")]), Named::Nothing);
        // A response without an identifier has nothing to compare.
        assert!(same_object(&get, &[], Vec::new).is_ok());
        // One that names no object, or two, is not about the one asked for.
        let item = |value| Ttlv::new(Tag::UniqueIdentifier, value);
        assert!(same_object(&get, &[item(Value::Integer(1))], Vec::new).is_err());
        assert!(same_object(&get, &[item(Value::NameReference("a".into()))], Vec::new).is_err());
        assert!(same_object(&get, &[id("a"), id("b")], Vec::new).is_err());
        assert!(same_object(&get, &[item(Value::Reference("a".into()))], Vec::new).is_ok());
    }

    #[test]
    fn a_request_by_the_placeholder_is_answered_with_an_earlier_object() {
        let placeholder = Ttlv::new(
            Tag::UniqueIdentifier,
            Value::Enumeration(UniqueIdentifier::IdPlaceholder.value()),
        );
        for fields in [vec![], vec![placeholder]] {
            let activate = named(Some(Operation::Activate), &fields);
            assert_eq!(activate, Named::Earlier);
            assert!(same_object(&activate, &[id("a")], || vec!["a"]).is_ok());
            assert!(same_object(&activate, &[id("b")], || vec!["a"]).is_err());
            // A Reference of KMIP 3.0 is the identifier too, on both sides.
            let item = |value| [Ttlv::new(Tag::UniqueIdentifier, value)];
            let created = item(Value::Reference("a".into()));
            let earlier = || given(&created).collect::<Vec<_>>();
            assert!(same_object(&activate, &[id("a")], earlier).is_ok());
            assert!(same_object(&activate, &[id("b")], earlier).is_err());
            let answered = item(Value::Reference("b".into()));
            assert!(same_object(&activate, &answered, || vec!["a"]).is_err());
            assert!(same_object(&activate, &answered, || vec!["b"]).is_ok());
            // Alone, or after requests that named nothing: not compared.
            assert!(same_object(&activate, &[id("b")], Vec::new).is_ok());
        }
        // Several identifiers in a request: nothing to compare.
        let two = [id("a"), id("b")];
        assert_eq!(named(Some(Operation::Get), &two), Named::Nothing);
    }

    #[test]
    fn a_multi_part_operation_goes_on_with_its_own_key() {
        let correlation = Ttlv::new(Tag::CorrelationValue, Value::ByteString(vec![1, 2]));
        // No identifier: the key is the stream's, not an earlier object.
        let more = named(Some(Operation::Encrypt), std::slice::from_ref(&correlation));
        assert_eq!(more, Named::Nothing);
        assert!(same_object(&more, &[id("b")], || vec!["a"]).is_ok());
        // With an identifier, it is compared as any other request.
        let named_too = named(Some(Operation::Decrypt), &[id("b"), correlation.clone()]);
        assert_eq!(named_too, Named::Id("b".into()));
        assert!(same_object(&named_too, &[id("a")], Vec::new).is_err());
        // The ID Placeholder written out (KMIP 3.0) is still the placeholder.
        let placeholder = Ttlv::new(
            Tag::UniqueIdentifier,
            Value::Enumeration(UniqueIdentifier::IdPlaceholder.value()),
        );
        let by_placeholder = named(Some(Operation::Sign), &[placeholder, correlation]);
        assert_eq!(by_placeholder, Named::Earlier);
    }

    #[test]
    fn a_key_pair_and_a_locate_give_their_objects() {
        let pair = [
            Ttlv::new(
                Tag::PrivateKeyUniqueIdentifier,
                Value::TextString("private".into()),
            ),
            Ttlv::new(
                Tag::PublicKeyUniqueIdentifier,
                Value::TextString("public".into()),
            ),
        ];
        assert_eq!(given(&pair).collect::<Vec<_>>(), ["private", "public"]);
        let located = [id("one"), id("two")];
        assert_eq!(given(&located).collect::<Vec<_>>(), ["one", "two"]);
    }
}
