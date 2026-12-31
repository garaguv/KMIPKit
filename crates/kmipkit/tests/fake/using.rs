//! What the server of the tests answers of the use of an object and of the list
//! of its attributes, once it is told how many units each has left
//! ([`FakeServer::units`]): Check, Obtain Lease, Get Usage Allocation, Get
//! Attribute List, Adjust Attribute and Obliterate.

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{AdjustAttributeRequest, Payload};
use kmipkit::spec::{AdjustmentType, Mask, Operation, ResultReason, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};

use super::{Failure, FakeServer, invalid, not_found, refers_to};

/// The longest lease it gives, in seconds.
pub const LEASE: u32 = 3600;
/// The *Last Change Date* of every object: 2027-01-15T08:00:00Z.
pub const CHANGED: i64 = 1_800_000_000;

impl FakeServer {
    pub(super) fn using(
        &mut self,
        operation: Operation,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let left = self.units.expect("asked before");
        let named = fields
            .iter()
            .find(|field| field.tag == Tag::UniqueIdentifier);
        let id = match named.map(|field| &field.value) {
            Some(Value::TextString(id) | Value::Identifier(id)) => id.clone(),
            _ => return Err(not_found("before")),
        };
        self.object(&id)?;
        let mut answer: Vec<Ttlv> = named.into_iter().cloned().collect();
        match operation {
            Operation::Check => {
                let may = self.object(&id)?.attributes.iter();
                let may = may.fold(0, |may, attribute| match attribute {
                    Attribute::CryptographicUsageMask(mask) => may | mask.bits(),
                    _ => may,
                });
                let denied = fields.iter().filter(|field| match field.value {
                    Value::Integer(wanted) => wanted as u32 & !(may as u32) != 0,
                    Value::LongInteger(wanted) => wanted > left,
                    Value::Interval(wanted) => wanted > LEASE,
                    _ => false,
                });
                let denied: Vec<Ttlv> = denied.cloned().collect();
                if !denied.is_empty() {
                    answer = denied;
                }
            }
            Operation::ObtainLease => {
                answer.push(Ttlv::new(Tag::LeaseTime, Value::Interval(LEASE)));
                answer.push(Ttlv::new(Tag::LastChangeDate, Value::DateTime(CHANGED)));
            }
            Operation::GetUsageAllocation => {
                let wanted = fields.iter().find_map(|field| match field.value {
                    Value::LongInteger(wanted) => Some(wanted),
                    _ => None,
                });
                let rest = left - wanted.unwrap_or(0);
                if rest < 0 {
                    let why = format!("{id} has {left} units left");
                    return Err((ResultReason::PermissionDenied, why));
                }
                self.units = Some(rest);
            }
            Operation::GetAttributeList => {
                answer.extend(self.object(&id)?.all_attributes().iter().map(named_alone));
            }
            Operation::AdjustAttribute => self.adjust(&id, fields, version)?,
            _ => {
                self.objects.remove(&id);
                answer.clear();
            }
        }
        Ok(answer)
    }

    /// An *Interval*, a *Date Time* or an *Integer*: what the tests adjust.
    fn adjust(&mut self, id: &str, fields: &[Ttlv], version: Version) -> Result<(), Failure> {
        let request = AdjustAttributeRequest::decode(fields, version).map_err(invalid)?;
        let by = fields
            .iter()
            .find(|field| field.tag == Tag::AdjustmentValue);
        let by = by.map_or(1, |by| number(&by.value));
        let kept = &mut self.object_mut(id)?.attributes;
        let reference = &request.attribute_reference;
        let kept = kept.iter_mut().find(|kept| refers_to(reference, kept));
        let kept = kept.ok_or_else(|| super::no_instance(id))?;
        let mut item = kept.encode(version).map_err(invalid)?;
        let new = match request.adjustment_type.known() {
            Some(AdjustmentType::Increment) => number(&item.value) + by,
            Some(AdjustmentType::Decrement) => number(&item.value) - by,
            _ => -number(&item.value),
        };
        item.value = match item.value {
            Value::Boolean(on) => Value::Boolean(!on),
            Value::Interval(_) => Value::Interval(u32::try_from(new).expect("a small one")),
            Value::DateTime(_) => Value::DateTime(new),
            _ => Value::Integer(i32::try_from(new).expect("a small one")),
        };
        *kept = Attribute::decode(&item, version).map_err(invalid)?;
        Ok(())
    }
}

fn number(value: &Value) -> i64 {
    match value {
        Value::Integer(number) => (*number).into(),
        Value::Interval(number) => (*number).into(),
        Value::LongInteger(number) | Value::DateTime(number) => *number,
        _ => 0,
    }
}

/// The *Attribute Reference* to an attribute.
fn named_alone(attribute: &Attribute) -> Ttlv {
    let tag = TagId::from(Tag::AttributeReference);
    let Attribute::Vendor(of) = attribute else {
        return Ttlv::new(tag, Value::Enumeration(attribute.tag().raw()));
    };
    let text = |tag: Tag, text: &str| Ttlv::new(tag, Value::TextString(text.into()));
    let name = vec![
        text(Tag::VendorIdentification, &of.vendor_identification),
        text(Tag::AttributeName, &of.attribute_name),
    ];
    Ttlv::structure(tag, name)
}
