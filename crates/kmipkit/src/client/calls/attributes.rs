//! Calls that read and change the attributes of managed objects.

use super::{Call, for_both_clients};
use crate::client::Client;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::operations::{
    AddAttributeRequest, AdjustAttributeRequest, AdjustmentValue, AttributeReference,
    DeleteAttributeRequest, GetAttributeListRequest, GetAttributesRequest, ModifyAttributeRequest,
    SetAttributeRequest,
};
use crate::spec::AdjustmentType;

for_both_clients! {
    /// *Get Attributes*: returns attributes of an object: those asked for
    /// with [`attribute`](Call::attribute), or all of them.
    pub fn get_attributes(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, GetAttributesRequest, Self> {
        Call::new(self, GetAttributesRequest {
            unique_identifier: Some(unique_identifier.into()),
            attribute_references: Vec::new(),
        })
    }

    /// *Get Attribute List*: returns which attributes an object has.
    pub fn get_attribute_list(
        &mut self,
        unique_identifier: impl Into<Identifier>,
    ) -> Call<'_, GetAttributeListRequest, Self> {
        Call::new(self, GetAttributeListRequest {
            unique_identifier: Some(unique_identifier.into()),
        })
    }

    /// *Add Attribute*: gives an object an attribute, or one more value of
    /// an attribute that can have several.
    pub fn add_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<Attribute>,
    ) -> Call<'_, AddAttributeRequest, Self> {
        Call::new(self, AddAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            new_attribute: attribute.into(),
        })
    }

    /// *Set Attribute*: gives an attribute of an object this value, whether
    /// it had one or not.
    pub fn set_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<Attribute>,
    ) -> Call<'_, SetAttributeRequest, Self> {
        Call::new(self, SetAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            new_attribute: attribute.into(),
        })
    }

    /// *Modify Attribute*: changes the value of an attribute an object has.
    pub fn modify_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<Attribute>,
    ) -> Call<'_, ModifyAttributeRequest, Self> {
        Call::new(self, ModifyAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            current_attribute: None,
            new_attribute: attribute.into(),
        })
    }

    /// *Delete Attribute*: removes all instances of an attribute named by
    /// `attribute` from an object. To delete only one specific instance, chain
    /// [`current_attribute`](Call::current_attribute) or use
    /// [`delete_attribute_instance`](Client::delete_attribute_instance).
    pub fn delete_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<AttributeReference>,
    ) -> Call<'_, DeleteAttributeRequest, Self> {
        Call::new(self, DeleteAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            current_attribute: None,
            attribute_reference: Some(attribute.into()),
        })
    }

    /// *Delete Attribute* for a single specific instance identified by
    /// `current_attribute`, leaving any other instances intact.
    pub fn delete_attribute_instance(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        current_attribute: impl Into<Attribute>,
    ) -> Call<'_, DeleteAttributeRequest, Self> {
        Call::new(self, DeleteAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            current_attribute: Some(current_attribute.into()),
            attribute_reference: None,
        })
    }

    /// *Adjust Attribute*: increments, decrements or negates a numeric
    /// attribute on the server.
    pub fn adjust_attribute(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        attribute: impl Into<AttributeReference>,
        adjustment: AdjustmentType,
    ) -> Call<'_, AdjustAttributeRequest, Self> {
        Call::new(self, AdjustAttributeRequest {
            unique_identifier: Some(unique_identifier.into()),
            attribute_reference: attribute.into(),
            adjustment_type: adjustment.into(),
            adjustment_value: None,
        })
    }
}

impl<C> Call<'_, GetAttributesRequest, C> {
    /// Asks for this attribute; for example, `Tag::State`.
    pub fn attribute(mut self, attribute: impl Into<AttributeReference>) -> Self {
        self.request.attribute_references.push(attribute.into());
        self
    }

    /// Asks for multiple attributes at once.
    pub fn attributes<A: Into<AttributeReference>>(
        mut self,
        attributes: impl IntoIterator<Item = A>,
    ) -> Self {
        self.request
            .attribute_references
            .extend(attributes.into_iter().map(Into::into));
        self
    }
}

impl<C> Call<'_, ModifyAttributeRequest, C> {
    /// Says which value to change, for an attribute that has several.
    pub fn replacing(mut self, current: impl Into<Attribute>) -> Self {
        self.request.current_attribute = Some(current.into());
        self
    }
}

impl<C> Call<'_, DeleteAttributeRequest, C> {
    /// Selects a single specific instance to delete instead of deleting all
    /// instances of the referenced attribute.
    pub fn current_attribute(mut self, current: impl Into<Attribute>) -> Self {
        self.request.current_attribute = Some(current.into());
        self
    }
}

impl<C> Call<'_, AdjustAttributeRequest, C> {
    /// Adjusts by this amount instead of by one.
    pub fn by(mut self, amount: AdjustmentValue) -> Self {
        self.request.adjustment_value = Some(amount);
        self
    }

    /// Adjusts an Integer attribute by `amount`.
    pub fn by_integer(self, amount: i32) -> Self {
        self.by(AdjustmentValue::Integer(amount))
    }

    /// Adjusts a Long Integer attribute by `amount`.
    pub fn by_long_integer(self, amount: i64) -> Self {
        self.by(AdjustmentValue::LongInteger(amount))
    }

    /// Adjusts a Big Integer attribute by big-endian two's-complement `bytes`.
    pub fn by_big_integer(self, bytes: impl Into<Vec<u8>>) -> Self {
        self.by(AdjustmentValue::BigInteger(bytes.into()))
    }

    /// Adjusts an Interval attribute by `seconds`.
    pub fn by_interval(self, seconds: u32) -> Self {
        self.by(AdjustmentValue::Interval(seconds))
    }

    /// Adjusts a Date Time attribute by `seconds`.
    pub fn by_date_time(self, seconds: i64) -> Self {
        self.by(AdjustmentValue::DateTime(seconds))
    }

    /// Adjusts a Date Time Extended attribute by `microseconds`.
    pub fn by_date_time_extended(self, microseconds: i64) -> Self {
        self.by(AdjustmentValue::DateTimeExtended(microseconds))
    }
}
