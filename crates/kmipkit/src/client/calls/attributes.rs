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

    /// *Delete Attribute*: removes an attribute from an object, with all its
    /// values; or one of them, with
    /// [`current_attribute`](Call::current_attribute).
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
    pub fn replacing(mut self, current: Attribute) -> Self {
        self.request.current_attribute = Some(current);
        self
    }
}

impl<C> Call<'_, DeleteAttributeRequest, C> {
    /// Deletes this value alone, of an attribute that has several.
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
}
