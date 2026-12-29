#nullable enable

using System;

namespace KmipKit;

/// <summary>
/// Builders for standard KMIP structures (Name, Revocation Reason, Key Block,
/// Symmetric/Private/Public Keys, Secret Data, Certificate, Domain Parameters).
/// </summary>
public static class Structures
{
    public static Item Name(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        using var arena = new MarshalArena();
        return Item.TakeNative(
            Native.kmip_item_name(arena.WriteText(value, "value")),
            "invalid Name");
    }

    public static Item RevocationReason(uint code, string? message = null)
    {
        using var arena = new MarshalArena();
        return Item.TakeNative(
            Native.kmip_item_revocation_reason(code, arena.WriteText(message, "message")),
            "invalid RevocationReason");
    }

    public static Item AttributeReference(uint attributeTag) =>
        Item.TakeNative(
            Native.kmip_item_attribute_reference(attributeTag),
            "invalid AttributeReference");

    /// <summary>
    /// The Attribute Reference to a vendor's attribute, by its name:
    /// <c>Structures.AttributeReference(("example", "tier"))</c>. From 1.6.0 on.
    /// </summary>
    public static Item AttributeReference(VendorAttributeName name) => name.ToItem(Spec.Tag.AttributeReference);

    /// <summary>
    /// Cryptographic Domain Parameters. 0 is "none" for both: one that is really 0 is made with
    /// <see cref="Item.Structure(uint, Item[])"/>.
    /// </summary>
    public static Item CryptographicDomainParameters(uint recommendedCurve, int qlength = 0) =>
        Item.TakeNative(
            Native.kmip_item_cryptographic_domain_parameters(recommendedCurve, qlength),
            "invalid CryptographicDomainParameters");

    /// <summary>
    /// A Key Block in the clear. An algorithm or a length of 0 is "none": a Key Block with a length of 0 is made with
    /// <see cref="Item.Structure(uint, Item[])"/>.
    /// </summary>
    public static Item KeyBlock(
        uint keyFormatType,
        byte[] keyMaterial,
        uint cryptographicAlgorithm = 0,
        int cryptographicLength = 0)
    {
        ArgumentNullException.ThrowIfNull(keyMaterial);
        using var arena = new MarshalArena();
        var raw = arena.WriteBytes(keyMaterial);
        return Item.TakeNative(
            Native.kmip_item_key_block(keyFormatType, raw.Data, raw.Len, cryptographicAlgorithm, cryptographicLength),
            "invalid KeyBlock");
    }

    public static Item SymmetricKey(Item keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        return Item.TakeNative(
            Native.kmip_item_symmetric_key(keyBlock.ToNative()),
            "invalid SymmetricKey");
    }

    public static Item PrivateKey(Item keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        return Item.TakeNative(
            Native.kmip_item_private_key(keyBlock.ToNative()),
            "invalid PrivateKey");
    }

    public static Item PublicKey(Item keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        return Item.TakeNative(
            Native.kmip_item_public_key(keyBlock.ToNative()),
            "invalid PublicKey");
    }

    public static Item SecretData(uint secretDataType, Item keyBlock)
    {
        ArgumentNullException.ThrowIfNull(keyBlock);
        return Item.TakeNative(
            Native.kmip_item_secret_data(secretDataType, keyBlock.ToNative()),
            "invalid SecretData");
    }

    public static Item Certificate(uint certificateType, byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        using var arena = new MarshalArena();
        var raw = arena.WriteBytes(value);
        return Item.TakeNative(
            Native.kmip_item_certificate(certificateType, raw.Data, raw.Len),
            "invalid Certificate");
    }
}
