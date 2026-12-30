#nullable enable

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// Internal factories for the requests started by <see cref="IShortcuts"/> and <see cref="IAsyncShortcuts"/>.
/// </summary>
internal static class ShortcutStarts
{
    internal static CreateRequest Create(uint objectType) =>
        new CreateRequest().WithObjectType(objectType);

    internal static CreateRequest CreateSymmetricKey(uint algorithm, int length) =>
        Create(ObjectType.SymmetricKey).WithAttributes(AlgorithmAndLength(algorithm, length));

    internal static CreateRequest CreateAesKey(int length) =>
        CreateSymmetricKey(CryptographicAlgorithm.Aes, length);

    internal static CreateKeyPairRequest CreateKeyPair(uint algorithm, int length) =>
        new CreateKeyPairRequest().WithCommonAttributes(AlgorithmAndLength(algorithm, length));

    private static Attributes AlgorithmAndLength(uint algorithm, int length) =>
        new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, algorithm)
            .AddInteger(Tag.CryptographicLength, length);

    internal static RegisterRequest Register(Item managedObject) =>
        new RegisterRequest().WithObjectType(ObjectTypeOf(managedObject)).WithObject(managedObject);

    /// <summary>The Object Type of a managed object, read from it.</summary>
    internal static uint ObjectTypeOf(Item managedObject)
    {
        ArgumentNullException.ThrowIfNull(managedObject);
        Library.EnsureLoaded();
        if (managedObject.ObjectType() is not uint objectType)
        {
            string? tagName = Kmip.TagName(managedObject.Tag);
            string desc = tagName ?? $"the tag 0x{managedObject.Tag:X6}";
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument,
                $"the item is not a managed object (Symmetric Key, Certificate, Secret Data...) but {desc}; build it with Structures");
        }
        return objectType;
    }

    internal static LocateRequest Locate() => new();

    internal static Item AttributeReference(uint attributeTag)
    {
        Library.EnsureLoaded();
        nint ptr = Native.kmip_item_attribute_reference(attributeTag);
        if (ptr == 0)
        {
            throw KmipException.OfBinding(
                ErrorKind.InvalidArgument,
                $"0x{attributeTag:X6} is not the tag of an attribute: pass a constant from KmipKit.Spec.Tag");
        }
        try
        {
            return Item.FromNative(ptr);
        }
        finally
        {
            Native.kmip_item_free(ptr);
        }
    }

    internal static Item AttributeReference(Item reference)
    {
        ArgumentNullException.ThrowIfNull(reference);
        return reference;
    }

    internal static Item AttributeReference(VendorAttributeName name) => name.ToItem(Tag.AttributeReference);

    internal static ActivateRequest Activate(Id id) =>
        new ActivateRequest().WithUniqueIdentifier(RequireId(id));

    internal static DestroyRequest Destroy(Id id) =>
        new DestroyRequest().WithUniqueIdentifier(RequireId(id));

    internal static GetRequest Get(Id id) =>
        new GetRequest().WithUniqueIdentifier(RequireId(id));

    internal static GetAttributesRequest GetAttributes(Id id) =>
        new GetAttributesRequest().WithUniqueIdentifier(RequireId(id));

    internal static RevokeRequest Revoke(Id id, Item reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        return new RevokeRequest().WithUniqueIdentifier(RequireId(id)).WithRevocationReason(reason);
    }

    internal static AddAttributeRequest AddAttribute(Id id, Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        return new AddAttributeRequest().WithUniqueIdentifier(RequireId(id)).WithNewAttribute(attribute);
    }

    internal static SetAttributeRequest SetAttribute(Id id, Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        return new SetAttributeRequest().WithUniqueIdentifier(RequireId(id)).WithNewAttribute(attribute);
    }

    internal static ModifyAttributeRequest ModifyAttribute(Id id, Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        return new ModifyAttributeRequest().WithUniqueIdentifier(RequireId(id)).WithNewAttribute(attribute);
    }

    internal static DeleteAttributeRequest DeleteAttribute(Id id, uint attributeTag) =>
        new DeleteAttributeRequest()
            .WithUniqueIdentifier(RequireId(id))
            .WithAttributeReference(AttributeReference(attributeTag));

    internal static DeleteAttributeRequest DeleteAttribute(Id id, Item attributeReference) =>
        new DeleteAttributeRequest()
            .WithUniqueIdentifier(RequireId(id))
            .WithAttributeReference(AttributeReference(attributeReference));

    internal static ReKeyRequest ReKey(Id id) =>
        new ReKeyRequest().WithUniqueIdentifier(RequireId(id));

    internal static ReKeyKeyPairRequest ReKeyKeyPair(Id privateKeyId) =>
        new ReKeyKeyPairRequest().WithPrivateKeyUniqueIdentifier(RequireId(privateKeyId));

    internal static CertifyRequest Certify(Id id) =>
        new CertifyRequest().WithUniqueIdentifier(RequireId(id));

    internal static EncryptRequest Encrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return new EncryptRequest().WithUniqueIdentifier(RequireId(id)).WithData(data);
    }

    internal static DecryptRequest Decrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return new DecryptRequest().WithUniqueIdentifier(RequireId(id)).WithData(data);
    }

    internal static SignRequest Sign(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return new SignRequest().WithUniqueIdentifier(RequireId(id)).WithData(data);
    }

    internal static SignatureVerifyRequest SignatureVerify(Id id, OperationData data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);
        return new SignatureVerifyRequest()
            .WithUniqueIdentifier(RequireId(id))
            .WithData(data)
            .WithSignatureData(signature);
    }

    internal static MacRequest Mac(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return new MacRequest().WithUniqueIdentifier(RequireId(id)).WithData(data);
    }

    internal static MacVerifyRequest MacVerify(Id id, OperationData data, byte[] mac)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(mac);
        return new MacVerifyRequest()
            .WithUniqueIdentifier(RequireId(id))
            .WithData(data)
            .WithMacData(mac);
    }

    /// <summary>The bytes a shortcut was given, as its request takes them.</summary>
    internal static OperationData Data(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return OperationData.Of(data);
    }

    internal static Id RequireId(Id id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return id;
    }
}

/// <summary>
/// Base class for fluent request builders started by <see cref="IShortcuts"/> (on <see cref="Client"/>)
/// or <see cref="IAsyncShortcuts"/> (on <see cref="AsyncPool"/>).
/// </summary>
public abstract class Shortcut<TRequest, TResult, TSelf>
    where TRequest : Request
    where TSelf : Shortcut<TRequest, TResult, TSelf>
{
    internal sealed record Via(
        Func<TRequest, Call?, CancellationToken, TResult> Send,
        Action<TRequest, Call?> Validate,
        Func<TRequest, Call?, string> Preview);

    private readonly Via _via;
    private Call? _call;

    internal Shortcut(TRequest request, Via via)
    {
        Request = request;
        _via = via;
    }

    /// <summary>The underlying request object built by this shortcut (can be added to a <see cref="Batch"/>).</summary>
    public TRequest Request { get; }

    internal abstract TSelf Self();

    /// <summary>Sends the request (returns the response on <see cref="Client"/> or a <see cref="Task{T}"/> on <see cref="AsyncPool"/>).</summary>
    public TResult Send() => Send(CancellationToken.None);

    internal TResult Send(CancellationToken cancellationToken) => _via.Send(Request, _call, cancellationToken);

    /// <summary>Applies an arbitrary customization callback to <see cref="Request"/>.</summary>
    public TSelf With(Action<TRequest> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        configure(Request);
        return Self();
    }

    /// <summary>Sets the per-call options used when sending this shortcut.</summary>
    public TSelf WithCall(Call? call)
    {
        _call = call;
        return Self();
    }

    private Call EnsureCall() => _call ??= new Call();

    /// <summary>Sets the Asynchronous Indicator on this shortcut's <see cref="Call"/>.</summary>
    public TSelf WithAsynchronous(uint indicator)
    {
        EnsureCall().WithAsynchronous(indicator);
        return Self();
    }

    /// <summary>Adds a vendor extension field to this shortcut's <see cref="Call"/>.</summary>
    public TSelf WithExtensionField(Item field)
    {
        EnsureCall().WithExtension(field);
        return Self();
    }

    /// <summary>Validates the request locally without sending it.</summary>
    public void Validate() => _via.Validate(Request, _call);

    /// <summary>Returns the redacted human-readable preview of the message without sending it.</summary>
    public string Preview() => _via.Preview(Request, _call);

    /// <inheritdoc />
    public override string ToString() =>
        _call is null ? $"{GetType().Name}[{Request}]" : $"{GetType().Name}[{Request}, {_call}]";
}

/// <summary>Base shortcut for operations that accept an <see cref="Attributes"/> list.</summary>
public abstract class AttributesCall<TRequest, TResult, TSelf> : Shortcut<TRequest, TResult, TSelf>
    where TRequest : Request
    where TSelf : AttributesCall<TRequest, TResult, TSelf>
{
    private readonly Func<TRequest, Attributes?> _get;
    private readonly Action<TRequest, Attributes> _set;

    internal AttributesCall(
        TRequest request,
        Via via,
        Func<TRequest, Attributes?> get,
        Action<TRequest, Attributes> set)
        : base(request, via)
    {
        _get = get;
        _set = set;
    }

    internal Attributes EnsureAttributes()
    {
        var attrs = _get(Request);
        if (attrs is null)
        {
            attrs = new Attributes();
            _set(Request, attrs);
        }
        return attrs;
    }

    /// <summary>Appends an attribute item.</summary>
    public TSelf WithAttribute(Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        EnsureAttributes().AddItem(attribute);
        // Of what is looked for, two dates are a range.
        if (this is not LocateCall<TResult>)
        {
            EnsureAttributes().Settled();
        }
        return Self();
    }
}

/// <summary>Base of the shortcuts with the attributes of one object: its name. <see cref="CreateKeyPairCall{TResult}"/>,
/// which makes two, takes a name for each.</summary>
public abstract class NamedCall<TRequest, TResult, TSelf> : AttributesCall<TRequest, TResult, TSelf>
    where TRequest : Request
    where TSelf : NamedCall<TRequest, TResult, TSelf>
{
    internal NamedCall(
        TRequest request,
        Via via,
        Func<TRequest, Attributes?> get,
        Action<TRequest, Attributes> set)
        : base(request, via, get, set) { }

    /// <summary>
    /// Appends a vendor attribute, by its name and its value: <c>WithVendorAttribute(("example", "tier"), "gold")</c>.
    /// </summary>
    public TSelf WithVendorAttribute(VendorAttributeName name, VendorAttributeValue value)
    {
        EnsureAttributes().AddVendorAttribute(name, value);
        return Self();
    }

    /// <summary>Appends an Uninterpreted Text String Name attribute.</summary>
    public TSelf WithName(string name)
    {
        EnsureAttributes().AddName(name);
        return Self();
    }
}

/// <summary>Shortcut for Create.</summary>
public sealed class CreateCall<TResult> : NamedCall<CreateRequest, TResult, CreateCall<TResult>>
{
    internal CreateCall(CreateRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override CreateCall<TResult> Self() => this;

    /// <summary>Appends a Cryptographic Usage Mask attribute.</summary>
    public CreateCall<TResult> WithUsage(uint mask)
    {
        EnsureAttributes().AddUsage(mask).Settled();
        return this;
    }

    /// <summary>
    /// Makes the new object Active, ready to use, in this one request, without an Activate: its Activation Date is
    /// one that has passed. The answer does not have the state. If a server does not take the date as one that has
    /// passed, the object is there and is Pre-Active: its attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is made then, and
    /// the program asks again without it and sends an Activate.
    /// </summary>
    public CreateCall<TResult> WithActive()
    {
        EnsureAttributes().AddActive().Settled();
        return this;
    }
}

/// <summary>Shortcut for Create Key Pair.</summary>
public sealed class CreateKeyPairCall<TResult> : AttributesCall<CreateKeyPairRequest, TResult, CreateKeyPairCall<TResult>>
{
    internal CreateKeyPairCall(CreateKeyPairRequest request, Via via)
        : base(request, via, r => r.CommonAttributes, (r, a) => r.CommonAttributes = a) { }

    internal override CreateKeyPairCall<TResult> Self() => this;

    private Attributes PrivateAttrs() => Request.PrivateKeyAttributes ??= new Attributes();
    private Attributes PublicAttrs() => Request.PublicKeyAttributes ??= new Attributes();

    /// <summary>Adds an attribute to the private key only.</summary>
    public CreateKeyPairCall<TResult> WithPrivateKeyAttribute(Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        PrivateAttrs().AddItem(attribute).Settled();
        return this;
    }

    /// <summary>Adds an attribute to the public key only.</summary>
    public CreateKeyPairCall<TResult> WithPublicKeyAttribute(Item attribute)
    {
        ArgumentNullException.ThrowIfNull(attribute);
        PublicAttrs().AddItem(attribute).Settled();
        return this;
    }

    /// <summary>Gives each key a Name of its own: in KMIP a name is of one object only.</summary>
    public CreateKeyPairCall<TResult> WithName(string privateName, string publicName)
    {
        PrivateAttrs().AddName(privateName);
        PublicAttrs().AddName(publicName);
        return this;
    }

    /// <summary>Sets Cryptographic Usage Masks for the private and public keys.</summary>
    public CreateKeyPairCall<TResult> WithUsage(uint privateMask, uint publicMask)
    {
        PrivateAttrs().AddMask(Tag.CryptographicUsageMask, privateMask).Settled();
        PublicAttrs().AddMask(Tag.CryptographicUsageMask, publicMask).Settled();
        return this;
    }

    /// <summary>
    /// Makes the new object Active, ready to use, in this one request, without an Activate: its Activation Date is
    /// one that has passed. The answer does not have the state. If a server does not take the date as one that has
    /// passed, the object is there and is Pre-Active: its attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is made then, and
    /// the program asks again without it and sends an Activate. Of
    /// both keys.
    /// </summary>
    public CreateKeyPairCall<TResult> WithActive()
    {
        EnsureAttributes().AddActive().Settled();
        return this;
    }
}

/// <summary>Shortcut for Register.</summary>
public sealed class RegisterCall<TResult> : NamedCall<RegisterRequest, TResult, RegisterCall<TResult>>
{
    internal RegisterCall(RegisterRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override RegisterCall<TResult> Self() => this;

    /// <summary>Appends a Cryptographic Usage Mask attribute.</summary>
    public RegisterCall<TResult> WithUsage(uint mask)
    {
        EnsureAttributes().AddUsage(mask).Settled();
        return this;
    }

    /// <summary>
    /// Makes the new object Active, ready to use, in this one request, without an Activate: its Activation Date is
    /// one that has passed. The answer does not have the state. If a server does not take the date as one that has
    /// passed, the object is there and is Pre-Active: its attribute State says so, and an Activate activates it.
    /// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field): nothing is made then, and
    /// the program asks again without it and sends an Activate.
    /// </summary>
    public RegisterCall<TResult> WithActive()
    {
        EnsureAttributes().AddActive().Settled();
        return this;
    }
}

/// <summary>Shortcut for Locate.</summary>
public sealed class LocateCall<TResult> : NamedCall<LocateRequest, TResult, LocateCall<TResult>>
{
    internal LocateCall(LocateRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override LocateCall<TResult> Self() => this;

    /// <summary>Sets Maximum Items.</summary>
    public LocateCall<TResult> WithMaximumItems(int maximum)
    {
        Request.MaximumItems = maximum;
        return this;
    }

    /// <summary>Sets Offset Items.</summary>
    public LocateCall<TResult> WithOffsetItems(int offset)
    {
        Request.OffsetItems = offset;
        return this;
    }
}

/// <summary>Shortcut for Get.</summary>
public sealed class GetCall<TResult> : Shortcut<GetRequest, TResult, GetCall<TResult>>
{
    internal GetCall(GetRequest request, Via via) : base(request, via) { }
    internal override GetCall<TResult> Self() => this;

    /// <summary>Sets Key Format Type.</summary>
    public GetCall<TResult> WithKeyFormat(uint format) { Request.KeyFormatType = format; return this; }

    /// <summary>Sets Key Wrap Type.</summary>
    public GetCall<TResult> WithKeyWrapType(uint wrapType) { Request.KeyWrapType = wrapType; return this; }

    /// <summary>Sets Key Compression Type.</summary>
    public GetCall<TResult> WithKeyCompression(uint compression) { Request.KeyCompressionType = compression; return this; }

    /// <summary>Sets Key Wrapping Specification.</summary>
    public GetCall<TResult> WithWrappedWith(Item specification)
    {
        ArgumentNullException.ThrowIfNull(specification);
        Request.KeyWrappingSpecification = specification;
        return this;
    }
}

/// <summary>Shortcut for Get Attributes.</summary>
public sealed class GetAttributesCall<TResult> : Shortcut<GetAttributesRequest, TResult, GetAttributesCall<TResult>>
{
    internal GetAttributesCall(GetAttributesRequest request, Via via) : base(request, via) { }
    internal override GetAttributesCall<TResult> Self() => this;

    /// <summary>Requests the standard or vendor attribute identified by <paramref name="attributeTag"/>.</summary>
    public GetAttributesCall<TResult> WithAttribute(uint attributeTag) =>
        AddRef(ShortcutStarts.AttributeReference(attributeTag));

    /// <summary>Requests the attribute identified by an Attribute Reference <see cref="Item"/>.</summary>
    public GetAttributesCall<TResult> WithAttribute(Item attributeReference) =>
        AddRef(ShortcutStarts.AttributeReference(attributeReference));

    /// <summary>Requests the vendor attribute with this name: <c>WithAttribute(("example", "tier"))</c>.</summary>
    public GetAttributesCall<TResult> WithAttribute(VendorAttributeName name) =>
        AddRef(ShortcutStarts.AttributeReference(name));

    private GetAttributesCall<TResult> AddRef(Item reference)
    {
        var list = Request.AttributeReferences is null
            ? new List<Item>()
            : new List<Item>(Request.AttributeReferences);
        list.Add(reference);
        Request.AttributeReferences = list;
        return this;
    }
}

/// <summary>Shortcut for Revoke.</summary>
public sealed class RevokeCall<TResult> : Shortcut<RevokeRequest, TResult, RevokeCall<TResult>>
{
    internal RevokeCall(RevokeRequest request, Via via) : base(request, via) { }
    internal override RevokeCall<TResult> Self() => this;

    /// <summary>Sets Compromise Occurrence Date as Unix seconds.</summary>
    public RevokeCall<TResult> WithCompromisedAt(long unixSeconds)
    {
        Request.CompromiseOccurrenceDate = unixSeconds;
        return this;
    }

    /// <summary>Sets Compromise Occurrence Date.</summary>
    public RevokeCall<TResult> WithCompromisedAt(DateTimeOffset instant)
    {
        Request.CompromiseOccurrenceDate = instant.ToUnixTimeSeconds();
        return this;
    }
}

/// <summary>Shortcut for Modify Attribute.</summary>
public sealed class ModifyAttributeCall<TResult> : Shortcut<ModifyAttributeRequest, TResult, ModifyAttributeCall<TResult>>
{
    internal ModifyAttributeCall(ModifyAttributeRequest request, Via via) : base(request, via) { }
    internal override ModifyAttributeCall<TResult> Self() => this;

    /// <summary>Sets Current Attribute to replace.</summary>
    public ModifyAttributeCall<TResult> WithReplacing(Item current)
    {
        ArgumentNullException.ThrowIfNull(current);
        Request.CurrentAttribute = current;
        return this;
    }
}

/// <summary>Shortcut for Re-key.</summary>
public sealed class ReKeyCall<TResult> : NamedCall<ReKeyRequest, TResult, ReKeyCall<TResult>>
{
    internal ReKeyCall(ReKeyRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override ReKeyCall<TResult> Self() => this;
}

/// <summary>Shortcut for Certify.</summary>
public sealed class CertifyCall<TResult> : NamedCall<CertifyRequest, TResult, CertifyCall<TResult>>
{
    internal CertifyCall(CertifyRequest request, Via via)
        : base(request, via, r => r.Attributes, (r, a) => r.Attributes = a) { }

    internal override CertifyCall<TResult> Self() => this;
}

/// <summary>Base shortcut for the six cryptographic operations with streaming multi-part support.</summary>
public abstract class CryptographicCall<TRequest, TResult, TSelf> : Shortcut<TRequest, TResult, TSelf>
    where TRequest : Request
    where TSelf : CryptographicCall<TRequest, TResult, TSelf>
{
    internal sealed record Fields(
        Action<TRequest, Item> SetParameters,
        Action<TRequest, bool> SetInit,
        Action<TRequest, byte[]> SetCorrelation,
        Action<TRequest, bool> SetFinal);

    private readonly Fields _fields;

    internal CryptographicCall(TRequest request, Via via, Fields fields) : base(request, via)
    {
        _fields = fields;
    }

    /// <summary>Sets Cryptographic Parameters.</summary>
    public TSelf WithParameters(Item parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        _fields.SetParameters(Request, parameters);
        return Self();
    }

    /// <summary>Sets Cryptographic Parameters from a builder.</summary>
    public TSelf WithParameters(CryptographicParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        _fields.SetParameters(Request, parameters.ToItem());
        return Self();
    }

    /// <summary>Marks this request as the first part of a multi-part operation.</summary>
    public TSelf FirstPart()
    {
        _fields.SetInit(Request, true);
        return Self();
    }

    /// <summary>Continues a multi-part operation with the server's Correlation Value.</summary>
    public TSelf NextPart(byte[] correlationValue)
    {
        ArgumentNullException.ThrowIfNull(correlationValue);
        _fields.SetCorrelation(Request, correlationValue);
        return Self();
    }

    /// <summary>Marks this request as the final part of a multi-part operation.</summary>
    public TSelf LastPart()
    {
        _fields.SetFinal(Request, true);
        return Self();
    }
}

/// <summary>Shortcut for Encrypt.</summary>
public sealed class EncryptCall<TResult> : CryptographicCall<EncryptRequest, TResult, EncryptCall<TResult>>
{
    private static readonly Fields EncryptFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal EncryptCall(EncryptRequest request, Via via) : base(request, via, EncryptFields) { }
    internal override EncryptCall<TResult> Self() => this;

    /// <summary>Sets IV / Counter / Nonce.</summary>
    public EncryptCall<TResult> WithIv(byte[] iv)
    {
        ArgumentNullException.ThrowIfNull(iv);
        Request.IvCounterNonce = iv;
        return this;
    }

    /// <summary>Sets Authenticated Encryption Additional Data.</summary>
    public EncryptCall<TResult> WithAdditionalData(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Request.AuthenticatedEncryptionAdditionalData = data;
        return this;
    }
}

/// <summary>Shortcut for Decrypt.</summary>
public sealed class DecryptCall<TResult> : CryptographicCall<DecryptRequest, TResult, DecryptCall<TResult>>
{
    private static readonly Fields DecryptFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal DecryptCall(DecryptRequest request, Via via) : base(request, via, DecryptFields) { }
    internal override DecryptCall<TResult> Self() => this;

    /// <summary>Sets IV / Counter / Nonce.</summary>
    public DecryptCall<TResult> WithIv(byte[] iv)
    {
        ArgumentNullException.ThrowIfNull(iv);
        Request.IvCounterNonce = iv;
        return this;
    }

    /// <summary>Sets Authenticated Encryption Additional Data.</summary>
    public DecryptCall<TResult> WithAdditionalData(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Request.AuthenticatedEncryptionAdditionalData = data;
        return this;
    }

    /// <summary>Sets Authenticated Encryption Tag.</summary>
    public DecryptCall<TResult> WithTag(byte[] tag)
    {
        ArgumentNullException.ThrowIfNull(tag);
        Request.AuthenticatedEncryptionTag = tag;
        return this;
    }
}

/// <summary>Shortcut for Sign.</summary>
public sealed class SignCall<TResult> : CryptographicCall<SignRequest, TResult, SignCall<TResult>>
{
    private static readonly Fields SignFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal SignCall(SignRequest request, Via via) : base(request, via, SignFields) { }
    internal override SignCall<TResult> Self() => this;
}

/// <summary>Shortcut for Signature Verify.</summary>
public sealed class SignatureVerifyCall<TResult> : CryptographicCall<SignatureVerifyRequest, TResult, SignatureVerifyCall<TResult>>
{
    private static readonly Fields VerifyFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal SignatureVerifyCall(SignatureVerifyRequest request, Via via) : base(request, via, VerifyFields) { }
    internal override SignatureVerifyCall<TResult> Self() => this;
}

/// <summary>Shortcut for MAC.</summary>
public sealed class MacCall<TResult> : CryptographicCall<MacRequest, TResult, MacCall<TResult>>
{
    private static readonly Fields MacFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal MacCall(MacRequest request, Via via) : base(request, via, MacFields) { }
    internal override MacCall<TResult> Self() => this;
}

/// <summary>Shortcut for MAC Verify.</summary>
public sealed class MacVerifyCall<TResult> : CryptographicCall<MacVerifyRequest, TResult, MacVerifyCall<TResult>>
{
    private static readonly Fields MacVerifyFields = new(
        (r, p) => r.CryptographicParameters = p,
        (r, b) => r.InitIndicator = b,
        (r, c) => r.CorrelationValue = c,
        (r, b) => r.FinalIndicator = b);

    internal MacVerifyCall(MacVerifyRequest request, Via via) : base(request, via, MacVerifyFields) { }
    internal override MacVerifyCall<TResult> Self() => this;
}

/// <summary>Generic shortcut for operations without extra specialized builder methods.</summary>
public sealed class OperationCall<TRequest, TResult> : Shortcut<TRequest, TResult, OperationCall<TRequest, TResult>>
    where TRequest : Request
{
    internal OperationCall(TRequest request, Via via) : base(request, via) { }
    internal override OperationCall<TRequest, TResult> Self() => this;
}

/// <summary>
/// Convenience multi-step call returned by <see cref="Client.Retire(string, Item)"/> or
/// <see cref="AsyncPool.Retire(string, Item)"/>: revokes/deactivates if Active, then destroys.
/// </summary>
public sealed class RetireCall<TResult>
{
    private readonly Func<Id, Item, uint, CancellationToken, TResult> _sender;
    private readonly Id _id;
    private readonly Item _reason;
    private uint _state;

    internal RetireCall(Func<Id, Item, uint, CancellationToken, TResult> sender, Id id, Item reason)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(reason);
        _sender = sender;
        _id = id;
        _reason = reason;
    }

    /// <summary>Supplies the known <see cref="Spec.State"/> so Get Attributes is skipped.</summary>
    public RetireCall<TResult> WithState(uint state)
    {
        _state = state;
        return this;
    }

    /// <summary>Executes the retire sequence and returns the Destroy response (or its Task).</summary>
    public TResult Send() => Send(CancellationToken.None);

    internal TResult Send(CancellationToken cancellationToken) => _sender(_id, _reason, _state, cancellationToken);

    /// <inheritdoc />
    public override string ToString() => Show.Structure("RetireCall", "Id", _id, "State", _state == 0 ? null : _state);
}

/// <summary>Sending the shortcuts of an <see cref="AsyncPool"/> with a <see cref="CancellationToken"/>.</summary>
public static class AsyncShortcutExtensions
{
    /// <summary>
    /// <c>Send()</c>, cancelled with <paramref name="cancellationToken"/> as
    /// <see cref="AsyncPool.SendAsync{TResponse}(Request{TResponse}, CancellationToken)"/> is. From 1.3.0 on.
    /// </summary>
    public static Task<TResponse> Send<TRequest, TResponse, TSelf>(
        this Shortcut<TRequest, Task<TResponse>, TSelf> call, CancellationToken cancellationToken)
        where TRequest : Request
        where TSelf : Shortcut<TRequest, Task<TResponse>, TSelf>
    {
        ArgumentNullException.ThrowIfNull(call);
        return call.Send(cancellationToken);
    }

    /// <summary>
    /// <see cref="RetireCall{TResult}.Send()"/>, cancelled with <paramref name="cancellationToken"/> as
    /// <see cref="AsyncPool.SendAsync{TResponse}(Request{TResponse}, CancellationToken)"/> is: the requests it had not
    /// sent yet are not sent. From 1.3.0 on.
    /// </summary>
    public static Task<DestroyResponse> Send(
        this RetireCall<Task<DestroyResponse>> call, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        return call.Send(cancellationToken);
    }
}

/// <summary>Fluent shortcuts implemented by <see cref="Client"/>.</summary>
public interface IShortcuts
{
    CreateCall<CreateResponse> Create(uint objectType);
    CreateCall<CreateResponse> CreateSymmetricKey(uint algorithm, int length);
    CreateCall<CreateResponse> CreateAesKey(int length);
    CreateKeyPairCall<CreateKeyPairResponse> CreateKeyPair(uint algorithm, int length);
    RegisterCall<RegisterResponse> Register(Item managedObject);
    LocateCall<LocateResponse> Locate();
    GetCall<GetResponse> Get(string id);
    GetCall<GetResponse> Get(Id id);
    GetAttributesCall<GetAttributesResponse> GetAttributes(string id);
    GetAttributesCall<GetAttributesResponse> GetAttributes(Id id);
    OperationCall<ActivateRequest, ActivateResponse> Activate(string id);
    OperationCall<ActivateRequest, ActivateResponse> Activate(Id id);
    RevokeCall<RevokeResponse> Revoke(string id, Item reason);
    RevokeCall<RevokeResponse> Revoke(Id id, Item reason);
    OperationCall<DestroyRequest, DestroyResponse> Destroy(string id);
    OperationCall<DestroyRequest, DestroyResponse> Destroy(Id id);
    OperationCall<AddAttributeRequest, AddAttributeResponse> AddAttribute(string id, Item attribute);
    OperationCall<AddAttributeRequest, AddAttributeResponse> AddAttribute(Id id, Item attribute);
    OperationCall<SetAttributeRequest, SetAttributeResponse> SetAttribute(string id, Item attribute);
    OperationCall<SetAttributeRequest, SetAttributeResponse> SetAttribute(Id id, Item attribute);
    ModifyAttributeCall<ModifyAttributeResponse> ModifyAttribute(string id, Item attribute);
    ModifyAttributeCall<ModifyAttributeResponse> ModifyAttribute(Id id, Item attribute);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, uint attributeTag);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, uint attributeTag);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, Item attributeReference);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, Item attributeReference);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, VendorAttributeName name);
    OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, VendorAttributeName name);
    ReKeyCall<ReKeyResponse> ReKey(string id);
    ReKeyCall<ReKeyResponse> ReKey(Id id);
    OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> ReKeyKeyPair(string privateKeyId);
    OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> ReKeyKeyPair(Id privateKeyId);
    CertifyCall<CertifyResponse> Certify(string id);
    CertifyCall<CertifyResponse> Certify(Id id);
    EncryptCall<EncryptResponse> Encrypt(string id, byte[] data);
    EncryptCall<EncryptResponse> Encrypt(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    EncryptCall<EncryptResponse> Encrypt(string id, OperationData data) => Encrypt(Id.Of(id), data);

    /// <inheritdoc cref="Encrypt(string, OperationData)"/>
    EncryptCall<EncryptResponse> Encrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Encrypt(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    DecryptCall<DecryptResponse> Decrypt(string id, byte[] data);
    DecryptCall<DecryptResponse> Decrypt(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    DecryptCall<DecryptResponse> Decrypt(string id, OperationData data) => Decrypt(Id.Of(id), data);

    /// <inheritdoc cref="Decrypt(string, OperationData)"/>
    DecryptCall<DecryptResponse> Decrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Decrypt(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    SignCall<SignResponse> Sign(string id, byte[] data);
    SignCall<SignResponse> Sign(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    SignCall<SignResponse> Sign(string id, OperationData data) => Sign(Id.Of(id), data);

    /// <inheritdoc cref="Sign(string, OperationData)"/>
    SignCall<SignResponse> Sign(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Sign(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(string id, byte[] data, byte[] signature);
    SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(Id id, byte[] data, byte[] signature);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(string id, OperationData data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);

    /// <inheritdoc cref="SignatureVerify(string, OperationData, byte[])"/>
    SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(Id id, OperationData data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(data);
        return SignatureVerify(id, Array.Empty<byte>(), signature).With(request => request.Data = data);
    }

    MacCall<MacResponse> Mac(string id, byte[] data);
    MacCall<MacResponse> Mac(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    MacCall<MacResponse> Mac(string id, OperationData data) => Mac(Id.Of(id), data);

    /// <inheritdoc cref="Mac(string, OperationData)"/>
    MacCall<MacResponse> Mac(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Mac(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    MacVerifyCall<MacVerifyResponse> MacVerify(string id, byte[] data, byte[] mac);
    MacVerifyCall<MacVerifyResponse> MacVerify(Id id, byte[] data, byte[] mac);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    MacVerifyCall<MacVerifyResponse> MacVerify(string id, OperationData data, byte[] mac) => MacVerify(Id.Of(id), data, mac);

    /// <inheritdoc cref="MacVerify(string, OperationData, byte[])"/>
    MacVerifyCall<MacVerifyResponse> MacVerify(Id id, OperationData data, byte[] mac)
    {
        ArgumentNullException.ThrowIfNull(data);
        return MacVerify(id, Array.Empty<byte>(), mac).With(request => request.Data = data);
    }

}

/// <summary>Fluent asynchronous shortcuts implemented by <see cref="AsyncPool"/>.</summary>
public interface IAsyncShortcuts
{
    CreateCall<Task<CreateResponse>> Create(uint objectType);
    CreateCall<Task<CreateResponse>> CreateSymmetricKey(uint algorithm, int length);
    CreateCall<Task<CreateResponse>> CreateAesKey(int length);
    CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateKeyPair(uint algorithm, int length);
    RegisterCall<Task<RegisterResponse>> Register(Item managedObject);
    LocateCall<Task<LocateResponse>> Locate();
    GetCall<Task<GetResponse>> Get(string id);
    GetCall<Task<GetResponse>> Get(Id id);
    GetAttributesCall<Task<GetAttributesResponse>> GetAttributes(string id);
    GetAttributesCall<Task<GetAttributesResponse>> GetAttributes(Id id);
    OperationCall<ActivateRequest, Task<ActivateResponse>> Activate(string id);
    OperationCall<ActivateRequest, Task<ActivateResponse>> Activate(Id id);
    RevokeCall<Task<RevokeResponse>> Revoke(string id, Item reason);
    RevokeCall<Task<RevokeResponse>> Revoke(Id id, Item reason);
    OperationCall<DestroyRequest, Task<DestroyResponse>> Destroy(string id);
    OperationCall<DestroyRequest, Task<DestroyResponse>> Destroy(Id id);
    OperationCall<AddAttributeRequest, Task<AddAttributeResponse>> AddAttribute(string id, Item attribute);
    OperationCall<AddAttributeRequest, Task<AddAttributeResponse>> AddAttribute(Id id, Item attribute);
    OperationCall<SetAttributeRequest, Task<SetAttributeResponse>> SetAttribute(string id, Item attribute);
    OperationCall<SetAttributeRequest, Task<SetAttributeResponse>> SetAttribute(Id id, Item attribute);
    ModifyAttributeCall<Task<ModifyAttributeResponse>> ModifyAttribute(string id, Item attribute);
    ModifyAttributeCall<Task<ModifyAttributeResponse>> ModifyAttribute(Id id, Item attribute);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, uint attributeTag);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, uint attributeTag);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, Item attributeReference);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, Item attributeReference);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, VendorAttributeName name);
    OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, VendorAttributeName name);
    ReKeyCall<Task<ReKeyResponse>> ReKey(string id);
    ReKeyCall<Task<ReKeyResponse>> ReKey(Id id);
    OperationCall<ReKeyKeyPairRequest, Task<ReKeyKeyPairResponse>> ReKeyKeyPair(string privateKeyId);
    OperationCall<ReKeyKeyPairRequest, Task<ReKeyKeyPairResponse>> ReKeyKeyPair(Id privateKeyId);
    CertifyCall<Task<CertifyResponse>> Certify(string id);
    CertifyCall<Task<CertifyResponse>> Certify(Id id);
    EncryptCall<Task<EncryptResponse>> Encrypt(string id, byte[] data);
    EncryptCall<Task<EncryptResponse>> Encrypt(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    EncryptCall<Task<EncryptResponse>> Encrypt(string id, OperationData data) => Encrypt(Id.Of(id), data);

    /// <inheritdoc cref="Encrypt(string, OperationData)"/>
    EncryptCall<Task<EncryptResponse>> Encrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Encrypt(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    DecryptCall<Task<DecryptResponse>> Decrypt(string id, byte[] data);
    DecryptCall<Task<DecryptResponse>> Decrypt(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    DecryptCall<Task<DecryptResponse>> Decrypt(string id, OperationData data) => Decrypt(Id.Of(id), data);

    /// <inheritdoc cref="Decrypt(string, OperationData)"/>
    DecryptCall<Task<DecryptResponse>> Decrypt(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Decrypt(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    SignCall<Task<SignResponse>> Sign(string id, byte[] data);
    SignCall<Task<SignResponse>> Sign(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    SignCall<Task<SignResponse>> Sign(string id, OperationData data) => Sign(Id.Of(id), data);

    /// <inheritdoc cref="Sign(string, OperationData)"/>
    SignCall<Task<SignResponse>> Sign(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Sign(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(string id, byte[] data, byte[] signature);
    SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(Id id, byte[] data, byte[] signature);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(string id, OperationData data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);

    /// <inheritdoc cref="SignatureVerify(string, OperationData, byte[])"/>
    SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(Id id, OperationData data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(data);
        return SignatureVerify(id, Array.Empty<byte>(), signature).With(request => request.Data = data);
    }

    MacCall<Task<MacResponse>> Mac(string id, byte[] data);
    MacCall<Task<MacResponse>> Mac(Id id, byte[] data);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    MacCall<Task<MacResponse>> Mac(string id, OperationData data) => Mac(Id.Of(id), data);

    /// <inheritdoc cref="Mac(string, OperationData)"/>
    MacCall<Task<MacResponse>> Mac(Id id, OperationData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Mac(id, Array.Empty<byte>()).With(request => request.Data = data);
    }

    MacVerifyCall<Task<MacVerifyResponse>> MacVerify(string id, byte[] data, byte[] mac);
    MacVerifyCall<Task<MacVerifyResponse>> MacVerify(Id id, byte[] data, byte[] mac);

    /// <summary>The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>). From 1.3.0 on.</summary>
    MacVerifyCall<Task<MacVerifyResponse>> MacVerify(string id, OperationData data, byte[] mac) => MacVerify(Id.Of(id), data, mac);

    /// <inheritdoc cref="MacVerify(string, OperationData, byte[])"/>
    MacVerifyCall<Task<MacVerifyResponse>> MacVerify(Id id, OperationData data, byte[] mac)
    {
        ArgumentNullException.ThrowIfNull(data);
        return MacVerify(id, Array.Empty<byte>(), mac).With(request => request.Data = data);
    }

}

public sealed partial class Client
{
    internal Shortcut<TRequest, TResponse, TSelf>.Via SyncVia<TRequest, TResponse, TSelf>()
        where TRequest : Request<TResponse>
        where TResponse : Response
        where TSelf : Shortcut<TRequest, TResponse, TSelf> =>
        new((req, call, _) => Send(req, call), (req, call) => ValidateRequest(req, call), (req, call) => PreviewRequest(req, call));

    public CreateCall<CreateResponse> Create(uint objectType) =>
        new(ShortcutStarts.Create(objectType), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    public CreateCall<CreateResponse> CreateSymmetricKey(uint algorithm, int length) =>
        new(ShortcutStarts.CreateSymmetricKey(algorithm, length), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    public CreateCall<CreateResponse> CreateAesKey(int length) =>
        new(ShortcutStarts.CreateAesKey(length), SyncVia<CreateRequest, CreateResponse, CreateCall<CreateResponse>>());

    public CreateKeyPairCall<CreateKeyPairResponse> CreateKeyPair(uint algorithm, int length) =>
        new(ShortcutStarts.CreateKeyPair(algorithm, length), SyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<CreateKeyPairResponse>>());

    public RegisterCall<RegisterResponse> Register(Item managedObject) =>
        new(ShortcutStarts.Register(managedObject), SyncVia<RegisterRequest, RegisterResponse, RegisterCall<RegisterResponse>>());

    public LocateCall<LocateResponse> Locate() =>
        new(ShortcutStarts.Locate(), SyncVia<LocateRequest, LocateResponse, LocateCall<LocateResponse>>());

    public GetCall<GetResponse> Get(string id) => Get(Id.Of(id));
    public GetCall<GetResponse> Get(Id id) =>
        new(ShortcutStarts.Get(id), SyncVia<GetRequest, GetResponse, GetCall<GetResponse>>());

    public GetAttributesCall<GetAttributesResponse> GetAttributes(string id) => GetAttributes(Id.Of(id));
    public GetAttributesCall<GetAttributesResponse> GetAttributes(Id id) =>
        new(ShortcutStarts.GetAttributes(id), SyncVia<GetAttributesRequest, GetAttributesResponse, GetAttributesCall<GetAttributesResponse>>());

    public OperationCall<ActivateRequest, ActivateResponse> Activate(string id) => Activate(Id.Of(id));
    public OperationCall<ActivateRequest, ActivateResponse> Activate(Id id) =>
        new(ShortcutStarts.Activate(id), SyncVia<ActivateRequest, ActivateResponse, OperationCall<ActivateRequest, ActivateResponse>>());

    public RevokeCall<RevokeResponse> Revoke(string id, Item reason) => Revoke(Id.Of(id), reason);
    public RevokeCall<RevokeResponse> Revoke(Id id, Item reason) =>
        new(ShortcutStarts.Revoke(id, reason), SyncVia<RevokeRequest, RevokeResponse, RevokeCall<RevokeResponse>>());

    public OperationCall<DestroyRequest, DestroyResponse> Destroy(string id) => Destroy(Id.Of(id));
    public OperationCall<DestroyRequest, DestroyResponse> Destroy(Id id) =>
        new(ShortcutStarts.Destroy(id), SyncVia<DestroyRequest, DestroyResponse, OperationCall<DestroyRequest, DestroyResponse>>());

    public OperationCall<AddAttributeRequest, AddAttributeResponse> AddAttribute(string id, Item attribute) => AddAttribute(Id.Of(id), attribute);
    public OperationCall<AddAttributeRequest, AddAttributeResponse> AddAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.AddAttribute(id, attribute), SyncVia<AddAttributeRequest, AddAttributeResponse, OperationCall<AddAttributeRequest, AddAttributeResponse>>());

    public OperationCall<SetAttributeRequest, SetAttributeResponse> SetAttribute(string id, Item attribute) => SetAttribute(Id.Of(id), attribute);
    public OperationCall<SetAttributeRequest, SetAttributeResponse> SetAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.SetAttribute(id, attribute), SyncVia<SetAttributeRequest, SetAttributeResponse, OperationCall<SetAttributeRequest, SetAttributeResponse>>());

    public ModifyAttributeCall<ModifyAttributeResponse> ModifyAttribute(string id, Item attribute) => ModifyAttribute(Id.Of(id), attribute);
    public ModifyAttributeCall<ModifyAttributeResponse> ModifyAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.ModifyAttribute(id, attribute), SyncVia<ModifyAttributeRequest, ModifyAttributeResponse, ModifyAttributeCall<ModifyAttributeResponse>>());

    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, uint attributeTag) => DeleteAttribute(Id.Of(id), attributeTag);
    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, uint attributeTag) =>
        new(ShortcutStarts.DeleteAttribute(id, attributeTag), SyncVia<DeleteAttributeRequest, DeleteAttributeResponse, OperationCall<DeleteAttributeRequest, DeleteAttributeResponse>>());

    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, VendorAttributeName name) => DeleteAttribute(Id.Of(id), name);
    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, VendorAttributeName name) =>
        DeleteAttribute(id, ShortcutStarts.AttributeReference(name));

    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(string id, Item attributeReference) => DeleteAttribute(Id.Of(id), attributeReference);
    public OperationCall<DeleteAttributeRequest, DeleteAttributeResponse> DeleteAttribute(Id id, Item attributeReference) =>
        new(ShortcutStarts.DeleteAttribute(id, attributeReference), SyncVia<DeleteAttributeRequest, DeleteAttributeResponse, OperationCall<DeleteAttributeRequest, DeleteAttributeResponse>>());

    public ReKeyCall<ReKeyResponse> ReKey(string id) => ReKey(Id.Of(id));
    public ReKeyCall<ReKeyResponse> ReKey(Id id) =>
        new(ShortcutStarts.ReKey(id), SyncVia<ReKeyRequest, ReKeyResponse, ReKeyCall<ReKeyResponse>>());

    public OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> ReKeyKeyPair(string privateKeyId) => ReKeyKeyPair(Id.Of(privateKeyId));
    public OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse> ReKeyKeyPair(Id privateKeyId) =>
        new(ShortcutStarts.ReKeyKeyPair(privateKeyId), SyncVia<ReKeyKeyPairRequest, ReKeyKeyPairResponse, OperationCall<ReKeyKeyPairRequest, ReKeyKeyPairResponse>>());

    public CertifyCall<CertifyResponse> Certify(string id) => Certify(Id.Of(id));
    public CertifyCall<CertifyResponse> Certify(Id id) =>
        new(ShortcutStarts.Certify(id), SyncVia<CertifyRequest, CertifyResponse, CertifyCall<CertifyResponse>>());

    public EncryptCall<EncryptResponse> Encrypt(string id, byte[] data) => Encrypt(Id.Of(id), data);
    public EncryptCall<EncryptResponse> Encrypt(Id id, byte[] data) => Encrypt(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public EncryptCall<EncryptResponse> Encrypt(string id, OperationData data) => Encrypt(Id.Of(id), data);

    /// <inheritdoc cref="Encrypt(string, OperationData)"/>
    public EncryptCall<EncryptResponse> Encrypt(Id id, OperationData data) =>
        new(ShortcutStarts.Encrypt(id, data), SyncVia<EncryptRequest, EncryptResponse, EncryptCall<EncryptResponse>>());

    public DecryptCall<DecryptResponse> Decrypt(string id, byte[] data) => Decrypt(Id.Of(id), data);
    public DecryptCall<DecryptResponse> Decrypt(Id id, byte[] data) => Decrypt(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public DecryptCall<DecryptResponse> Decrypt(string id, OperationData data) => Decrypt(Id.Of(id), data);

    /// <inheritdoc cref="Decrypt(string, OperationData)"/>
    public DecryptCall<DecryptResponse> Decrypt(Id id, OperationData data) =>
        new(ShortcutStarts.Decrypt(id, data), SyncVia<DecryptRequest, DecryptResponse, DecryptCall<DecryptResponse>>());

    public SignCall<SignResponse> Sign(string id, byte[] data) => Sign(Id.Of(id), data);
    public SignCall<SignResponse> Sign(Id id, byte[] data) => Sign(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public SignCall<SignResponse> Sign(string id, OperationData data) => Sign(Id.Of(id), data);

    /// <inheritdoc cref="Sign(string, OperationData)"/>
    public SignCall<SignResponse> Sign(Id id, OperationData data) =>
        new(ShortcutStarts.Sign(id, data), SyncVia<SignRequest, SignResponse, SignCall<SignResponse>>());

    public SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(string id, byte[] data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);
    public SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(Id id, byte[] data, byte[] signature) => SignatureVerify(id, ShortcutStarts.Data(data), signature);

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(string id, OperationData data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);

    /// <inheritdoc cref="SignatureVerify(string, OperationData, byte[])"/>
    public SignatureVerifyCall<SignatureVerifyResponse> SignatureVerify(Id id, OperationData data, byte[] signature) =>
        new(ShortcutStarts.SignatureVerify(id, data, signature), SyncVia<SignatureVerifyRequest, SignatureVerifyResponse, SignatureVerifyCall<SignatureVerifyResponse>>());

    public MacCall<MacResponse> Mac(string id, byte[] data) => Mac(Id.Of(id), data);
    public MacCall<MacResponse> Mac(Id id, byte[] data) => Mac(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public MacCall<MacResponse> Mac(string id, OperationData data) => Mac(Id.Of(id), data);

    /// <inheritdoc cref="Mac(string, OperationData)"/>
    public MacCall<MacResponse> Mac(Id id, OperationData data) =>
        new(ShortcutStarts.Mac(id, data), SyncVia<MacRequest, MacResponse, MacCall<MacResponse>>());

    public MacVerifyCall<MacVerifyResponse> MacVerify(string id, byte[] data, byte[] mac) => MacVerify(Id.Of(id), data, mac);
    public MacVerifyCall<MacVerifyResponse> MacVerify(Id id, byte[] data, byte[] mac) => MacVerify(id, ShortcutStarts.Data(data), mac);

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public MacVerifyCall<MacVerifyResponse> MacVerify(string id, OperationData data, byte[] mac) => MacVerify(Id.Of(id), data, mac);

    /// <inheritdoc cref="MacVerify(string, OperationData, byte[])"/>
    public MacVerifyCall<MacVerifyResponse> MacVerify(Id id, OperationData data, byte[] mac) =>
        new(ShortcutStarts.MacVerify(id, data, mac), SyncVia<MacVerifyRequest, MacVerifyResponse, MacVerifyCall<MacVerifyResponse>>());
}

public partial class AsyncPool
{
    internal Shortcut<TRequest, Task<TResponse>, TSelf>.Via AsyncVia<TRequest, TResponse, TSelf>()
        where TRequest : Request<TResponse>
        where TResponse : Response
        where TSelf : Shortcut<TRequest, Task<TResponse>, TSelf> =>
        new((req, call, cancellationToken) => SendAsync(req, call, cancellationToken), (req, call) => ValidateRequest(req, call), (req, call) => PreviewRequest(req, call));

    public CreateCall<Task<CreateResponse>> Create(uint objectType) =>
        new(ShortcutStarts.Create(objectType), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    public CreateCall<Task<CreateResponse>> CreateSymmetricKey(uint algorithm, int length) =>
        new(ShortcutStarts.CreateSymmetricKey(algorithm, length), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    public CreateCall<Task<CreateResponse>> CreateAesKey(int length) =>
        new(ShortcutStarts.CreateAesKey(length), AsyncVia<CreateRequest, CreateResponse, CreateCall<Task<CreateResponse>>>());

    public CreateKeyPairCall<Task<CreateKeyPairResponse>> CreateKeyPair(uint algorithm, int length) =>
        new(ShortcutStarts.CreateKeyPair(algorithm, length), AsyncVia<CreateKeyPairRequest, CreateKeyPairResponse, CreateKeyPairCall<Task<CreateKeyPairResponse>>>());

    public RegisterCall<Task<RegisterResponse>> Register(Item managedObject) =>
        new(ShortcutStarts.Register(managedObject), AsyncVia<RegisterRequest, RegisterResponse, RegisterCall<Task<RegisterResponse>>>());

    public LocateCall<Task<LocateResponse>> Locate() =>
        new(ShortcutStarts.Locate(), AsyncVia<LocateRequest, LocateResponse, LocateCall<Task<LocateResponse>>>());

    public GetCall<Task<GetResponse>> Get(string id) => Get(Id.Of(id));
    public GetCall<Task<GetResponse>> Get(Id id) =>
        new(ShortcutStarts.Get(id), AsyncVia<GetRequest, GetResponse, GetCall<Task<GetResponse>>>());

    public GetAttributesCall<Task<GetAttributesResponse>> GetAttributes(string id) => GetAttributes(Id.Of(id));
    public GetAttributesCall<Task<GetAttributesResponse>> GetAttributes(Id id) =>
        new(ShortcutStarts.GetAttributes(id), AsyncVia<GetAttributesRequest, GetAttributesResponse, GetAttributesCall<Task<GetAttributesResponse>>>());

    public OperationCall<ActivateRequest, Task<ActivateResponse>> Activate(string id) => Activate(Id.Of(id));
    public OperationCall<ActivateRequest, Task<ActivateResponse>> Activate(Id id) =>
        new(ShortcutStarts.Activate(id), AsyncVia<ActivateRequest, ActivateResponse, OperationCall<ActivateRequest, Task<ActivateResponse>>>());

    public RevokeCall<Task<RevokeResponse>> Revoke(string id, Item reason) => Revoke(Id.Of(id), reason);
    public RevokeCall<Task<RevokeResponse>> Revoke(Id id, Item reason) =>
        new(ShortcutStarts.Revoke(id, reason), AsyncVia<RevokeRequest, RevokeResponse, RevokeCall<Task<RevokeResponse>>>());

    public OperationCall<DestroyRequest, Task<DestroyResponse>> Destroy(string id) => Destroy(Id.Of(id));
    public OperationCall<DestroyRequest, Task<DestroyResponse>> Destroy(Id id) =>
        new(ShortcutStarts.Destroy(id), AsyncVia<DestroyRequest, DestroyResponse, OperationCall<DestroyRequest, Task<DestroyResponse>>>());

    public OperationCall<AddAttributeRequest, Task<AddAttributeResponse>> AddAttribute(string id, Item attribute) => AddAttribute(Id.Of(id), attribute);
    public OperationCall<AddAttributeRequest, Task<AddAttributeResponse>> AddAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.AddAttribute(id, attribute), AsyncVia<AddAttributeRequest, AddAttributeResponse, OperationCall<AddAttributeRequest, Task<AddAttributeResponse>>>());

    public OperationCall<SetAttributeRequest, Task<SetAttributeResponse>> SetAttribute(string id, Item attribute) => SetAttribute(Id.Of(id), attribute);
    public OperationCall<SetAttributeRequest, Task<SetAttributeResponse>> SetAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.SetAttribute(id, attribute), AsyncVia<SetAttributeRequest, SetAttributeResponse, OperationCall<SetAttributeRequest, Task<SetAttributeResponse>>>());

    public ModifyAttributeCall<Task<ModifyAttributeResponse>> ModifyAttribute(string id, Item attribute) => ModifyAttribute(Id.Of(id), attribute);
    public ModifyAttributeCall<Task<ModifyAttributeResponse>> ModifyAttribute(Id id, Item attribute) =>
        new(ShortcutStarts.ModifyAttribute(id, attribute), AsyncVia<ModifyAttributeRequest, ModifyAttributeResponse, ModifyAttributeCall<Task<ModifyAttributeResponse>>>());

    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, uint attributeTag) => DeleteAttribute(Id.Of(id), attributeTag);
    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, uint attributeTag) =>
        new(ShortcutStarts.DeleteAttribute(id, attributeTag), AsyncVia<DeleteAttributeRequest, DeleteAttributeResponse, OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>>>());

    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, VendorAttributeName name) => DeleteAttribute(Id.Of(id), name);
    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, VendorAttributeName name) =>
        DeleteAttribute(id, ShortcutStarts.AttributeReference(name));

    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(string id, Item attributeReference) => DeleteAttribute(Id.Of(id), attributeReference);
    public OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>> DeleteAttribute(Id id, Item attributeReference) =>
        new(ShortcutStarts.DeleteAttribute(id, attributeReference), AsyncVia<DeleteAttributeRequest, DeleteAttributeResponse, OperationCall<DeleteAttributeRequest, Task<DeleteAttributeResponse>>>());

    public ReKeyCall<Task<ReKeyResponse>> ReKey(string id) => ReKey(Id.Of(id));
    public ReKeyCall<Task<ReKeyResponse>> ReKey(Id id) =>
        new(ShortcutStarts.ReKey(id), AsyncVia<ReKeyRequest, ReKeyResponse, ReKeyCall<Task<ReKeyResponse>>>());

    public OperationCall<ReKeyKeyPairRequest, Task<ReKeyKeyPairResponse>> ReKeyKeyPair(string privateKeyId) => ReKeyKeyPair(Id.Of(privateKeyId));
    public OperationCall<ReKeyKeyPairRequest, Task<ReKeyKeyPairResponse>> ReKeyKeyPair(Id privateKeyId) =>
        new(ShortcutStarts.ReKeyKeyPair(privateKeyId), AsyncVia<ReKeyKeyPairRequest, ReKeyKeyPairResponse, OperationCall<ReKeyKeyPairRequest, Task<ReKeyKeyPairResponse>>>());

    public CertifyCall<Task<CertifyResponse>> Certify(string id) => Certify(Id.Of(id));
    public CertifyCall<Task<CertifyResponse>> Certify(Id id) =>
        new(ShortcutStarts.Certify(id), AsyncVia<CertifyRequest, CertifyResponse, CertifyCall<Task<CertifyResponse>>>());

    public EncryptCall<Task<EncryptResponse>> Encrypt(string id, byte[] data) => Encrypt(Id.Of(id), data);
    public EncryptCall<Task<EncryptResponse>> Encrypt(Id id, byte[] data) => Encrypt(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public EncryptCall<Task<EncryptResponse>> Encrypt(string id, OperationData data) => Encrypt(Id.Of(id), data);

    /// <inheritdoc cref="Encrypt(string, OperationData)"/>
    public EncryptCall<Task<EncryptResponse>> Encrypt(Id id, OperationData data) =>
        new(ShortcutStarts.Encrypt(id, data), AsyncVia<EncryptRequest, EncryptResponse, EncryptCall<Task<EncryptResponse>>>());

    public DecryptCall<Task<DecryptResponse>> Decrypt(string id, byte[] data) => Decrypt(Id.Of(id), data);
    public DecryptCall<Task<DecryptResponse>> Decrypt(Id id, byte[] data) => Decrypt(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public DecryptCall<Task<DecryptResponse>> Decrypt(string id, OperationData data) => Decrypt(Id.Of(id), data);

    /// <inheritdoc cref="Decrypt(string, OperationData)"/>
    public DecryptCall<Task<DecryptResponse>> Decrypt(Id id, OperationData data) =>
        new(ShortcutStarts.Decrypt(id, data), AsyncVia<DecryptRequest, DecryptResponse, DecryptCall<Task<DecryptResponse>>>());

    public SignCall<Task<SignResponse>> Sign(string id, byte[] data) => Sign(Id.Of(id), data);
    public SignCall<Task<SignResponse>> Sign(Id id, byte[] data) => Sign(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public SignCall<Task<SignResponse>> Sign(string id, OperationData data) => Sign(Id.Of(id), data);

    /// <inheritdoc cref="Sign(string, OperationData)"/>
    public SignCall<Task<SignResponse>> Sign(Id id, OperationData data) =>
        new(ShortcutStarts.Sign(id, data), AsyncVia<SignRequest, SignResponse, SignCall<Task<SignResponse>>>());

    public SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(string id, byte[] data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);
    public SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(Id id, byte[] data, byte[] signature) => SignatureVerify(id, ShortcutStarts.Data(data), signature);

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(string id, OperationData data, byte[] signature) => SignatureVerify(Id.Of(id), data, signature);

    /// <inheritdoc cref="SignatureVerify(string, OperationData, byte[])"/>
    public SignatureVerifyCall<Task<SignatureVerifyResponse>> SignatureVerify(Id id, OperationData data, byte[] signature) =>
        new(ShortcutStarts.SignatureVerify(id, data, signature), AsyncVia<SignatureVerifyRequest, SignatureVerifyResponse, SignatureVerifyCall<Task<SignatureVerifyResponse>>>());

    public MacCall<Task<MacResponse>> Mac(string id, byte[] data) => Mac(Id.Of(id), data);
    public MacCall<Task<MacResponse>> Mac(Id id, byte[] data) => Mac(id, ShortcutStarts.Data(data));

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public MacCall<Task<MacResponse>> Mac(string id, OperationData data) => Mac(Id.Of(id), data);

    /// <inheritdoc cref="Mac(string, OperationData)"/>
    public MacCall<Task<MacResponse>> Mac(Id id, OperationData data) =>
        new(ShortcutStarts.Mac(id, data), AsyncVia<MacRequest, MacResponse, MacCall<Task<MacResponse>>>());

    public MacVerifyCall<Task<MacVerifyResponse>> MacVerify(string id, byte[] data, byte[] mac) => MacVerify(Id.Of(id), data, mac);
    public MacVerifyCall<Task<MacVerifyResponse>> MacVerify(Id id, byte[] data, byte[] mac) => MacVerify(id, ShortcutStarts.Data(data), mac);

    /// <summary>
    /// The same, of the data an earlier request of a batch produced (<see cref="OperationData.OutputOf"/>).
    /// From 1.3.0 on.
    /// </summary>
    public MacVerifyCall<Task<MacVerifyResponse>> MacVerify(string id, OperationData data, byte[] mac) => MacVerify(Id.Of(id), data, mac);

    /// <inheritdoc cref="MacVerify(string, OperationData, byte[])"/>
    public MacVerifyCall<Task<MacVerifyResponse>> MacVerify(Id id, OperationData data, byte[] mac) =>
        new(ShortcutStarts.MacVerify(id, data, mac), AsyncVia<MacVerifyRequest, MacVerifyResponse, MacVerifyCall<Task<MacVerifyResponse>>>());
}
