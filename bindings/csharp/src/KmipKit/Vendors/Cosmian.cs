#nullable enable

namespace KmipKit.Vendors;

public static partial class Cosmian
{
    /// <summary>
    /// Cosmian KMS's Certificate Attributes vendor structure (tag 0x540001)
    /// used as the certificate subject/issuer in a Certify request.
    /// </summary>
    public sealed class CertificateAttributes
    {
        public string? SubjectCn { get; set; }
        public string? SubjectO { get; set; }
        public string? SubjectOu { get; set; }
        public string? SubjectEmail { get; set; }
        public string? SubjectC { get; set; }
        public string? SubjectSt { get; set; }
        public string? SubjectL { get; set; }
        public string? SubjectUid { get; set; }
        public string? SubjectSerialNumber { get; set; }
        public string? SubjectTitle { get; set; }
        public string? SubjectDc { get; set; }
        public string? SubjectDnQualifier { get; set; }

        public string? IssuerCn { get; set; }
        public string? IssuerO { get; set; }
        public string? IssuerOu { get; set; }
        public string? IssuerEmail { get; set; }
        public string? IssuerC { get; set; }
        public string? IssuerSt { get; set; }
        public string? IssuerL { get; set; }
        public string? IssuerUid { get; set; }
        public string? IssuerSerialNumber { get; set; }
        public string? IssuerTitle { get; set; }
        public string? IssuerDc { get; set; }
        public string? IssuerDnQualifier { get; set; }

        public CertificateAttributes WithSubjectCn(string? v) { SubjectCn = v; return this; }
        public CertificateAttributes WithSubjectO(string? v) { SubjectO = v; return this; }
        public CertificateAttributes WithSubjectOu(string? v) { SubjectOu = v; return this; }
        public CertificateAttributes WithSubjectEmail(string? v) { SubjectEmail = v; return this; }
        public CertificateAttributes WithSubjectC(string? v) { SubjectC = v; return this; }
        public CertificateAttributes WithSubjectSt(string? v) { SubjectSt = v; return this; }
        public CertificateAttributes WithSubjectL(string? v) { SubjectL = v; return this; }
        public CertificateAttributes WithSubjectUid(string? v) { SubjectUid = v; return this; }
        public CertificateAttributes WithSubjectSerialNumber(string? v) { SubjectSerialNumber = v; return this; }
        public CertificateAttributes WithSubjectTitle(string? v) { SubjectTitle = v; return this; }
        public CertificateAttributes WithSubjectDc(string? v) { SubjectDc = v; return this; }
        public CertificateAttributes WithSubjectDnQualifier(string? v) { SubjectDnQualifier = v; return this; }

        public CertificateAttributes WithIssuerCn(string? v) { IssuerCn = v; return this; }
        public CertificateAttributes WithIssuerO(string? v) { IssuerO = v; return this; }
        public CertificateAttributes WithIssuerOu(string? v) { IssuerOu = v; return this; }
        public CertificateAttributes WithIssuerEmail(string? v) { IssuerEmail = v; return this; }
        public CertificateAttributes WithIssuerC(string? v) { IssuerC = v; return this; }
        public CertificateAttributes WithIssuerSt(string? v) { IssuerSt = v; return this; }
        public CertificateAttributes WithIssuerL(string? v) { IssuerL = v; return this; }
        public CertificateAttributes WithIssuerUid(string? v) { IssuerUid = v; return this; }
        public CertificateAttributes WithIssuerSerialNumber(string? v) { IssuerSerialNumber = v; return this; }
        public CertificateAttributes WithIssuerTitle(string? v) { IssuerTitle = v; return this; }
        public CertificateAttributes WithIssuerDc(string? v) { IssuerDc = v; return this; }
        public CertificateAttributes WithIssuerDnQualifier(string? v) { IssuerDnQualifier = v; return this; }

        /// <summary>Builds the vendor structure as an <see cref="Item"/>.</summary>
        public unsafe Item ToItem()
        {
            using var arena = new MarshalArena();
            var c = (KmipCosmianCertificateAttributes*)arena.Alloc((nuint)sizeof(KmipCosmianCertificateAttributes));
            c->Size = (nuint)sizeof(KmipCosmianCertificateAttributes);
            c->SubjectCn = arena.WriteText(SubjectCn, "Cosmian.CertificateAttributes.SubjectCn");
            c->SubjectO = arena.WriteText(SubjectO, "Cosmian.CertificateAttributes.SubjectO");
            c->SubjectOu = arena.WriteText(SubjectOu, "Cosmian.CertificateAttributes.SubjectOu");
            c->SubjectEmail = arena.WriteText(SubjectEmail, "Cosmian.CertificateAttributes.SubjectEmail");
            c->SubjectC = arena.WriteText(SubjectC, "Cosmian.CertificateAttributes.SubjectC");
            c->SubjectSt = arena.WriteText(SubjectSt, "Cosmian.CertificateAttributes.SubjectSt");
            c->SubjectL = arena.WriteText(SubjectL, "Cosmian.CertificateAttributes.SubjectL");
            c->SubjectUid = arena.WriteText(SubjectUid, "Cosmian.CertificateAttributes.SubjectUid");
            c->SubjectSerialNumber = arena.WriteText(SubjectSerialNumber, "Cosmian.CertificateAttributes.SubjectSerialNumber");
            c->SubjectTitle = arena.WriteText(SubjectTitle, "Cosmian.CertificateAttributes.SubjectTitle");
            c->SubjectDc = arena.WriteText(SubjectDc, "Cosmian.CertificateAttributes.SubjectDc");
            c->SubjectDnQualifier = arena.WriteText(SubjectDnQualifier, "Cosmian.CertificateAttributes.SubjectDnQualifier");
            c->IssuerCn = arena.WriteText(IssuerCn, "Cosmian.CertificateAttributes.IssuerCn");
            c->IssuerO = arena.WriteText(IssuerO, "Cosmian.CertificateAttributes.IssuerO");
            c->IssuerOu = arena.WriteText(IssuerOu, "Cosmian.CertificateAttributes.IssuerOu");
            c->IssuerEmail = arena.WriteText(IssuerEmail, "Cosmian.CertificateAttributes.IssuerEmail");
            c->IssuerC = arena.WriteText(IssuerC, "Cosmian.CertificateAttributes.IssuerC");
            c->IssuerSt = arena.WriteText(IssuerSt, "Cosmian.CertificateAttributes.IssuerSt");
            c->IssuerL = arena.WriteText(IssuerL, "Cosmian.CertificateAttributes.IssuerL");
            c->IssuerUid = arena.WriteText(IssuerUid, "Cosmian.CertificateAttributes.IssuerUid");
            c->IssuerSerialNumber = arena.WriteText(IssuerSerialNumber, "Cosmian.CertificateAttributes.IssuerSerialNumber");
            c->IssuerTitle = arena.WriteText(IssuerTitle, "Cosmian.CertificateAttributes.IssuerTitle");
            c->IssuerDc = arena.WriteText(IssuerDc, "Cosmian.CertificateAttributes.IssuerDc");
            c->IssuerDnQualifier = arena.WriteText(IssuerDnQualifier, "Cosmian.CertificateAttributes.IssuerDnQualifier");
            return Item.TakeNative(
                Native.kmip_item_cosmian_certificate_attributes((nint)c),
                "invalid Cosmian.CertificateAttributes");
        }
    }
}
