#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text;

namespace KmipKit.Verify;

/// <summary>
/// The little of ASN.1 DER the suite writes and reads: certificates,
/// certificate requests, and the encodings of public and private keys.
/// </summary>
public static class Der
{
    public const int IntegerTag = 0x02;
    public const int BitStringTag = 0x03;
    public const int OctetStringTag = 0x04;
    public const int NullTag = 0x05;
    public const int OidTag = 0x06;
    public const int Utf8StringTag = 0x0C;
    public const int PrintableStringTag = 0x13;
    public const int Ia5StringTag = 0x16;
    public const int UtcTimeTag = 0x17;
    public const int GeneralizedTimeTag = 0x18;
    public const int SequenceTag = 0x30;
    public const int SetTag = 0x31;

    // ---- Writing

    /// <summary>One element: its tag, its length and its contents.</summary>
    public static byte[] Tlv(int tag, params byte[][] contents)
    {
        int length = 0;
        foreach (byte[] part in contents)
        {
            length += part.Length;
        }
        using var output = new MemoryStream(length + 6);
        output.WriteByte((byte)tag);
        if (length < 0x80)
        {
            output.WriteByte((byte)length);
        }
        else
        {
            byte[] bytes = new BigInteger(length).ToByteArray(isUnsigned: true, isBigEndian: true);
            output.WriteByte((byte)(0x80 | bytes.Length));
            output.Write(bytes, 0, bytes.Length);
        }
        foreach (byte[] part in contents)
        {
            output.Write(part, 0, part.Length);
        }
        return output.ToArray();
    }

    public static byte[] Sequence(params byte[][] elements) => Tlv(SequenceTag, elements);

    public static byte[] Set(params byte[][] elements) => Tlv(SetTag, elements);

    public static byte[] Integer(BigInteger value) =>
        Tlv(IntegerTag, value.ToByteArray(isUnsigned: false, isBigEndian: true));

    public static byte[] Integer(long value) => Integer(new BigInteger(value));

    /// <summary>An unsigned big-endian number as an INTEGER.</summary>
    public static byte[] Integer(byte[] unsigned) =>
        Integer(new BigInteger(unsigned, isUnsigned: true, isBigEndian: true));

    public static byte[] NullValue() => [NullTag, 0];

    public static byte[] OctetString(byte[] bytes) => Tlv(OctetStringTag, bytes);

    /// <summary>A BIT STRING of whole bytes.</summary>
    public static byte[] BitString(byte[] bytes) => Tlv(BitStringTag, [0], bytes);

    public static byte[] Utf8(string text) => Tlv(Utf8StringTag, System.Text.Encoding.UTF8.GetBytes(text));

    public static byte[] Printable(string text) => Tlv(PrintableStringTag, System.Text.Encoding.ASCII.GetBytes(text));

    /// <summary>A UTCTime, as OpenSSL writes the validity of a certificate: YYMMDDHHMMSSZ.</summary>
    public static byte[] UtcTime(DateTimeOffset time) =>
        Tlv(UtcTimeTag, System.Text.Encoding.ASCII.GetBytes(
            time.ToUniversalTime().ToString("yyMMddHHmmss'Z'", CultureInfo.InvariantCulture)));

    /// <summary>[n] EXPLICIT: a constructed context-specific element around <paramref name="inner"/>.</summary>
    public static byte[] Explicit(int n, params byte[][] inner) => Tlv(0xA0 | n, inner);

    /// <summary>An OBJECT IDENTIFIER from its dotted text: "1.2.840.113549.1.1.1".</summary>
    public static byte[] Oid(string dotted)
    {
        string[] parts = dotted.Split('.');
        using var output = new MemoryStream();
        output.WriteByte((byte)(int.Parse(parts[0], CultureInfo.InvariantCulture) * 40
            + int.Parse(parts[1], CultureInfo.InvariantCulture)));
        Span<byte> groups = stackalloc byte[10];
        for (int i = 2; i < parts.Length; i++)
        {
            ulong value = ulong.Parse(parts[i], CultureInfo.InvariantCulture);
            int count = 0;
            do
            {
                groups[count++] = (byte)(value & 0x7F);
                value >>= 7;
            } while (value != 0);
            for (int g = count - 1; g >= 0; g--)
            {
                output.WriteByte((byte)(groups[g] | (g > 0 ? 0x80 : 0)));
            }
        }
        return Tlv(OidTag, output.ToArray());
    }

    // ---- Reading

    /// <summary>
    /// One element read from DER: its tag, its contents, and the whole of it
    /// as it was written.
    /// </summary>
    public sealed record Node(int Tag, byte[] Content, byte[] Encoded)
    {
        /// <summary>Whether it holds other elements (SEQUENCE, SET, [n] EXPLICIT).</summary>
        public bool Constructed => (Tag & 0x20) != 0;

        /// <summary>The elements inside a constructed one.</summary>
        public List<Node> Children()
        {
            var children = new List<Node>();
            int at = 0;
            while (at < Content.Length)
            {
                Node child = Read(Content, at);
                children.Add(child);
                at += child.Encoded.Length;
            }
            return children;
        }

        /// <summary>The element inside an OCTET STRING, a BIT STRING or a [n] EXPLICIT.</summary>
        public Node Inner()
        {
            return Parse(Tag == BitStringTag ? Bits() : Content);
        }

        /// <summary>The value of an INTEGER.</summary>
        public BigInteger AsInteger()
        {
            Expect(IntegerTag);
            return new BigInteger(Content, isUnsigned: false, isBigEndian: true);
        }

        /// <summary>The bytes of a BIT STRING of whole bytes.</summary>
        public byte[] Bits()
        {
            Expect(BitStringTag);
            if (Content.Length < 1 || Content[0] != 0)
            {
                throw new ArgumentException("DER: a BIT STRING that is not of whole bytes");
            }
            return Content[1..];
        }

        /// <summary>The bytes of an OCTET STRING.</summary>
        public byte[] Octets()
        {
            Expect(OctetStringTag);
            return (byte[])Content.Clone();
        }

        /// <summary>The dotted text of an OBJECT IDENTIFIER.</summary>
        public string AsOid()
        {
            Expect(OidTag);
            var dotted = new StringBuilder();
            ulong value = 0;
            bool first = true;
            foreach (byte b in Content)
            {
                value = (value << 7) | (uint)(b & 0x7F);
                if ((b & 0x80) == 0)
                {
                    if (first)
                    {
                        ulong top = Math.Min(value / 40, 2);
                        dotted.Append(top).Append('.').Append(value - top * 40);
                        first = false;
                    }
                    else
                    {
                        dotted.Append('.').Append(value);
                    }
                    value = 0;
                }
            }
            return dotted.ToString();
        }

        /// <summary>The text of a string type.</summary>
        public string Text() => System.Text.Encoding.UTF8.GetString(Content);

        private void Expect(int wanted)
        {
            if (Tag != wanted)
            {
                throw new ArgumentException(
                    string.Format(CultureInfo.InvariantCulture, "DER: expected the tag 0x{0:X2}, found 0x{1:X2}", wanted, Tag));
            }
        }
    }

    /// <summary>
    /// Reads one element that is the whole of <paramref name="der"/>.
    /// </summary>
    /// <exception cref="ArgumentException">If it is not DER, or there is more after it.</exception>
    public static Node Parse(byte[] der)
    {
        Node node = Read(der, 0);
        if (node.Encoded.Length != der.Length)
        {
            throw new ArgumentException($"DER: {der.Length - node.Encoded.Length} bytes after the end");
        }
        return node;
    }

    private static Node Read(byte[] der, int at)
    {
        if (at + 2 > der.Length)
        {
            throw new ArgumentException("DER: the data ends in a header");
        }
        int tag = der[at];
        if ((tag & 0x1F) == 0x1F)
        {
            throw new ArgumentException("DER: tags of more than one byte are not read");
        }
        int length = der[at + 1];
        int header = 2;
        if (length >= 0x80)
        {
            int count = length & 0x7F;
            if (count == 0 || count > 4 || at + 2 + count > der.Length)
            {
                throw new ArgumentException("DER: a length that cannot be read");
            }
            length = 0;
            for (int i = 0; i < count; i++)
            {
                length = (length << 8) | der[at + 2 + i];
            }
            header += count;
        }
        if (length < 0 || at + header + length > der.Length)
        {
            throw new ArgumentException("DER: an element longer than the data");
        }
        byte[] content = der[(at + header)..(at + header + length)];
        byte[] encoded = der[at..(at + header + length)];
        return new Node(tag, content, encoded);
    }
}
