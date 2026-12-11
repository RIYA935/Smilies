using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Mpc.Core
{
    /// <summary>What a share file holds a share of.</summary>
    public enum ShareKind : byte
    {
        Body = 1,
        Attachment = 2,
    }

    /// <summary>
    /// One share of the body or of one attachment, as stored in a .bin file attached to an
    /// email-share. Layout (all integers little-endian):
    /// <code>
    /// offset  size  field
    ///   0      4    magic "SMLS"
    ///   4      1    format version: 2 (sent), or 1 (still read)
    ///   5      1    kind: 1 = body, 2 = attachment
    ///   6      1    ring: 2 = Z_256 (version 2), 1 = Z_p, p = 2^61 - 1 (version 1)
    ///   7      1    form: 0 = full share
    ///   8      2    attachment number (1, 2, ...; 0 for the body)
    ///  10      8    length of the shared data in bytes
    ///  18           the share:
    ///                 version 2: exactly "length" bytes, one share byte per data byte
    ///                 version 1: 8n bytes, n = ceil(length / 7) field elements, 8 bytes each
    /// version 2 only, after the share:
    ///          4    length of this relay's DPF keys, all together (0 if it has none)
    ///               the DPF keys (see <see cref="Mpc.Core.DpfKey"/>), back to back; each key's
    ///               header gives its length. The body has one, for its SHA-256; an attachment
    ///               has two: for the file's SHA-256, then for its MD5 (stage 5 looks both up).
    /// </code>
    /// In version 2 byte i of the share is a share of byte i of the data, so the MPC relays can
    /// read any byte range (the first bytes of a file, the end of a ZIP) at a known position.
    /// </summary>
    public sealed class SharePayload
    {
        public const byte FormatVersion = 2;
        public const byte FormatVersionV1 = 1;
        public const byte RingBytes256 = 2;
        public const byte RingPrimeP61 = 1;
        public const byte FormFull = 0;
        public const int HeaderLength = 18;

        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("SMLS");

        /// <summary>A version 2 share: byte shares mod 256, and this relay's encoded DPF keys (or none).</summary>
        public SharePayload(ShareKind kind, int attachmentNumber, byte[] shareBytes, IEnumerable<byte[]> dpfKeys = null)
        {
            CheckKind(kind, attachmentNumber);
            if (shareBytes == null) throw new ArgumentNullException("shareBytes");

            Version = FormatVersion;
            Kind = kind;
            AttachmentNumber = attachmentNumber;
            DataLength = shareBytes.Length;
            Bytes = shareBytes;
            DpfKeys = (dpfKeys ?? Enumerable.Empty<byte[]>()).Where(k => k != null && k.Length > 0).ToList();
        }

        /// <summary>A version 1 share: 7 bytes per field element mod 2^61 - 1.</summary>
        public SharePayload(ShareKind kind, int attachmentNumber, long dataLength, ulong[] elements)
        {
            CheckKind(kind, attachmentNumber);
            if (elements == null) throw new ArgumentNullException("elements");
            if (AdditiveSharing.ElementCount(dataLength) != elements.Length)
            {
                throw new ArgumentException(elements.Length + " elements can't hold exactly " + dataLength + " bytes.", "elements");
            }

            Version = FormatVersionV1;
            DpfKeys = new List<byte[]>();
            Kind = kind;
            AttachmentNumber = attachmentNumber;
            DataLength = dataLength;
            Elements = elements;
        }

        /// <summary>2 for byte shares mod 256, 1 for field elements mod 2^61 - 1.</summary>
        public byte Version { get; private set; }
        public ShareKind Kind { get; private set; }
        public int AttachmentNumber { get; private set; }
        public long DataLength { get; private set; }

        /// <summary>Version 2: the share bytes (one per data byte). Null for version 1.</summary>
        public byte[] Bytes { get; private set; }

        /// <summary>Version 1: the field elements. Null for version 2.</summary>
        public ulong[] Elements { get; private set; }

        /// <summary>
        /// Version 2: this relay's encoded DPF keys (<see cref="Mpc.Core.DpfKey"/>), in order: for
        /// the SHA-256, then (attachments) for the MD5. Empty if this share has none, and for version 1.
        /// </summary>
        public IReadOnlyList<byte[]> DpfKeys { get; private set; }

        public byte[] Encode()
        {
            int keyLength = DpfKeys == null ? 0 : DpfKeys.Sum(k => k.Length);
            long bodyLength = Version == FormatVersion ? Bytes.Length + 4L + keyLength : 8L * Elements.Length;
            var bytes = new byte[HeaderLength + bodyLength];
            Buffer.BlockCopy(Magic, 0, bytes, 0, 4);
            bytes[4] = Version;
            bytes[5] = (byte)Kind;
            bytes[6] = Version == FormatVersion ? RingBytes256 : RingPrimeP61;
            bytes[7] = FormFull;
            WriteLittleEndian(bytes, 8, (ulong)AttachmentNumber, 2);
            WriteLittleEndian(bytes, 10, (ulong)DataLength, 8);
            if (Version == FormatVersion)
            {
                Buffer.BlockCopy(Bytes, 0, bytes, HeaderLength, Bytes.Length);
                WriteLittleEndian(bytes, HeaderLength + Bytes.Length, (ulong)keyLength, 4);
                int at = HeaderLength + Bytes.Length + 4;
                foreach (byte[] key in DpfKeys)
                {
                    Buffer.BlockCopy(key, 0, bytes, at, key.Length);
                    at += key.Length;
                }
            }
            else
            {
                for (int e = 0; e < Elements.Length; e++)
                {
                    WriteLittleEndian(bytes, HeaderLength + 8 * e, Elements[e], 8);
                }
            }
            return bytes;
        }

        /// <summary>Reads a share file, checking every field. Throws FormatException if it isn't one.</summary>
        public static SharePayload Decode(byte[] bytes)
        {
            if (bytes == null || bytes.Length < HeaderLength) throw new FormatException("Too short to be an MPC share file.");
            for (int k = 0; k < 4; k++)
            {
                if (bytes[k] != Magic[k]) throw new FormatException("Not an MPC share file (missing SMLS marker).");
            }

            byte version = bytes[4];
            if (version != FormatVersion && version != FormatVersionV1) throw new FormatException("Unsupported MPC share format version " + version + ".");

            var kind = (ShareKind)bytes[5];
            if (kind != ShareKind.Body && kind != ShareKind.Attachment) throw new FormatException("Unknown share kind " + bytes[5] + ".");

            byte expectedRing = version == FormatVersion ? RingBytes256 : RingPrimeP61;
            if (bytes[6] != expectedRing)
            {
                throw new FormatException("Unsupported ring " + bytes[6] + " for format version " + version + ".");
            }
            if (bytes[7] != FormFull) throw new FormatException("Unsupported share form " + bytes[7] + " (only full shares are supported).");

            int number = (int)ReadLittleEndian(bytes, 8, 2);
            if ((kind == ShareKind.Body) != (number == 0)) throw new FormatException("Share kind and attachment number don't match.");

            ulong length = ReadLittleEndian(bytes, 10, 8);
            if (length > int.MaxValue) throw new FormatException("Shared data length " + length + " is too large.");

            if (version == FormatVersion)
            {
                if ((ulong)bytes.Length < HeaderLength + length + 4)
                {
                    throw new FormatException("Share file is " + bytes.Length + " bytes; " + length + " bytes of data need at least " + (HeaderLength + (long)length + 4) + ".");
                }
                var share = new byte[length];
                Buffer.BlockCopy(bytes, HeaderLength, share, 0, (int)length);
                int keyAt = HeaderLength + (int)length;
                ulong keyLength = ReadLittleEndian(bytes, keyAt, 4);
                if ((ulong)bytes.Length != (ulong)keyAt + 4 + keyLength)
                {
                    throw new FormatException("Share file is " + bytes.Length + " bytes, but its DPF key length says " + ((ulong)keyAt + 4 + keyLength) + ".");
                }
                var keys = new List<byte[]>();
                int at = keyAt + 4;
                while (at < bytes.Length)
                {
                    int one = Mpc.Core.DpfKey.LengthAt(bytes, at);
                    if (bytes.Length - at < one) throw new FormatException("The last DPF key in the share file is cut short.");
                    var key = new byte[one];
                    Buffer.BlockCopy(bytes, at, key, 0, one);
                    keys.Add(key);
                    at += one;
                }
                return new SharePayload(kind, number, share, keys);
            }

            long count = AdditiveSharing.ElementCount((long)length);
            if (bytes.Length != HeaderLength + 8 * count)
            {
                throw new FormatException("Share file is " + bytes.Length + " bytes; " + count + " elements need " + (HeaderLength + 8 * count) + ".");
            }

            var elements = new ulong[count];
            for (long e = 0; e < count; e++)
            {
                ulong value = ReadLittleEndian(bytes, HeaderLength + 8 * (int)e, 8);
                PrimeField.CheckElement(value);
                elements[e] = value;
            }

            return new SharePayload(kind, number, (long)length, elements);
        }

        private static void CheckKind(ShareKind kind, int attachmentNumber)
        {
            if (kind != ShareKind.Body && kind != ShareKind.Attachment) throw new ArgumentOutOfRangeException("kind");
            if (attachmentNumber < 0 || attachmentNumber > ushort.MaxValue) throw new ArgumentOutOfRangeException("attachmentNumber");
            if (kind == ShareKind.Body && attachmentNumber != 0) throw new ArgumentException("The body has attachment number 0.", "attachmentNumber");
            if (kind == ShareKind.Attachment && attachmentNumber == 0) throw new ArgumentException("Attachments are numbered from 1.", "attachmentNumber");
        }

        private static void WriteLittleEndian(byte[] buffer, long offset, ulong value, int size)
        {
            for (int k = 0; k < size; k++) buffer[offset + k] = (byte)(value >> (8 * k));
        }

        private static ulong ReadLittleEndian(byte[] buffer, int offset, int size)
        {
            ulong value = 0;
            for (int k = size - 1; k >= 0; k--) value = (value << 8) | buffer[offset + k];
            return value;
        }
    }
}
