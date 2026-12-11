using System;
using System.Security.Cryptography;
using System.Text;

namespace Mpc.Core
{
    /// <summary>
    /// One party's key of a distributed point function (DPF): <see cref="Dpf"/> splits the point
    /// function "β at α, 0 everywhere else" into two keys. Each key alone looks random and says
    /// nothing about α; evaluating both at the same x and adding the results (mod p) gives β if
    /// x = α and 0 otherwise.
    /// <para>
    /// Encoding (<see cref="EncodedLengthFor"/>: 4381 bytes for n = 256, a SHA-256; 2205 for
    /// n = 128, an MD5):
    /// <code>
    /// offset   size        field
    ///   0       1          key format version, 1
    ///   1       1          party, 0 or 1
    ///   2       2          domain size n in bits, 256 or 128 (little-endian)
    ///   4       1          PRG: 1 = AES-128 with two fixed keys (see Dpf)
    ///   5      16          seed
    ///  21      n x 17      correction word per level: 16-byte seed, then 1 byte (bit 0: left t, bit 1: right t)
    ///  21+17n   8          output correction word, below p (little-endian)
    /// </code>
    /// The domain size is part of the key, so a reader knows each key's length from its first
    /// four bytes.
    /// </para>
    /// </summary>
    public sealed class DpfKey
    {
        public const byte FormatVersion = 1;
        public const byte PrgAes128 = 1;
        public const int SeedLength = 16;
        public const int HeaderLength = 5;

        /// <summary>The encoded length of a key over <paramref name="domainBits"/>-bit inputs.</summary>
        public static int EncodedLengthFor(int domainBits)
        {
            return HeaderLength + SeedLength + domainBits * (SeedLength + 1) + 8;
        }

        internal DpfKey(int party, int domainBits, byte[] seed, byte[][] seedCorrections, byte[] bitCorrections, ulong outputCorrection)
        {
            Party = party;
            DomainBits = domainBits;
            Seed = seed;
            SeedCorrections = seedCorrections;
            BitCorrections = bitCorrections;
            OutputCorrection = outputCorrection;
        }

        /// <summary>0 or 1: which of the two keys this is.</summary>
        public int Party { get; private set; }

        /// <summary>Input size in bits: 256 (a SHA-256) or 128 (an MD5).</summary>
        public int DomainBits { get; private set; }

        /// <summary>Input size in bytes: 32 or 16.</summary>
        public int InputLength { get { return DomainBits / 8; } }

        /// <summary>The length of this key's encoding.</summary>
        public int EncodedLength { get { return EncodedLengthFor(DomainBits); } }

        internal byte[] Seed { get; private set; }
        internal byte[][] SeedCorrections { get; private set; }
        internal byte[] BitCorrections { get; private set; }
        internal ulong OutputCorrection { get; private set; }

        public byte[] Encode()
        {
            var bytes = new byte[EncodedLength];
            bytes[0] = FormatVersion;
            bytes[1] = (byte)Party;
            bytes[2] = (byte)(DomainBits & 0xFF);
            bytes[3] = (byte)(DomainBits >> 8);
            bytes[4] = PrgAes128;
            Buffer.BlockCopy(Seed, 0, bytes, HeaderLength, SeedLength);
            int at = HeaderLength + SeedLength;
            for (int i = 0; i < DomainBits; i++)
            {
                Buffer.BlockCopy(SeedCorrections[i], 0, bytes, at, SeedLength);
                bytes[at + SeedLength] = BitCorrections[i];
                at += SeedLength + 1;
            }
            for (int k = 0; k < 8; k++) bytes[at + k] = (byte)(OutputCorrection >> (8 * k));
            return bytes;
        }

        /// <summary>
        /// The length of the key that starts at <paramref name="offset"/>, from its header:
        /// FormatException if the header isn't a key's or its domain size isn't supported.
        /// </summary>
        public static int LengthAt(byte[] bytes, int offset)
        {
            if (bytes == null || offset < 0 || bytes.Length - offset < HeaderLength) throw new FormatException("Too short to be a DPF key.");
            if (bytes[offset] != FormatVersion) throw new FormatException("Unsupported DPF key version " + bytes[offset] + ".");
            int domainBits = bytes[offset + 2] | (bytes[offset + 3] << 8);
            if (!Dpf.IsSupportedDomain(domainBits)) throw new FormatException("Unsupported DPF domain size " + domainBits + ".");
            return EncodedLengthFor(domainBits);
        }

        /// <summary>Reads a key, checking every field. Throws FormatException if it isn't one.</summary>
        public static DpfKey Decode(byte[] bytes)
        {
            int length = LengthAt(bytes, 0);
            if (bytes.Length != length) throw new FormatException("This DPF key is " + length + " bytes, not " + bytes.Length + ".");
            if (bytes[1] > 1) throw new FormatException("DPF key party must be 0 or 1.");
            if (bytes[4] != PrgAes128) throw new FormatException("Unsupported DPF PRG " + bytes[4] + ".");
            int domainBits = bytes[2] | (bytes[3] << 8);

            var seed = new byte[SeedLength];
            Buffer.BlockCopy(bytes, HeaderLength, seed, 0, SeedLength);
            var seedCw = new byte[domainBits][];
            var bitCw = new byte[domainBits];
            int at = HeaderLength + SeedLength;
            for (int i = 0; i < domainBits; i++)
            {
                seedCw[i] = new byte[SeedLength];
                Buffer.BlockCopy(bytes, at, seedCw[i], 0, SeedLength);
                bitCw[i] = bytes[at + SeedLength];
                if (bitCw[i] > 3) throw new FormatException("Invalid DPF correction word at level " + i + ".");
                at += SeedLength + 1;
            }
            ulong output = 0;
            for (int k = 7; k >= 0; k--) output = (output << 8) | bytes[at + k];
            if (!PrimeField.IsElement(output)) throw new FormatException("DPF output correction word is not below p.");
            return new DpfKey(bytes[1], domainBits, seed, seedCw, bitCw, output);
        }
    }

    /// <summary>
    /// Two-party distributed point function over 256-bit or 128-bit inputs with outputs in Z_p
    /// (p = 2^61 - 1): the tree construction of Boyle, Gilboa and Ishai, "Function Secret Sharing:
    /// Improvements and Extensions" (CCS 2016), figure 1. The input size is the length of α.
    /// <para>
    /// The sender's add-in makes a key pair for the SHA-256 of the body and of each attachment,
    /// and one for the MD5 of each attachment (α = the hash, β = 1), and puts one key of each
    /// pair in each MPC relay's share. The relays evaluate their keys at every hash on a public
    /// list (stage 5): the two sums are shares of "this file is on the list". The recipient's
    /// add-in evaluates both keys of each pair at the hash of what it rebuilt: they must give 1,
    /// which shows the keys are for that content, and so also that no share was changed and the
    /// shares belong together.
    /// </para>
    /// <para>
    /// PRG: G(s) = (AES_KL(s) xor s, AES_KR(s) xor s), with two fixed public AES-128 keys KL and
    /// KR (the first 16 bytes of SHA-256 of "SMILIES DPF v1 PRG left" / "... right"). The lowest
    /// bit of each half is that half's control bit t, and is then cleared from the seed. The
    /// output of a leaf seed s is bytes 8 to 15 of s, read little-endian, mod p. Input bits are
    /// taken most significant first: byte 0, bit 7 is level 0.
    /// </para>
    /// </summary>
    public sealed class Dpf : IDisposable
    {
        /// <summary>Input size for a SHA-256.</summary>
        public const int Sha256Bits = 256;

        /// <summary>Input size for an MD5.</summary>
        public const int Md5Bits = 128;

        public static bool IsSupportedDomain(int domainBits)
        {
            return domainBits == Sha256Bits || domainBits == Md5Bits;
        }

        private static readonly byte[] KeyLeft = FixedKey("SMILIES DPF v1 PRG left");
        private static readonly byte[] KeyRight = FixedKey("SMILIES DPF v1 PRG right");

        private readonly Aes _aesLeft;
        private readonly Aes _aesRight;
        private readonly ICryptoTransform _left;
        private readonly ICryptoTransform _right;

        public Dpf()
        {
            _aesLeft = NewAes(KeyLeft);
            _aesRight = NewAes(KeyRight);
            _left = _aesLeft.CreateEncryptor();
            _right = _aesRight.CreateEncryptor();
        }

        public void Dispose()
        {
            _left.Dispose();
            _right.Dispose();
            _aesLeft.Dispose();
            _aesRight.Dispose();
        }

        /// <summary>
        /// Makes the two keys of "β at α, 0 everywhere else". α is 32 bytes (a SHA-256) or 16
        /// bytes (an MD5), which sets the keys' input size.
        /// </summary>
        public DpfKey[] Generate(byte[] alpha, ulong beta, RandomNumberGenerator rng)
        {
            if (alpha == null) throw new ArgumentNullException("alpha");
            int domainBits = alpha.Length * 8;
            if (!IsSupportedDomain(domainBits)) throw new ArgumentException("DPF inputs are 32 bytes (a SHA-256) or 16 bytes (an MD5).", "alpha");
            PrimeField.CheckElement(beta);
            if (rng == null) throw new ArgumentNullException("rng");

            var seed0 = new byte[DpfKey.SeedLength];
            var seed1 = new byte[DpfKey.SeedLength];
            rng.GetBytes(seed0);
            rng.GetBytes(seed1);
            byte[] s0 = (byte[])seed0.Clone(), s1 = (byte[])seed1.Clone();
            int t0 = 0, t1 = 1;

            var seedCw = new byte[domainBits][];
            var bitCw = new byte[domainBits];
            for (int i = 0; i < domainBits; i++)
            {
                byte[] s0L, s0R, s1L, s1R;
                int t0L, t0R, t1L, t1R;
                Expand(s0, out s0L, out t0L, out s0R, out t0R);
                Expand(s1, out s1L, out t1L, out s1R, out t1R);

                int a = Bit(alpha, i);
                byte[] lose0 = a == 0 ? s0R : s0L, lose1 = a == 0 ? s1R : s1L;
                byte[] sCw = Xor(lose0, lose1);
                int tLCw = t0L ^ t1L ^ a ^ 1;
                int tRCw = t0R ^ t1R ^ a;
                seedCw[i] = sCw;
                bitCw[i] = (byte)(tLCw | (tRCw << 1));

                int tKeepCw = a == 0 ? tLCw : tRCw;
                byte[] keep0 = a == 0 ? s0L : s0R, keep1 = a == 0 ? s1L : s1R;
                int keepT0 = a == 0 ? t0L : t0R, keepT1 = a == 0 ? t1L : t1R;
                s0 = t0 == 1 ? Xor(keep0, sCw) : keep0;
                s1 = t1 == 1 ? Xor(keep1, sCw) : keep1;
                int nextT0 = keepT0 ^ (t0 & tKeepCw);
                int nextT1 = keepT1 ^ (t1 & tKeepCw);
                t0 = nextT0;
                t1 = nextT1;
            }

            // Final correction: makes the two outputs at α add up to β.
            ulong cw = PrimeField.Add(PrimeField.Subtract(beta, Convert(s0)), Convert(s1));
            if (t1 == 1) cw = PrimeField.Subtract(0, cw);

            return new[]
            {
                new DpfKey(0, domainBits, seed0, seedCw, bitCw, cw),
                new DpfKey(1, domainBits, seed1, seedCw, bitCw, cw),
            };
        }

        /// <summary>This key's share of f(x), mod p. x has the key's input size (32 or 16 bytes).</summary>
        public ulong Evaluate(DpfKey key, byte[] x)
        {
            if (key == null) throw new ArgumentNullException("key");
            if (x == null) throw new ArgumentNullException("x");
            if (x.Length != key.InputLength) throw new ArgumentException("This key's inputs are " + key.InputLength + " bytes.", "x");

            byte[] s = (byte[])key.Seed.Clone();
            int t = key.Party;
            for (int i = 0; i < key.DomainBits; i++)
            {
                byte[] sL, sR;
                int tL, tR;
                Expand(s, out sL, out tL, out sR, out tR);
                if (t == 1)
                {
                    sL = Xor(sL, key.SeedCorrections[i]);
                    sR = Xor(sR, key.SeedCorrections[i]);
                    tL ^= key.BitCorrections[i] & 1;
                    tR ^= (key.BitCorrections[i] >> 1) & 1;
                }
                if (Bit(x, i) == 0)
                {
                    s = sL;
                    t = tL;
                }
                else
                {
                    s = sR;
                    t = tR;
                }
            }

            ulong y = PrimeField.Add(Convert(s), t == 1 ? key.OutputCorrection : 0);
            return key.Party == 1 ? PrimeField.Subtract(0, y) : y;
        }

        /// <summary>Evaluates both keys at x and adds the results: β if x is the key pair's point, else 0.</summary>
        public ulong EvaluatePair(DpfKey a, DpfKey b, byte[] x)
        {
            return PrimeField.Add(Evaluate(a, x), Evaluate(b, x));
        }

        private void Expand(byte[] seed, out byte[] sL, out int tL, out byte[] sR, out int tR)
        {
            sL = Mmo(_left, seed);
            sR = Mmo(_right, seed);
            tL = sL[0] & 1;
            tR = sR[0] & 1;
            sL[0] &= 0xFE;
            sR[0] &= 0xFE;
        }

        private static byte[] Mmo(ICryptoTransform aes, byte[] seed)
        {
            var block = new byte[DpfKey.SeedLength];
            aes.TransformBlock(seed, 0, DpfKey.SeedLength, block, 0);
            for (int k = 0; k < block.Length; k++) block[k] ^= seed[k];
            return block;
        }

        private static ulong Convert(byte[] seed)
        {
            ulong v = 0;
            for (int k = 15; k >= 8; k--) v = (v << 8) | seed[k];
            // v mod p for p = 2^61 - 1: fold the top bits onto the bottom ones.
            ulong r = (v & PrimeField.P) + (v >> 61);
            return r >= PrimeField.P ? r - PrimeField.P : r;
        }

        private static int Bit(byte[] x, int i)
        {
            return (x[i >> 3] >> (7 - (i & 7))) & 1;
        }

        private static byte[] Xor(byte[] a, byte[] b)
        {
            var r = new byte[a.Length];
            for (int k = 0; k < r.Length; k++) r[k] = (byte)(a[k] ^ b[k]);
            return r;
        }

        private static byte[] FixedKey(string label)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.ASCII.GetBytes(label));
                var key = new byte[16];
                Buffer.BlockCopy(hash, 0, key, 0, 16);
                return key;
            }
        }

        private static Aes NewAes(byte[] key)
        {
            Aes aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            return aes;
        }
    }
}
