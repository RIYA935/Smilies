using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Mpc.Core
{
    /// <summary>A named file: an attachment, or a share file attached to an email-share.</summary>
    public sealed class MailFile
    {
        // NEW: Windows device names that can't be used as file names
        private static readonly HashSet<string> ReservedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL",
            "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        };

        public MailFile(string fileName, byte[] content)
        {
            if (fileName == null) throw new ArgumentNullException("fileName");
            if (content == null) throw new ArgumentNullException("content");
            FileName = fileName;
            Content = content;
        }

        public string FileName { get; private set; }
        public byte[] Content { get; private set; }

        /// <summary>
        /// A file name that is safe to create on Windows: no path separators or reserved
        /// characters, no trailing dots or spaces, never "." or "..". The name comes from the
        /// sender, so it is never trusted as a path.
        /// </summary>
        public static string SafeFileName(string name, int number)
        {
            string fallback = "attachment" + number.ToString(CultureInfo.InvariantCulture);
            if (string.IsNullOrWhiteSpace(name)) return fallback;

            var sb = new StringBuilder(name.Length);
            foreach (char c in name)
            {
                bool bad = c < 32 || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
                           c == '"' || c == '<' || c == '>' || c == '|';
                sb.Append(bad ? '_' : c);
            }

            string safe = sb.ToString().TrimEnd('.', ' ').Trim();
            if (safe.Length == 0 || safe.All(c => c == '.' || c == '_')) return fallback;

            // NEW: rename Windows device names such as CON.txt
            int firstDot = safe.IndexOf('.');
            string baseName = (firstDot < 0 ? safe : safe.Substring(0, firstDot)).TrimEnd(' ');
            if (ReservedNames.Contains(baseName)) safe = "_" + safe;
            
            if (safe.Length > 200)
            {
                int dot = safe.LastIndexOf('.');
                string ext = dot > 0 && safe.Length - dot <= 16 ? safe.Substring(dot) : string.Empty;
                safe = safe.Substring(0, 200 - ext.Length) + ext;
            }
            return safe;
        }
    }

    /// <summary>
    /// A message as plaintext (body and attachments), and its conversion to and from additive
    /// shares: one list of share files per MPC server.
    /// <para>
    /// Format v2 (sent): byte shares mod 256, so every byte of the shared data sits at a known
    /// position in each share and the MPC relays can check byte ranges directly.
    /// <list type="bullet">
    /// <item>Body: its UTF-8 text.</item>
    /// <item>Attachment: [name field, 256 bytes][file content]. The name field is [zero
    /// padding][name, UTF-8, at most 254 bytes][2-byte name length], always 256 bytes: the file
    /// starts at offset 256 and the name always ends at byte 253, so its extension is at a known
    /// position (".pdf" is bytes 250 to 253), while the name and its length stay hidden.</item>
    /// </list>
    /// With two or more shares, shares 1 and 2 also carry a DPF key pair (<see cref="Dpf"/>) for
    /// the SHA-256 of the body text, or of the file content, one key each. The MPC relays use them
    /// to look the hash up (stage 5). When combining, both keys must give 1 at the SHA-256 of what
    /// was rebuilt: adding byte shares mod 256 always gives some bytes, so this is how shares
    /// that were changed or don't belong together, or keys for other content, are noticed
    /// (<see cref="ShareCheckException"/>).
    /// </para>
    /// <para>
    /// Format v1 (still read): 7 bytes per field element mod 2^61 - 1; the body as UTF-8, each
    /// attachment as [2-byte name length][name][content].
    /// </para>
    /// </summary>
    public sealed class SharedMessage
    {
        public SharedMessage(string body, IReadOnlyList<MailFile> attachments)
        {
            Body = body ?? string.Empty;
            Attachments = attachments ?? new MailFile[0];
        }

        public string Body { get; private set; }
        public IReadOnlyList<MailFile> Attachments { get; private set; }

        /// <summary>
        /// Attachment numbers (from 1) that were left out when combining because the MPC relays
        /// removed them (X-MPC-Malware removed=). Empty for a message built for sending.
        /// </summary>
        public IReadOnlyList<int> RemovedAttachmentNumbers { get; private set; } = new int[0];

        /// <summary>
        /// Names of removed attachments, by number, where both shares still carry the name field:
        /// the relays keep a name-only share (the first 256 share bytes) of what they remove, so
        /// the banner can name it. Not covered by the DPF check, so only for display.
        /// </summary>
        public IReadOnlyDictionary<int, string> RemovedAttachmentNames { get; private set; } = new Dictionary<int, string>();

        /// <summary>Size of the fixed name field in front of each attachment (format v2).</summary>
        public const int NameFieldLength = 256;

        /// <summary>Offset of the 2-byte name length in the name field; the name ends just before it.</summary>
        public const int NameLengthOffset = NameFieldLength - 2;

        /// <summary>Longest file name, in UTF-8 bytes, the name field holds.</summary>
        public const int MaxNameBytes = NameFieldLength - 2;

        /// <summary>Name of the share file for the body.</summary>
        public const string BodyShareFileName = "smilies-body.bin";

        /// <summary>Name of the share file for attachment <paramref name="number"/> (from 1).</summary>
        public static string AttachmentShareFileName(int number)
        {
            return "smilies-att-" + number.ToString(CultureInfo.InvariantCulture) + ".bin";
        }

        /// <summary>True for file names this add-in uses for share files.</summary>
        public static bool IsShareFileName(string fileName)
        {
            return fileName != null &&
                   fileName.StartsWith("smilies-", StringComparison.OrdinalIgnoreCase) &&
                   fileName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Splits the body and every attachment into <paramref name="shareCount"/> shares.
        /// Element i of the result is the list of share files for server i + 1.
        /// </summary>
        public IReadOnlyList<IReadOnlyList<MailFile>> Split(int shareCount, RandomNumberGenerator rng)
        {
            if (shareCount < 1) throw new ArgumentOutOfRangeException("shareCount", "At least one share is required.");
            if (Attachments.Count > ushort.MaxValue) throw new InvalidOperationException("Too many attachments.");

            var perServer = new List<MailFile>[shareCount];
            for (int i = 0; i < shareCount; i++) perServer[i] = new List<MailFile>();

            using (var dpf = new Dpf())
            {
                byte[] body = new UTF8Encoding(false).GetBytes(Body);
                AddShares(perServer, ShareKind.Body, 0, BodyShareFileName, body, body, dpf, rng);
                for (int a = 0; a < Attachments.Count; a++)
                {
                    int number = a + 1;
                    AddShares(perServer, ShareKind.Attachment, number, AttachmentShareFileName(number),
                        EncodeAttachment(Attachments[a]), Attachments[a].Content, dpf, rng);
                }
            }

            return perServer;
        }

        /// <summary>
        /// Rebuilds the message from every server's share files, given in share order.
        /// Files whose names aren't share-file names are ignored. Throws FormatException when the
        /// shares are missing, duplicated, inconsistent or damaged.
        /// </summary>
        public static SharedMessage Combine(IReadOnlyList<IReadOnlyList<MailFile>> filesPerShare)
        {
            return Combine(filesPerShare, null);
        }

        /// <summary>
        /// As <see cref="Combine(IReadOnlyList{IReadOnlyList{MailFile}})"/>, leaving out the
        /// attachments the MPC relays removed (<paramref name="removed"/>, numbered from 1): any
        /// share files of those attachments are ignored, in every share, and the numbers are
        /// listed in <see cref="RemovedAttachmentNumbers"/>.
        /// </summary>
        /// <remarks>
        /// Every way the shares can fail to rebuild (a share file that can't be read, shares that
        /// don't match each other, keys that don't match the content, a name field that doesn't
        /// read) throws <see cref="ShareCheckException"/>: the result depends only on the shares,
        /// so trying again can't help, and the add-in treats it as damage or tampering.
        /// </remarks>
        public static SharedMessage Combine(IReadOnlyList<IReadOnlyList<MailFile>> filesPerShare, IEnumerable<int> removed)
        {
            try
            {
                return CombineShares(filesPerShare, removed);
            }
            catch (ShareCheckException)
            {
                throw;
            }
            catch (FormatException ex)
            {
                throw new ShareCheckException(ex.Message, ex);
            }
        }

        private static SharedMessage CombineShares(IReadOnlyList<IReadOnlyList<MailFile>> filesPerShare, IEnumerable<int> removed)
        {
            if (filesPerShare == null || filesPerShare.Count == 0) throw new ArgumentException("At least one share is required.", "filesPerShare");
            var removedSet = new HashSet<int>((removed ?? Enumerable.Empty<int>()).Where(n => n > 0));

            // For each share: attachment number (0 = body) -> payload.
            var decoded = new List<Dictionary<int, SharePayload>>();
            var removedShares = new List<Dictionary<int, SharePayload>>();
            for (int s = 0; s < filesPerShare.Count; s++)
            {
                var byNumber = new Dictionary<int, SharePayload>();
                var removedHere = new Dictionary<int, SharePayload>();
                foreach (MailFile file in filesPerShare[s] ?? new MailFile[0])
                {
                    if (!IsShareFileName(file.FileName)) continue;

                    SharePayload payload;
                    try
                    {
                        payload = SharePayload.Decode(file.Content);
                    }
                    catch (FormatException ex)
                    {
                        throw new FormatException("Share " + (s + 1) + ", file " + file.FileName + ": " + ex.Message, ex);
                    }

                    if (removedSet.Contains(payload.AttachmentNumber))
                    {
                        removedHere[payload.AttachmentNumber] = payload;
                        continue;
                    }
                    if (byNumber.ContainsKey(payload.AttachmentNumber))
                    {
                        throw new FormatException("Share " + (s + 1) + " holds two shares of " + Describe(payload.AttachmentNumber) + ".");
                    }
                    byNumber.Add(payload.AttachmentNumber, payload);
                }

                if (!byNumber.ContainsKey(0)) throw new FormatException("Share " + (s + 1) + " has no share of the body (" + BodyShareFileName + ").");
                decoded.Add(byNumber);
                removedShares.Add(removedHere);
            }

            List<int> numbers = decoded[0].Keys.OrderBy(n => n).ToList();
            for (int s = 1; s < decoded.Count; s++)
            {
                if (!decoded[s].Keys.OrderBy(n => n).SequenceEqual(numbers))
                {
                    throw new FormatException("Share " + (s + 1) + " has shares of different attachments than share 1.");
                }
            }
            List<int> all = numbers.Concat(removedSet).OrderBy(n => n).ToList();
            if (!all.SequenceEqual(Enumerable.Range(0, all.Count)))
            {
                throw new FormatException("The attachments aren't numbered 1, 2, 3, ... without gaps.");
            }

            byte version = decoded[0][0].Version;
            if (decoded.Any(d => d.Values.Any(p => p.Version != version)))
            {
                throw new FormatException("The share files mix format versions, so they don't belong together.");
            }

            string body;
            var attachments = new List<MailFile>();
            using (var dpf = new Dpf())
            {
                // Rebuild and check everything first, so changed shares are reported as such
                // rather than as text or a name that can't be read.
                byte[] bodyBytes = CombineOne(decoded, 0);
                var rebuiltAttachments = numbers.Where(n => n > 0).ToDictionary(n => n, n => CombineOne(decoded, n));
                if (version == SharePayload.FormatVersion)
                {
                    CheckKeys(decoded, 0, bodyBytes, dpf);
                    foreach (KeyValuePair<int, byte[]> a in rebuiltAttachments)
                    {
                        CheckKeys(decoded, a.Key, FileContent(a.Value, a.Key), dpf);
                    }
                }

                try
                {
                    body = new UTF8Encoding(false, true).GetString(bodyBytes);
                }
                catch (ArgumentException ex) // DecoderFallbackException: not valid UTF-8
                {
                    throw new FormatException("The rebuilt body is not valid text.", ex);
                }

                foreach (KeyValuePair<int, byte[]> a in rebuiltAttachments.OrderBy(a => a.Key))
                {
                    attachments.Add(version == SharePayload.FormatVersion
                        ? DecodeAttachment(a.Value, a.Key)
                        : DecodeAttachmentV1(a.Value, a.Key));
                }
            }
            return new SharedMessage(body, attachments)
            {
                RemovedAttachmentNumbers = removedSet.OrderBy(n => n).ToList(),
                RemovedAttachmentNames = version == SharePayload.FormatVersion
                    ? RemovedNames(removedShares, removedSet)
                    : new Dictionary<int, string>(),
            };
        }

        /// <summary>
        /// Shares <paramref name="data"/> and, with two or more shares, puts DPF key pairs in shares 1
        /// and 2: for the SHA-256 of <paramref name="hashed"/> (the body text or the file content),
        /// and for an attachment also for its MD5 (the hashes stage 5 looks up).
        /// </summary>
        private static void AddShares(List<MailFile>[] perServer, ShareKind kind, int number, string fileName, byte[] data,
            byte[] hashed, Dpf dpf, RandomNumberGenerator rng)
        {
            byte[][] shares = AdditiveSharing.SplitBytes(data, perServer.Length, rng);
            var pairs = new List<DpfKey[]>();
            if (perServer.Length >= 2)
            {
                pairs.Add(dpf.Generate(Sha256(hashed), 1, rng));
                if (kind == ShareKind.Attachment) pairs.Add(dpf.Generate(Md5(hashed), 1, rng));
            }
            for (int i = 0; i < perServer.Length; i++)
            {
                IEnumerable<byte[]> keys = i < 2 ? pairs.Select(p => p[i].Encode()).ToList() : null;
                perServer[i].Add(new MailFile(fileName, new SharePayload(kind, number, shares[i], keys).Encode()));
            }
        }

        /// <summary>
        /// With two or more shares: shares 1 and 2 each carry one DPF key per hash, in order (the
        /// SHA-256, and for an attachment the MD5), one of party 0 and one of party 1, and each pair
        /// gives 1 at that hash of <paramref name="content"/>; the other shares carry none. Throws
        /// <see cref="ShareCheckException"/> otherwise.
        /// </summary>
        private static void CheckKeys(List<Dictionary<int, SharePayload>> decoded, int number, byte[] content, Dpf dpf)
        {
            if (decoded.Count < 2) return; // one share is the data itself: nothing to check against

            var hashes = new List<byte[]> { Sha256(content) };
            if (number > 0) hashes.Add(Md5(content));

            var perShare = new List<DpfKey[]>();
            for (int s = 0; s < decoded.Count; s++)
            {
                IReadOnlyList<byte[]> raw = decoded[s][number].DpfKeys;
                if (s >= 2)
                {
                    if (raw.Count > 0) throw new ShareCheckException("Share " + (s + 1) + " of " + Describe(number) + " carries lookup keys; only shares 1 and 2 should.");
                    continue;
                }
                if (raw.Count != hashes.Count)
                {
                    throw new ShareCheckException("Share " + (s + 1) + " of " + Describe(number) + " carries " + raw.Count +
                        " lookup key(s); it should carry " + hashes.Count + ".");
                }
                try
                {
                    perShare.Add(raw.Select(DpfKey.Decode).ToArray());
                }
                catch (FormatException ex)
                {
                    throw new ShareCheckException("A lookup key with " + Describe(number) + " can't be read: " + ex.Message, ex);
                }
            }

            for (int h = 0; h < hashes.Count; h++)
            {
                DpfKey k0 = perShare[0][h], k1 = perShare[1][h];
                string what = h == 0 ? "SHA-256" : "MD5";
                if (k0.Party != 0 || k1.Party != 1 || k0.InputLength != hashes[h].Length || k1.InputLength != hashes[h].Length)
                {
                    throw new ShareCheckException("The " + what + " lookup keys of " + Describe(number) + " aren't a pair of the right kind.");
                }
                if (dpf.EvaluatePair(k0, k1, hashes[h]) != 1)
                {
                    throw new ShareCheckException("The " + what + " lookup keys don't match the rebuilt " + Describe(number) +
                        ": its shares were changed or don't belong together, or the sender's keys are for other content.");
                }
            }
        }

        /// <summary>The file content of rebuilt attachment data: everything after the name field.</summary>
        private static byte[] FileContent(byte[] data, int number)
        {
            if (data.Length < NameFieldLength) throw new FormatException("Rebuilt attachment " + number + " is too short.");
            var content = new byte[data.Length - NameFieldLength];
            Buffer.BlockCopy(data, NameFieldLength, content, 0, content.Length);
            return content;
        }

        private static byte[] Sha256(byte[] data)
        {
            using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(data);
        }

        private static byte[] Md5(byte[] data)
        {
            using (MD5 md5 = MD5.Create()) return md5.ComputeHash(data);
        }

        private static byte[] CombineOne(List<Dictionary<int, SharePayload>> decoded, int number)
        {
            var payloads = decoded.Select(d => d[number]).ToList();
            SharePayload first = payloads[0];
            foreach (SharePayload p in payloads)
            {
                if (p.Kind != first.Kind || p.DataLength != first.DataLength)
                {
                    throw new FormatException("The shares of " + Describe(number) + " have different sizes, so they don't belong together.");
                }
            }

            try
            {
                if (first.Version == SharePayload.FormatVersion)
                {
                    return AdditiveSharing.ReconstructBytes(payloads.Select(p => p.Bytes).ToList());
                }
                return AdditiveSharing.Unpack(AdditiveSharing.Reconstruct(payloads.Select(p => p.Elements).ToList()), first.DataLength);
            }
            catch (FormatException ex)
            {
                throw new FormatException("Rebuilding " + Describe(number) + " failed: " + ex.Message, ex);
            }
        }

        /// <summary>
        /// The 256-byte name field: [zero padding][name, UTF-8][2-byte length, little-endian]. The
        /// name is right-aligned so it always ends at byte 253: the MPC relays find the extension
        /// at fixed positions (stage 3) without learning how long the name is. A name longer than
        /// 254 bytes is shortened, keeping its extension.
        /// </summary>
        public static byte[] EncodeNameField(string fileName)
        {
            string name = ShortenName(fileName ?? string.Empty);
            byte[] bytes = new UTF8Encoding(false).GetBytes(name);

            var field = new byte[NameFieldLength];
            Buffer.BlockCopy(bytes, 0, field, NameLengthOffset - bytes.Length, bytes.Length);
            field[NameLengthOffset] = (byte)bytes.Length;
            field[NameLengthOffset + 1] = (byte)(bytes.Length >> 8);
            return field;
        }

        private static string ShortenName(string name)
        {
            var utf8 = new UTF8Encoding(false);
            if (utf8.GetByteCount(name) <= MaxNameBytes) return name;

            int dot = name.LastIndexOf('.');
            string ext = dot > 0 && name.Length - dot <= 16 ? name.Substring(dot) : string.Empty;
            string stem = name.Substring(0, name.Length - ext.Length);
            while (stem.Length > 0 && utf8.GetByteCount(stem + ext) > MaxNameBytes)
            {
                int cut = stem.Length - 1;
                if (cut > 0 && char.IsLowSurrogate(stem[cut]) && char.IsHighSurrogate(stem[cut - 1])) cut--;
                stem = stem.Substring(0, cut);
            }
            string result = stem + ext;
            while (utf8.GetByteCount(result) > MaxNameBytes) result = result.Substring(0, result.Length - 1);
            return result;
        }

        private static byte[] EncodeAttachment(MailFile file)
        {
            byte[] nameField = EncodeNameField(file.FileName);
            var data = new byte[NameFieldLength + file.Content.Length];
            Buffer.BlockCopy(nameField, 0, data, 0, NameFieldLength);
            Buffer.BlockCopy(file.Content, 0, data, NameFieldLength, file.Content.Length);
            return data;
        }

        private static MailFile DecodeAttachment(byte[] data, int number)
        {
            byte[] content = FileContent(data, number);
            int nameLength = data[NameLengthOffset] | (data[NameLengthOffset + 1] << 8);
            if (nameLength > MaxNameBytes) throw new FormatException("Rebuilt attachment " + number + " has an invalid name length.");
            int nameStart = NameLengthOffset - nameLength;
            for (int k = 0; k < NameLengthOffset; k++)
            {
                // Zero padding in front of the name, and no zero byte inside it (file names never
                // contain one), so a wrong length shows up here.
                if ((data[k] == 0) != (k < nameStart)) throw new FormatException("Rebuilt attachment " + number + " has an invalid name field.");
            }

            string name;
            try
            {
                name = new UTF8Encoding(false, true).GetString(data, nameStart, nameLength);
            }
            catch (ArgumentException ex)
            {
                throw new FormatException("Rebuilt attachment " + number + " has an invalid name.", ex);
            }

            return new MailFile(name, content);
        }

        /// <summary>
        /// Rebuilds the names of removed attachments from the first 256 bytes of every share
        /// (the name-only shares the relays keep). A name that can't be rebuilt is left out.
        /// </summary>
        private static Dictionary<int, string> RemovedNames(List<Dictionary<int, SharePayload>> removedShares, HashSet<int> removed)
        {
            var names = new Dictionary<int, string>();
            foreach (int number in removed)
            {
                if (removedShares.Any(r => !r.ContainsKey(number) || r[number].Version != SharePayload.FormatVersion ||
                                           r[number].Bytes.Length < NameFieldLength))
                {
                    continue;
                }
                byte[] field = AdditiveSharing.ReconstructBytes(
                    removedShares.Select(r => r[number].Bytes.Take(NameFieldLength).ToArray()).ToList());
                try
                {
                    names[number] = DecodeAttachment(field, number).FileName;
                }
                catch (FormatException)
                {
                    // Not a valid name field (shares that don't belong together): leave it unnamed.
                }
            }
            return names;
        }

        /// <summary>Format v1: [2-byte name length][name][content].</summary>
        private static MailFile DecodeAttachmentV1(byte[] data, int number)
        {
            if (data.Length < 2) throw new FormatException("Rebuilt attachment " + number + " is too short.");
            int nameLength = data[0] | (data[1] << 8);
            if (2 + nameLength > data.Length) throw new FormatException("Rebuilt attachment " + number + " has an invalid name length.");

            string name;
            try
            {
                name = new UTF8Encoding(false, true).GetString(data, 2, nameLength);
            }
            catch (ArgumentException ex)
            {
                throw new FormatException("Rebuilt attachment " + number + " has an invalid name.", ex);
            }

            var content = new byte[data.Length - 2 - nameLength];
            Buffer.BlockCopy(data, 2 + nameLength, content, 0, content.Length);
            return new MailFile(name, content);
        }

        private static string Describe(int number)
        {
            return number == 0 ? "the body" : "attachment " + number.ToString(CultureInfo.InvariantCulture);
        }
    }

    /// <summary>
    /// The shares can't be rebuilt into what the sender shared: a share file is damaged or can't
    /// be read, the shares don't match each other or belong to different messages, the DPF keys
    /// don't match the rebuilt content (a share was changed, or the sender's keys are for other
    /// content), or a name field doesn't read. The add-in treats it as a failed malware check:
    /// the chunks go to Junk Email once, instead of failing again on every rejoin pass.
    /// </summary>
    public sealed class ShareCheckException : FormatException
    {
        public ShareCheckException(string message) : base(message)
        {
        }

        public ShareCheckException(string message, Exception inner) : base(message, inner)
        {
        }
    }
}
