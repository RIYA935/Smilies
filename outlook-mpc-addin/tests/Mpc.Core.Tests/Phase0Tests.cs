using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Mpc.Core.Tests
{
    /// <summary>Format v2: byte shares mod 256, the fixed name field, DPF keys, removed attachments.</summary>
    public static class FormatV2Tests
    {
        private static readonly byte[] Content = Enumerable.Range(0, 3000).Select(i => (byte)(i * 13 + 7)).ToArray();

        private static IReadOnlyList<IReadOnlyList<MailFile>> Split(SharedMessage message, int seed)
        {
            return message.Split(2, new SeededRng(seed));
        }

        [Test]
        public static void SharesOneByteForEachByte()
        {
            var message = new SharedMessage("hello", new[] { new MailFile("setup.exe", Content) });
            var shares = Split(message, 1);

            SharePayload body = SharePayload.Decode(shares[0][0].Content);
            SharePayload att = SharePayload.Decode(shares[0][1].Content);
            Assert.Equal((byte)2, body.Version, "version 2");
            Assert.Equal(5L, body.DataLength, "body: one byte per byte");
            Assert.Equal(256L + Content.Length, att.DataLength, "name field + file");
            Assert.Equal(18 + 256 + Content.Length + 4 + 4381 + 2205, shares[0][1].Content.Length,
                "share file is header + one byte per byte + key length + SHA-256 key + MD5 key");
            Assert.Equal(2, att.DpfKeys.Count, "an attachment's share carries two keys");
            Assert.Equal(4381, att.DpfKeys[0].Length, "first for the SHA-256");
            Assert.Equal(2205, att.DpfKeys[1].Length, "then for the MD5");
            Assert.Equal(128, DpfKey.Decode(att.DpfKeys[1]).DomainBits, "MD5 key is over 128 bits");
            Assert.Equal(1, body.DpfKeys.Count, "the body's share carries one, for its SHA-256");
            Assert.Equal(18 + 5 + 4 + 4381, shares[0][0].Content.Length, "body share file size");
            SharePayload att2 = SharePayload.Decode(shares[1][1].Content);
            Assert.Equal(1, DpfKey.Decode(att2.DpfKeys[0]).Party, "share 2 carries the other SHA-256 key");
            Assert.Equal(1, DpfKey.Decode(att2.DpfKeys[1]).Party, "and the other MD5 key");

            byte[] raw = shares[0][1].Content;
            Assert.Sequence(new byte[] { 2, 2, 2, 0 }, raw.Skip(4).Take(4), "version, kind, ring Z_256, form");
        }

        [Test]
        public static void RelaysCanReadAnyByteAtAKnownPosition()
        {
            var message = new SharedMessage("x", new[] { new MailFile("a-rather-long-file-name.zip", Content) });
            var shares = Split(message, 2);
            byte[] a = SharePayload.Decode(shares[0][1].Content).Bytes;
            byte[] b = SharePayload.Decode(shares[1][1].Content).Bytes;

            // The file always starts at offset 256, whatever the name, and runs to the end.
            for (int i = 0; i < 64; i++)
            {
                Assert.Equal(Content[i], (byte)(a[256 + i] + b[256 + i]), "first bytes, byte " + i);
            }
            int end = a.Length;
            for (int i = 1; i <= 22; i++)
            {
                Assert.Equal(Content[Content.Length - i], (byte)(a[end - i] + b[end - i]), "last bytes, byte -" + i);
            }
        }

        [Test]
        public static void NameLengthIsHidden()
        {
            var shortName = Split(new SharedMessage("x", new[] { new MailFile("a", Content) }), 3);
            var longName = Split(new SharedMessage("x", new[] { new MailFile("quarterly-report-final-v2.docm", Content) }), 3);
            Assert.Equal(shortName[0][1].Content.Length, longName[0][1].Content.Length, "same share size for any name");
        }

        [Test]
        public static void ExtensionIsAtAFixedPosition()
        {
            // The name is right-aligned: it always ends at byte 253, whatever its length.
            foreach (string name in new[] { "a.pdf", "Quarterly report, final version (2).pdf", "x.pdf" })
            {
                byte[] field = SharedMessage.EncodeNameField(name);
                Assert.Equal(".pdf", Encoding.ASCII.GetString(field, 250, 4), "extension at bytes 250-253 for " + name);
                int length = field[254] | (field[255] << 8);
                Assert.Equal(Encoding.UTF8.GetByteCount(name), length, "length at bytes 254-255");
                Assert.True(field.Take(254 - length).All(x => x == 0), "zero padding in front");
            }
            Assert.Equal(".js", Encoding.ASCII.GetString(SharedMessage.EncodeNameField("invoice.js"), 251, 3), ".js at bytes 251-253");

            // The relays read it straight from their shares.
            var shares = Split(new SharedMessage("x", new[] { new MailFile("setup.exe", Content) }), 12);
            byte[] a = SharePayload.Decode(shares[0][1].Content).Bytes;
            byte[] b = SharePayload.Decode(shares[1][1].Content).Bytes;
            var ext = Enumerable.Range(250, 4).Select(i => (byte)(a[i] + b[i])).ToArray();
            Assert.Equal(".exe", Encoding.ASCII.GetString(ext), "extension from the shares");
        }

        [Test]
        public static void DamagedShareFilesAreAShareCheckFailure()
        {
            var shares = Split(new SharedMessage("hello there", new[] { new MailFile("a.pdf", new byte[] { 1, 2, 3 }) }), 14);
            Func<int, byte, IReadOnlyList<IReadOnlyList<MailFile>>> damage = (offset, mask) =>
            {
                byte[] f = (byte[])shares[1][0].Content.Clone();
                f[offset] ^= mask;
                return new[] { shares[0], (IReadOnlyList<MailFile>)new[] { new MailFile(shares[1][0].FileName, f), shares[1][1] } };
            };

            // What T9 first hit in the lab: a change in the 18-byte header of a share file.
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(damage(8, 0x01)), "attachment number in the header");
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(damage(0, 0x20)), "SMLS marker");
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(damage(10, 0x01)), "length in the header");
            // And in the share data itself: the DPF keys.
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(damage(18 + 3, 0x01)), "share data");
            // A share missing its body file.
            var noBody = new[] { shares[0], (IReadOnlyList<MailFile>)new[] { shares[1][1] } };
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(noBody), "body share missing");
        }

        [Test]
        public static void RejectsABrokenNameField()
        {
            var shares = Split(new SharedMessage("x", new[] { new MailFile("a.pdf", new byte[] { 1, 2, 3 }) }), 13);
            // A relay changes the length bytes: the name field no longer reads.
            byte[] f = (byte[])shares[1][1].Content.Clone();
            f[18 + 254] ^= 0x80;
            var broken = new[] { shares[0], (IReadOnlyList<MailFile>)new[] { shares[1][0], new MailFile(shares[1][1].FileName, f) } };
            var ex = Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(broken), "bad name length");
            Assert.True(ex.Message.Contains("name field"), "says what failed");
        }

        [Test]
        public static void LongNamesAreShortenedKeepingTheExtension()
        {
            string name = new string('é', 200) + ".pdf"; // 404 bytes of UTF-8
            byte[] field = SharedMessage.EncodeNameField(name);
            Assert.Equal(256, field.Length, "fixed size");
            int length = field[254] | (field[255] << 8);
            Assert.True(length <= 254, "fits");
            string back = Encoding.UTF8.GetString(field, 254 - length, length);
            Assert.True(back.EndsWith(".pdf", StringComparison.Ordinal), "keeps .pdf");
            Assert.True(back.StartsWith("éé", StringComparison.Ordinal), "keeps the start");

            var message = new SharedMessage("x", new[] { new MailFile(name, new byte[] { 1 }) });
            Assert.Equal(back, SharedMessage.Combine(Split(message, 4)).Attachments[0].FileName, "round trip");
        }

        [Test]
        public static void KeysCatchAlteredShares()
        {
            var message = new SharedMessage("Pay 100 to account 12", new[] { new MailFile("a.txt", Content) });
            var shares = Split(message, 5);

            // A relay adds 1 to one byte of its body share: mod 256 that still gives valid text.
            byte[] bodyFile = (byte[])shares[1][0].Content.Clone();
            bodyFile[18 + 4]++;
            var altered = new[] { shares[0], (IReadOnlyList<MailFile>)new[] { new MailFile(shares[1][0].FileName, bodyFile), shares[1][1] } };
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(altered), "altered body");

            byte[] attFile = (byte[])shares[1][1].Content.Clone();
            attFile[18 + 256 + 10] ^= 0x40;
            altered = new[] { shares[0], (IReadOnlyList<MailFile>)new[] { shares[1][0], new MailFile(shares[1][1].FileName, attFile) } };
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(altered), "altered attachment");

            // Shares of two messages of the same size.
            var other = Split(new SharedMessage("Pay 900 to account 99", new[] { new MailFile("a.txt", Content) }), 6);
            var mixed = new[] { shares[0], other[1] };
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(mixed), "shares of different messages");
        }

        private static MailFile WithKeys(MailFile file, params byte[][] keys)
        {
            SharePayload p = SharePayload.Decode(file.Content);
            return new MailFile(file.FileName, new SharePayload(p.Kind, p.AttachmentNumber, p.Bytes, keys).Encode());
        }

        private static IReadOnlyList<byte[]> KeysOf(MailFile file)
        {
            return SharePayload.Decode(file.Content).DpfKeys;
        }

        [Test]
        public static void KeysMustBeThereAndMatch()
        {
            var message = new SharedMessage("hello", new[] { new MailFile("a.pdf", Content) });
            var shares = Split(message, 7);

            Func<IReadOnlyList<MailFile>, IReadOnlyList<MailFile>, IReadOnlyList<IReadOnlyList<MailFile>>> pair = (a, b) => new[] { a, b };
            Assert.Sequence(Content, SharedMessage.Combine(shares).Attachments[0].Content, "untouched shares rebuild");

            // A relay drops its key.
            var noKey = pair(shares[0], new[] { WithKeys(shares[1][0]), shares[1][1] });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(noKey), "missing key");

            // The sender leaves out the MD5 keys (so the MD5 lookup can't find the file).
            var noMd5 = pair(new[] { shares[0][0], WithKeys(shares[0][1], KeysOf(shares[0][1])[0]) },
                             new[] { shares[1][0], WithKeys(shares[1][1], KeysOf(shares[1][1])[0]) });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(noMd5), "MD5 keys left out");

            // The sender puts keys for other content (say, a harmless file's hash) next to the real shares:
            // wrong SHA-256 keys with the right MD5 keys, and the other way round.
            DpfKey[] wrongSha, wrongMd5;
            using (var dpf = new Dpf())
            {
                wrongSha = dpf.Generate(DpfTests.Random32(8), 1, new SeededRng(9));
                wrongMd5 = dpf.Generate(DpfTests.Random32(10).Take(16).ToArray(), 1, new SeededRng(11));
            }
            var lyingSha = pair(new[] { shares[0][0], WithKeys(shares[0][1], wrongSha[0].Encode(), KeysOf(shares[0][1])[1]) },
                                new[] { shares[1][0], WithKeys(shares[1][1], wrongSha[1].Encode(), KeysOf(shares[1][1])[1]) });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(lyingSha), "SHA-256 keys for other content");
            var lyingMd5 = pair(new[] { shares[0][0], WithKeys(shares[0][1], KeysOf(shares[0][1])[0], wrongMd5[0].Encode()) },
                                new[] { shares[1][0], WithKeys(shares[1][1], KeysOf(shares[1][1])[0], wrongMd5[1].Encode()) });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(lyingMd5), "MD5 keys for other content");

            // The two keys swapped round (MD5 first).
            var swapped = pair(new[] { shares[0][0], WithKeys(shares[0][1], KeysOf(shares[0][1]).Reverse().ToArray()) },
                               new[] { shares[1][0], WithKeys(shares[1][1], KeysOf(shares[1][1]).Reverse().ToArray()) });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(swapped), "keys in the wrong order");

            // Both keys of the same party.
            var sameParty = pair(shares[0], new[] { WithKeys(shares[1][0], KeysOf(shares[0][0]).ToArray()), shares[1][1] });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(sameParty), "two keys of party 0");

            // A key that isn't one.
            var junk = pair(shares[0], new[] { WithKeys(shares[1][0], new byte[] { 1, 2, 3 }), shares[1][1] });
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(junk), "unreadable key");
        }

        [Test]
        public static void KeysForOneToThreeServers()
        {
            var message = new SharedMessage("three servers", new[] { new MailFile("a.bin", Content) });

            var one = Split1(message, 1);
            Assert.Equal(0, SharePayload.Decode(one[0][0].Content).DpfKeys.Count, "one server: no keys");
            Assert.Equal("three servers", SharedMessage.Combine(one).Body, "one server rebuilds");

            var three = message.Split(3, new SeededRng(10));
            Assert.Equal(2, SharePayload.Decode(three[0][1].Content).DpfKeys.Count, "server 1 has the keys");
            Assert.Equal(2, SharePayload.Decode(three[1][1].Content).DpfKeys.Count, "server 2 has the keys");
            Assert.Equal(0, SharePayload.Decode(three[2][1].Content).DpfKeys.Count, "server 3 has none");
            Assert.Sequence(Content, SharedMessage.Combine(three).Attachments[0].Content, "three servers rebuild");

            // A change to the share without a key is caught too: the check is on the rebuilt content.
            byte[] f = (byte[])three[2][1].Content.Clone();
            f[18 + 300] ^= 1;
            var altered = new[] { three[0], three[1], (IReadOnlyList<MailFile>)new[] { three[2][0], new MailFile(three[2][1].FileName, f) } };
            Assert.Throws<ShareCheckException>(() => SharedMessage.Combine(altered), "third share altered");
        }

        private static IReadOnlyList<IReadOnlyList<MailFile>> Split1(SharedMessage message, int count)
        {
            return message.Split(count, new SeededRng(11));
        }

        [Test]
        public static void StillReadsVersionOneShares()
        {
            // Build a v1 message by hand, as older versions of the add-in sent it.
            byte[] body = Encoding.UTF8.GetBytes("old message");
            byte[] name = Encoding.UTF8.GetBytes("old.txt");
            byte[] att = new byte[] { (byte)name.Length, 0 }.Concat(name).Concat(new byte[] { 9, 8, 7 }).ToArray();
            var rng = new SeededRng(6);
            ulong[][] b = AdditiveSharing.Split(AdditiveSharing.Pack(body), 2, rng);
            ulong[][] a = AdditiveSharing.Split(AdditiveSharing.Pack(att), 2, rng);
            var shares = Enumerable.Range(0, 2).Select(i => (IReadOnlyList<MailFile>)new[]
            {
                new MailFile("smilies-body.bin", new SharePayload(ShareKind.Body, 0, body.Length, b[i]).Encode()),
                new MailFile("smilies-att-1.bin", new SharePayload(ShareKind.Attachment, 1, att.Length, a[i]).Encode()),
            }).ToList();

            SharedMessage back = SharedMessage.Combine(shares);
            Assert.Equal("old message", back.Body, "v1 body");
            Assert.Equal("old.txt", back.Attachments[0].FileName, "v1 name");
            Assert.Sequence(new byte[] { 9, 8, 7 }, back.Attachments[0].Content, "v1 content");

            var v2 = Split(new SharedMessage("new", new MailFile[0]), 7);
            var mixed = new[] { (IReadOnlyList<MailFile>)new[] { shares[0][0] }, v2[1] };
            Assert.Throws<FormatException>(() => SharedMessage.Combine(mixed), "v1 and v2 shares don't mix");
        }

        [Test]
        public static void LeavesOutRemovedAttachments()
        {
            var message = new SharedMessage("see attached", new[]
            {
                new MailFile("one.pdf", new byte[] { 1 }),
                new MailFile("two.exe", new byte[] { 2, 2 }),
                new MailFile("three.txt", new byte[] { 3, 3, 3 }),
            });
            var shares = Split(message, 8);
            Func<IReadOnlyList<MailFile>, IReadOnlyList<MailFile>> drop2 = s => s.Where(f => f.FileName != "smilies-att-2.bin").ToList();

            // Both relays removed attachment 2.
            var both = new[] { drop2(shares[0]), drop2(shares[1]) };
            Assert.Throws<FormatException>(() => SharedMessage.Combine(both), "a gap without removed= is an error");
            SharedMessage back = SharedMessage.Combine(both, new[] { 2 });
            Assert.Sequence(new[] { "one.pdf", "three.txt" }, back.Attachments.Select(a => a.FileName), "rest rejoined");
            Assert.Sequence(new[] { 2 }, back.RemovedAttachmentNumbers, "removed listed");

            // Only one relay removed it: the other share alone is ignored.
            var one = new[] { drop2(shares[0]), shares[1] };
            back = SharedMessage.Combine(one, new[] { 2 });
            Assert.Sequence(new[] { "one.pdf", "three.txt" }, back.Attachments.Select(a => a.FileName), "rest rejoined (one relay)");

            Assert.Equal(0, SharedMessage.Combine(shares).RemovedAttachmentNumbers.Count, "nothing removed");
        }

        [Test]
        public static void NamesRemovedAttachmentsFromNameOnlyShares()
        {
            var message = new SharedMessage("see attached", new[]
            {
                new MailFile("one.pdf", new byte[] { 1 }),
                new MailFile("invoice.pdf.exe", new byte[] { 2, 2, 2, 2, 2 }),
            });
            var shares = Split(message, 9);

            // What the relays do with a removed attachment: keep only the name field of its share
            // (header with length 256, the first 256 share bytes, no DPF key).
            Func<MailFile, MailFile> nameOnly = f =>
            {
                if (f.FileName != "smilies-att-2.bin") return f;
                SharePayload p = SharePayload.Decode(f.Content);
                return new MailFile(f.FileName, new SharePayload(ShareKind.Attachment, 2, p.Bytes.Take(256).ToArray()).Encode());
            };
            var cut = shares.Select(s => (IReadOnlyList<MailFile>)s.Select(nameOnly).ToList()).ToList();
            SharedMessage back = SharedMessage.Combine(cut, new[] { 2 });
            Assert.Sequence(new[] { "one.pdf" }, back.Attachments.Select(a => a.FileName), "the removed file isn't rebuilt");
            Assert.Equal("invoice.pdf.exe", back.RemovedAttachmentNames[2], "its name is");

            // Only one relay kept the name: no name.
            var half = new[] { cut[0], shares[1].Where(f => f.FileName != "smilies-att-2.bin").ToList() };
            Assert.False(SharedMessage.Combine(half, new[] { 2 }).RemovedAttachmentNames.ContainsKey(2), "one share can't give the name");

            // The banner names it.
            ulong r = 3UL, w = 4UL;
            const string ra = "relay.provider-a.test", rb = "relay.provider-b.test";
            MalwareVerdict v = MalwareVerdictTests.Evaluate(
                MalwareVerdictTests.Chunk(1, ra, MalwareVerdictTests.Shares(ra, r, w, "removed=2; ")),
                MalwareVerdictTests.Chunk(2, rb, MalwareVerdictTests.Shares(rb, PrimeField.P - r, PrimeField.P - w, "removed=2; ")));
            string banner = MalwareChecks.Banner(v, false, back.RemovedAttachmentNames);
            Assert.True(banner.Contains("[MPC] Attachment 2 (invoice.pdf.exe) was removed by the malware checks."), banner);
            Assert.True(MalwareChecks.Banner(v).Contains("[MPC] Attachment 2 was removed"), "without names: the number only");
        }
    }

    public static class MalwareHeaderTests
    {
        private static MalwareHeader Parse(string value)
        {
            MalwareHeader h;
            string problem;
            Assert.True(MalwareHeader.TryParse(value, out h, out problem), "parses: " + value + " (" + problem + ")");
            return h;
        }

        private static void Bad(string value, string what)
        {
            MalwareHeader h;
            string problem;
            Assert.False(MalwareHeader.TryParse(value, out h, out problem), what);
        }

        [Test]
        public static void ReadsShares()
        {
            MalwareHeader h = Parse("relay.provider-a.test; v=1; id=ABC; checks=none; removed=; result=123,456");
            Assert.Equal("relay.provider-a.test", h.Relay);
            Assert.Equal("ABC", h.Id);
            Assert.Equal("none", h.Checks);
            Assert.Equal(MalwareResultKind.Shares, h.ResultKind);
            Assert.Equal(123UL, h.BlockShare);
            Assert.Equal(456UL, h.WarnShare);
            Assert.Equal(0, h.Removed.Count, "nothing removed");
        }

        [Test]
        public static void ReadsTheStage2To4Header()
        {
            // What the relays write with engine = mpc: the stages that ran, the rule tables' version
            // (the add-in keeps neither as a rule; policy is ignored) and the removed attachments.
            MalwareHeader h = Parse("relay.provider-b.test; v=1; id=6F1C; checks=2,3,4; policy=1; removed=2,5; result=2305843009213693950,7");
            Assert.Equal("relay.provider-b.test", h.Relay);
            Assert.Equal("2,3,4", h.Checks);
            Assert.Sequence(new[] { 2, 5 }, h.Removed, "removed");
            Assert.Equal(MalwareResultKind.Shares, h.ResultKind);
            Assert.Equal(2305843009213693950UL, h.BlockShare);
            Assert.Equal(7UL, h.WarnShare);
        }

        [Test]
        public static void ReadsOtherForms()
        {
            Assert.Equal(MalwareResultKind.Unchecked, Parse("r.test.; v=1; id=A; result=unchecked").ResultKind, "unchecked");
            MalwareHeader opened = Parse("r.test; v=1; id=A; result=Block; url=1,2");
            Assert.Equal("block", opened.OpenedVerdict, "opened, unknown field ignored");
            Assert.Sequence(new[] { 2, 3 }, Parse("r.test; v=1; id=A; removed=3,2,3; result=pass").Removed, "removed, sorted, once each");
        }

        [Test]
        public static void RejectsMalformedHeaders()
        {
            Bad("", "empty");
            Bad("v=1; id=A; result=pass", "no relay name");
            Bad("r.test; v=2; id=A; result=pass", "another version");
            Bad("r.test; v=1; result=pass", "no id");
            Bad("r.test; v=1; id=A", "no result");
            Bad("r.test; v=1; id=A; result=maybe", "unknown result");
            Bad("r.test; v=1; id=A; result=1", "one share");
            Bad("r.test; v=1; id=A; result=2305843009213693951,0", "share not below p");
            Bad("r.test; v=1; id=A; removed=0; result=pass", "attachment 0");
            Bad("r.test; v=1; id=A; removed=x; result=pass", "not a number");
            Bad("r.test; v=1; id=A; id=B; result=pass", "field twice");
        }
    }

    public static class MalwareVerdictTests
    {
        private const string RelayA = "relay.provider-a.test";
        private const string RelayB = "relay.provider-b.test";
        private const string Id = "6F1C2D3E-0000-4000-8000-000000000001";
        private const ulong P = PrimeField.P;

        internal static string Chunk(int index, string via, params string[] malware)
        {
            var sb = new StringBuilder();
            sb.Append("X-MPC-Via: ").Append(via).Append("\r\n");
            sb.Append("X-MPC-ID: ").Append(Id).Append("\r\n");
            sb.Append("X-MPC-Chunk: [00").Append(index).Append("/002]\r\n");
            sb.Append("X-MPC-Scheme: additive-b256\r\n");
            foreach (string m in malware) sb.Append("X-MPC-Malware: ").Append(m).Append("\r\n");
            return sb.Append("\r\n").ToString();
        }

        internal static string Shares(string relay, ulong block, ulong warn, string extra = "")
        {
            return relay + "; v=1; id=" + Id + "; checks=none; " + extra + "result=" + block + "," + warn;
        }

        internal static MalwareVerdict Evaluate(string chunk1, string chunk2)
        {
            var group = MpcCoalescer.Group(new[]
            {
                MpcCoalescer.TryReadChunk("m1", chunk1),
                MpcCoalescer.TryReadChunk("m2", chunk2),
            }).Single();
            return MalwareChecks.Evaluate(group);
        }

        [Test]
        public static void SharesOfZeroPass()
        {
            ulong r = 1234567890123UL, w = 987654321UL;
            MalwareVerdict v = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, r, w)),
                Chunk(2, RelayB, Shares(RelayB, P - r, P - w)));
            Assert.Equal(MalwareAction.Pass, v.Action, "0 + 0");
            Assert.Equal("none", v.Checks, "stub ran no checks");
        }

        [Test]
        public static void ReadsWhatTheRelaysWrote()
        {
            // Copied from two chunks that went through Postfix and two mpc-check daemons (stub, pass).
            MalwareVerdict v = Evaluate(
                Chunk(1, RelayA, RelayA + "; v=1; id=" + Id + "; checks=none; removed=; result=1479601595747137765,1924092115879788461"),
                Chunk(2, RelayB, RelayB + "; v=1; id=" + Id + "; checks=none; removed=; result=826241413466556186,381750893333905490"));
            Assert.Equal(MalwareAction.Pass, v.Action, "the relays' shares add up to pass");
            Assert.Equal(0, v.Removed.Count, "nothing removed");
        }

        [Test]
        public static void FilesSentOutsideTheSharesWarn()
        {
            // A relay took files out of its chunk that weren't share files (sent in the clear).
            ulong r = 77UL, w = 5UL;
            MalwareVerdict v = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, r, w, "outside=2; ")),
                Chunk(2, RelayB, Shares(RelayB, P - r, P - w)));
            Assert.Equal(MalwareAction.Warn, v.Action, "a pass verdict becomes a warning");
            Assert.True(v.Notes.Any(n => n.Contains("2 file(s) sent outside the shares") && n.Contains(RelayA)), "named in the notes");

            MalwareHeader h;
            string problem;
            Assert.False(MalwareHeader.TryParse(Shares(RelayA, r, w, "outside=x; "), out h, out problem), "a bad count is refused");
        }

        [Test]
        public static void SharesOfOneBlockOrWarn()
        {
            ulong r = 42UL;
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, r, 0)),
                Chunk(2, RelayB, Shares(RelayB, PrimeField.Subtract(1, r), 0))).Action, "block bit 1");
            Assert.Equal(MalwareAction.Warn, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, r)),
                Chunk(2, RelayB, Shares(RelayB, 0, PrimeField.Subtract(1, r)))).Action, "warn bit 1");
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, r, 0)),
                Chunk(2, RelayB, Shares(RelayB, 7, 0))).Action, "shares that add to neither 0 nor 1");
        }

        [Test]
        public static void MissingOrForeignHeadersAreUnchecked()
        {
            Assert.Equal(MalwareAction.Unchecked, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0)),
                Chunk(2, RelayB)).Action, "chunk 2 has none");
            Assert.Equal(MalwareAction.Unchecked, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0)),
                Chunk(2, RelayB, Shares("relay.provider-c.test", 0, 0))).Action, "only another relay's header");
            Assert.Equal(MalwareAction.Unchecked, Evaluate(
                Chunk(1, RelayA, RelayA + "; v=1; id=" + Id + "; result=unchecked"),
                Chunk(2, RelayB, Shares(RelayB, 0, 0))).Action, "partner timed out");
            Assert.Equal(MalwareAction.Unchecked, Evaluate(
                Chunk(1, RelayA, RelayA + "; v=1; id=" + Id + "; result=pass"),
                Chunk(2, RelayB, Shares(RelayB, 0, 0))).Action, "mixed forms");
        }

        [Test]
        public static void ForgedHeadersBlock()
        {
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0), Shares(RelayA, 0, 0)),
                Chunk(2, RelayB, Shares(RelayB, 0, 0))).Action, "two headers from one relay");
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0).Replace(Id, "OTHER-ID")),
                Chunk(2, RelayB, Shares(RelayB, 0, 0))).Action, "header for another message");
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, RelayA + "; v=1; id=" + Id + "; result=garbage"),
                Chunk(2, RelayB, Shares(RelayB, 0, 0))).Action, "unreadable header from the chunk's relay");
            Assert.Equal(MalwareAction.Block, Evaluate(
                Chunk(1, RelayA, RelayA + "; v=1; id=" + Id + "; result=pass"),
                Chunk(2, RelayB, RelayB + "; v=1; id=" + Id + "; result=block")).Action, "opened block");
        }

        [Test]
        public static void RemovedAttachments()
        {
            MalwareVerdict both = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0, "removed=2; ")),
                Chunk(2, RelayB, Shares(RelayB, 0, 0, "removed=2; ")));
            Assert.Equal(MalwareAction.Pass, both.Action, "removed by both: the rest is fine");
            Assert.Sequence(new[] { 2 }, both.Removed, "removed");
            Assert.Equal(0, both.RemovedByOneRelay.Count, "agreed");

            MalwareVerdict one = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0, "removed=2; ")),
                Chunk(2, RelayB, Shares(RelayB, 0, 0)));
            Assert.Equal(MalwareAction.Warn, one.Action, "removed by one relay only");
            Assert.Sequence(new[] { 2 }, one.Removed, "still left out");
            Assert.Sequence(new[] { 2 }, one.RemovedByOneRelay, "reported");
        }

        [Test]
        public static void BannerOnlyWhenThereIsSomethingToSay()
        {
            ulong r = 99UL;
            MalwareVerdict pass = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, r, 0)),
                Chunk(2, RelayB, Shares(RelayB, P - r, 0)));
            Assert.Null(MalwareChecks.Banner(pass), "no banner for a pass");

            string unchecked_ = MalwareChecks.Banner(Evaluate(Chunk(1, RelayA), Chunk(2, RelayB)));
            Assert.True(unchecked_.StartsWith("[MPC] This message was not checked", StringComparison.Ordinal), "unchecked banner");
            Assert.True(unchecked_.Contains("no malware-check result from " + RelayA), "says why");

            string removed = MalwareChecks.Banner(Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0, "removed=1; ")),
                Chunk(2, RelayB, Shares(RelayB, 0, 0, "removed=1; "))));
            Assert.True(removed.Contains("Attachment 1 was removed by the malware checks"), "removed attachment named");
            Assert.False(removed.Contains("Details"), "no details line for an otherwise clean message");

            // UseMalwareChecks off: only the removed attachments are mentioned.
            MalwareVerdict warnAndRemoved = Evaluate(
                Chunk(1, RelayA, Shares(RelayA, 0, 0, "removed=1; ")),
                Chunk(2, RelayB, Shares(RelayB, 0, 0)));
            Assert.Equal(MalwareAction.Warn, warnAndRemoved.Action, "removed by one relay: a warning");
            string off = MalwareChecks.Banner(warnAndRemoved, true);
            Assert.True(off.Contains("Attachment 1 was left out"), "still names the removed attachment");
            Assert.False(off.Contains("Warning from the malware checks"), "no warning line");
            Assert.False(off.Contains("Details"), "no details line");
            Assert.Null(MalwareChecks.Banner(Evaluate(Chunk(1, RelayA), Chunk(2, RelayB)), true), "no \"not checked\" banner");
        }

        [Test]
        public static void RejoinedMessageIsNotAChunk()
        {
            // A share chunk carries smilies-body.bin; the rejoined copy of chunk 1 has the same
            // X-MPC headers but the real attachments.
            Assert.True(MpcCoalescer.IsChunkByAttachments("additive-b256", new[] { "smilies-body.bin", "smilies-att-1.bin" }), "share chunk");
            Assert.True(MpcCoalescer.IsChunkByAttachments("Additive-P61", new[] { "SMILIES-BODY.BIN" }), "v1 share chunk, any case");
            Assert.False(MpcCoalescer.IsChunkByAttachments("additive-b256", new[] { "poster-day.pptx" }), "rejoined message");
            Assert.False(MpcCoalescer.IsChunkByAttachments("additive-b256", new string[0]), "rejoined message without attachments");
            Assert.True(MpcCoalescer.IsChunkByAttachments(null, new string[0]), "mailutils chunks aren't judged by attachments");
        }

        [Test]
        public static void UseMalwareChecksSetting()
        {
            Assert.True(new MpcSettings().UseMalwareChecks, "on by default");
            string path = Path.Combine(Path.GetTempPath(), "mpc-settings-" + Guid.NewGuid().ToString("N") + ".ini");
            try
            {
                File.WriteAllText(path, "UseMalwareChecks=false\n");
                Assert.False(MpcSettings.Load(path).UseMalwareChecks, "turned off");
                new MpcSettings().Save(path);
                Assert.True(File.ReadAllText(path).Contains("UseMalwareChecks=true"), "saved");
            }
            finally
            {
                File.Delete(path);
            }
        }
    }

    public static class DpfTests
    {
        internal static byte[] Random32(int seed)
        {
            var x = new byte[32];
            new SeededRng(seed).GetBytes(x);
            return x;
        }

        private static byte[] FlipBit(byte[] x, int i)
        {
            var y = (byte[])x.Clone();
            y[i >> 3] ^= (byte)(1 << (7 - (i & 7)));
            return y;
        }

        [Test]
        public static void IsAPointFunction()
        {
            using (var dpf = new Dpf())
            {
                for (int trial = 0; trial < 6; trial++)
                {
                    int length = trial < 3 ? 32 : 16; // SHA-256 and MD5 sized inputs
                    byte[] alpha = Random32(100 + trial).Take(length).ToArray();
                    ulong beta = trial % 3 == 0 ? 1UL : PrimeField.P - 5 - (ulong)trial;
                    DpfKey[] k = dpf.Generate(alpha, beta, new SeededRng(200 + trial));
                    Assert.Equal(8 * length, k[0].DomainBits, "input size from alpha");
                    Assert.Equal(beta, dpf.EvaluatePair(k[0], k[1], alpha), "beta at alpha");
                    foreach (int bit in new[] { 0, 1, 7, 8, 64, 126, 127, 128, 254, 255 }.Where(b => b < 8 * length))
                    {
                        Assert.Equal(0UL, dpf.EvaluatePair(k[0], k[1], FlipBit(alpha, bit)), "0 one bit away (bit " + bit + ")");
                    }
                    for (int r = 0; r < 20; r++)
                    {
                        byte[] x = Random32(300 + 20 * trial + r).Take(length).ToArray();
                        Assert.Equal(0UL, dpf.EvaluatePair(k[0], k[1], x), "0 at a random point");
                    }
                }
            }
        }

        [Test]
        public static void OneKeyAloneLooksRandom()
        {
            using (var dpf = new Dpf())
            {
                byte[] alpha = Random32(400);
                DpfKey[] a = dpf.Generate(alpha, 1, new SeededRng(401));
                DpfKey[] b = dpf.Generate(alpha, 1, new SeededRng(402));
                Assert.False(a[0].Encode().SequenceEqual(b[0].Encode()), "fresh randomness each time");
                ulong at = dpf.Evaluate(a[0], alpha), away = dpf.Evaluate(a[0], FlipBit(alpha, 200));
                Assert.True(at != 0 && at != 1 && away != 0 && away != 1, "one key's outputs are just random field elements");
            }
        }

        [Test]
        public static void EncodesAndDecodes()
        {
            using (var dpf = new Dpf())
            {
                byte[] alpha = Random32(500);
                DpfKey[] k = dpf.Generate(alpha, 1, new SeededRng(501));
                byte[] e0 = k[0].Encode(), e1 = k[1].Encode();
                Assert.Equal(4381, e0.Length, "4381 bytes for a 256-bit point");
                Assert.Sequence(new byte[] { 1, 0, 0, 1, 1 }, e0.Take(5), "version, party 0, 256 bits, AES PRG");
                Assert.Equal(1UL, dpf.EvaluatePair(DpfKey.Decode(e0), DpfKey.Decode(e1), alpha), "decoded keys still work");

                Func<int, byte, byte[]> with = (i, v) => { var c = (byte[])e0.Clone(); c[i] = v; return c; };
                Assert.Throws<FormatException>(() => DpfKey.Decode(e0.Take(100).ToArray()), "too short");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(0, 2)), "unknown version");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(1, 2)), "party 2");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(2, 128)), "says 128 bits but is a 256-bit key's length");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(2, 64)), "unsupported domain size");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(4, 2)), "unknown PRG");
                Assert.Throws<FormatException>(() => DpfKey.Decode(with(5 + 16 + 16, 4)), "bad correction bits");
                byte[] big = (byte[])e0.Clone();
                for (int i = big.Length - 8; i < big.Length; i++) big[i] = 0xFF;
                Assert.Throws<FormatException>(() => DpfKey.Decode(big), "output correction not below p");

                byte[] md5 = Random32(502).Take(16).ToArray();
                DpfKey[] m = dpf.Generate(md5, 1, new SeededRng(503));
                byte[] m0 = m[0].Encode();
                Assert.Equal(2205, m0.Length, "2205 bytes for a 128-bit point");
                Assert.Sequence(new byte[] { 1, 0, 128, 0, 1 }, m0.Take(5), "version, party 0, 128 bits, AES PRG");
                Assert.Equal(2205, DpfKey.LengthAt(m0, 0), "length from the header");
                Assert.Equal(1UL, dpf.EvaluatePair(DpfKey.Decode(m0), DpfKey.Decode(m[1].Encode()), md5), "decoded MD5 keys work");
            }
        }

        [Test]
        public static void InputsAre32Or16Bytes()
        {
            using (var dpf = new Dpf())
            {
                Assert.Throws<ArgumentException>(() => dpf.Generate(new byte[31], 1, new SeededRng(1)), "31 bytes");
                Assert.Throws<ArgumentException>(() => dpf.Generate(new byte[20], 1, new SeededRng(1)), "20 bytes (a SHA-1)");
                DpfKey[] k = dpf.Generate(new byte[32], 1, new SeededRng(2));
                Assert.Throws<ArgumentException>(() => dpf.Evaluate(k[0], new byte[33]), "33 bytes");
                Assert.Throws<ArgumentException>(() => dpf.Evaluate(k[0], new byte[16]), "16 bytes for a 256-bit key");
                Assert.Equal(1UL, dpf.EvaluatePair(k[0], k[1], new byte[32]), "all-zero point works");
                DpfKey[] m = dpf.Generate(new byte[16], 1, new SeededRng(3));
                Assert.Throws<ArgumentException>(() => dpf.Evaluate(m[0], new byte[32]), "32 bytes for a 128-bit key");
                Assert.Equal(1UL, dpf.EvaluatePair(m[0], m[1], new byte[16]), "all-zero MD5 point works");
            }
        }
    }
}
