using System;
using System.Collections.Generic;
using System.Linq;

namespace Mpc.Core
{
    /// <summary>One received chunk, tied to whatever object holds the message (T).</summary>
    public sealed class ReceivedChunk<T>
    {
        public ReceivedChunk(T item, string mpcId, ChunkValue chunk, string via, string scheme = null,
            string from = null, IReadOnlyList<AuthenticationResults> authenticationResults = null, string returnPath = null,
            IReadOnlyList<string> malwareHeaders = null)
        {
            Item = item;
            MpcId = mpcId;
            Chunk = chunk;
            Via = via ?? string.Empty;
            Scheme = string.IsNullOrWhiteSpace(scheme) ? null : scheme.Trim();
            From = from;
            AuthenticationResults = authenticationResults ?? new AuthenticationResults[0];
            ReturnPath = returnPath;
            MalwareHeaders = malwareHeaders ?? new string[0];
        }

        public T Item { get; private set; }
        public string MpcId { get; private set; }
        public ChunkValue Chunk { get; private set; }
        public string Via { get; private set; }

        /// <summary>X-MPC-Scheme, or null for a mailutils chunk (a plain slice of the body).</summary>
        public string Scheme { get; private set; }

        /// <summary>The From: header, for the sender checks; null if the chunk had none.</summary>
        public string From { get; private set; }

        /// <summary>Every Authentication-Results header on the chunk, for the sender checks.</summary>
        public IReadOnlyList<AuthenticationResults> AuthenticationResults { get; private set; }

        /// <summary>
        /// The Return-Path header: the envelope sender (MAIL FROM), added by the mail server that
        /// delivered the chunk (Postfix drops any Return-Path a sender wrote). Null if there was none.
        /// </summary>
        public string ReturnPath { get; private set; }

        /// <summary>Every X-MPC-Malware header on the chunk, for <see cref="MalwareChecks"/>.</summary>
        public IReadOnlyList<string> MalwareHeaders { get; private set; }
    }

    /// <summary>All the chunks that share one X-MPC-ID.</summary>
    public sealed class ChunkGroup<T>
    {
        internal ChunkGroup(string mpcId, int total, List<ReceivedChunk<T>> ordered, List<ReceivedChunk<T>> extras)
        {
            MpcId = mpcId;
            Total = total;
            Chunks = ordered;
            Extras = extras;
        }

        public string MpcId { get; private set; }

        /// <summary>The "m" in [n/m].</summary>
        public int Total { get; private set; }

        /// <summary>One chunk per index, in chunk order.</summary>
        public IReadOnlyList<ReceivedChunk<T>> Chunks { get; private set; }

        /// <summary>Second copies of a chunk index, or chunks whose total disagrees.</summary>
        public IReadOnlyList<ReceivedChunk<T>> Extras { get; private set; }

        /// <summary>True when chunks 1..Total have all arrived.</summary>
        public bool IsComplete
        {
            get { return Total >= 1 && Chunks.Count == Total; }
        }

        /// <summary>
        /// X-MPC-Via for the rejoined message: each chunk's Via joined with ", " in chunk order,
        /// as maildir_mpc_coaelesce_mails_unlocked() builds it.
        /// </summary>
        public string MergedVia
        {
            get { return string.Join(", ", Chunks.Select(c => c.Via)); }
        }

        /// <summary>
        /// The X-MPC-Scheme of the chunks (null for mailutils chunks). Only meaningful when
        /// <see cref="HasOneScheme"/> is true.
        /// </summary>
        public string Scheme
        {
            get { return Chunks.Count == 0 ? null : Chunks[0].Scheme; }
        }

        /// <summary>True when every chunk was split the same way.</summary>
        public bool HasOneScheme
        {
            get
            {
                string scheme = Scheme;
                return Chunks.All(c => string.Equals(c.Scheme, scheme, StringComparison.OrdinalIgnoreCase));
            }
        }

        /// <summary>True when the chunks are additive shares (see <see cref="SharedMessage"/>).</summary>
        public bool IsAdditiveShares
        {
            get { return MpcCoalescer.IsAdditiveScheme(Scheme); }
        }

        public IEnumerable<int> MissingChunkNumbers
        {
            get
            {
                var have = new HashSet<int>(Chunks.Select(c => c.Chunk.Index));
                return Enumerable.Range(1, Math.Max(0, Total)).Where(i => !have.Contains(i));
            }
        }
    }

    /// <summary>
    /// Port of _mpc_get_chunk_info() and maildir_mpc_coaelesce_mails_unlocked() in mail.c.
    /// </summary>
    public static class MpcCoalescer
    {
        /// <summary>True for the X-MPC-Scheme values of additive shares ("additive-b256", "additive-p61").</summary>
        public static bool IsAdditiveScheme(string scheme)
        {
            return string.Equals(scheme, MpcConstants.SchemeAdditiveB256, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(scheme, MpcConstants.SchemeAdditiveP61, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Whether a message with MPC chunk headers really is a chunk, judging by its attachments:
        /// a share chunk always carries smilies-body.bin. A rejoined message is a copy of chunk 1,
        /// so it has the same X-MPC headers (Outlook won't let the add-in change them in IMAP
        /// mailboxes, nor always keep its "rejoined" marker), but it has the real attachments
        /// instead of share files, so it is not taken for a chunk again. Chunks of other schemes
        /// (mailutils) aren't judged this way.
        /// </summary>
        public static bool IsChunkByAttachments(string scheme, IEnumerable<string> attachmentNames)
        {
            if (!IsAdditiveScheme(scheme)) return true;
            return (attachmentNames ?? Enumerable.Empty<string>())
                .Any(n => string.Equals(n, SharedMessage.BodyShareFileName, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Reads the X-MPC-* headers from a raw header block. Returns null when the message is
        /// not an MPC chunk: no X-MPC-ID, a rejoined message ("[000/000]"), an unreadable
        /// X-MPC-Chunk, or no X-MPC-Via (mail.c treats the last case as an error and skips it).
        /// It also keeps the From: header and every Authentication-Results header, for
        /// <see cref="SenderChecks"/>, and every X-MPC-Malware header, for <see cref="MalwareChecks"/>.
        /// </summary>
        public static ReceivedChunk<T> TryReadChunk<T>(T item, string rawHeaders)
        {
            string id = InternetHeaders.GetFirst(rawHeaders, MpcConstants.HeaderChunkId);
            if (string.IsNullOrWhiteSpace(id)) return null;

            ChunkValue chunk;
            if (!ChunkValue.TryParse(InternetHeaders.GetFirst(rawHeaders, MpcConstants.HeaderChunkValue), out chunk)) return null;
            if (!chunk.IsValidChunk) return null; // includes [000/000]

            string via = InternetHeaders.GetFirst(rawHeaders, MpcConstants.HeaderVia);
            if (via == null) return null;

            string scheme = InternetHeaders.GetFirst(rawHeaders, MpcConstants.HeaderScheme);
            return new ReceivedChunk<T>(item, id.Trim(), chunk, via, scheme,
                InternetHeaders.GetFirst(rawHeaders, "From"),
                Mpc.Core.AuthenticationResults.FromHeaders(rawHeaders),
                InternetHeaders.GetFirst(rawHeaders, "Return-Path"),
                InternetHeaders.GetAll(rawHeaders, MpcConstants.HeaderMalware));
        }

        /// <summary>
        /// Groups chunks by X-MPC-ID and sorts each group by chunk number. Unlike mail.c, a group
        /// is reported as incomplete until every chunk has arrived, so a message is never
        /// rejoined with pieces missing.
        /// </summary>
        public static IReadOnlyList<ChunkGroup<T>> Group<T>(IEnumerable<ReceivedChunk<T>> chunks)
        {
            var groups = new List<ChunkGroup<T>>();
            if (chunks == null) return groups;

            foreach (IGrouping<string, ReceivedChunk<T>> byId in chunks
                .Where(c => c != null)
                .GroupBy(c => c.MpcId, StringComparer.OrdinalIgnoreCase))
            {
                List<ReceivedChunk<T>> all = byId.ToList();

                // The total most chunks agree on (normally they all agree).
                int total = all
                    .GroupBy(c => c.Chunk.Total)
                    .OrderByDescending(g => g.Count())
                    .ThenByDescending(g => g.Key)
                    .First().Key;

                var ordered = new List<ReceivedChunk<T>>();
                var extras = new List<ReceivedChunk<T>>();
                var seen = new HashSet<int>();

                foreach (ReceivedChunk<T> c in all.OrderBy(c => c.Chunk.Index))
                {
                    if (c.Chunk.Total != total || !seen.Add(c.Chunk.Index))
                    {
                        extras.Add(c);
                    }
                    else
                    {
                        ordered.Add(c);
                    }
                }

                groups.Add(new ChunkGroup<T>(all[0].MpcId, total, ordered, extras));
            }

            return groups;
        }

        /// <summary>
        /// Joins mailutils chunk bodies in order (mu_stream_copy of each chunk onto the first).
        /// Additive shares are combined with <see cref="SharedMessage.Combine"/> instead.
        /// </summary>
        public static string MergeBodies(IEnumerable<string> bodiesInChunkOrder)
        {
            return string.Concat(bodiesInChunkOrder ?? Enumerable.Empty<string>());
        }
    }
}
