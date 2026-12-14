"""Malware checks, stages 2-5: the rule tables (policy 2) and the regions of an attachment they read.

Policy 2 = policy 1 (stages 2-4) + stage 5: each relay also inputs its DPF sums (known-malware
list), and an attachment on the list is removed. Policy 3 = policy 2 + stage 9: relay B also
inputs two bits from the link check (malware link: block; phishing link: warn). The relays compare the policy before a job,
so a relay with policy 1 code and one with policy 2 code don't run a job with different inputs.

One source for the three places that apply the rules:
  checks_ref.py        the plaintext reference checker (the specification)
  smilies_checks.mpc   the MP-SPDZ program the two relays run on their shares
  checks_mpc.py        the relay-side driver, which cuts the same regions out of a share

An attachment, as shared by the add-in (format v2), is [name field, 256 bytes][file, F bytes].
The name field is right-aligned: [zero padding][name, UTF-8][2-byte length], so the name always
ends at byte 253. Every region below sits at a position that depends only on the public size F.
Standard library only.
"""

POLICY_VERSION = 3

NAME_FIELD = 256
NAME_END = 253                  # last byte of the name, inside the name field
NAME_TAIL = 8                   # name-field bytes 246..253: covers extensions up to 7 characters

HEAD = 1024                     # first bytes of the file: magic numbers, %PDF anywhere in here
TAIL = 4096                     # last bytes of the file: the ZIP end record and central directory
EOCD = 22                       # ZIP end-of-central-directory record without a comment
DIR_FITS = TAIL - EOCD          # largest central directory that is wholly inside the tail
ISO_OFFSET = 32769              # "CD001" of an ISO 9660 image
ISO_LEN = 5
LOCAL_FLAGS = 6                 # flags byte of the first ZIP local header (bit 0 = encrypted)
GAP = 24                        # zero bytes after each attachment's head and tail in the MPC
                                # input, longer than any pattern: no pattern contains a zero
                                # byte, so no window can match across padding or attachments

# Fixed positions, read once per attachment ("fixed" region, laid out position-major in the MPC).
FIXED = ([("name", NAME_FIELD - NAME_TAIL - 2 + k) for k in range(NAME_TAIL)]   # 246..253
         + [("head", k) for k in range(8)]
         + [("iso", k) for k in range(ISO_LEN)]
         + [("eocd", k) for k in range(EOCD)])

# --- Stage 2: magic numbers -----------------------------------------------------------------

# Matched exactly at offset 0. No signature is a prefix of another, so at most one matches.
OFFSET0 = [
    ("PE", [b"MZ"]),
    ("ELF", [b"\x7fELF"]),
    ("MACHO", [b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
               b"\xca\xfe\xba\xbe"]),                      # Mach-O, fat Mach-O / Java class
    ("LNK", [b"\x4c\x00\x00\x00\x01\x14\x02\x00"]),          # needs F >= 8 (it contains zeros)
    ("CAB", [b"MSCF"]),
    ("ZIP", [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"]),
    ("OLE", [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"]),
    ("RAR", [b"Rar!\x1a\x07"]),
    ("SEVENZ", [b"7z\xbc\xaf\x27\x1c"]),
    ("GZIP", [b"\x1f\x8b"]),
    ("RTF", [b"{\\rtf"]),
    ("ONENOTE", [b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"]),
    ("SCRIPT", [b"#!"]),
    ("IMAGE", [b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a"]),
]
LNK_MIN_SIZE = 8
EXEC_FAMILIES = ("PE", "ELF", "MACHO", "LNK")
PDF_MAGIC = b"%PDF"             # anywhere in the head (readers accept it in the first 1,024 bytes)
ISO_MAGIC = b"CD001"
ZIP_LOCAL = b"PK\x03\x04"

# Families as the rules see them: the offset-0 ones, PDF (only when nothing matched at offset 0:
# a ZIP holding a stored PDF is a ZIP), ISO, and NONE (no magic number at all).
FAMILIES = [f for f, _ in OFFSET0] + ["PDF", "ISO", "NONE"]
WARN_FAMILIES = ("OLE", "RAR", "SEVENZ", "GZIP", "SCRIPT")

# --- Stage 3: extensions ----------------------------------------------------------------------

TEXT = ("NONE", "SCRIPT")
EXTENSIONS = [
    # (extension with the dot, allowed families or None if blocked)
    (".pdf", ("PDF",)),
    (".docx", ("ZIP",)), (".xlsx", ("ZIP",)), (".pptx", ("ZIP",)), (".zip", ("ZIP",)),
    (".odt", ("ZIP",)), (".ods", ("ZIP",)), (".odp", ("ZIP",)), (".epub", ("ZIP",)),
    (".docm", ("ZIP",)), (".xlsm", ("ZIP",)), (".pptm", ("ZIP",)),
    (".doc", ("OLE",)), (".xls", ("OLE",)), (".ppt", ("OLE",)), (".msg", ("OLE",)),
    (".rar", ("RAR",)), (".7z", ("SEVENZ",)), (".gz", ("GZIP",)), (".tgz", ("GZIP",)),
    (".rtf", ("RTF",)),
    (".png", ("IMAGE",)), (".jpg", ("IMAGE",)), (".jpeg", ("IMAGE",)), (".gif", ("IMAGE",)),
    (".txt", TEXT), (".csv", TEXT), (".log", TEXT), (".md", TEXT), (".json", TEXT), (".xml", TEXT),
    (".html", TEXT), (".htm", TEXT), (".eml", TEXT), (".ics", TEXT), (".vcf", TEXT),
] + [(e, None) for e in (
    ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".msp", ".bat", ".cmd", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".iso", ".img", ".vhd", ".vhdx",
    ".jar", ".apk", ".cab", ".chm", ".reg", ".one", ".xll", ".sh")]
MACRO_EXTENSIONS = (".docm", ".xlsm", ".pptm")
TRAILING = (b".", b" ")         # Windows drops trailing dots and spaces from file names

# --- Stage 4: names in the ZIP central directory (scanned over the whole tail) ----------------

TAIL_PATTERNS = {
    "risky": [".exe", ".dll", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf",
              ".hta", ".lnk", ".msi", ".iso", ".img", ".jar", ".chm", ".reg", ".cpl"],
    "ambiguous": [".js", ".com", ".one"],      # also start harmless extensions: warn only
    "nested": [".zip", ".rar", ".7z", ".gz", ".cab"],
    "vba": ["vbaproject.bin"],
    "jar": ["meta-inf/manifest.mf", ".class"],
    "word": ["word/"], "xl": ["xl/"], "ppt": ["ppt/"],
}
CD_HEADER = b"PK\x01\x02"       # central directory entry; its flags are at +8 (bit 0 = encrypted)
CD_FLAGS = 8
EOCD_MAGIC = b"PK\x05\x06"
EOCD_SIZE_OFFSET = 12           # 4-byte directory size inside the end record
OFFICE = {"word": (".docx", ".docm"), "xl": (".xlsx", ".xlsm"), "ppt": (".pptx", ".pptm")}
NO_MACRO_TYPES = (".docx", ".xlsx", ".pptx")


def letter(c):
    return 0x41 <= c <= 0x5a or 0x61 <= c <= 0x7a


def pattern_bytes(p):
    return p.encode("latin-1") if isinstance(p, str) else p


def byte_matches(byte, pat, caseless):
    """One byte against one pattern byte. Caseless: letters ignore bit 5 (0x20), the only bit
    in which upper and lower case differ."""
    if caseless and letter(pat):
        return (byte & 0xdf) == (pat & 0xdf)
    return byte == pat


# --- Regions ----------------------------------------------------------------------------------

def regions(attachment):
    """Cuts the regions the checks read out of an attachment, given as bytes: the plaintext
    [name field][file], or one share of it (the same positions, since the size is public).

    Returns (size F, head, tail, fixed): head = HEAD bytes (zero-padded at the end), tail = TAIL
    bytes ending at the end of the file (zero-padded at the start), fixed = len(FIXED) bytes."""
    if len(attachment) < NAME_FIELD:
        raise ValueError("attachment shorter than its name field")
    name_field = attachment[:NAME_FIELD]
    data = attachment[NAME_FIELD:]
    size = len(data)
    head = bytes(data[:HEAD]).ljust(HEAD, b"\0")
    tail = bytes(data[-TAIL:] if size else b"").rjust(TAIL, b"\0")
    iso = bytes(data[ISO_OFFSET:ISO_OFFSET + ISO_LEN]) if size >= ISO_OFFSET + ISO_LEN else bytes(ISO_LEN)
    fixed = bytearray()
    for region, k in FIXED:
        if region == "name":
            fixed.append(name_field[k])
        elif region == "head":
            fixed.append(head[k])
        elif region == "iso":
            fixed.append(iso[k])
        else:
            fixed.append(tail[TAIL - EOCD + k])
    return size, head, tail, bytes(fixed)


def fixed_index(region, k):
    return FIXED.index((region, k))
