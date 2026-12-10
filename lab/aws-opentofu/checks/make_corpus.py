#!/usr/bin/env python3
"""Test attachments for the stage 2-4 checks, with the verdict each should get (policies 1 and 2).

    make_corpus.py DIR     writes DIR/<case>.att (plaintext [name field][file]) and DIR/expected.json

The files are built here with the standard library (zipfile, gzip) so the tests don't depend on
other programs; their layout follows the real formats closely enough for these checks: the
magic numbers, ZIP local headers, central directory and end record are the real ones.
"""
import gzip
import io
import json
import os
import random
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from checks_ref import name_field  # noqa: E402

PDF = (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] "
       b"/Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
EXE = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + bytes(46) + b"\x80\x00\x00\x00" + bytes(64) + b"PE\0\0" + bytes(300)
PNG = b"\x89PNG\r\n\x1a\n" + bytes.fromhex("0000000d49484452000000010000000108060000001f15c489") + bytes(40)
RNG = random.Random(2026)


def noise(n):
    """Deterministic bytes with no zero and no '%' (so they hold no pattern or PDF marker by chance)."""
    return bytes(RNG.choice([c for c in range(1, 256) if c != 0x25]) for _ in range(n))


OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504) + b"Root Entry".ljust(64, b"\0") + bytes(2000)


def zip_bytes(entries, comment=b"", encrypt_first=False, stored=False):
    """entries: list of (name, data). encrypt_first sets the encrypted flag on the first entry
    only in the central directory (the local header copy stays clear) to test the directory scan."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        z.comment = comment
    data = bytearray(buf.getvalue())
    if encrypt_first:
        cd = data.index(b"PK\x01\x02")
        data[cd + 8] |= 1
    return bytes(data)


def encrypted_zip(entries):
    """A traditional ("ZipCrypto") password-protected ZIP: flag bit 0 set in the local headers
    and the directory, contents scrambled. The contents here are random bytes, which is all the
    checks see of real encrypted data."""
    out, cd = bytearray(), bytearray()
    for name, data in entries:
        n = name.encode()
        body = noise(12 + len(data))
        crc = zlib.crc32(data)
        local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 1, 0, 0, 0, crc, len(body), len(data), len(n), 0)
        cd += struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 1, 0, 0, 0, crc, len(body), len(data),
                          len(n), 0, 0, 0, 0, 0, len(out)) + n
        out += local + n + body
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(entries), len(entries), len(cd), len(out), 0)
    return bytes(out + cd + eocd)


def docx(extra=()):
    return zip_bytes([("[Content_Types].xml", "<Types/>"), ("_rels/.rels", "<Relationships/>"),
                      ("word/document.xml", "<w:document>hello</w:document>"),
                      ("docProps/app.xml", "<Properties/>")] + list(extra))


def xlsx():
    return zip_bytes([("[Content_Types].xml", "<Types/>"), ("xl/workbook.xml", "<workbook/>"),
                      ("xl/worksheets/sheet1.xml", "<worksheet/>")])


def pptx():
    return zip_bytes([("[Content_Types].xml", "<Types/>"), ("ppt/presentation.xml", "<p/>"),
                      ("ppt/slides/slide1.xml", "<sld/>")])


def odt():
    return zip_bytes([("mimetype", "application/vnd.oasis.opendocument.text"), ("content.xml", "<office/>"),
                      ("META-INF/manifest.xml", "<manifest/>")])


def jar():
    return zip_bytes([("META-INF/MANIFEST.MF", "Main-Class: Evil\n"), ("Evil.class", b"\xca\xfe\xba\xbe" + bytes(40))])


def big_zip():
    return zip_bytes([("folder/document-%04d-with-a-long-name.txt" % i, "x") for i in range(80)])


CASES = [
    # (case, attachment name, file bytes, expected verdict)
    ("pdf", "report.pdf", PDF, "pass"),
    ("pdf_upper", "REPORT.PDF", PDF, "pass"),
    ("pdf_junk_prefix", "report.pdf", noise(300) + PDF, "pass"),
    ("docx", "letter.docx", docx(), "pass"),
    ("xlsx", "budget.xlsx", xlsx(), "pass"),
    ("pptx", "talk.pptx", pptx(), "pass"),
    ("odt", "notes.odt", odt(), "pass"),
    ("png_as_jpg", "photo.jpg", PNG, "pass"),
    ("txt", "notes.txt", b"just some text\n", "pass"),
    ("unknown_no_magic", "notes.log2", b"plain text\n", "pass"),
    ("empty", "empty.txt", b"", "pass"),
    ("zip_json", "data.zip", zip_bytes([("data.json", "{}"), ("readme.md", "hi")]), "warn"),
    ("zip_stored_pdf", "papers.zip", zip_bytes([("paper.pdf", PDF)], stored=True), "pass"),
    ("docm", "macro.docm", docx([("word/vbaProject.bin", b"\xd0\xcf\x11\xe0" + bytes(60))]), "warn"),
    ("doc", "old.doc", OLE, "warn"),
    ("rar", "files.rar", b"Rar!\x1a\x07\x01\x00" + noise(100), "warn"),
    ("gzip_as_xyz", "data.xyz", gzip.compress(b"hello"), "warn"),
    ("zip_in_zip", "outer.zip", zip_bytes([("inner.zip", zip_bytes([("a.txt", "a")]))]), "warn"),
    ("zip_comment", "comment.zip", zip_bytes([("a.txt", "a")], comment=b"made by a tool"), "warn"),
    ("zip_big_dir", "many.zip", big_zip(), "warn"),
    ("locked_zip_pdf", "locked.zip", encrypted_zip([("report.pdf", PDF)]), "warn"),
    ("exe_as_pdf", "invoice.pdf", EXE, "remove"),
    ("double_ext", "invoice.pdf.exe", EXE, "remove"),
    ("rlo_exe", "invoice‮fdp.exe", EXE, "remove"),
    ("trailing_dot", "a.exe.", EXE, "remove"),
    ("trailing_space", "invoice.pdf ", PDF, "remove"),
    ("exe_unknown_ext", "data.xyz", EXE, "remove"),
    ("docx_with_vba", "letter.docx", docx([("word/vbaProject.bin", bytes(64))]), "remove"),
    ("jar_as_docx", "invoice.docx", jar(), "remove"),
    ("zip_with_exe", "files.zip", zip_bytes([("setup.exe", EXE)]), "remove"),
    ("zip_with_exe_upper", "files.zip", zip_bytes([("SETUP.EXE", EXE)]), "remove"),
    ("locked_zip_zip", "locked.zip", encrypted_zip([("inner.zip", b"x" * 50)]), "remove"),
    ("cd_flag_only", "files.zip", zip_bytes([("a.zip", "x")], encrypt_first=True), "remove"),
    ("pdf_with_zip", "report.pdf", PDF + zip_bytes([("a.txt", "a")]), "remove"),
    ("zip_as_pdf", "report.pdf", zip_bytes([("paper.pdf", PDF)], stored=True), "remove"),
    ("iso", "disk.iso", bytes(32769) + b"CD001" + bytes(2000), "remove"),
    ("iso_as_txt", "disk.txt", bytes(32769) + b"CD001" + bytes(2000), "remove"),
    ("lnk", "shortcut.lnk", b"\x4c\x00\x00\x00\x01\x14\x02\x00" + bytes(100), "remove"),
    ("lnk_as_txt", "readme.txt", b"\x4c\x00\x00\x00\x01\x14\x02\x00" + bytes(100), "remove"),
    ("onenote", "notes.one", b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d" + bytes(100), "remove"),
    ("elf_as_png", "cat.png", b"\x7fELF" + bytes(100), "remove"),
    ("js", "run.js", b"WScript.Echo(1)", "remove"),
    ("script_as_txt", "notes.txt", b"#!/bin/sh\necho hi\n", "warn"),
    ("tiny_l", "tiny.txt", b"L\x00", "pass"),
]


def corpus():
    """[(case, plaintext attachment, expected)]."""
    return [(case, name_field(name) + data, expected) for case, name, data, expected in CASES]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__)
        return 2
    os.makedirs(argv[0], exist_ok=True)
    expected = {}
    for case, att, verdict in corpus():
        with open(os.path.join(argv[0], case + ".att"), "wb") as f:
            f.write(att)
        expected[case] = verdict
    with open(os.path.join(argv[0], "expected.json"), "w") as f:
        json.dump(expected, f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
