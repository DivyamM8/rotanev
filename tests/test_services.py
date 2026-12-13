import hashlib
import io
import zipfile

import pytest

from rotanev.services import filetype, hashing, vault


def test_multihasher_matches_hashlib():
    data = b"evidence" * 100_000
    d = hashing.hash_fileobj(io.BytesIO(data), chunk_size=4096)
    assert d.sha256 == hashlib.sha256(data).hexdigest()
    assert d.md5 == hashlib.md5(data).hexdigest()
    assert d.size == len(data)


@pytest.mark.parametrize("head, label, category", [
    (b"\xff\xd8\xff\xe1" + b"\x00" * 20, "JPEG image", "image"),
    (b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, "PNG image", "image"),
    (b"%PDF-1.7\n", "PDF document", "document"),
    (b"RIFF\x00\x00\x00\x00WAVEfmt ", "WAV audio", "audio"),
    (b"RIFF\x00\x00\x00\x00AVI LIST", "AVI video", "video"),
    (b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00", "MPEG-4 video", "video"),
    (b"\x00\x00\x00\x18ftypqt  \x00\x00\x00\x00", "QuickTime video", "video"),
    (b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00", "HEIC image", "image"),
    (b"ID3\x04\x00", "MP3 audio", "audio"),
    (b"Meeting notes, plain text.\n", "Plain text", "document"),
    (b"\x00\x01\x02\x03\x04", "Unknown binary data", "other"),
])
def test_sniff_signatures(tmp_path, head, label, category):
    p = tmp_path / "sample"
    p.write_bytes(head)
    ft = filetype.sniff(p)
    assert (ft.label, ft.category) == (label, category)


def test_sniff_docx(tmp_path):
    p = tmp_path / "report.docx"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<doc/>")
    assert filetype.sniff(p).label == "Word document (DOCX)"


def test_extension_mismatch():
    jpeg = filetype._SIGNATURES[0][2]
    assert filetype.extension_matches("IMG_001.JPG", jpeg) is True
    assert filetype.extension_matches("invoice.pdf", jpeg) is False
    assert filetype.extension_matches("blob", filetype.UNKNOWN) is None


@pytest.mark.parametrize("raw, expected", [
    ("../../etc/passwd", "passwd"),
    ("C:\\Users\\x\\photo 1.jpg", "photo 1.jpg"),
    ("<script>.png", "_script_.png"),
    ("...", "evidence.bin"),
])
def test_safe_filename(raw, expected):
    assert vault.safe_filename(raw) == expected


def test_store_stream_rejects_truncated(tmp_path):
    (tmp_path / "v").mkdir(); (tmp_path / "t").mkdir()
    with pytest.raises(vault.IntakeError, match="incomplete"):
        vault.store_stream(io.BytesIO(b"abc"), vault_dir=tmp_path / "v", tmp_dir=tmp_path / "t",
                           case_id=1, filename="a.bin", expected_size=10, max_bytes=100)
    assert not any((tmp_path / "t").iterdir()), "temp file must be cleaned up"
    assert not any((tmp_path / "v").iterdir()), "nothing may reach the vault"


def test_store_stream_size_cap(tmp_path):
    (tmp_path / "v").mkdir(); (tmp_path / "t").mkdir()
    with pytest.raises(vault.IntakeError, match="maximum"):
        vault.store_stream(io.BytesIO(b"x" * 50), vault_dir=tmp_path / "v", tmp_dir=tmp_path / "t",
                           case_id=1, filename="a.bin", expected_size=None, max_bytes=10, chunk_size=8)


def test_resolve_blocks_escape(tmp_path):
    with pytest.raises(vault.IntakeError):
        vault.resolve(tmp_path, "../outside")


@pytest.mark.parametrize("value, expected", [
    (True, "yes"),
    (False, "no"),
    (None, "—"),
    ("", "—"),
    ([], "none"),
    (["alice", "bob"], "alice, bob"),
    ({"exiftool": "13.55", "ffprobe": "8.1.4"}, "exiftool: 13.55, ffprobe: 8.1.4"),
    ({"from": "Old title", "to": "New title"}, "Old title → New title"),
    ({"title": {"from": "a", "to": "b"}}, "title: a → b"),
    ({"from": [], "to": ["bob"]}, "none → bob"),
    (30721, "30721"),
])
def test_fmt_detail(value, expected):
    from rotanev.utils import fmt_detail
    assert fmt_detail(value) == expected
