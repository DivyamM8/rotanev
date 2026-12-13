"""Identify a file's real type from its content ("magic bytes").

A file's extension is just part of its name and is trivially changed; suspects
rename files to hide them (e.g. a video saved as ``invoice.pdf``). Rotanev
always records the type detected from the bytes, independently of ExifTool, so
an extension mismatch can be flagged even on a machine without ExifTool.
"""
import zipfile
from dataclasses import dataclass
from pathlib import Path

IMAGE, VIDEO, AUDIO, DOCUMENT, OTHER = "image", "video", "audio", "document", "other"


@dataclass(frozen=True)
class FileType:
    label: str  # human-readable, e.g. "JPEG image"
    mime: str
    category: str  # image / video / audio / document / other
    extensions: tuple[str, ...]  # extensions considered correct for this type


UNKNOWN = FileType("Unknown binary data", "application/octet-stream", OTHER, ())
TEXT = FileType("Plain text", "text/plain", DOCUMENT, (".txt", ".log", ".csv", ".md", ".json", ".xml", ".html", ".htm"))

# ISO base media (MP4 family) "ftyp" brands → type
_FTYP_BRANDS = {
    "heic": FileType("HEIC image", "image/heic", IMAGE, (".heic", ".heif")),
    "heix": FileType("HEIC image", "image/heic", IMAGE, (".heic", ".heif")),
    "mif1": FileType("HEIF image", "image/heif", IMAGE, (".heif", ".heic")),
    "avif": FileType("AVIF image", "image/avif", IMAGE, (".avif",)),
    "qt  ": FileType("QuickTime video", "video/quicktime", VIDEO, (".mov", ".qt")),
    "M4A ": FileType("MPEG-4 audio", "audio/mp4", AUDIO, (".m4a", ".mp4")),
    "M4B ": FileType("MPEG-4 audiobook", "audio/mp4", AUDIO, (".m4b", ".m4a")),
    "3gp4": FileType("3GPP video", "video/3gpp", VIDEO, (".3gp",)),
    "3gp5": FileType("3GPP video", "video/3gpp", VIDEO, (".3gp",)),
}
_MP4 = FileType("MPEG-4 video", "video/mp4", VIDEO, (".mp4", ".m4v"))

_OOXML = {
    "word/": FileType("Word document (DOCX)", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", DOCUMENT, (".docx", ".docm")),
    "xl/": FileType("Excel workbook (XLSX)", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", DOCUMENT, (".xlsx", ".xlsm")),
    "ppt/": FileType("PowerPoint presentation (PPTX)", "application/vnd.openxmlformats-officedocument.presentationml.presentation", DOCUMENT, (".pptx", ".pptm")),
}
_ODF = FileType("OpenDocument file", "application/vnd.oasis.opendocument", DOCUMENT, (".odt", ".ods", ".odp"))
_ZIP = FileType("ZIP archive", "application/zip", OTHER, (".zip",))

# (offset, signature, type) — checked in order
_SIGNATURES: list[tuple[int, bytes, FileType]] = [
    (0, b"\xff\xd8\xff", FileType("JPEG image", "image/jpeg", IMAGE, (".jpg", ".jpeg", ".jpe", ".jfif"))),
    (0, b"\x89PNG\r\n\x1a\n", FileType("PNG image", "image/png", IMAGE, (".png",))),
    (0, b"GIF87a", FileType("GIF image", "image/gif", IMAGE, (".gif",))),
    (0, b"GIF89a", FileType("GIF image", "image/gif", IMAGE, (".gif",))),
    (0, b"II*\x00", FileType("TIFF image", "image/tiff", IMAGE, (".tif", ".tiff", ".dng", ".nef", ".cr2", ".arw"))),
    (0, b"MM\x00*", FileType("TIFF image", "image/tiff", IMAGE, (".tif", ".tiff", ".dng", ".nef", ".cr2", ".arw"))),
    (0, b"BM", FileType("Bitmap image", "image/bmp", IMAGE, (".bmp",))),
    (0, b"%PDF-", FileType("PDF document", "application/pdf", DOCUMENT, (".pdf",))),
    (0, b"{\\rtf", FileType("Rich Text document", "application/rtf", DOCUMENT, (".rtf",))),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", FileType("Legacy Office document (OLE)", "application/x-ole-storage", DOCUMENT, (".doc", ".xls", ".ppt", ".msg"))),
    (0, b"ID3", FileType("MP3 audio", "audio/mpeg", AUDIO, (".mp3",))),
    (0, b"fLaC", FileType("FLAC audio", "audio/flac", AUDIO, (".flac",))),
    (0, b"OggS", FileType("Ogg media", "audio/ogg", AUDIO, (".ogg", ".oga", ".opus", ".ogv"))),
    (0, b"#!AMR", FileType("AMR audio", "audio/amr", AUDIO, (".amr",))),
    (0, b"\x1a\x45\xdf\xa3", FileType("Matroska / WebM video", "video/x-matroska", VIDEO, (".mkv", ".webm", ".mka"))),
    (0, b"\x00\x00\x01\xba", FileType("MPEG program stream", "video/mpeg", VIDEO, (".mpg", ".mpeg", ".vob"))),
    (0, b"FLV", FileType("Flash video", "video/x-flv", VIDEO, (".flv",))),
]


def _sniff_riff(head: bytes) -> FileType | None:
    kind = head[8:12]
    if kind == b"WAVE":
        return FileType("WAV audio", "audio/wav", AUDIO, (".wav",))
    if kind == b"AVI ":
        return FileType("AVI video", "video/x-msvideo", VIDEO, (".avi",))
    if kind == b"WEBP":
        return FileType("WebP image", "image/webp", IMAGE, (".webp",))
    return None


def _sniff_ftyp(head: bytes) -> FileType:
    brand = head[8:12].decode("latin-1")
    return _FTYP_BRANDS.get(brand, _MP4)


def _sniff_zip(path: Path) -> FileType:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError):
        return _ZIP
    if "mimetype" in names:
        return _ODF
    for prefix, ftype in _OOXML.items():
        if any(n.startswith(prefix) for n in names):
            return ftype
    return _ZIP


def _looks_like_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # a multi-byte character may be cut at the end of the sample
        if exc.start < len(head) - 4:
            return False
    return True


def sniff(path: str | Path) -> FileType:
    path = Path(path)
    with open(path, "rb") as fh:
        head = fh.read(4096)

    for offset, sig, ftype in _SIGNATURES:
        if head[offset : offset + len(sig)] == sig:
            return ftype
    if head[:4] == b"RIFF" and (riff := _sniff_riff(head)):
        return riff
    if head[4:8] == b"ftyp":
        return _sniff_ftyp(head)
    if head[:4] == b"PK\x03\x04":
        return _sniff_zip(path)
    # MP3 without an ID3 tag starts with an MPEG frame sync
    if len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0:
        return FileType("MP3 audio", "audio/mpeg", AUDIO, (".mp3",))
    if _looks_like_text(head):
        return TEXT
    return UNKNOWN


def extension_matches(filename: str, ftype: FileType) -> bool | None:
    """True/False if we can judge, None when the detected type is unknown."""
    if not ftype.extensions:
        return None
    return Path(filename).suffix.lower() in ftype.extensions
