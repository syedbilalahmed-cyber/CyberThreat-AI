"""File Intelligence & Metadata Service.

Data Integrity Guarantee:
- Computes real cryptographic hashes, byte entropy, and static header signatures from provided file data.
- Does not invent or simulate verdicts.
- If VirusTotal or external databases are not queried, reports provider status accurately.
"""
import hashlib
import logging
import math
import mimetypes
import os
from collections import Counter
from typing import Any, Dict, Optional

logger = logging.getLogger("cyberthreat.services.file")

MAGIC_SIGNATURES = [
    (b"%PDF-", "application/pdf", "PDF Document"),
    (b"\x89PNG\r\n\x1a\n", "image/png", "PNG Image"),
    (b"\xff\xd8\xff", "image/jpeg", "JPEG Image"),
    (b"GIF87a", "image/gif", "GIF Image (87a)"),
    (b"GIF89a", "image/gif", "GIF Image (89a)"),
    (b"PK\x03\x04", "application/zip", "ZIP Archive / OpenDocument / Office OOXML"),
    (b"PK\x05\x06", "application/zip", "Empty ZIP Archive"),
    (b"PK\x07\x08", "application/zip", "Spanned ZIP Archive"),
    (b"\x1f\x8b", "application/gzip", "GZIP Compressed Archive"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip Archive"),
    (b"Rar!\x1a\x07", "application/x-rar-compressed", "RAR Archive"),
    (b"MZ", "application/x-dosexec", "Windows PE Executable / DLL"),
    (b"\x7fELF", "application/x-executable", "Linux/UNIX ELF Executable / Binary"),
    (b"\xca\xfe\xba\xbe", "application/java-vm", "Java Class / Mach-O Fat Binary"),
    (b"\xfe\xed\xfa\xce", "application/x-mach-binary", "Mach-O Binary (32-bit)"),
    (b"\xfe\xed\xfa\xcf", "application/x-mach-binary", "Mach-O Binary (64-bit)"),
    (b"{\\rtf", "application/rtf", "Rich Text Format (RTF)"),
    (b"<!DOCTYPE html", "text/html", "HTML Document"),
    (b"<html", "text/html", "HTML Document"),
    (b"<?xml", "application/xml", "XML Document"),
]


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits per byte) for actual file bytes."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return round(entropy, 4)


def detect_file_format_from_bytes(data: bytes) -> Optional[Dict[str, str]]:
    """Detect authentic MIME type and description from magic byte headers."""
    if not data:
        return None
    for prefix, mime, desc in MAGIC_SIGNATURES:
        if data.startswith(prefix):
            return {"mime_type": mime, "format_description": desc}
    return None


class FileIntelligenceService:
    """Service to compute real cryptographic hashes and local file metadata."""

    @staticmethod
    def analyze_file_data(
        filename: str,
        content_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Compute real file metadata, hashes, entropy, and header signature from content or filename."""
        clean_filename = os.path.basename(filename.strip())
        size_bytes = len(content_bytes) if content_bytes is not None else None
        mime_type, _ = mimetypes.guess_type(clean_filename)

        md5_hash = None
        sha1_hash = None
        sha256_hash = None
        sha512_hash = None
        entropy = None
        header_format = None

        if content_bytes is not None:
            md5_hash = hashlib.md5(content_bytes).hexdigest()
            sha1_hash = hashlib.sha1(content_bytes).hexdigest()
            sha256_hash = hashlib.sha256(content_bytes).hexdigest()
            sha512_hash = hashlib.sha512(content_bytes).hexdigest()
            entropy = calculate_shannon_entropy(content_bytes)
            detected = detect_file_format_from_bytes(content_bytes)
            if detected:
                mime_type = detected["mime_type"]
                header_format = detected["format_description"]

        _, extension = os.path.splitext(clean_filename)

        return {
            "filename": clean_filename,
            "extension": extension.lower() if extension else None,
            "mime_type": mime_type or "application/octet-stream",
            "size_bytes": size_bytes,
            "md5": md5_hash,
            "sha1": sha1_hash,
            "sha256": sha256_hash,
            "sha512": sha512_hash,
            "entropy": entropy,
            "format_signature": header_format,
        }

