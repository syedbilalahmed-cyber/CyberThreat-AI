"""Target classification utility for identifying indicator types."""
import ipaddress
import re
from typing import Literal, Optional
from urllib.parse import urlparse

TargetType = Literal["URL", "DOMAIN", "IP", "FILE", "HASH"]

HASH_PATTERNS = {
    "MD5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "SHA1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "SHA256": re.compile(r"^[a-fA-F0-9]{64}$"),
}

COMMON_FILE_EXTENSIONS = {
    ".exe", ".dll", ".pdf", ".docx", ".xlsx", ".pptx", ".zip", ".tar",
    ".gz", ".7z", ".rar", ".bin", ".elf", ".sh", ".bat", ".ps1", ".vbs",
    ".js", ".apk", ".dmg", ".iso", ".img", ".sys", ".drv", ".jar", ".py"
}


def detect_target_type(target: str, hint: Optional[str] = None) -> TargetType:
    """Classify the target string into one of: 'URL', 'DOMAIN', 'IP', 'FILE', 'HASH'.
    
    If an explicit valid hint is provided and compatible, respects the hint.
    Otherwise automatically infers the most accurate indicator type.
    """
    clean = target.strip()
    if not clean:
        return "URL"

    # Normalize hint if present
    normalized_hint = hint.strip().upper() if hint else None
    if normalized_hint in ("URL", "DOMAIN", "IP", "FILE", "HASH"):
        return normalized_hint  # type: ignore

    # 1. Check for cryptographic hash (MD5, SHA1, SHA256)
    for algo, pattern in HASH_PATTERNS.items():
        if pattern.match(clean):
            return "HASH"

    # 2. Check for explicit IP address (IPv4 or IPv6)
    try:
        # Strip brackets if IPv6
        ip_candidate = clean.strip("[]")
        if ":" in ip_candidate and not ip_candidate.startswith("http"):
            # Check if port is appended e.g. 192.168.1.1:8080
            if "." in ip_candidate and ":" in ip_candidate:
                ip_candidate = ip_candidate.split(":")[0]
        ipaddress.ip_address(ip_candidate)
        return "IP"
    except ValueError:
        pass

    # 3. Check for File pattern (extension check without protocol)
    if "://" not in clean and not clean.startswith("/"):
        lower_clean = clean.lower()
        for ext in COMMON_FILE_EXTENSIONS:
            if lower_clean.endswith(ext):
                return "FILE"

    # 4. Check for URL structure (scheme, paths, query params)
    if clean.startswith("http://") or clean.startswith("https://") or "/" in clean or "?" in clean:
        return "URL"

    # 5. Check if it's a domain name (e.g. example.com, test.co.uk)
    # A domain has dots, alphanumeric + hyphen, no slashes
    if "." in clean and not clean.endswith("."):
        parts = clean.split(".")
        if all(re.match(r"^[a-zA-Z0-9\-]+$", p) for p in parts if p):
            return "DOMAIN"

    return "URL"
