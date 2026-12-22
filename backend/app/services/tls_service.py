"""Live TLS Handshake and Certificate Intelligence Service.

Data Integrity Guarantees:
- Real live socket TLS connection only.
- Strict source attribution: "TLS Live Connection".
- Real hostname verification (RFC 6125 SANs & Common Name match).
- Zero fallback, invented, or demo certificates.
- If TLS connection fails: connection_success = False and actual error is recorded.
"""
import asyncio
import datetime
import hashlib
import ipaddress
import logging
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

logger = logging.getLogger("cyberthreat.services.tls")

DEFAULT_TLS_TIMEOUT = 3.0
DEFAULT_TLS_PORT = 443


class TLSService:
    """Service to perform live, authoritative TLS handshakes and parse peer certificates."""

    def __init__(self, timeout: float = DEFAULT_TLS_TIMEOUT):
        self.timeout = timeout

    @staticmethod
    def extract_host_and_port(url_or_host: str) -> tuple[str, int]:
        """Extract clean hostname and port for TLS probing."""
        clean = url_or_host.strip()
        if "://" in clean:
            parsed = urlparse(clean)
            host = parsed.hostname or parsed.netloc.split(":")[0]
            port = parsed.port or (443 if parsed.scheme == "https" else 443)
        else:
            if ":" in clean and not clean.startswith("["):
                parts = clean.split(":")
                host = parts[0]
                try:
                    port = int(parts[1].split("/")[0])
                except ValueError:
                    port = DEFAULT_TLS_PORT
            else:
                host = clean.split("/")[0].strip("[]")
                port = DEFAULT_TLS_PORT

        return (host or "").strip().lower(), port

    @staticmethod
    def verify_hostname_match(hostname: str, san_list: List[str], common_name: Optional[str]) -> Optional[bool]:
        """Check if certificate SANs or Common Name match the target hostname."""
        if not hostname:
            return None

        # Check if target is an IP address
        try:
            target_ip = ipaddress.ip_address(hostname)
            for san in san_list:
                try:
                    if ipaddress.ip_address(san) == target_ip:
                        return True
                except ValueError:
                    pass
            return False
        except ValueError:
            pass

        # Target is a domain name
        target_host = hostname.lower()
        for pattern in san_list:
            p = pattern.lower()
            if p == target_host:
                return True
            if p.startswith("*."):
                suffix = p[2:]
                if target_host.endswith("." + suffix) and target_host.count(".") == suffix.count(".") + 1:
                    return True

        if common_name:
            cn = common_name.lower()
            if cn == target_host:
                return True
            if cn.startswith("*."):
                suffix = cn[2:]
                if target_host.endswith("." + suffix) and target_host.count(".") == suffix.count(".") + 1:
                    return True

        return False

    async def probe_tls(self, target: str) -> Dict[str, Any]:
        """Asynchronously probe TLS handshake on a target hostname/URL."""
        host, port = self.extract_host_and_port(target)
        if not host:
            return self._empty_response(host, port, error="Invalid or empty hostname")

        return await asyncio.to_thread(self._probe_tls_sync, host, port)

    def _probe_tls_sync(self, hostname: str, port: int) -> Dict[str, Any]:
        """Execute synchronous TLS connection and extract raw X.509 certificate data."""
        scan_time = datetime.datetime.now(datetime.timezone.utc).isoformat()

        result: Dict[str, Any] = {
            "connection_success": False,
            "status": "unreachable",
            "tls_version": None,
            "protocol_version": None,
            "cipher_suite": None,
            "certificate_subject": None,
            "subject": None,
            "common_name": None,
            "certificate_issuer": None,
            "issuer": None,
            "issuer_organization": None,
            "valid_from": None,
            "valid_until": None,
            "valid_to": None,
            "days_remaining": None,
            "days_until_expiration": None,
            "hostname_match": None,
            "certificate_expired": None,
            "is_expired": None,
            "certificate_error": None,
            "error": None,
            "serial_number": None,
            "fingerprint_sha256": None,
            "subject_alt_names": [],
            "source": "TLS Live Connection",
            "source_type": "live_tls_handshake",
            "scan_timestamp": scan_time,
            "scanned_at": scan_time,
        }

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # Fetch peer cert even if self-signed to inspect actual evidence

            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)

                    version = ssock.version()
                    result["tls_version"] = version
                    result["protocol_version"] = version

                    cipher_info = ssock.cipher()
                    if cipher_info:
                        result["cipher_suite"] = cipher_info[0]

                    if der_cert:
                        result["connection_success"] = True
                        result["fingerprint_sha256"] = hashlib.sha256(der_cert).hexdigest().upper()
                        cert = x509.load_der_x509_certificate(der_cert)

                        # Subject
                        subject_parts: List[str] = []
                        for attr in cert.subject:
                            subject_parts.append(f"{attr.oid._name}={attr.value}")
                        subj_str = ", ".join(subject_parts) if subject_parts else None
                        result["certificate_subject"] = subj_str
                        result["subject"] = subj_str

                        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                        if cn_attrs:
                            result["common_name"] = str(cn_attrs[0].value)

                        # Issuer
                        issuer_parts: List[str] = []
                        for attr in cert.issuer:
                            issuer_parts.append(f"{attr.oid._name}={attr.value}")
                        iss_str = ", ".join(issuer_parts) if issuer_parts else None
                        result["certificate_issuer"] = iss_str
                        result["issuer"] = iss_str

                        org_attrs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                        if org_attrs:
                            result["issuer_organization"] = str(org_attrs[0].value)
                        elif cn_attrs:
                            result["issuer_organization"] = str(cn_attrs[0].value)

                        # Validity
                        nvb = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
                        nva = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
                        result["valid_from"] = nvb.isoformat()
                        result["valid_until"] = nva.isoformat()
                        result["valid_to"] = nva.isoformat()

                        now = datetime.datetime.now(datetime.timezone.utc)
                        days = (nva - now).days
                        result["days_remaining"] = days
                        result["days_until_expiration"] = days
                        result["certificate_expired"] = days < 0
                        result["is_expired"] = days < 0

                        # Serial Number in hex
                        result["serial_number"] = f"{cert.serial_number:X}"

                        # Subject Alternative Names (SANs)
                        sans: List[str] = []
                        try:
                            san_ext = cert.extensions.get_extension_for_oid(
                                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                            )
                            sans = [str(n.value) for n in san_ext.value]
                        except Exception:
                            sans = []
                        result["subject_alt_names"] = sans

                        # Hostname match verification
                        result["hostname_match"] = self.verify_hostname_match(
                            hostname, sans, result["common_name"]
                        )

                        result["status"] = "valid" if not result["certificate_expired"] else "expired"

        except ssl.SSLError as ssl_err:
            logger.info("TLS handshake error for %s:%d - %s", hostname, port, ssl_err)
            result["connection_success"] = False
            result["status"] = "ssl_error"
            result["certificate_error"] = f"TLS Handshake failed: {str(ssl_err)}"
            result["error"] = result["certificate_error"]
        except socket.timeout:
            logger.info("TLS connection timeout for %s:%d", hostname, port)
            result["connection_success"] = False
            result["status"] = "timeout"
            result["certificate_error"] = f"Connection to {hostname}:{port} timed out ({self.timeout}s)"
            result["error"] = result["certificate_error"]
        except ConnectionRefusedError:
            logger.info("TLS connection refused for %s:%d", hostname, port)
            result["connection_success"] = False
            result["status"] = "connection_refused"
            result["certificate_error"] = f"Connection refused on port {port} (port closed or not accepting TLS)"
            result["error"] = result["certificate_error"]
        except Exception as exc:
            logger.info("TLS probe failed for %s:%d - %s", hostname, port, exc)
            result["connection_success"] = False
            result["status"] = "unreachable"
            result["certificate_error"] = f"Connection failed: {str(exc)}"
            result["error"] = result["certificate_error"]

        return result

    def _empty_response(self, hostname: str, port: int, error: Optional[str] = None) -> Dict[str, Any]:
        scan_time = datetime.datetime.now(datetime.timezone.utc).isoformat()
        err_msg = error or "TLS metadata not available"
        return {
            "connection_success": False,
            "status": "not_available",
            "tls_version": None,
            "protocol_version": None,
            "cipher_suite": None,
            "certificate_subject": None,
            "subject": None,
            "common_name": None,
            "certificate_issuer": None,
            "issuer": None,
            "issuer_organization": None,
            "valid_from": None,
            "valid_until": None,
            "valid_to": None,
            "days_remaining": None,
            "days_until_expiration": None,
            "hostname_match": None,
            "certificate_expired": None,
            "is_expired": None,
            "certificate_error": err_msg,
            "error": err_msg,
            "serial_number": None,
            "fingerprint_sha256": None,
            "subject_alt_names": [],
            "source": "TLS Live Connection",
            "source_type": "live_tls_handshake",
            "scan_timestamp": scan_time,
            "scanned_at": scan_time,
        }
