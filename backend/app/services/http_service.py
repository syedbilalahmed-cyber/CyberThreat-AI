"""Live HTTP Connection and Security Headers Probe Service.

Data Integrity Guarantees:
- Real live HTTP requests only.
- Strict source attribution: "HTTP Live Response".
- Accurate redirect tracking from client history.
- Real security header inspection (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
- If absent, headers report None ("Not available"); never assumed or invented.
- If request fails or times out, actual error state is returned.
"""
import asyncio
import datetime
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("cyberthreat.services.http")

DEFAULT_HTTP_TIMEOUT = 3.5

SECURITY_HEADER_KEYS = {
    "strict-transport-security": "strict_transport_security",
    "content-security-policy": "content_security_policy",
    "x-frame-options": "x_frame_options",
    "x-content-type-options": "x_content_type_options",
    "referrer-policy": "referrer_policy",
    "permissions-policy": "permissions_policy",
    "cross-origin-opener-policy": "cross_origin_opener_policy",
}


class HTTPProbeService:
    """Service to perform live HTTP requests and collect real response headers."""

    def __init__(self, timeout: float = DEFAULT_HTTP_TIMEOUT):
        self.timeout = timeout

    @staticmethod
    def normalize_target_url(url: str) -> str:
        """Ensure standard URL format for HTTP client."""
        clean = url.strip()
        if "://" not in clean:
            clean = f"http://{clean}"
        return clean

    async def probe_http(self, url: str) -> Dict[str, Any]:
        """Perform live HTTP request to observe server banner, redirects, and security headers."""
        target_url = self.normalize_target_url(url)
        scan_time = datetime.datetime.now(datetime.timezone.utc).isoformat()

        result: Dict[str, Any] = {
            "initial_url": target_url,
            "final_url": None,
            "status": "unreachable",
            "status_code": None,
            "status_text": None,
            "redirect_count": 0,
            "redirect_chain": [],
            "server": None,
            "content_type": None,
            "content_length": None,
            "response_time_ms": None,
            "hsts": None,
            "csp": None,
            "x_frame_options": None,
            "x_content_type_options": None,
            "referrer_policy": None,
            "security_headers": {
                "strict_transport_security": None,
                "content_security_policy": None,
                "x_frame_options": None,
                "x_content_type_options": None,
                "referrer_policy": None,
                "permissions_policy": None,
                "cross_origin_opener_policy": None,
            },
            "headers_present_count": 0,
            "headers_missing_count": len(SECURITY_HEADER_KEYS),
            "timeout_or_error": None,
            "error": None,
            "source": "HTTP Live Response",
            "source_type": "live_http_probe",
            "scan_timestamp": scan_time,
            "scanned_at": scan_time,
        }

        start_time = time.perf_counter()
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/128.0.0.0 Safari/537.36 CyberThreat-LiveProbe/1.0"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=True,
                verify=False,
            ) as client:
                resp = await client.get(target_url, headers=headers)
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

                result["status"] = "reachable"
                result["status_code"] = resp.status_code
                result["status_text"] = resp.reason_phrase
                result["final_url"] = str(resp.url)
                result["response_time_ms"] = elapsed_ms

                # Redirect tracking
                if resp.history:
                    result["redirect_count"] = len(resp.history)
                    result["redirect_chain"] = [str(r.url) for r in resp.history] + [str(resp.url)]
                else:
                    result["redirect_count"] = 0
                    result["redirect_chain"] = [str(resp.url)]

                # Header extraction
                resp_headers = resp.headers
                result["server"] = resp_headers.get("server") or None
                result["content_type"] = resp_headers.get("content-type") or None

                content_len = resp_headers.get("content-length")
                if content_len and content_len.isdigit():
                    result["content_length"] = int(content_len)
                elif resp.content is not None:
                    result["content_length"] = len(resp.content)

                # Security headers
                hsts_val = resp_headers.get("strict-transport-security") or None
                csp_val = resp_headers.get("content-security-policy") or None
                xfo_val = resp_headers.get("x-frame-options") or None
                xcto_val = resp_headers.get("x-content-type-options") or None
                ref_val = resp_headers.get("referrer-policy") or None

                result["hsts"] = hsts_val
                result["csp"] = csp_val
                result["x_frame_options"] = xfo_val
                result["x_content_type_options"] = xcto_val
                result["referrer_policy"] = ref_val

                result["security_headers"]["strict_transport_security"] = hsts_val
                result["security_headers"]["content_security_policy"] = csp_val
                result["security_headers"]["x_frame_options"] = xfo_val
                result["security_headers"]["x_content_type_options"] = xcto_val
                result["security_headers"]["referrer_policy"] = ref_val
                result["security_headers"]["permissions_policy"] = resp_headers.get("permissions-policy") or None
                result["security_headers"]["cross_origin_opener_policy"] = resp_headers.get("cross-origin-opener-policy") or None

                present_count = sum(1 for v in result["security_headers"].values() if v is not None)
                result["headers_present_count"] = present_count
                result["headers_missing_count"] = len(SECURITY_HEADER_KEYS) - present_count

        except httpx.TimeoutException:
            logger.info("HTTP probe timed out for %s", target_url)
            result["status"] = "timeout"
            result["timeout_or_error"] = f"HTTP request to '{target_url}' timed out ({self.timeout}s)"
            result["error"] = result["timeout_or_error"]
            result["response_time_ms"] = round((time.perf_counter() - start_time) * 1000, 2)
        except httpx.ConnectError as conn_err:
            logger.info("HTTP connection error for %s: %s", target_url, conn_err)
            result["status"] = "connection_failed"
            result["timeout_or_error"] = f"Connection failed: {str(conn_err)}"
            result["error"] = result["timeout_or_error"]
        except Exception as exc:
            logger.info("HTTP probe error for %s: %s", target_url, exc)
            result["status"] = "error"
            result["timeout_or_error"] = f"HTTP probe error: {str(exc)}"
            result["error"] = result["timeout_or_error"]

        return result
