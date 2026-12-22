"""VirusTotal Threat Intelligence Provider with Dual-Key Credit Rotation & Failover.

Data Integrity Guarantee:
- Real VirusTotal API v3 integration only (zero synthetic or mock VT data).
- API keys are backend-only, read from environment/settings, never hardcoded, never exposed, never logged.
- Supports sequential multi-key failover (Key 1 -> Key 2, configurable credit limit per key).
- Key usage counters are persisted best-effort in MongoDB using SHA-256 fingerprints (never plaintext keys).
- When all VT keys are exhausted / rate-limited / expired / invalid, signals `all_keys_exhausted=True`
  so the router shifts cleanly to the trained GradientBoostingClassifier ML model.
"""
import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx
from pydantic import BaseModel, Field

from app.core.config import settings

logger = logging.getLogger("cyberthreat.services.providers.virustotal")

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_DEFAULT_TIMEOUT = 10.0

_UNSET: Any = object()

HASH_REGEX = {
    "MD5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "SHA1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "SHA256": re.compile(r"^[a-fA-F0-9]{64}$"),
}


class VirusTotalResult(BaseModel):
    """Normalized response from VirusTotal provider."""

    provider: str = "VirusTotal"
    status: str = Field(
        ...,
        description="Provider status: 'not_configured', 'connected', 'invalid_key', 'rate_limited', 'quota_unavailable', 'unavailable', 'available'",
    )
    available: bool = Field(
        default=False,
        description="Whether live VirusTotal data was successfully retrieved",
    )
    error: Optional[str] = Field(
        default=None,
        description="Specific error or configuration message if VT data is unavailable",
    )
    malicious_votes: Optional[int] = Field(default=None)
    suspicious_votes: Optional[int] = Field(default=None)
    harmless_votes: Optional[int] = Field(default=None)
    undetected_votes: Optional[int] = Field(default=None)
    total_votes: Optional[int] = Field(default=None)
    reputation: Optional[int] = Field(default=None)
    permalink: Optional[str] = Field(default=None)
    key_slot_used: Optional[str] = Field(default=None)
    key_credits_used: Optional[int] = Field(default=None)
    key_credit_limit: Optional[int] = Field(default=None)
    all_keys_exhausted: bool = Field(default=False)
    raw_data: Optional[Dict[str, Any]] = Field(default=None)


def _key_fingerprint(api_key: str) -> str:
    """Return a non-reversible short SHA-256 fingerprint for tracking credits safely."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]


def _today_key() -> str:
    return datetime.now(timezone.utc).date().isoformat()


class _KeyUsageStore:
    """Tracks per-key daily credit usage & exhaustion state (MongoDB-backed with in-memory fallback)."""

    def __init__(self) -> None:
        self._memory: Dict[str, Dict[str, Any]] = {}

    def _entry_id(self, fingerprint: str) -> str:
        return f"{fingerprint}:{_today_key()}"

    def _get_collection(self):
        if not settings.is_mongodb_configured:
            return None
        try:
            from app.db.mongodb import get_database
            return get_database()["vt_key_usage"]
        except Exception:
            return None

    def get_usage(self, api_key: str) -> Dict[str, Any]:
        fp = _key_fingerprint(api_key)
        entry_id = self._entry_id(fp)
        col = self._get_collection()
        if col is not None:
            try:
                doc = col.find_one({"_id": entry_id})
                if doc:
                    state = {
                        "used": int(doc.get("used", 0)),
                        "exhausted": bool(doc.get("exhausted", False)),
                        "reason": doc.get("reason"),
                    }
                    self._memory[entry_id] = state
                    return state
            except Exception:
                pass
        return self._memory.get(entry_id, {"used": 0, "exhausted": False, "reason": None})

    def increment_usage(self, api_key: str, limit: int) -> int:
        fp = _key_fingerprint(api_key)
        entry_id = self._entry_id(fp)
        current = self.get_usage(api_key)
        new_used = int(current["used"]) + 1
        exhausted = bool(current["exhausted"]) or new_used >= limit
        reason = current.get("reason")
        if new_used >= limit and not reason:
            reason = f"Daily credit limit reached ({limit}/{limit})."

        new_state = {"used": new_used, "exhausted": exhausted, "reason": reason}
        self._memory[entry_id] = new_state

        col = self._get_collection()
        if col is not None:
            try:
                col.update_one(
                    {"_id": entry_id},
                    {
                        "$set": {
                            "fingerprint": fp,
                            "date": _today_key(),
                            "used": new_used,
                            "exhausted": exhausted,
                            "reason": reason,
                            "updated_at": datetime.now(timezone.utc),
                        }
                    },
                    upsert=True,
                )
            except Exception:
                pass
        return new_used

    def mark_exhausted(self, api_key: str, reason: str) -> None:
        fp = _key_fingerprint(api_key)
        entry_id = self._entry_id(fp)
        current = self.get_usage(api_key)
        new_state = {"used": int(current["used"]), "exhausted": True, "reason": reason}
        self._memory[entry_id] = new_state

        col = self._get_collection()
        if col is not None:
            try:
                col.update_one(
                    {"_id": entry_id},
                    {
                        "$set": {
                            "fingerprint": fp,
                            "date": _today_key(),
                            "used": new_state["used"],
                            "exhausted": True,
                            "reason": reason,
                            "updated_at": datetime.now(timezone.utc),
                        }
                    },
                    upsert=True,
                )
            except Exception:
                pass


_shared_usage_store = _KeyUsageStore()


def _format_unix_ts(ts: Any) -> Optional[str]:
    if isinstance(ts, (int, float)) and ts > 0:
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return None
    return None


class VirusTotalProvider:
    """Live VirusTotal v3 API provider with automatic dual-key credit failover."""

    def __init__(
        self,
        api_key: Any = _UNSET,
        api_keys: Optional[List[str]] = None,
        credit_limit: Optional[int] = None,
        timeout: float = VT_DEFAULT_TIMEOUT,
        usage_store: Optional[_KeyUsageStore] = None,
    ):
        if api_keys is not None:
            self._api_keys = [k.strip() for k in api_keys if k and k.strip()]
        elif api_key is not _UNSET:
            cleaned = (api_key or "").strip() if isinstance(api_key, str) else ""
            self._api_keys = [cleaned] if cleaned else []
        else:
            self._api_keys = settings.virustotal_api_keys

        self._credit_limit = max(1, int(credit_limit if credit_limit is not None else settings.VIRUSTOTAL_KEY_CREDIT_LIMIT))
        self._timeout = timeout
        self._usage_store = usage_store or _shared_usage_store

    @property
    def is_configured(self) -> bool:
        return len(self._api_keys) > 0

    def _get_headers(self, api_key: str) -> Dict[str, str]:
        return {
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "CyberThreatAI-ThreatIntelligence/0.2.0",
        }

    def get_key_pool_status(self) -> List[Dict[str, Any]]:
        """Return non-sensitive credit usage status for every configured key slot."""
        pool: List[Dict[str, Any]] = []
        for idx, key in enumerate(self._api_keys, start=1):
            usage = self._usage_store.get_usage(key)
            used = int(usage["used"])
            exhausted = bool(usage["exhausted"]) or used >= self._credit_limit
            pool.append(
                {
                    "slot": f"key_{idx}",
                    "label": f"API Key {idx}",
                    "used": used,
                    "limit": self._credit_limit,
                    "remaining": max(0, self._credit_limit - used) if not exhausted else 0,
                    "exhausted": exhausted,
                    "reason": usage.get("reason"),
                }
            )
        return pool

    async def check_connection(self) -> Dict[str, Any]:
        """Verify key pool connectivity without exposing any API key values."""
        if not self.is_configured:
            return {
                "status": "not_configured",
                "connected": False,
                "message": "VirusTotal API key is not configured in backend environment.",
                "keys": [],
                "ml_fallback_active": True,
            }

        pool = self.get_key_pool_status()
        active_candidates = [
            (idx + 1, key)
            for idx, key in enumerate(self._api_keys)
            if not pool[idx]["exhausted"]
        ]

        if not active_candidates:
            return {
                "status": "quota_unavailable",
                "connected": False,
                "message": "All configured VirusTotal API keys have reached their credit limit or expired. ML model fallback is active.",
                "keys": pool,
                "ml_fallback_active": True,
            }

        last_status = "unavailable"
        last_msg = "Unable to connect to VirusTotal API."
        for slot_num, key in active_candidates:
            test_url = f"{VT_BASE_URL}/ip_addresses/8.8.8.8"
            try:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.get(test_url, headers=self._get_headers(key))
                    if resp.status_code == 200:
                        return {
                            "status": "connected",
                            "connected": True,
                            "active_slot": f"key_{slot_num}",
                            "message": f"Connected to VirusTotal API using API Key {slot_num} ({len(self._api_keys)} key(s) configured).",
                            "keys": self.get_key_pool_status(),
                            "ml_fallback_active": False,
                        }
                    if resp.status_code in (401, 403):
                        self._usage_store.mark_exhausted(key, "API key invalid or unauthorized.")
                        last_status = "invalid_key"
                        last_msg = f"API Key {slot_num} is invalid or unauthorized."
                        continue
                    if resp.status_code == 429:
                        self._usage_store.mark_exhausted(key, "API key rate limit or quota reached.")
                        last_status = "quota_unavailable"
                        last_msg = f"API Key {slot_num} quota/rate limit reached."
                        continue
                    last_status = "unavailable"
                    last_msg = f"VirusTotal API returned HTTP {resp.status_code}."
            except httpx.TimeoutException:
                last_status = "unavailable"
                last_msg = "VirusTotal connection timed out."
            except Exception as exc:
                logger.warning("VirusTotal connectivity check failed: %s", type(exc).__name__)
                last_status = "unavailable"
                last_msg = f"Connection error: {type(exc).__name__}"

        return {
            "status": last_status,
            "connected": False,
            "message": last_msg,
            "keys": self.get_key_pool_status(),
            "ml_fallback_active": True,
        }

    def _parse_vt_response(
        self,
        data: Dict[str, Any],
        target_type: str,
        target: str,
        *,
        key_slot: Optional[str] = None,
        credits_used: Optional[int] = None,
    ) -> VirusTotalResult:
        """Parse full real VirusTotal v3 JSON attributes into a rich VirusTotalResult."""
        data_obj = data.get("data", {})
        attributes = data_obj.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {}) or {}

        # VirusTotal web GUI requires SHA-256 hex ID for URLs (NOT base64url!).
        # API v3 returns that exact ID in `data.id` for /urls/{id}.
        vt_id = data_obj.get("id")
        permalink = None
        if target_type == "url":
            url_gui_id = vt_id if vt_id and re.match(r"^[a-fA-F0-9]{64}$", str(vt_id)) else target
            permalink = f"https://www.virustotal.com/gui/url/{url_gui_id}"
        elif target_type == "domain":
            permalink = f"https://www.virustotal.com/gui/domain/{target}"
        elif target_type == "ip":
            permalink = f"https://www.virustotal.com/gui/ip-address/{target}"
        elif target_type in ("file", "hash"):
            permalink = f"https://www.virustotal.com/gui/file/{target}"

        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected

        # Compact real vendor-by-vendor analysis results
        raw_results = attributes.get("last_analysis_results") or {}
        vendor_results: List[Dict[str, Any]] = []
        if isinstance(raw_results, dict):
            for vendor_name, details in raw_results.items():
                if not isinstance(details, dict):
                    continue
                vendor_results.append(
                    {
                        "vendor": details.get("engine_name") or vendor_name,
                        "category": details.get("category") or "undetected",
                        "result": details.get("result") or details.get("category") or "clean",
                        "method": details.get("method") or "blacklist",
                        "engine_version": details.get("engine_version"),
                    }
                )
            severity_rank = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3, "timeout": 4, "type-unsupported": 5}
            vendor_results.sort(key=lambda item: (severity_rank.get(item["category"], 9), item["vendor"].lower()))

        raw_dns = attributes.get("last_dns_records")
        dns_records = raw_dns[:15] if isinstance(raw_dns, list) else None

        details_meta: Dict[str, Any] = {
            "target_kind": target_type,
            "vt_id": data_obj.get("id") or target,
            "last_analysis_date": _format_unix_ts(attributes.get("last_analysis_date")),
            "first_submission_date": _format_unix_ts(attributes.get("first_submission_date")),
            "last_submission_date": _format_unix_ts(attributes.get("last_submission_date")),
            "last_modification_date": _format_unix_ts(attributes.get("last_modification_date")),
            "times_submitted": attributes.get("times_submitted"),
            # URL-specific
            "title": attributes.get("title"),
            "final_url": attributes.get("last_final_url"),
            "http_response_code": attributes.get("last_http_response_code"),
            "redirection_chain": attributes.get("redirection_chain")[:10] if isinstance(attributes.get("redirection_chain"), list) else None,
            # IP-specific
            "asn": attributes.get("asn"),
            "as_owner": attributes.get("as_owner"),
            "country": attributes.get("country"),
            "continent": attributes.get("continent"),
            "network": attributes.get("network"),
            "regional_internet_registry": attributes.get("regional_internet_registry"),
            # Domain-specific
            "registrar": attributes.get("registrar"),
            "creation_date": _format_unix_ts(attributes.get("creation_date")),
            "last_update_date": _format_unix_ts(attributes.get("last_update_date")),
            "expiration_date": _format_unix_ts(attributes.get("expiration_date")),
            "jarm": attributes.get("jarm"),
            "last_dns_records": dns_records,
            # File / Hash-specific
            "meaningful_name": attributes.get("meaningful_name"),
            "names": attributes.get("names")[:5] if isinstance(attributes.get("names"), list) else None,
            "type_description": attributes.get("type_description"),
            "type_tag": attributes.get("type_tag"),
            "size": attributes.get("size"),
            "magic": attributes.get("magic"),
            "md5": attributes.get("md5"),
            "sha1": attributes.get("sha1"),
            "sha256": attributes.get("sha256"),
            "ssdeep": attributes.get("ssdeep"),
            "popular_threat_classification": attributes.get("popular_threat_classification"),
        }
        details_meta = {k: v for k, v in details_meta.items() if v is not None}

        return VirusTotalResult(
            provider="VirusTotal",
            status="available",
            available=True,
            error=None,
            malicious_votes=malicious,
            suspicious_votes=suspicious,
            harmless_votes=harmless,
            undetected_votes=undetected,
            total_votes=total,
            reputation=attributes.get("reputation"),
            permalink=permalink,
            key_slot_used=key_slot,
            key_credits_used=credits_used,
            key_credit_limit=self._credit_limit,
            all_keys_exhausted=False,
            raw_data={
                "last_analysis_stats": stats,
                "last_analysis_results": vendor_results,
                "total_votes": attributes.get("total_votes"),
                "reputation": attributes.get("reputation"),
                "tags": attributes.get("tags", []),
                "categories": attributes.get("categories", {}),
                "details": details_meta,
                "key_pool": self.get_key_pool_status(),
            },
        )

    def _classify_http_error(
        self,
        status_code: int,
        response_json: Optional[Dict[str, Any]],
        target: str,
    ) -> tuple[str, str, bool]:
        """Return (status_label, message, should_failover_to_next_key)."""
        error_info = response_json.get("error", {}) if isinstance(response_json, dict) else {}
        vt_code = error_info.get("code", "")
        vt_msg = error_info.get("message", "")

        if status_code in (401, 403) or vt_code in (
            "WrongCredentialsError",
            "UserNotActiveError",
            "AuthenticationRequiredError",
        ):
            return "invalid_key", "VirusTotal API key is invalid or unauthorized.", True
        if status_code == 429 or vt_code in ("QuotaExceededError", "RateLimitExceededError"):
            if vt_code == "QuotaExceededError" or "quota" in vt_msg.lower():
                return "quota_unavailable", "VirusTotal API quota limit reached.", True
            return "rate_limited", "VirusTotal API rate limit exceeded. Please retry shortly.", True
        if status_code == 404 or vt_code == "NotFoundError":
            return "unavailable", f"Target '{target}' not found in VirusTotal database.", False
        return "unavailable", f"VirusTotal API request failed (HTTP {status_code}: {vt_msg or 'Server Error'}).", False

    async def _execute_query(
        self, endpoint_path: str, target_type: str, target: str
    ) -> VirusTotalResult:
        """Execute GET against VirusTotal v3 API with automatic Key 1 -> Key 2 failover."""
        if not self.is_configured:
            return VirusTotalResult(
                status="not_configured",
                available=False,
                error="VirusTotal API key is not configured.",
                all_keys_exhausted=False,
            )

        url = f"{VT_BASE_URL}/{endpoint_path}"
        last_status = "quota_unavailable"
        last_error = "All configured VirusTotal API keys are exhausted or unavailable."
        attempted_any = False

        for idx, api_key in enumerate(self._api_keys, start=1):
            slot = f"key_{idx}"
            usage = self._usage_store.get_usage(api_key)
            if usage["exhausted"] or int(usage["used"]) >= self._credit_limit:
                logger.info("Skipping exhausted VirusTotal %s (%s/%s credits)", slot, usage["used"], self._credit_limit)
                last_status = "quota_unavailable"
                last_error = usage.get("reason") or f"API Key {idx} credit limit reached ({self._credit_limit}/{self._credit_limit})."
                continue

            attempted_any = True
            try:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    response = await client.get(url, headers=self._get_headers(api_key))

                    if response.status_code == 200:
                        used_after = self._usage_store.increment_usage(api_key, self._credit_limit)
                        data = response.json()
                        return self._parse_vt_response(
                            data,
                            target_type,
                            target,
                            key_slot=slot,
                            credits_used=used_after,
                        )

                    err_json = None
                    try:
                        err_json = response.json()
                    except Exception:
                        pass

                    err_status, err_msg, should_failover = self._classify_http_error(
                        response.status_code, err_json, target
                    )
                    last_status = err_status
                    last_error = err_msg

                    if should_failover:
                        logger.warning("VirusTotal %s failed (%s); rotating to next key if available.", slot, err_status)
                        self._usage_store.mark_exhausted(api_key, err_msg)
                        continue

                    # Non-key error (e.g., 404 NotFound): count credit used and stop rotating
                    used_after = self._usage_store.increment_usage(api_key, self._credit_limit)
                    return VirusTotalResult(
                        status=err_status,
                        available=False,
                        error=err_msg,
                        key_slot_used=slot,
                        key_credits_used=used_after,
                        key_credit_limit=self._credit_limit,
                        all_keys_exhausted=False,
                        raw_data={"key_pool": self.get_key_pool_status()},
                    )

            except httpx.TimeoutException:
                logger.warning("VirusTotal API request timed out on %s for target: %s", slot, target)
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error="VirusTotal API request timed out.",
                    key_slot_used=slot,
                    key_credit_limit=self._credit_limit,
                    all_keys_exhausted=False,
                )
            except httpx.RequestError as exc:
                logger.warning("VirusTotal network error on %s: %s", slot, type(exc).__name__)
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error=f"Failed to connect to VirusTotal API: {type(exc).__name__}.",
                    key_slot_used=slot,
                    key_credit_limit=self._credit_limit,
                    all_keys_exhausted=False,
                )
            except Exception as exc:
                logger.exception("Unexpected error querying VirusTotal: %s", exc)
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error=f"Unexpected error during VirusTotal query: {str(exc)}",
                    key_slot_used=slot,
                    key_credit_limit=self._credit_limit,
                    all_keys_exhausted=False,
                )

        # Every configured key is exhausted / invalid / rate-limited -> shift to ML model
        if not attempted_any:
            final_error = (
                f"All {len(self._api_keys)} VirusTotal API key(s) have reached the "
                f"{self._credit_limit}-credit limit or expired. Shifted to GradientBoostingClassifier ML model."
            )
        else:
            final_error = f"{last_error} All VirusTotal API keys are now unavailable — shifted to GradientBoostingClassifier ML model."

        return VirusTotalResult(
            status=last_status,
            available=False,
            error=final_error,
            key_credit_limit=self._credit_limit,
            all_keys_exhausted=True,
            raw_data={"key_pool": self.get_key_pool_status()},
        )

    async def query_url(self, target_url: str) -> VirusTotalResult:
        """Query VirusTotal v3 API for URL intelligence (falls back to IP/domain report on 404)."""
        clean_url = target_url.strip()
        if not clean_url:
            return VirusTotalResult(status="unavailable", available=False, error="URL target cannot be empty.")
        if "://" not in clean_url:
            clean_url = f"http://{clean_url}"

        # Local/private addresses cannot be scanned by VirusTotal (prevents 'Item not found' links)
        parsed_check = urlparse(clean_url)
        host_check = (parsed_check.hostname or "").strip().strip("[]").lower()
        if host_check in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host_check.endswith(".local"):
            return VirusTotalResult(
                status="unavailable",
                available=False,
                error=f"Local URL '{clean_url}' cannot be scanned by VirusTotal because it is only reachable on your computer.",
                permalink=None,
                key_credit_limit=self._credit_limit,
                raw_data={"key_pool": self.get_key_pool_status()},
            )
        try:
            ip_obj = ipaddress.ip_address(host_check)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error=f"Private/local IP URL '{clean_url}' cannot be scanned by VirusTotal.",
                    permalink=None,
                    key_credit_limit=self._credit_limit,
                    raw_data={"key_pool": self.get_key_pool_status()},
                )
        except ValueError:
            pass

        if not self.is_configured:
            return VirusTotalResult(
                status="not_configured",
                available=False,
                error="VirusTotal API key is not configured.",
            )

        url_id = base64.urlsafe_b64encode(clean_url.encode("utf-8")).decode("ascii").rstrip("=")
        url_sha256 = hashlib.sha256(clean_url.encode("utf-8")).hexdigest()
        res = await self._execute_query(f"urls/{url_id}", "url", url_sha256)
        if res.available or res.all_keys_exhausted:
            return res

        if res.status == "unavailable" and res.error and "not found" in res.error.lower():
            parsed = urlparse(clean_url)
            host = (parsed.hostname or "").strip().strip("[]").lower()
            if host:
                is_ip = False
                try:
                    ipaddress.ip_address(host)
                    is_ip = True
                except ValueError:
                    is_ip = False

                if is_ip:
                    ip_res = await self.query_ip(host)
                    if ip_res.available or ip_res.all_keys_exhausted:
                        return ip_res
                    return VirusTotalResult(
                        status="unavailable",
                        available=False,
                        error=f"URL '{clean_url}' and IP '{host}' were not found in VirusTotal's database yet.",
                        permalink=f"https://www.virustotal.com/gui/ip-address/{host}",
                        key_slot_used=res.key_slot_used,
                        key_credits_used=res.key_credits_used,
                        key_credit_limit=self._credit_limit,
                        raw_data={"key_pool": self.get_key_pool_status()},
                    )
                elif "." in host:
                    domain_res = await self.query_domain(host)
                    if domain_res.available or domain_res.all_keys_exhausted:
                        return domain_res
                    return VirusTotalResult(
                        status="unavailable",
                        available=False,
                        error=f"URL '{clean_url}' and domain '{host}' were not found in VirusTotal's database yet.",
                        permalink=f"https://www.virustotal.com/gui/domain/{host}",
                        key_slot_used=res.key_slot_used,
                        key_credits_used=res.key_credits_used,
                        key_credit_limit=self._credit_limit,
                        raw_data={"key_pool": self.get_key_pool_status()},
                    )

            return VirusTotalResult(
                status="unavailable",
                available=False,
                error=f"URL '{clean_url}' was not found in VirusTotal's database yet.",
                permalink=f"https://www.virustotal.com/gui/url/{url_sha256}",
                key_slot_used=res.key_slot_used,
                key_credits_used=res.key_credits_used,
                key_credit_limit=self._credit_limit,
                raw_data={"key_pool": self.get_key_pool_status()},
            )

        return res

    async def query_domain(self, domain: str) -> VirusTotalResult:
        clean_domain = domain.strip().lower()
        if not clean_domain:
            return VirusTotalResult(status="unavailable", available=False, error="Domain target cannot be empty.")
        return await self._execute_query(f"domains/{clean_domain}", "domain", clean_domain)

    async def query_ip(self, ip_address: str) -> VirusTotalResult:
        clean_ip = ip_address.strip().strip("[]")
        if not clean_ip:
            return VirusTotalResult(status="unavailable", available=False, error="IP address target cannot be empty.")
        return await self._execute_query(f"ip_addresses/{clean_ip}", "ip", clean_ip)

    async def query_hash(self, file_hash: str) -> VirusTotalResult:
        clean_hash = file_hash.strip().lower()
        if not clean_hash:
            return VirusTotalResult(status="unavailable", available=False, error="Hash target cannot be empty.")
        if not any(regex.match(clean_hash) for regex in HASH_REGEX.values()):
            return VirusTotalResult(
                status="unavailable",
                available=False,
                error=f"Invalid hash format: '{clean_hash}'. Expected 32-char MD5, 40-char SHA-1, or 64-char SHA-256.",
            )
        return await self._execute_query(f"files/{clean_hash}", "hash", clean_hash)

    async def _upload_and_scan_file(
        self,
        *,
        file_bytes: bytes,
        filename: str,
        file_hash: str,
    ) -> VirusTotalResult:
        """Upload an unknown file to VirusTotal API v3 and poll until real vendor results are ready."""
        MAX_VT_DIRECT_UPLOAD = 32 * 1024 * 1024  # 32 MB VirusTotal v3 standard limit
        if len(file_bytes) > MAX_VT_DIRECT_UPLOAD:
            return VirusTotalResult(
                status="unavailable",
                available=False,
                error="File exceeds VirusTotal's 32 MB direct upload limit.",
                permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                key_credit_limit=self._credit_limit,
                raw_data={"key_pool": self.get_key_pool_status()},
            )

        upload_url = f"{VT_BASE_URL}/files"
        for idx, api_key in enumerate(self._api_keys, start=1):
            slot = f"key_{idx}"
            usage = self._usage_store.get_usage(api_key)
            if usage["exhausted"] or int(usage["used"]) >= self._credit_limit:
                continue

            try:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    upload_resp = await client.post(
                        upload_url,
                        headers={"x-apikey": api_key, "Accept": "application/json"},
                        files={"file": (filename or "uploaded_file", file_bytes)},
                    )
                    if upload_resp.status_code in (401, 403, 429):
                        err_json = upload_resp.json() if upload_resp.headers.get("content-type", "").startswith("application/json") else None
                        err_status, err_msg, _ = self._classify_http_error(upload_resp.status_code, err_json, filename)
                        self._usage_store.mark_exhausted(api_key, err_msg)
                        logger.warning("VirusTotal file upload on %s failed (%s); trying next key.", slot, err_status)
                        continue

                    if upload_resp.status_code not in (200, 201):
                        return VirusTotalResult(
                            status="unavailable",
                            available=False,
                            error=f"VirusTotal file upload failed (HTTP {upload_resp.status_code}).",
                            permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                            key_slot_used=slot,
                            key_credit_limit=self._credit_limit,
                            raw_data={"key_pool": self.get_key_pool_status()},
                        )

                    used_after = self._usage_store.increment_usage(api_key, self._credit_limit)
                    analysis_id = upload_resp.json().get("data", {}).get("id")
                    if not analysis_id:
                        return VirusTotalResult(
                            status="unavailable",
                            available=False,
                            error="File uploaded to VirusTotal, but no analysis ID was returned.",
                            permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                            key_slot_used=slot,
                            key_credits_used=used_after,
                            key_credit_limit=self._credit_limit,
                            raw_data={"key_pool": self.get_key_pool_status()},
                        )

                    # Poll VirusTotal analysis endpoint until completed (up to ~24s)
                    analysis_url = f"{VT_BASE_URL}/analyses/{analysis_id}"
                    headers = self._get_headers(api_key)
                    latest_analysis: Optional[Dict[str, Any]] = None
                    for _ in range(10):
                        await asyncio.sleep(2.4)
                        poll_resp = await client.get(analysis_url, headers=headers)
                        if poll_resp.status_code != 200:
                            continue
                        poll_data = poll_resp.json().get("data", {})
                        latest_analysis = poll_data
                        if poll_data.get("attributes", {}).get("status") == "completed":
                            # Fetch the full rich file report now that VirusTotal indexed it!
                            file_resp = await client.get(f"{VT_BASE_URL}/files/{file_hash}", headers=headers)
                            if file_resp.status_code == 200:
                                return self._parse_vt_response(
                                    file_resp.json(),
                                    "file",
                                    file_hash,
                                    key_slot=slot,
                                    credits_used=used_after,
                                )
                            # Fallback to completed analysis payload stats & vendor results
                            attrs = poll_data.get("attributes", {})
                            synth = {
                                "data": {
                                    "id": file_hash,
                                    "type": "file",
                                    "attributes": {
                                        "last_analysis_stats": attrs.get("stats", {}),
                                        "last_analysis_results": attrs.get("results", {}),
                                        "last_analysis_date": attrs.get("date"),
                                        "sha256": file_hash,
                                        "meaningful_name": filename,
                                    },
                                }
                            }
                            return self._parse_vt_response(
                                synth,
                                "file",
                                file_hash,
                                key_slot=slot,
                                credits_used=used_after,
                            )

                    # Still queued on VirusTotal after polling window
                    return VirusTotalResult(
                        status="unavailable",
                        available=False,
                        error=(
                            "File was uploaded to VirusTotal and is still being analyzed by antivirus engines. "
                            "Wait ~30 seconds and click Scan again (or open the report link on virustotal.com)."
                        ),
                        permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                        key_slot_used=slot,
                        key_credits_used=used_after,
                        key_credit_limit=self._credit_limit,
                        raw_data={"key_pool": self.get_key_pool_status(), "analysis_status": (latest_analysis or {}).get("attributes", {}).get("status", "queued")},
                    )

            except httpx.TimeoutException:
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error="Uploading file to VirusTotal timed out. Please try again.",
                    permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                    key_slot_used=slot,
                    key_credit_limit=self._credit_limit,
                    raw_data={"key_pool": self.get_key_pool_status()},
                )
            except Exception as exc:
                logger.exception("Unexpected error uploading file to VirusTotal: %s", exc)
                return VirusTotalResult(
                    status="unavailable",
                    available=False,
                    error=f"VirusTotal file upload error: {type(exc).__name__}",
                    permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
                    key_slot_used=slot,
                    key_credit_limit=self._credit_limit,
                    raw_data={"key_pool": self.get_key_pool_status()},
                )

        return VirusTotalResult(
            status="quota_unavailable",
            available=False,
            error="All configured VirusTotal API keys are exhausted or invalid.",
            permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
            key_credit_limit=self._credit_limit,
            all_keys_exhausted=True,
            raw_data={"key_pool": self.get_key_pool_status()},
        )

    async def query_file(
        self,
        file_hash_or_name: str,
        *,
        file_bytes: Optional[bytes] = None,
        filename: Optional[str] = None,
    ) -> VirusTotalResult:
        clean = file_hash_or_name.strip().lower()
        if not clean:
            return VirusTotalResult(status="unavailable", available=False, error="File target cannot be empty.")
        if not any(regex.match(clean) for regex in HASH_REGEX.values()):
            return VirusTotalResult(
                status="unavailable",
                available=False,
                error=f"No valid cryptographic hash available for file '{clean}'. Upload file bytes or supply SHA-256/SHA-1/MD5 for VirusTotal lookup.",
            )

        res = await self._execute_query(f"files/{clean}", "file", clean)
        if res.available or res.all_keys_exhausted:
            return res

        # If VirusTotal hasn't seen this file hash yet (404) and we have the uploaded bytes,
        # submit it to VirusTotal v3 POST /files so real antivirus engine results are returned!
        if (
            file_bytes is not None
            and len(file_bytes) > 0
            and res.status == "unavailable"
            and res.error
            and "not found" in res.error.lower()
        ):
            logger.info("File hash %s not in VT yet; uploading bytes to VirusTotal v3 for live scan.", clean[:16])
            return await self._upload_and_scan_file(
                file_bytes=file_bytes,
                filename=filename or "uploaded_file",
                file_hash=clean,
            )

        return res
