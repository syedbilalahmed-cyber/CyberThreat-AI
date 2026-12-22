"""DNS (Domain Name System) query and resolution service."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import logging
from typing import Any, Dict, List
import dns.resolver

logger = logging.getLogger("cyberthreat.services.dns")

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
DNS_TIMEOUT = 2.0


class DNSService:
    """Service to perform live public DNS record lookups and IP resolutions."""

    def __init__(self, timeout: float = DNS_TIMEOUT):
        self.timeout = timeout

    async def get_dns_records(self, domain: str) -> Dict[str, Any]:
        """Asynchronously query all standard DNS record types and resolved IPs."""
        clean_domain = domain.strip().lower()
        if not clean_domain:
            return {"dns": self._empty_records(), "ips": []}

        # Run DNS resolution in worker thread pool concurrently
        return await asyncio.to_thread(self._resolve_all_sync, clean_domain)

    def _resolve_record_type(self, resolver: dns.resolver.Resolver, domain: str, rtype: str) -> tuple[str, List[str], List[str]]:
        """Resolve a single record type and return (rtype, values, ips)."""
        vals: List[str] = []
        ips: List[str] = []
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                val = str(rdata.to_text()).strip('"')
                if rtype in ("NS", "CNAME") and val.endswith("."):
                    val = val[:-1]
                elif rtype == "MX":
                    parts = val.split()
                    if len(parts) == 2 and parts[1].endswith("."):
                        val = f"{parts[0]} {parts[1][:-1]}"
                elif rtype == "SOA":
                    parts = val.split()
                    cleaned_parts = [p[:-1] if p.endswith(".") else p for p in parts]
                    val = " ".join(cleaned_parts)

                vals.append(val)
                if rtype in ("A", "AAAA") and val not in ips:
                    ips.append(val)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
        ):
            pass
        except Exception as exc:
            logger.debug("DNS lookup failed for %s (%s): %s", domain, rtype, exc)
        return rtype, vals, ips

    def _resolve_all_sync(self, domain: str) -> Dict[str, Any]:
        """Perform concurrent DNS lookups for all supported record types."""
        resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout

        records: Dict[str, List[str]] = {rtype: [] for rtype in RECORD_TYPES}
        resolved_ips: List[str] = []

        with ThreadPoolExecutor(max_workers=len(RECORD_TYPES)) as executor:
            futures = [
                executor.submit(self._resolve_record_type, resolver, domain, rtype)
                for rtype in RECORD_TYPES
            ]
            for future in futures:
                rtype, vals, ips = future.result()
                records[rtype] = vals
                for ip in ips:
                    if ip not in resolved_ips:
                        resolved_ips.append(ip)

        return {
            "dns": records,
            "ips": resolved_ips,
        }

    def _empty_records(self) -> Dict[str, List[str]]:
        """Return empty records structure."""
        return {rtype: [] for rtype in RECORD_TYPES}
