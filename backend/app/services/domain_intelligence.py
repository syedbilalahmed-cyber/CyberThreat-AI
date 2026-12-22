"""Domain Intelligence aggregation service combining RDAP and DNS lookup pipelines."""
import asyncio
import ipaddress
import logging
from typing import Any, Dict
from urllib.parse import urlparse

from .dns_service import DNSService
from .rdap_service import RDAPService

logger = logging.getLogger("cyberthreat.services.domain_intelligence")


class DomainIntelligenceService:
    """Orchestrates live RDAP and DNS threat intelligence collection."""

    def __init__(self):
        self.rdap_service = RDAPService()
        self.dns_service = DNSService()

    @staticmethod
    def extract_hostname(url: str) -> str:
        """Extract canonical hostname (domain, IPv4, or IPv6) from a URL or host string."""
        clean_url = url.strip()
        if not clean_url:
            return ""

        parsed = urlparse(clean_url if "://" in clean_url else f"http://{clean_url}")
        host = parsed.hostname

        if not host and parsed.netloc:
            netloc = parsed.netloc
            if "@" in netloc:
                netloc = netloc.split("@")[-1]
            if ":" in netloc and not netloc.startswith("["):
                host = netloc.split(":")[0]
            else:
                host = netloc.strip("[]")

        if not host and parsed.path:
            first_segment = parsed.path.split("/")[0]
            if ":" in first_segment and not first_segment.startswith("["):
                host = first_segment.split(":")[0]
            else:
                host = first_segment.strip("[]")

        return (host or "").strip().lower()

    # Backwards compatibility alias
    extract_domain = extract_hostname

    @staticmethod
    def get_target_type(hostname: str) -> str:
        """Detect whether the hostname is IPv4, IPv6, or a domain name.

        Returns:
            'ipv4' if valid IPv4 address
            'ipv6' if valid IPv6 address
            'domain' if domain name
            'unknown' if empty
        """
        if not hostname:
            return "unknown"
        try:
            ip_obj = ipaddress.ip_address(hostname)
            return "ipv4" if ip_obj.version == 4 else "ipv6"
        except ValueError:
            return "domain"

    async def get_intelligence(self, url: str) -> Dict[str, Any]:
        """Fetch live RDAP and DNS records for domain targets, or route IP targets without domain RDAP."""
        hostname = self.extract_hostname(url)
        if not hostname:
            logger.warning("Unable to extract hostname from URL: %s", url)
            return self._empty_response(hostname)

        target_type = self.get_target_type(hostname)

        # Requirement: If hostname is IPv4 or IPv6 address:
        # - DO NOT call domain RDAP service
        # - DO NOT calculate domain age
        # - DO NOT return registrar information
        # - DO NOT return domain creation/expiration dates
        # - DO NOT treat the IP as a domain
        # - domain_intelligence should be null (None)
        if target_type in ("ipv4", "ipv6"):
            logger.info(
                "Target '%s' identified as %s. Skipping domain RDAP and DNS lookups.",
                hostname,
                target_type,
            )
            return {
                "target_type": target_type,
                "hostname": hostname,
                "domain_intelligence": None,
                "dns": None,
                "ips": [hostname],
            }

        # For real domains (e.g. google.com, example.com):
        # Run RDAP and DNS lookups concurrently
        try:
            rdap_task = self.rdap_service.get_rdap_data(hostname)
            dns_task = self.dns_service.get_dns_records(hostname)
            rdap_data, dns_data = await asyncio.gather(rdap_task, dns_task)

            return {
                "target_type": "domain",
                "hostname": hostname,
                "domain_intelligence": {
                    "domain": hostname,
                    "registrar": rdap_data.get("registrar"),
                    "registrar_id": rdap_data.get("registrar_id"),
                    "created": rdap_data.get("created"),
                    "updated": rdap_data.get("updated"),
                    "expires": rdap_data.get("expires"),
                    "domain_age_days": rdap_data.get("domain_age_days"),
                    "status": rdap_data.get("status", []),
                    "nameservers": rdap_data.get("nameservers", []),
                    "dnssec": rdap_data.get("dnssec"),
                },
                "dns": dns_data.get("dns", self.dns_service._empty_records()),
                "ips": dns_data.get("ips", []),
            }

        except Exception as exc:
            logger.exception("Failed to collect domain intelligence for '%s': %s", hostname, exc)
            return self._empty_response(hostname)

    def _empty_response(self, hostname: str) -> Dict[str, Any]:
        """Return standardized empty response on failure."""
        return {
            "target_type": "domain",
            "hostname": hostname,
            "domain_intelligence": {
                "domain": hostname,
                "registrar": None,
                "registrar_id": None,
                "created": None,
                "updated": None,
                "expires": None,
                "domain_age_days": None,
                "status": [],
                "nameservers": [],
                "dnssec": None,
            },
            "dns": self.dns_service._empty_records(),
            "ips": [],
        }
