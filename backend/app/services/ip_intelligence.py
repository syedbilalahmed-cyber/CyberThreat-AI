"""IP and ASN Intelligence service for resolving real geolocation, network, ASN, and PTR records."""
import asyncio
import ipaddress
import logging
import re
from typing import Any, Dict, List, Optional
import dns.resolver
import dns.reversename
import httpx

logger = logging.getLogger("cyberthreat.services.ip_intelligence")

DNS_TIMEOUT = 2.0
HTTP_TIMEOUT = 3.5
MAX_IPS_TO_QUERY = 6


class IPIntelligenceService:
    """Service to collect real publicly available IP, ASN, Geolocation, and Reverse DNS intelligence."""

    def __init__(self, timeout: float = HTTP_TIMEOUT):
        self.timeout = timeout

    async def get_ips_intelligence(self, ip_addresses: List[str]) -> List[Dict[str, Any]]:
        """Fetch real IP intelligence for a list of IP addresses concurrently."""
        if not ip_addresses:
            return []

        # Deduplicate and limit lookups to prevent unbounded latency
        unique_ips = list(dict.fromkeys([ip.strip() for ip in ip_addresses if ip.strip()]))[:MAX_IPS_TO_QUERY]
        tasks = [self.get_single_ip_intelligence(ip) for ip in unique_ips]
        results = await asyncio.gather(*tasks, return_exceptions=False)
        return results

    async def get_single_ip_intelligence(self, ip_str: str) -> Dict[str, Any]:
        """Collect intelligence for a single IP address (handles public, private, and reserved IPs)."""
        clean_ip = ip_str.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError:
            logger.warning("Invalid IP address provided: %s", clean_ip)
            return self._invalid_ip_response(clean_ip)

        version = f"IPv{ip_obj.version}"
        is_private = (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_reserved
            or ip_obj.is_link_local
            or ip_obj.is_multicast
        )

        if is_private:
            return {
                "ip": clean_ip,
                "version": version,
                "scope": "private",
                "public_intelligence_available": False,
                "ptr": None,
                "asn": None,
                "organization": None,
                "network": None,
                "country": None,
                "region": None,
                "city": None,
                "isp": None,
            }

        # For public IPs, run PTR lookup and Geo/ASN lookup concurrently
        ptr_task = asyncio.to_thread(self._lookup_ptr_sync, clean_ip)
        geo_task = self._lookup_geo_asn(clean_ip)

        ptr, geo_data = await asyncio.gather(ptr_task, geo_task)

        # Merge PTR if geo service provided a reverse name and DNS didn't
        if not ptr and geo_data.get("ptr"):
            ptr = geo_data["ptr"]

        return {
            "ip": clean_ip,
            "version": version,
            "scope": "public",
            "public_intelligence_available": True,
            "ptr": ptr,
            "asn": geo_data.get("asn"),
            "organization": geo_data.get("organization"),
            "network": geo_data.get("network"),
            "country": geo_data.get("country"),
            "region": geo_data.get("region"),
            "city": geo_data.get("city"),
            "isp": geo_data.get("isp"),
        }

    def _lookup_ptr_sync(self, ip_str: str) -> Optional[str]:
        """Perform synchronous reverse DNS / PTR query using dnspython."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = DNS_TIMEOUT
            resolver.lifetime = DNS_TIMEOUT
            rev_name = dns.reversename.from_address(ip_str)
            answers = resolver.resolve(rev_name, "PTR")
            if answers:
                val = str(answers[0].to_text()).strip('"')
                return val[:-1] if val.endswith(".") else val
        except Exception as exc:
            logger.debug("PTR query not found or timed out for IP %s: %s", ip_str, exc)
        return None

    async def _lookup_geo_asn(self, ip_str: str) -> Dict[str, Any]:
        """Query public IP and ASN intelligence providers with graceful fallback."""
        result: Dict[str, Any] = {
            "asn": None,
            "organization": None,
            "network": None,
            "country": None,
            "region": None,
            "city": None,
            "isp": None,
            "ptr": None,
        }

        # 1. Primary provider: ip-api.com
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    f"http://ip-api.com/json/{ip_str}?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,query"
                )
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("status") == "success":
                        as_field = data.get("as", "")
                        if as_field:
                            match = re.match(r"^(AS\d+)", as_field)
                            result["asn"] = match.group(1) if match else as_field.split()[0]

                        result["organization"] = data.get("org") or data.get("asname") or None
                        result["isp"] = data.get("isp") or None
                        result["country"] = data.get("country") or None
                        result["region"] = data.get("regionName") or None
                        result["city"] = data.get("city") or None
                        if data.get("reverse"):
                            result["ptr"] = data["reverse"]

                        # Try to get network CIDR from RDAP
                        result["network"] = await self._lookup_network_cidr(client, ip_str)
                        return result
        except Exception as exc:
            logger.debug("Primary IP intelligence query failed for %s: %s", ip_str, exc)

        # 2. Fallback provider: ipwho.is
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(f"https://ipwho.is/{ip_str}")
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("success") is True:
                        conn = data.get("connection", {})
                        asn_val = conn.get("asn")
                        result["asn"] = f"AS{asn_val}" if asn_val and not str(asn_val).startswith("AS") else (str(asn_val) if asn_val else None)
                        result["organization"] = conn.get("org") or None
                        result["isp"] = conn.get("isp") or None
                        result["country"] = data.get("country") or None
                        result["region"] = data.get("region") or None
                        result["city"] = data.get("city") or None
                        result["network"] = await self._lookup_network_cidr(client, ip_str)
                        return result
        except Exception as exc:
            logger.debug("Fallback IP intelligence query failed for %s: %s", ip_str, exc)

        return result

    async def _lookup_network_cidr(self, client: httpx.AsyncClient, ip_str: str) -> Optional[str]:
        """Fetch network prefix/CIDR from authoritative RDAP endpoint."""
        try:
            resp = await client.get(f"https://rdap.org/ip/{ip_str}", follow_redirects=True)
            if resp.status_code == 200:
                rdap_data = resp.json()
                cidrs = rdap_data.get("cidr0_cidrs", [])
                if cidrs:
                    first_cidr = cidrs[0]
                    prefix = first_cidr.get("v4prefix") or first_cidr.get("v6prefix")
                    length = first_cidr.get("length")
                    if prefix and length is not None:
                        return f"{prefix}/{length}"

                start_addr = rdap_data.get("startAddress")
                end_addr = rdap_data.get("endAddress")
                if start_addr and end_addr:
                    return f"{start_addr} - {end_addr}"
        except Exception:
            pass
        return None

    def _invalid_ip_response(self, ip_str: str) -> Dict[str, Any]:
        return {
            "ip": ip_str,
            "version": "Unknown",
            "scope": "invalid",
            "public_intelligence_available": False,
            "ptr": None,
            "asn": None,
            "organization": None,
            "network": None,
            "country": None,
            "region": None,
            "city": None,
            "isp": None,
        }
