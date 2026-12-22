"""RDAP (Registration Data Access Protocol) query service."""
import datetime
import ipaddress
import logging
from typing import Any, Dict, List, Optional
import httpx

logger = logging.getLogger("cyberthreat.services.rdap")

RDAP_BOOTSTRAP_URL = "https://rdap.org"
REQUEST_TIMEOUT = 8.0


class RDAPService:
    """Service to fetch authoritative RDAP registration data for domain names."""

    def __init__(self, timeout: float = REQUEST_TIMEOUT):
        self.timeout = timeout

    async def get_rdap_data(self, target: str) -> Dict[str, Any]:
        """Fetch RDAP registration records for a domain."""
        clean_target = target.strip().lower()
        if not clean_target:
            return self._empty_response(clean_target)

        # Ensure IP addresses are not queried via domain RDAP
        try:
            ipaddress.ip_address(clean_target)
            return self._empty_response(clean_target)
        except ValueError:
            pass

        endpoint = f"{RDAP_BOOTSTRAP_URL}/domain/{clean_target}"

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                response = await client.get(
                    endpoint,
                    headers={"Accept": "application/rdap+json, application/json"},
                )

                if response.status_code == 200:
                    raw_data = response.json()
                    return self._parse_rdap_data(clean_target, raw_data)
                elif response.status_code == 404:
                    logger.info("RDAP record not found (404) for domain: %s", clean_target)
                    return self._empty_response(clean_target)
                else:
                    logger.warning(
                        "RDAP query returned status %s for domain: %s",
                        response.status_code,
                        clean_target,
                    )
                    return self._empty_response(clean_target)

        except httpx.TimeoutException:
            logger.warning("RDAP query timed out for domain: %s", clean_target)
            return self._empty_response(clean_target)
        except Exception as exc:
            logger.warning("RDAP query failed for %s: %s", clean_target, exc)
            return self._empty_response(clean_target)

    def _parse_rdap_data(self, target: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Parse raw RDAP payload into standardized domain intelligence fields."""
        domain_name = data.get("ldhName", target).lower()

        # Extract Registrar details
        registrar = None
        registrar_id = None
        entities = data.get("entities", [])
        for entity in entities:
            roles = entity.get("roles", [])
            if "registrar" in roles:
                # Extract vCard name
                vcard = entity.get("vcardArray", [])
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) > 3 and prop[0] == "fn":
                            registrar = prop[3]
                            break
                # Extract IANA Registrar ID
                public_ids = entity.get("publicIds", [])
                for pid in public_ids:
                    if isinstance(pid, dict) and pid.get("type") in ("IANA Registrar ID", "IANA ID"):
                        registrar_id = str(pid.get("identifier"))
                        break

        # Extract events (creation, expiration, updated)
        created = None
        updated = None
        expires = None
        events = data.get("events", [])
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = ev.get("eventAction")
            date_str = ev.get("eventDate")
            if not date_str:
                continue

            if action in ("registration", "created"):
                created = date_str
            elif action in ("expiration", "expired"):
                expires = date_str
            elif action in ("last changed", "updated", "last update"):
                updated = date_str

        # Calculate domain age in days
        domain_age_days = None
        if created:
            try:
                # Parse ISO date string
                created_clean = created.replace("Z", "+00:00")
                created_dt = datetime.datetime.fromisoformat(created_clean)
                now_dt = datetime.datetime.now(datetime.timezone.utc)
                delta = now_dt - created_dt
                domain_age_days = max(0, delta.days)
            except Exception as e:
                logger.debug("Failed to calculate domain age from '%s': %s", created, e)
                domain_age_days = None

        # Extract domain statuses
        status_list = data.get("status", [])
        if not isinstance(status_list, list):
            status_list = [str(status_list)] if status_list else []

        # Extract nameservers
        nameservers = []
        ns_raw = data.get("nameservers", [])
        if isinstance(ns_raw, list):
            for ns in ns_raw:
                if isinstance(ns, dict):
                    ns_name = ns.get("ldhName")
                    if ns_name:
                        nameservers.append(ns_name.lower())
                elif isinstance(ns, str):
                    nameservers.append(ns.lower())

        # Extract DNSSEC status
        dnssec = None
        secure_dns = data.get("secureDNS")
        if isinstance(secure_dns, dict):
            dnssec = secure_dns.get("delegationSigned", None)

        return {
            "domain": domain_name,
            "registrar": registrar,
            "registrar_id": registrar_id,
            "created": created,
            "updated": updated,
            "expires": expires,
            "domain_age_days": domain_age_days,
            "status": status_list,
            "nameservers": nameservers,
            "dnssec": dnssec,
        }

    def _empty_response(self, target: str) -> Dict[str, Any]:
        """Return standardized empty response when RDAP data is unavailable."""
        return {
            "domain": target,
            "registrar": None,
            "registrar_id": None,
            "created": None,
            "updated": None,
            "expires": None,
            "domain_age_days": None,
            "status": [],
            "nameservers": [],
            "dnssec": None,
        }
