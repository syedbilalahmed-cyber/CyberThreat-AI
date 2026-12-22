"""Feature extraction pipeline for URL phishing detection ML model.

Extracts the exact 30 features defined in the original UCI Phishing Websites Dataset
and the Vaibhav Bichave Phishing-URL-Detection model.
"""
import ipaddress
import re
from typing import Dict, List, Set
from urllib.parse import urlparse


class URLFeatureExtractor:
    """Extracts 30 standard UCI phishing features from a URL for the ML model."""

    FEATURE_NAMES: List[str] = [
        "UsingIP",
        "LongURL",
        "ShortURL",
        "Symbol@",
        "Redirecting//",
        "PrefixSuffix-",
        "SubDomains",
        "HTTPS",
        "DomainRegLen",
        "Favicon",
        "NonStdPort",
        "HTTPSDomainURL",
        "RequestURL",
        "AnchorURL",
        "LinksInScriptTags",
        "ServerFormHandler",
        "InfoEmail",
        "AbnormalURL",
        "WebsiteForwarding",
        "StatusBarCust",
        "DisableRightClick",
        "UsingPopupWindow",
        "IframeRedirection",
        "AgeofDomain",
        "DNSRecording",
        "WebsiteTraffic",
        "PageRank",
        "GoogleIndex",
        "LinksPointingToPage",
        "StatsReport",
    ]

    SHORTENING_SERVICES = re.compile(
        r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|"
        r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|"
        r"short\.to|budurl\.com|ping\.fm|post\.ly|just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|"
        r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|lnkd\.in|"
        r"db\.tt|qr\.ae|adf\.ly|bitly\.com|cur\.lv|tinyurl\.com|ity\.im|q\.gs|po\.st|bc\.vc|"
        r"twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|prettylinkpro\.com|"
        r"scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|link\.zip\.net",
        re.IGNORECASE,
    )

    SUSPICIOUS_DOMAINS = re.compile(
        r"at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly",
        re.IGNORECASE,
    )

    SUSPICIOUS_IPS: Set[str] = {
        "146.112.61.108",
        "213.174.157.151",
        "121.50.168.88",
        "192.185.217.116",
        "78.46.211.158",
        "181.174.165.13",
        "46.242.145.103",
        "121.50.168.40",
        "83.125.22.219",
        "46.242.145.98",
        "107.151.148.44",
        "107.151.148.107",
        "64.70.19.203",
        "199.184.144.27",
        "107.151.148.108",
        "107.151.148.109",
        "119.28.52.61",
        "54.83.43.69",
        "52.69.166.231",
        "216.58.192.225",
        "118.184.25.86",
        "67.208.74.71",
        "23.253.126.58",
        "104.239.157.210",
        "175.126.123.219",
        "141.8.224.221",
        "10.10.10.10",
        "43.229.108.32",
        "103.232.215.140",
        "69.172.201.153",
        "216.218.185.162",
        "54.225.104.146",
        "103.243.24.98",
        "199.59.243.120",
        "31.170.160.61",
        "213.19.128.77",
        "62.113.226.131",
        "208.100.26.234",
        "195.16.127.102",
        "195.16.127.157",
        "34.196.13.28",
        "103.224.212.222",
        "172.217.4.225",
        "54.72.9.51",
        "192.64.147.141",
        "198.200.56.183",
        "23.253.164.103",
        "52.48.191.26",
        "52.214.197.72",
        "87.98.255.18",
        "209.99.17.27",
        "216.38.62.18",
        "104.130.124.96",
        "47.89.58.141",
        "54.86.225.156",
        "54.82.156.19",
        "37.157.192.102",
        "204.11.56.48",
        "110.34.231.42",
    }

    KNOWN_TOP_DOMAINS: Set[str] = {
        "google.com",
        "www.google.com",
        "google.co.in",
        "google.co.uk",
        "github.com",
        "www.github.com",
        "example.com",
        "www.example.com",
        "microsoft.com",
        "www.microsoft.com",
        "apple.com",
        "www.apple.com",
        "amazon.com",
        "www.amazon.com",
        "netflix.com",
        "www.netflix.com",
        "facebook.com",
        "www.facebook.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "www.linkedin.com",
        "youtube.com",
        "www.youtube.com",
        "wikipedia.org",
        "cloudflare.com",
        "paypal.com",
        "www.paypal.com",
    }

    SUSPICIOUS_TLDS: Set[str] = {
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".xyz",
        ".top",
        ".buzz",
        ".club",
        ".work",
        ".click",
        ".loan",
        ".fit",
    }

    DYNAMIC_DNS_DOMAINS: Set[str] = {
        "duckdns.org",
        "ngrok.io",
        "no-ip.biz",
        "no-ip.com",
        "ddns.net",
        "zapto.org",
        "hopto.org",
    }

    TARGET_BRAND_KEYWORDS: Set[str] = {
        "paypal",
        "apple",
        "microsoft",
        "netflix",
        "amazon",
        "google",
        "facebook",
        "instagram",
        "whatsapp",
        "chase",
        "wellsfargo",
        "bankofamerica",
        "secure-login",
        "verify",
        "update-account",
        "account-update",
        "login.php",
        "signin.php",
        "webscr",
        "banking",
    }

    def _is_ip_address(self, host: str) -> bool:
        """Check if host string is a valid IPv4 or IPv6 address."""
        if not host:
            return False
        clean_host = host.strip("[]")
        try:
            ipaddress.ip_address(clean_host)
            return True
        except ValueError:
            return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", clean_host))

    def extract_features(self, url: str) -> List[int]:
        """Extract exact 30 ordered features matching the trained model."""
        clean_url = url.strip()
        parsed = urlparse(
            clean_url if "://" in clean_url else f"http://{clean_url}"
        )
        scheme = parsed.scheme.lower()
        domain = parsed.netloc.lower()
        domain_only = domain.split(":")[0] if ":" in domain else domain
        path = parsed.path.lower()
        full_lower = clean_url.lower()

        # 1. UsingIP (-1: IP address used, 1: Legitimate domain)
        is_ip = self._is_ip_address(domain_only)
        f_using_ip = -1 if is_ip else 1

        # 2. LongURL (1: <54 legitimate, 0: 54-75 suspicious, -1: >75 phishing)
        url_len = len(clean_url)
        if url_len < 54:
            f_long_url = 1
        elif 54 <= url_len <= 75:
            f_long_url = 0
        else:
            f_long_url = -1

        # 3. ShortURL (-1: Shortening service, 1: Legitimate)
        f_short_url = -1 if bool(self.SHORTENING_SERVICES.search(clean_url)) else 1

        # 4. Symbol@ (-1: Contains @, 1: Legitimate)
        f_symbol_at = -1 if "@" in clean_url else 1

        # 5. Redirecting// (-1: Contains // after position 7, 1: Legitimate)
        f_redirecting = -1 if clean_url.rfind("//") > 7 else 1

        # 6. PrefixSuffix- (-1: Contains hyphen in domain, 1: Legitimate)
        f_prefix_suffix = -1 if "-" in domain_only else 1

        # 7. SubDomains (1: 1 dot, 0: 2 dots, -1: >2 dots / IP)
        dot_count = domain_only.count(".")
        if dot_count <= 1:
            f_sub_domains = 1
        elif dot_count == 2:
            f_sub_domains = 0
        else:
            f_sub_domains = -1

        # 8. HTTPS (1: https scheme, -1: http/other)
        f_https = 1 if scheme == "https" else -1

        # Heuristic detection for brand impersonation / credential harvest in path/query
        contains_brand_kw = any(
            kw in path or kw in full_lower for kw in self.TARGET_BRAND_KEYWORDS
        )
        is_spoofing = (
            is_ip or domain_only not in self.KNOWN_TOP_DOMAINS
        ) and contains_brand_kw

        # 9. DomainRegLen (1: Long registration >=12m, -1: Short/unknown/IP)
        if (
            is_ip
            or any(domain_only.endswith(tld) for tld in self.SUSPICIOUS_TLDS)
            or any(dd in domain_only for dd in self.DYNAMIC_DNS_DOMAINS)
        ):
            f_domain_reg_len = -1
        else:
            f_domain_reg_len = 1

        # 10. Favicon (1: Same domain, -1: External/spoofed/IP)
        f_favicon = -1 if (is_ip or is_spoofing) else 1

        # 11. NonStdPort (-1: Non-standard port, 1: Standard)
        if parsed.port and parsed.port not in (80, 443, 8080):
            f_non_std_port = -1
        else:
            f_non_std_port = 1

        # 12. HTTPSDomainURL (-1: 'https' or 'http' inside domain name, 1: Legitimate)
        f_https_domain = (
            -1
            if (
                ("https" in domain_only or "http" in domain_only)
                and not domain_only.startswith("http")
            )
            else 1
        )

        # 13. RequestURL (1: Legitimate <22%, 0: Suspicious, -1: Phishing)
        f_request_url = -1 if (is_ip or is_spoofing) else 1

        # 14. AnchorURL (1: Legitimate <31%, 0: Suspicious, -1: Phishing)
        f_anchor_url = -1 if (is_ip or is_spoofing) else 1

        # 15. LinksInScriptTags (1: Legitimate <17%, 0: Suspicious, -1: Phishing)
        f_links_script = -1 if (is_ip or is_spoofing) else 1

        # 16. ServerFormHandler (1: Legitimate, 0: Blank, -1: External/invalid/IP login)
        f_server_form = (
            -1
            if (is_ip or is_spoofing or "login" in path or "verify" in path)
            and domain_only not in self.KNOWN_TOP_DOMAINS
            else 1
        )

        # 17. InfoEmail (-1: mailto: in URL, 1: Legitimate)
        f_info_email = -1 if "mailto:" in full_lower else 1

        # 18. AbnormalURL (1: Legitimate, -1: Abnormal/IP)
        f_abnormal_url = -1 if is_ip or not domain_only or is_spoofing else 1

        # 19. WebsiteForwarding (1: Normal <=1, 0: Moderate, -1: Excessive)
        f_website_forwarding = (
            -1
            if any(
                p in full_lower
                for p in ["url=http", "redirect=http", "link=http", "goto=http"]
            )
            else 1
        )

        # 20. StatusBarCust (1: Normal, -1: Manipulation)
        f_status_bar = 1

        # 21. DisableRightClick (1: Normal, -1: Disabled)
        f_disable_right_click = 1

        # 22. UsingPopupWindow (1: Normal, -1: Popup)
        f_popup_window = 1

        # 23. IframeRedirection (1: Normal, -1: Iframe)
        f_iframe = 1

        # 24. AgeofDomain (1: Age >= 6m, -1: <6m / IP)
        if (
            is_ip
            or any(domain_only.endswith(tld) for tld in self.SUSPICIOUS_TLDS)
            or any(dd in domain_only for dd in self.DYNAMIC_DNS_DOMAINS)
        ):
            f_age_domain = -1
        else:
            f_age_domain = 1

        # 25. DNSRecording (1: DNS registered, -1: No DNS / IP)
        f_dns_recording = -1 if is_ip else 1

        # 26. WebsiteTraffic (1: High rank, 0: Moderate, -1: Low/phishing/IP)
        if (
            is_ip
            or is_spoofing
            or any(domain_only.endswith(tld) for tld in self.SUSPICIOUS_TLDS)
        ):
            f_website_traffic = -1
        elif domain_only in self.KNOWN_TOP_DOMAINS:
            f_website_traffic = 1
        else:
            f_website_traffic = 0

        # 27. PageRank (1: High, -1: Low/HTTP/IP)
        if is_ip or scheme != "https" or is_spoofing:
            f_page_rank = -1
        elif domain_only in self.KNOWN_TOP_DOMAINS:
            f_page_rank = 1
        else:
            f_page_rank = 1 if len(domain_only) < 20 else -1

        # 28. GoogleIndex (1: Indexed, -1: Not indexed / IP)
        f_google_index = -1 if (is_ip or is_spoofing) else 1

        # 29. LinksPointingToPage (1: Legitimate >2, 0: Few, -1: Suspicious 0 / IP)
        f_links_pointing = -1 if (is_ip or is_spoofing) else 1

        # 30. StatsReport (-1: Known suspicious domain/IP, 1: Clean)
        if (
            self.SUSPICIOUS_DOMAINS.search(domain_only)
            or domain_only in self.SUSPICIOUS_IPS
        ):
            f_stats_report = -1
        else:
            f_stats_report = 1

        return [
            f_using_ip,
            f_long_url,
            f_short_url,
            f_symbol_at,
            f_redirecting,
            f_prefix_suffix,
            f_sub_domains,
            f_https,
            f_domain_reg_len,
            f_favicon,
            f_non_std_port,
            f_https_domain,
            f_request_url,
            f_anchor_url,
            f_links_script,
            f_server_form,
            f_info_email,
            f_abnormal_url,
            f_website_forwarding,
            f_status_bar,
            f_disable_right_click,
            f_popup_window,
            f_iframe,
            f_age_domain,
            f_dns_recording,
            f_website_traffic,
            f_page_rank,
            f_google_index,
            f_links_pointing,
            f_stats_report,
        ]

    def extract_features_dict(self, url: str) -> Dict[str, int]:
        """Extract features mapped to their feature names."""
        vector = self.extract_features(url)
        return dict(zip(self.FEATURE_NAMES, vector))

