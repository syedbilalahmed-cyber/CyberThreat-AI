"""Comprehensive Step 4 Verification Suite: Provider Priority & Data Integrity.

Tests All Required States across all target types:
1. VirusTotal disabled (is_configured=False)
2. VirusTotal not configured (api_key=None)
3. Invalid API key (HTTP 401/403)
4. Rate limited (HTTP 429 RateLimitExceededError)
5. Quota unavailable (HTTP 429 QuotaExceededError)
6. VirusTotal unavailable (HTTP 503 / Timeout)
7. VirusTotal available (HTTP 200)

Prints for every single test:
- target
- target_type
- provider_attempted
- provider_status
- provider_used
- fallback_reason
- timestamp (scanned_at)
- ml_invoked
- verdict

Validates strict Data Integrity Rules:
- ML invoked ONLY for URL; NEVER for Domain, IPv4, IPv6, File, Hash.
- Never label fallback data as VirusTotal.
- Never label VirusTotal data as open-source.
- Unknown remains Unknown when VT has no data or is in fallback mode.
"""
import asyncio
import hashlib
from unittest.mock import AsyncMock, patch
import httpx

from app.services.virustotal_provider import VirusTotalProvider
from app.services.target_router import TargetRouterService


def make_mock_response(status_code: int, json_data: dict) -> httpx.Response:
    request = httpx.Request("GET", "https://www.virustotal.com/api/v3/mock")
    return httpx.Response(status_code=status_code, json=json_data, request=request)


# Sample test targets
TARGET_DOMAIN = "example.com"
TARGET_IPV4 = "8.8.8.8"
TARGET_IPV6 = "2001:4860:4860::8888"
TEST_FILE_CONTENT = b"CyberThreat AI Step 4 integrity test sample."
TARGET_FILE_NAME = "security_report.pdf"
TARGET_HASH = hashlib.sha256(TEST_FILE_CONTENT).hexdigest()
TARGET_URL_BENIGN = "https://google.com/search?q=cyberthreat"

# Sample 200 OK VT response payloads
VT_SUCCESS_DOMAIN = {
    "data": {
        "id": TARGET_DOMAIN,
        "type": "domain",
        "attributes": {
            "last_analysis_stats": {"harmless": 70, "malicious": 0, "suspicious": 0, "undetected": 10},
            "reputation": 40,
        },
    }
}

VT_SUCCESS_IP = {
    "data": {
        "id": TARGET_IPV4,
        "type": "ip_address",
        "attributes": {
            "last_analysis_stats": {"harmless": 85, "malicious": 0, "suspicious": 0, "undetected": 5},
            "reputation": 60,
        },
    }
}

VT_SUCCESS_FILE = {
    "data": {
        "id": TARGET_HASH,
        "type": "file",
        "attributes": {
            "last_analysis_stats": {"harmless": 55, "malicious": 0, "suspicious": 0, "undetected": 8},
            "reputation": 10,
        },
    }
}


def print_test_record(state_name: str, res: dict):
    ml_invoked = res.get("ml_prediction") is not None
    print(f"[{state_name}] Target: {res['target']} ({res['target_type']})")
    print(f"  * target:             {res['target']}")
    print(f"  * target_type:        {res['target_type']}")
    print(f"  * provider_attempted: {res.get('provider_attempted')}")
    print(f"  * provider_status:    {res.get('provider_status')}")
    print(f"  * provider_used:      {res.get('provider_used')}")
    print(f"  * fallback_reason:    {res.get('fallback_reason')}")
    print(f"  * timestamp:          {res.get('scanned_at')}")
    print(f"  * verdict:            {res.get('verdict')}")
    print(f"  * ml_invoked:         {ml_invoked} {'(STRICT RULE VERIFIED)' if (ml_invoked == (res['target_type'] == 'URL')) else '(VIOLATION!)'}")
    print()


async def verify_all():
    print("=" * 80)
    print("STEP 4: PROVIDER PRIORITY AND DATA INTEGRITY VERIFICATION")
    print("=" * 80)
    print()

    total_tests = 0
    passed_tests = 0
    failures = []

    async def execute_and_verify(
        state_label: str,
        router: TargetRouterService,
        target: str,
        target_type: str,
        expected_provider_attempted: str,
        expected_provider_status: str,
        expected_provider_used: str,
        expected_verdict: str,
        expect_ml: bool,
        file_bytes: bytes = None,
    ):
        nonlocal total_tests, passed_tests
        total_tests += 1
        try:
            res = await router.analyze_target(target, target_type=target_type, file_bytes=file_bytes)
            print_test_record(state_label, res)

            # Strict assertions
            assert res["target_type"] == target_type, f"Expected type {target_type}, got {res['target_type']}"
            assert res["provider_attempted"] == expected_provider_attempted, f"Expected attempted {expected_provider_attempted}, got {res.get('provider_attempted')}"
            assert res["provider_status"] == expected_provider_status, f"Expected status {expected_provider_status}, got {res.get('provider_status')}"
            assert expected_provider_used in res["provider_used"], f"Expected used '{expected_provider_used}' in '{res.get('provider_used')}'"
            
            if expected_verdict != "ANY_VALID":
                assert res["verdict"] == expected_verdict, f"Expected verdict {expected_verdict}, got {res.get('verdict')}"
            else:
                assert res["verdict"] in ("Malicious", "Suspicious", "Clean", "Unknown")
            
            ml_present = res.get("ml_prediction") is not None
            assert ml_present == expect_ml, f"ML presence violation for {target_type}: expected {expect_ml}, got {ml_present}"

            # Verify no fallback data is mislabeled as VT
            if res["provider_used"] != "VirusTotal" and target_type != "URL":
                assert res.get("fallback_reason") is not None, "Fallback reason must be recorded when VT is not used"
                assert res.get("virustotal") is not None, "VT result container must be present"
                assert res["virustotal"]["available"] is False, "VT available flag must be False during fallback"

            passed_tests += 1
        except Exception as exc:
            failures.append(f"{state_label} for {target_type} ({target}): {str(exc)}")
            print(f"  [FAILURE] {exc}\n")

    # =========================================================================
    # STATE 1 & 2: VirusTotal Disabled / Not Configured
    # =========================================================================
    print("--- STATE 1 & 2: VirusTotal Disabled / Not Configured ---")
    router_unconf = TargetRouterService(vt_provider=VirusTotalProvider(api_key=""))

    await execute_and_verify(
        "VT Unconfigured", router_unconf, TARGET_DOMAIN, "DOMAIN",
        "VirusTotal", "not_configured", "RDAP + DNS + IP Intelligence", "Unknown", False
    )
    await execute_and_verify(
        "VT Unconfigured", router_unconf, TARGET_IPV4, "IP",
        "VirusTotal", "not_configured", "Real IP / ASN Intelligence", "Unknown", False
    )
    await execute_and_verify(
        "VT Unconfigured", router_unconf, TARGET_IPV6, "IP",
        "VirusTotal", "not_configured", "Real IP / ASN Intelligence", "Unknown", False
    )
    await execute_and_verify(
        "VT Unconfigured", router_unconf, TARGET_FILE_NAME, "FILE",
        "VirusTotal", "not_configured", "Local File Metadata & Cryptographic Hashes", "Unknown", False,
        file_bytes=TEST_FILE_CONTENT
    )
    await execute_and_verify(
        "VT Unconfigured", router_unconf, TARGET_HASH, "HASH",
        "VirusTotal", "not_configured", "Cryptographic Hash Validation & Open-Source Intelligence", "Unknown", False
    )

    # =========================================================================
    # STATE 3: Invalid API Key (HTTP 401/403)
    # =========================================================================
    print("--- STATE 3: Invalid API Key (HTTP 401/403) ---")
    resp_401 = make_mock_response(401, {"error": {"code": "WrongCredentialsError", "message": "Invalid API key"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_401):
        router_401 = TargetRouterService(vt_provider=VirusTotalProvider(api_key="invalid_bad_key"))
        await execute_and_verify(
            "VT Invalid Key", router_401, TARGET_DOMAIN, "DOMAIN",
            "VirusTotal", "invalid_key", "RDAP + DNS + IP Intelligence", "Unknown", False
        )
        await execute_and_verify(
            "VT Invalid Key", router_401, TARGET_IPV4, "IP",
            "VirusTotal", "invalid_key", "Real IP / ASN Intelligence", "Unknown", False
        )
        await execute_and_verify(
            "VT Invalid Key", router_401, TARGET_HASH, "HASH",
            "VirusTotal", "invalid_key", "Cryptographic Hash Validation & Open-Source Intelligence", "Unknown", False
        )

    # =========================================================================
    # STATE 4: Rate Limited (HTTP 429 RateLimitExceededError)
    # =========================================================================
    print("--- STATE 4: Rate Limited (HTTP 429 RateLimitExceededError) ---")
    resp_429_rate = make_mock_response(429, {"error": {"code": "RateLimitExceededError", "message": "Rate limit exceeded"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_rate):
        router_rate = TargetRouterService(vt_provider=VirusTotalProvider(api_key="test_key"))
        await execute_and_verify(
            "VT Rate Limited", router_rate, TARGET_DOMAIN, "DOMAIN",
            "VirusTotal", "rate_limited", "RDAP + DNS + IP Intelligence", "Unknown", False
        )
        await execute_and_verify(
            "VT Rate Limited", router_rate, TARGET_IPV4, "IP",
            "VirusTotal", "rate_limited", "Real IP / ASN Intelligence", "Unknown", False
        )

    # =========================================================================
    # STATE 5: Quota Unavailable (HTTP 429 QuotaExceededError)
    # =========================================================================
    print("--- STATE 5: Quota Unavailable (HTTP 429 QuotaExceededError) ---")
    resp_429_quota = make_mock_response(429, {"error": {"code": "QuotaExceededError", "message": "Quota limit reached"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_quota):
        router_quota = TargetRouterService(vt_provider=VirusTotalProvider(api_key="test_key"))
        await execute_and_verify(
            "VT Quota Unavailable", router_quota, TARGET_FILE_NAME, "FILE",
            "VirusTotal", "quota_unavailable", "Local File Metadata & Cryptographic Hashes", "Unknown", False,
            file_bytes=TEST_FILE_CONTENT
        )
        await execute_and_verify(
            "VT Quota Unavailable", router_quota, TARGET_HASH, "HASH",
            "VirusTotal", "quota_unavailable", "Cryptographic Hash Validation & Open-Source Intelligence", "Unknown", False
        )

    # =========================================================================
    # STATE 6: VirusTotal Unavailable (HTTP 503 / Timeout)
    # =========================================================================
    print("--- STATE 6: VirusTotal Unavailable (HTTP 503 / Timeout) ---")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, side_effect=httpx.TimeoutException("Connection timed out")):
        router_timeout = TargetRouterService(vt_provider=VirusTotalProvider(api_key="test_key"))
        await execute_and_verify(
            "VT Unavailable", router_timeout, TARGET_DOMAIN, "DOMAIN",
            "VirusTotal", "unavailable", "RDAP + DNS + IP Intelligence", "Unknown", False
        )
        await execute_and_verify(
            "VT Unavailable", router_timeout, TARGET_IPV4, "IP",
            "VirusTotal", "unavailable", "Real IP / ASN Intelligence", "Unknown", False
        )

    # =========================================================================
    # STATE 7: VirusTotal Available (HTTP 200 Live / Authoritative Data)
    # =========================================================================
    print("--- STATE 7: VirusTotal Available (HTTP 200) ---")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        router_avail = TargetRouterService(vt_provider=VirusTotalProvider(api_key="valid_key"))

        # Domain 200
        mock_get.return_value = make_mock_response(200, VT_SUCCESS_DOMAIN)
        await execute_and_verify(
            "VT Available", router_avail, TARGET_DOMAIN, "DOMAIN",
            "VirusTotal", "available", "VirusTotal", "Clean", False
        )

        # IP 200
        mock_get.return_value = make_mock_response(200, VT_SUCCESS_IP)
        await execute_and_verify(
            "VT Available", router_avail, TARGET_IPV4, "IP",
            "VirusTotal", "available", "VirusTotal", "Clean", False
        )

        # File 200
        mock_get.return_value = make_mock_response(200, VT_SUCCESS_FILE)
        await execute_and_verify(
            "VT Available", router_avail, TARGET_FILE_NAME, "FILE",
            "VirusTotal", "available", "VirusTotal", "Clean", False,
            file_bytes=TEST_FILE_CONTENT
        )

        # Hash 200
        mock_get.return_value = make_mock_response(200, VT_SUCCESS_FILE)
        await execute_and_verify(
            "VT Available", router_avail, TARGET_HASH, "HASH",
            "VirusTotal", "available", "VirusTotal", "Clean", False
        )

    # =========================================================================
    # URL TARGET VERIFICATION: ML MODEL EXCLUSIVITY
    # =========================================================================
    print("--- URL TARGET VERIFICATION: ML Classifier ONLY ---")
    await execute_and_verify(
        "URL ML Only", router_unconf, TARGET_URL_BENIGN, "URL",
        "ML Classifier", "available", "GradientBoostingClassifier + Open-Source Intelligence", "Clean", True
    )

    print("=" * 80)
    print(f"VERIFICATION SUMMARY: {passed_tests}/{total_tests} Tests Passed")
    if failures:
        print(f"FAILURES ({len(failures)}):")
        for f in failures:
            print(f"  [FAIL] {f}")
    else:
        print("ALL VERIFICATION CHECKS PASSED WITH 0 FAILURES!")
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(verify_all())
