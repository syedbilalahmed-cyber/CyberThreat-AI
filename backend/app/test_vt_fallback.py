"""Step 3: Comprehensive Verification Test Suite for VirusTotal Fallback Layer.

Test Scenarios:
1. VirusTotal OFF / Unconfigured:
   - Automatic fallback to real open-source intelligence.
   - Provider attempted = 'VirusTotal', Provider status = 'not_configured'.
   - Provider used = Open-source provider string.
   - Fallback reason recorded.
   - Verdict = 'Unknown'.
2. Invalid API Key (HTTP 401/403):
   - Fallback triggered automatically.
   - Provider status = 'invalid_key'.
3. Rate Limited (HTTP 429 RateLimitExceededError):
   - Fallback triggered automatically.
   - Provider status = 'rate_limited'.
4. Quota Unavailable (HTTP 429 QuotaExceededError):
   - Fallback triggered automatically.
   - Provider status = 'quota_unavailable'.
5. VirusTotal Unavailable (HTTP 503 / Timeout):
   - Fallback triggered automatically.
   - Provider status = 'unavailable'.
6. VirusTotal Successfully Returns Data:
   - Provider used = 'VirusTotal'.
   - Fallback reason = None.
   - Verdict derived strictly from VirusTotal response.
7. Test Targets:
   - Domain: example.com
   - IP: 8.8.8.8
   - File: Harmless test file ('harmless_sample.txt')
   - Hash: SHA-256 of harmless test file
8. URL Target:
   - ML model ONLY used.
   - ML prediction present.
   - VirusTotal is None.
"""
import asyncio
import hashlib
import json
from unittest.mock import AsyncMock, patch
import httpx

from app.services.virustotal_provider import VirusTotalProvider
from app.services.target_router import TargetRouterService


def make_mock_response(status_code: int, json_data: dict) -> httpx.Response:
    request = httpx.Request("GET", "https://www.virustotal.com/api/v3/test")
    return httpx.Response(status_code=status_code, json=json_data, request=request)


# Harmless test file payload & hash
TEST_FILE_CONTENT = b"Harmless test file content for CyberThreat AI Step 3 fallback verification."
TEST_FILE_NAME = "harmless_sample.txt"
TEST_FILE_SHA256 = hashlib.sha256(TEST_FILE_CONTENT).hexdigest()


async def run_step3_tests():
    print("================================================================================")
    print("STEP 3: VIRUSTOTAL AUTOMATIC FALLBACK TO OPEN-SOURCE INTELLIGENCE")
    print("================================================================================\n")

    # -------------------------------------------------------------------------
    # Scenario 1: VirusTotal OFF / Not Configured (Default state)
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 1 & 2] Testing VirusTotal OFF / Not Configured ---")
    router_unconf = TargetRouterService(vt_provider=VirusTotalProvider(api_key=None))

    # Test Domain
    res_domain = await router_unconf.analyze_target("example.com", target_type="DOMAIN")
    assert res_domain["target_type"] == "DOMAIN"
    assert res_domain["provider_attempted"] == "VirusTotal"
    assert res_domain["provider_status"] == "not_configured"
    assert res_domain["provider_used"] == "RDAP + DNS + IP Intelligence"
    assert "not configured" in res_domain["fallback_reason"].lower()
    assert res_domain["verdict"] == "Unknown", "Unconfigured VT must produce 'Unknown' verdict"
    assert res_domain["ml_prediction"] is None, "Domain must NOT have ML prediction"
    assert res_domain.get("domain_intelligence") is not None
    print("  [PASS] Domain Fallback (Unconfigured) -> RDAP/DNS/IP populated, Status=not_configured, Verdict=Unknown")

    # Test IP (8.8.8.8)
    res_ip = await router_unconf.analyze_target("8.8.8.8", target_type="IP")
    assert res_ip["target_type"] == "IP"
    assert res_ip["provider_attempted"] == "VirusTotal"
    assert res_ip["provider_status"] == "not_configured"
    assert res_ip["provider_used"] == "Real IP / ASN Intelligence"
    assert res_ip["verdict"] == "Unknown"
    assert res_ip["ml_prediction"] is None
    assert len(res_ip.get("ip_intelligence", [])) > 0
    print("  [PASS] IP Fallback (Unconfigured) -> Real IP/ASN Intelligence populated, Status=not_configured")

    # Test File
    res_file = await router_unconf.analyze_target(TEST_FILE_NAME, target_type="FILE", file_bytes=TEST_FILE_CONTENT)
    assert res_file["target_type"] == "FILE"
    assert res_file["provider_attempted"] == "VirusTotal"
    assert res_file["provider_status"] == "not_configured"
    assert res_file["provider_used"] == "Local File Metadata & Cryptographic Hashes"
    assert res_file["file_metadata"]["sha256"] == TEST_FILE_SHA256
    assert res_file["verdict"] == "Unknown"
    print("  [PASS] File Fallback (Unconfigured) -> Local Hashes (SHA-256/SHA-1/MD5) computed, Status=not_configured")

    # Test Hash
    res_hash = await router_unconf.analyze_target(TEST_FILE_SHA256, target_type="HASH")
    assert res_hash["target_type"] == "HASH"
    assert res_hash["provider_attempted"] == "VirusTotal"
    assert res_hash["provider_status"] == "not_configured"
    assert res_hash["provider_used"] == "Cryptographic Hash Validation & Open-Source Intelligence"
    assert res_hash["hash_intelligence"]["algorithm"] == "SHA256"
    assert res_hash["verdict"] == "Unknown"
    print("  [PASS] Hash Fallback (Unconfigured) -> Hash Format Classified, Status=not_configured\n")

    # -------------------------------------------------------------------------
    # Scenario 3: Invalid API Key (HTTP 401)
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 3] Testing Invalid API Key (HTTP 401) ---")
    mock_provider_invalid = VirusTotalProvider(api_key="invalid-bad-key")
    resp_401 = make_mock_response(401, {"error": {"code": "WrongCredentialsError", "message": "Invalid API key"}})

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_401):
        router_401 = TargetRouterService(vt_provider=mock_provider_invalid)
        res = await router_401.analyze_target("example.com", target_type="DOMAIN")
        assert res["provider_attempted"] == "VirusTotal"
        assert res["provider_status"] == "invalid_key"
        assert res["provider_used"] == "RDAP + DNS + IP Intelligence"
        assert "invalid or unauthorized" in res["fallback_reason"].lower()
        assert res["verdict"] == "Unknown"
        print("  [PASS] Invalid API Key Fallback -> Provider Status=invalid_key, Source=RDAP + DNS + IP Intelligence\n")

    # -------------------------------------------------------------------------
    # Scenario 4: Rate Limited (HTTP 429)
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 4] Testing Rate Limited (HTTP 429) ---")
    resp_429_rate = make_mock_response(429, {"error": {"code": "RateLimitExceededError", "message": "Rate limit exceeded"}})

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_rate):
        router_rate = TargetRouterService(vt_provider=mock_provider_invalid)
        res = await router_rate.analyze_target("8.8.8.8", target_type="IP")
        assert res["provider_attempted"] == "VirusTotal"
        assert res["provider_status"] == "rate_limited"
        assert res["provider_used"] == "Real IP / ASN Intelligence"
        assert "rate limit exceeded" in res["fallback_reason"].lower()
        assert res["verdict"] == "Unknown"
        print("  [PASS] Rate Limited Fallback -> Provider Status=rate_limited, Source=Real IP / ASN Intelligence\n")

    # -------------------------------------------------------------------------
    # Scenario 5: Quota Unavailable (HTTP 429 QuotaExceededError)
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 5] Testing Quota Unavailable (HTTP 429 QuotaExceededError) ---")
    resp_429_quota = make_mock_response(429, {"error": {"code": "QuotaExceededError", "message": "Quota exhausted"}})

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_quota):
        router_quota = TargetRouterService(vt_provider=mock_provider_invalid)
        res = await router_quota.analyze_target(TEST_FILE_SHA256, target_type="HASH")
        assert res["provider_attempted"] == "VirusTotal"
        assert res["provider_status"] == "quota_unavailable"
        assert res["provider_used"] == "Cryptographic Hash Validation & Open-Source Intelligence"
        assert "quota limit reached" in res["fallback_reason"].lower()
        assert res["verdict"] == "Unknown"
        print("  [PASS] Quota Unavailable Fallback -> Provider Status=quota_unavailable, Source=Hash Intelligence\n")

    # -------------------------------------------------------------------------
    # Scenario 6: VirusTotal Unavailable (HTTP 503 / Timeout)
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 6] Testing VirusTotal Unavailable (Timeout) ---")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, side_effect=httpx.TimeoutException("Timeout")):
        router_unavail = TargetRouterService(vt_provider=mock_provider_invalid)
        res = await router_unavail.analyze_target("example.com", target_type="DOMAIN")
        assert res["provider_attempted"] == "VirusTotal"
        assert res["provider_status"] == "unavailable"
        assert res["provider_used"] == "RDAP + DNS + IP Intelligence"
        assert "timed out" in res["fallback_reason"].lower()
        assert res["verdict"] == "Unknown"
        print("  [PASS] Unavailable/Timeout Fallback -> Provider Status=unavailable, Automatic Open-Source Fallback\n")

    # -------------------------------------------------------------------------
    # Scenario 7: VirusTotal Successfully Returns Data
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 7] Testing VirusTotal Successfully Returns Data ---")
    sample_domain_vt = {
        "data": {
            "id": "example.com",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 75,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 10,
                },
                "reputation": 50,
            },
        }
    }
    mock_resp_success = make_mock_response(200, sample_domain_vt)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp_success):
        router_success = TargetRouterService(vt_provider=VirusTotalProvider(api_key="valid-key"))
        res = await router_success.analyze_target("example.com", target_type="DOMAIN")
        assert res["provider_attempted"] == "VirusTotal"
        assert res["provider_status"] == "available"
        assert res["provider_used"] == "VirusTotal"
        assert res["fallback_reason"] is None
        assert res["verdict"] == "Clean"
        assert res["virustotal"]["available"] is True
        assert res["virustotal"]["malicious_votes"] == 0
        assert res["virustotal"]["harmless_votes"] == 75
        print("  [PASS] VirusTotal Available -> Provider Used=VirusTotal, Fallback Reason=None, Verdict=Clean\n")

    # -------------------------------------------------------------------------
    # Scenario 8: URL Target (Strict ML ONLY verification)
    # -------------------------------------------------------------------------
    print("--- [URL STRICT ML VERIFICATION] Testing URL -> ML Classifier ONLY ---")
    res_url = await router_unconf.analyze_target("https://google.com/search?q=cyberthreat", target_type="URL")
    assert res_url["target_type"] == "URL"
    assert res_url["provider_attempted"] == "ML Classifier"
    assert res_url["provider_status"] == "available"
    assert "GradientBoostingClassifier" in res_url["provider_used"]
    assert res_url["fallback_reason"] is None
    assert res_url["ml_prediction"] is not None
    assert res_url["ml_prediction"]["features_used"] == 30
    assert res_url["virustotal"] is None
    print("  [PASS] URL Pipeline strictly executes ML Classifier without VT dependency\n")

    print("================================================================================")
    print("ALL STEP 3 FALLBACK VERIFICATION TESTS PASSED SUCCESSFULLY!")
    print("================================================================================")


if __name__ == "__main__":
    asyncio.run(run_step3_tests())
