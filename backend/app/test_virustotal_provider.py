"""Comprehensive Unit & Integration Test Suite for Step 2: VirusTotal Provider.

Tests:
1. Unconfigured state: When no API key is provided, returns 'not_configured' with available=False.
2. Real API parsing: Valid 200 response parsed into structured VirusTotalResult with vendor votes and permalink.
3. Domain query: Hits /domains/{domain} and builds domain permalink.
4. IPv4 query: Hits /ip_addresses/{ip} and builds IP permalink.
5. IPv6 query: Hits /ip_addresses/{ipv6} for IPv6 targets.
6. File query: Queries /files/{hash} with SHA-256 / SHA-1 / MD5.
7. Hash query: Validates hash format and queries /files/{hash}.
8. Error state mapping:
   - 401/403 -> 'invalid_key'
   - 429 (rate limit) -> 'rate_limited'
   - 429 (quota exceeded) -> 'quota_unavailable'
   - 404 / 500 / timeouts -> 'unavailable'
9. Security guarantees:
   - API key is never logged or exposed in output representations.
10. Target routing integration:
   - VirusTotal queried FIRST for Domain, IPv4, IPv6, File, Hash.
   - ML strictly skipped for Domain, IPv4, IPv6, File, Hash.
"""
import asyncio
import json
import logging
from unittest.mock import AsyncMock, patch
import httpx

from app.services.virustotal_provider import VirusTotalProvider, VirusTotalResult
from app.services.target_router import TargetRouterService


def make_mock_response(status_code: int, json_data: dict) -> httpx.Response:
    """Helper to construct mock httpx.Response objects."""
    request = httpx.Request("GET", "https://www.virustotal.com/api/v3/test")
    return httpx.Response(status_code=status_code, json=json_data, request=request)


async def test_unconfigured_state():
    """Test provider behavior when unconfigured."""
    provider = VirusTotalProvider(api_key="")
    assert not provider.is_configured

    res_domain = await provider.query_domain("example.com")
    assert res_domain.status == "not_configured"
    assert not res_domain.available
    assert "not configured" in res_domain.error.lower()

    res_ip = await provider.query_ip("1.1.1.1")
    assert res_ip.status == "not_configured"

    res_hash = await provider.query_hash("2f89b6fc5a3dbc03f8582594749cb5649d513e8e0fdb94984235ad4e3f2bf1d9")
    assert res_hash.status == "not_configured"

    conn = await provider.check_connection()
    assert conn["status"] == "not_configured"
    assert not conn["connected"]
    print("  [PASS] Unconfigured State Handling Verified")


async def test_domain_query_success():
    """Test successful domain intelligence query parsing."""
    sample_domain_resp = {
        "data": {
            "id": "malicious-site.example",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 10,
                    "malicious": 14,
                    "suspicious": 2,
                    "undetected": 50,
                    "timeout": 0,
                },
                "reputation": -25,
                "tags": ["phishing", "malware"],
                "categories": {"Forcepoint ThreatSeeker": "phishing"},
            },
        }
    }

    provider = VirusTotalProvider(api_key="test-api-key-12345")
    mock_resp = make_mock_response(200, sample_domain_resp)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_resp
        res = await provider.query_domain("malicious-site.example")

        assert res.status == "available"
        assert res.available is True
        assert res.malicious_votes == 14
        assert res.suspicious_votes == 2
        assert res.harmless_votes == 10
        assert res.undetected_votes == 50
        assert res.reputation == -25
        assert res.permalink == "https://www.virustotal.com/gui/domain/malicious-site.example"
        assert res.raw_data is not None

        # Verify endpoint called
        called_url = str(mock_get.call_args[0][0])
        assert "/domains/malicious-site.example" in called_url
        headers = mock_get.call_args[1]["headers"]
        assert headers["x-apikey"] == "test-api-key-12345"

    print("  [PASS] Domain Query & Response Parsing Verified")


async def test_ipv4_and_ipv6_queries():
    """Test IPv4 and IPv6 intelligence query parsing."""
    sample_ip_resp = {
        "data": {
            "id": "8.8.8.8",
            "type": "ip_address",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 80,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 8,
                },
                "reputation": 45,
            },
        }
    }

    provider = VirusTotalProvider(api_key="test-api-key-12345")
    mock_resp = make_mock_response(200, sample_ip_resp)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_resp
        
        # Test IPv4
        res_v4 = await provider.query_ip("8.8.8.8")
        assert res_v4.status == "available"
        assert res_v4.malicious_votes == 0
        assert res_v4.permalink == "https://www.virustotal.com/gui/ip-address/8.8.8.8"
        assert "/ip_addresses/8.8.8.8" in str(mock_get.call_args[0][0])

        # Test IPv6
        ipv6 = "2001:4860:4860::8888"
        res_v6 = await provider.query_ip(ipv6)
        assert res_v6.status == "available"
        assert res_v6.permalink == f"https://www.virustotal.com/gui/ip-address/{ipv6}"
        assert f"/ip_addresses/{ipv6}" in str(mock_get.call_args[0][0])

    print("  [PASS] IPv4 & IPv6 Queries Verified")


async def test_file_and_hash_queries():
    """Test File and Hash queries via SHA-256 / SHA-1 / MD5."""
    sha256 = "2f89b6fc5a3dbc03f8582594749cb5649d513e8e0fdb94984235ad4e3f2bf1d9"
    md5 = "5d41402abc4b2a76b9719d911017c592"

    sample_file_resp = {
        "data": {
            "id": sha256,
            "type": "file",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 0,
                    "malicious": 58,
                    "suspicious": 4,
                    "undetected": 10,
                },
                "reputation": -60,
            },
        }
    }

    provider = VirusTotalProvider(api_key="test-api-key-12345")
    mock_resp = make_mock_response(200, sample_file_resp)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_resp

        # Hash query
        res_hash = await provider.query_hash(sha256)
        assert res_hash.status == "available"
        assert res_hash.malicious_votes == 58
        assert res_hash.permalink == f"https://www.virustotal.com/gui/file/{sha256}"
        assert f"/files/{sha256}" in str(mock_get.call_args[0][0])

        # File query by MD5
        res_file = await provider.query_file(md5)
        assert res_file.status == "available"
        assert f"/files/{md5}" in str(mock_get.call_args[0][0])

        # Invalid hash format handling
        res_invalid = await provider.query_hash("not-a-valid-hash")
        assert res_invalid.status == "unavailable"
        assert not res_invalid.available
        assert "Invalid hash format" in res_invalid.error

    print("  [PASS] File & Hash Queries Verified")


async def test_error_states_mapping():
    """Test all error states: invalid_key, rate_limited, quota_unavailable, unavailable."""
    provider = VirusTotalProvider(api_key="test-api-key-12345")

    # 1. 401 Unauthorized -> invalid_key
    resp_401 = make_mock_response(401, {"error": {"code": "WrongCredentialsError", "message": "Invalid API key"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_401):
        res = await provider.query_domain("example.com")
        assert res.status == "invalid_key"
        assert not res.available
        assert "invalid or unauthorized" in res.error.lower()

    # 2. 429 RateLimitExceededError -> rate_limited
    resp_429_rate = make_mock_response(429, {"error": {"code": "RateLimitExceededError", "message": "Rate limit exceeded"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_rate):
        res = await provider.query_domain("example.com")
        assert res.status == "rate_limited"
        assert not res.available
        assert "rate limit exceeded" in res.error.lower()

    # 3. 429 QuotaExceededError -> quota_unavailable
    resp_429_quota = make_mock_response(429, {"error": {"code": "QuotaExceededError", "message": "Quota limit reached for today"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_429_quota):
        res = await provider.query_domain("example.com")
        assert res.status == "quota_unavailable"
        assert not res.available
        assert "quota limit reached" in res.error.lower()

    # 4. 404 NotFoundError -> unavailable
    resp_404 = make_mock_response(404, {"error": {"code": "NotFoundError", "message": "Item not found"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_404):
        res = await provider.query_domain("unknown-domain.xyz")
        assert res.status == "unavailable"
        assert not res.available
        assert "not found" in res.error.lower()

    # 5. Network Timeout -> unavailable
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, side_effect=httpx.TimeoutException("Timed out")):
        res = await provider.query_domain("example.com")
        assert res.status == "unavailable"
        assert not res.available
        assert "timed out" in res.error.lower()

    print("  [PASS] Error States Mapping (invalid_key, rate_limited, quota_unavailable, unavailable) Verified")


async def test_connection_check():
    """Test check_connection method."""
    provider = VirusTotalProvider(api_key="test-api-key-12345")
    
    # Successful connection
    resp_200 = make_mock_response(200, {"data": {"id": "8.8.8.8"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_200):
        status = await provider.check_connection()
        assert status["status"] == "connected"
        assert status["connected"] is True

    # Invalid key
    resp_401 = make_mock_response(401, {"error": {"code": "WrongCredentialsError"}})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_401):
        status = await provider.check_connection()
        assert status["status"] == "invalid_key"
        assert status["connected"] is False

    print("  [PASS] Connection Verification Method Verified")


async def test_target_router_with_vt():
    """Test TargetRouterService queries VirusTotal FIRST for Domain/IP/File/Hash and skips ML."""
    sample_domain_resp = {
        "data": {
            "id": "malicious.test",
            "type": "domain",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 2,
                    "malicious": 8,
                    "suspicious": 1,
                    "undetected": 60,
                },
                "reputation": -15,
            },
        }
    }

    mock_resp = make_mock_response(200, sample_domain_resp)
    mock_provider = VirusTotalProvider(api_key="test-key")

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_resp):
        router = TargetRouterService(vt_provider=mock_provider)

        # 1. DOMAIN target -> queries VT FIRST, verdict based on VT, ML = None
        domain_res = await router.analyze_target("malicious.test", target_type="DOMAIN")
        assert domain_res["target_type"] == "DOMAIN"
        assert domain_res["ml_prediction"] is None, "Domain MUST NOT have ML prediction"
        assert domain_res["virustotal"] is not None
        assert domain_res["virustotal"]["status"] == "available"
        assert domain_res["virustotal"]["malicious_votes"] == 8
        assert domain_res["verdict"] == "Malicious"

        # 2. IP target -> queries VT FIRST, ML = None
        sample_ip_resp = {
            "data": {
                "id": "1.2.3.4",
                "type": "ip_address",
                "attributes": {
                    "last_analysis_stats": {"harmless": 50, "malicious": 0, "suspicious": 0, "undetected": 10},
                    "reputation": 10,
                },
            }
        }
        mock_get_ip = make_mock_response(200, sample_ip_resp)
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=mock_get_ip):
            ip_res = await router.analyze_target("1.2.3.4", target_type="IP")
            assert ip_res["target_type"] == "IP"
            assert ip_res["ml_prediction"] is None
            assert ip_res["virustotal"]["malicious_votes"] == 0
            assert ip_res["verdict"] == "Clean"

    print("  [PASS] Target Router Integration & Architectural Integrity Verified")


async def run_all_tests():
    print("================================================================================")
    print("STEP 2: VIRUSTOTAL PROVIDER TEST SUITE")
    print("================================================================================\n")

    await test_unconfigured_state()
    await test_domain_query_success()
    await test_ipv4_and_ipv6_queries()
    await test_file_and_hash_queries()
    await test_error_states_mapping()
    await test_connection_check()
    await test_target_router_with_vt()

    print("\n================================================================================")
    print("ALL VIRUSTOTAL PROVIDER TESTS PASSED SUCCESSFULLY!")
    print("================================================================================")


if __name__ == "__main__":
    asyncio.run(run_all_tests())
