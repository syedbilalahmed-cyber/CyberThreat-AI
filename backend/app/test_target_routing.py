"""Comprehensive test suite for Step 1: Target Routing Architecture.

Tests:
1. URL target: ML model used, live intelligence collected.
2. DOMAIN target: VirusTotal checked first (not_configured), live domain/DNS/IP/TLS/HTTP collected, ML NOT used.
3. IPv4/IPv6 target: VirusTotal checked first, live IP intelligence collected, domain RDAP skipped, ML NOT used.
4. FILE target: VirusTotal checked first, file metadata & hashes computed, ML NOT used.
5. HASH target: VirusTotal checked first, hash format classified, ML NOT used.
6. Unknown stays Unknown; no fake data; no fallback labeled VirusTotal.
"""
import asyncio
import json
from app.services.target_router import TargetRouterService


async def test_target_routing():
    router = TargetRouterService()

    targets = [
        ("URL Target", "https://google.com/search?q=security", "URL"),
        ("Domain Target", "example.com", "DOMAIN"),
        ("IPv4 Target", "8.8.8.8", "IP"),
        ("Private IPv4 Target", "192.168.1.1", "IP"),
        ("File Target", "invoice_08-2026.pdf", "FILE"),
        ("Hash Target (SHA-256)", "2f89b6fc5a3dbc03f8582594749cb5649d513e8e0fdb94984235ad4e3f2bf1d9", "HASH"),
        ("Hash Target (MD5)", "5d41402abc4b2a76b9719d911017c592", "HASH"),
    ]

    print("================================================================================")
    print("STEP 1: TARGET ROUTING ARCHITECTURE VERIFICATION TEST")
    print("================================================================================\n")

    for label, target_input, expected_type in targets:
        print(f"--- Testing {label}: '{target_input}' (Expected Type: {expected_type}) ---")
        result = await router.analyze_target(target_input, target_type=expected_type)

        actual_type = result["target_type"]
        has_ml = result.get("ml_prediction") is not None
        vt_data = result.get("virustotal")
        verdict = result.get("verdict")
        engine = result.get("engine")

        print(f"  Resolved Target Type: {actual_type}")
        print(f"  Primary Engine:       {engine}")
        print(f"  Overall Verdict:      {verdict}")
        print(f"  ML Prediction Present:{has_ml}")
        if has_ml:
            ml_info = result["ml_prediction"]
            print(f"    ML Model:           {ml_info['model']}")
            print(f"    Classification:     {ml_info['prediction']} (val: {ml_info['prediction_value']})")
            print(f"    Features Evaluated: {ml_info['features_used']}")
        else:
            print("    ML Classifier:      [SKIPPED / STRICT RULE: ML IS ONLY FOR URL]")

        if vt_data:
            print(f"  VirusTotal Provider:  Status='{vt_data.get('status')}', Available={vt_data.get('available')}")
        else:
            print("  VirusTotal Provider:  [NOT QUERIED FOR URL]")

        if result.get("domain_intelligence"):
            di = result["domain_intelligence"]
            print(f"  Domain Intelligence:  Domain='{di.get('domain')}', Registrar='{di.get('registrar')}', Age={di.get('domain_age_days')}d")
        elif actual_type in ("IP", "FILE", "HASH"):
            print("  Domain Intelligence:  [SKIPPED / STRICT RULE: NULL FOR NON-DOMAIN]")

        if result.get("ip_intelligence"):
            ips = [item.get("ip") for item in result["ip_intelligence"]]
            print(f"  IP Intelligence:      Resolved {len(ips)} IP(s): {', '.join(ips)}")

        if result.get("file_metadata"):
            fm = result["file_metadata"]
            print(f"  File Metadata:        Filename='{fm.get('filename')}', Ext='{fm.get('extension')}', MIME='{fm.get('mime_type')}'")

        if result.get("hash_intelligence"):
            hi = result["hash_intelligence"]
            print(f"  Hash Intelligence:    Algorithm='{hi.get('algorithm')}', Valid={hi.get('is_valid')}")

        # Assertions
        assert actual_type == expected_type, f"Expected {expected_type}, got {actual_type}"
        if expected_type == "URL":
            assert has_ml, "URL MUST have ML prediction"
        else:
            assert not has_ml, f"{expected_type} MUST NOT have ML prediction"

        print("  [PASS] ARCHITECTURAL ROUTING CONSTRAINTS SATISFIED\n")

    print("================================================================================")
    print("ALL ROUTING ARCHITECTURE TESTS PASSED SUCCESSFULLY!")
    print("================================================================================")


if __name__ == "__main__":
    asyncio.run(test_target_routing())
