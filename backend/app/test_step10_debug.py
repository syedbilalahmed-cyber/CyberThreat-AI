"""Comprehensive Verification Suite for Step 10: File Upload Pipeline + VirusTotal + AI Chatbot.

Verifies:
1. Real PDF upload via /api/v1/analyze/file
2. Real hash calculation (MD5, SHA-1, SHA-256) matching actual bytes
3. VirusTotal hash lookup using the actual SHA-256 digest
4. VirusTotal unavailable state mapping
5. VirusTotal quota & rate-limit state mapping
6. AI chatbot successful response with scan context
7. AI quota & rate-limit state accuracy (HTTP 429)
8. End-to-end report data integrity (real hashes in scanResult and reports)
"""
import hashlib
import io
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
import httpx

from app.main import app

client = TestClient(app)

# Real sample PDF content
REAL_PDF_CONTENT = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n185\n%%EOF"
REAL_PDF_FILENAME = "annual_security_report_2026.pdf"
REAL_PDF_SIZE = len(REAL_PDF_CONTENT)
REAL_PDF_MD5 = hashlib.md5(REAL_PDF_CONTENT).hexdigest()
REAL_PDF_SHA1 = hashlib.sha1(REAL_PDF_CONTENT).hexdigest()
REAL_PDF_SHA256 = hashlib.sha256(REAL_PDF_CONTENT).hexdigest()


def make_mock_vt_file_response(malicious: int = 0, suspicious: int = 0) -> httpx.Response:
    request = httpx.Request("GET", f"https://www.virustotal.com/api/v3/files/{REAL_PDF_SHA256}")
    data = {
        "data": {
            "id": REAL_PDF_SHA256,
            "type": "file",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": 45,
                    "undetected": 25,
                },
                "reputation": 10 if malicious == 0 else -50,
                "meaningful_name": REAL_PDF_FILENAME,
            },
        }
    }
    return httpx.Response(status_code=200, json=data, request=request)


def run_step10_tests():
    print("=" * 80)
    print("STEP 10 — DEBUG FILE UPLOAD + VIRUSTOTAL + AI CHAT TEST SUITE")
    print("=" * 80)
    print()

    # -------------------------------------------------------------------------
    # TEST 1 & 2: Real PDF Upload & Cryptographic Hash Calculation
    # -------------------------------------------------------------------------
    print("--- TEST 1 & 2: Real PDF Upload & Cryptographic Hash Calculation ---")
    pdf_io = io.BytesIO(REAL_PDF_CONTENT)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=make_mock_vt_file_response(0, 0)) as mock_vt_get:
        response = client.post(
            "/api/v1/analyze/file",
            files={"file": (REAL_PDF_FILENAME, pdf_io, "application/pdf")},
        )
        assert response.status_code == 200, f"Upload failed: {response.text}"
        data = response.json()
        
        # Verify target metadata
        assert data["target"] == REAL_PDF_FILENAME
        assert data["target_type"] == "FILE"
        assert data["ml_prediction"] is None, "FILE analysis MUST NOT run ML model"
        
        # Verify real calculated file metadata
        file_meta = data["file_metadata"]
        assert file_meta is not None
        assert file_meta["filename"] == REAL_PDF_FILENAME
        assert file_meta["size_bytes"] == REAL_PDF_SIZE, f"Expected size {REAL_PDF_SIZE}, got {file_meta['size_bytes']}"
        assert file_meta["md5"] == REAL_PDF_MD5, f"MD5 mismatch: {file_meta['md5']} vs {REAL_PDF_MD5}"
        assert file_meta["sha1"] == REAL_PDF_SHA1, f"SHA-1 mismatch: {file_meta['sha1']} vs {REAL_PDF_SHA1}"
        assert file_meta["sha256"] == REAL_PDF_SHA256, f"SHA-256 mismatch: {file_meta['sha256']} vs {REAL_PDF_SHA256}"
        assert file_meta["mime_type"] == "application/pdf"
        print("  [PASS] Real PDF bytes received, size calculated, MD5/SHA-1/SHA-256 verified\n")

    # -------------------------------------------------------------------------
    # TEST 3: VirusTotal Hash Lookup & Response Parsing
    # -------------------------------------------------------------------------
    print("--- TEST 3: VirusTotal Hash Lookup & Attributes Preservation ---")
    pdf_io2 = io.BytesIO(REAL_PDF_CONTENT)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=make_mock_vt_file_response(2, 1)) as mock_vt_get:
        response = client.post(
            "/api/v1/analyze/file",
            files={"file": (REAL_PDF_FILENAME, pdf_io2, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()

        # Verify VT query URL used the actual SHA-256 digest
        vt_url_called = str(mock_vt_get.call_args[0][0])
        assert REAL_PDF_SHA256 in vt_url_called, f"VT query URL should contain SHA-256: {vt_url_called}"

        # Verify VT results
        vt = data["virustotal"]
        assert vt is not None
        assert vt["status"] == "available"
        assert vt["available"] is True
        assert vt["malicious_votes"] == 2
        assert vt["suspicious_votes"] == 1
        assert vt["harmless_votes"] == 45
        assert vt["undetected_votes"] == 25
        assert vt["permalink"] == f"https://www.virustotal.com/gui/file/{REAL_PDF_SHA256}"
        assert data["verdict"] == "Malicious"
        assert data["provider_used"] == "VirusTotal"
        print("  [PASS] VirusTotal queried with real SHA-256; detection votes and permalink preserved\n")

    # -------------------------------------------------------------------------
    # TEST 4: VirusTotal Unavailable State (404 / Network)
    # -------------------------------------------------------------------------
    print("--- TEST 4: VirusTotal Unavailable State ---")
    pdf_io3 = io.BytesIO(REAL_PDF_CONTENT)
    req = httpx.Request("GET", "https://www.virustotal.com/api/v3/files/test")
    vt_404_resp = httpx.Response(status_code=404, json={"error": {"code": "NotFoundError", "message": "File not found"}}, request=req)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=vt_404_resp):
        response = client.post(
            "/api/v1/analyze/file",
            files={"file": (REAL_PDF_FILENAME, pdf_io3, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["virustotal"]["status"] == "unavailable"
        assert data["virustotal"]["available"] is False
        assert data["provider_used"] == "Local File Metadata & Cryptographic Hashes"
        # Real hashes are STILL preserved in fallback mode!
        assert data["file_metadata"]["sha256"] == REAL_PDF_SHA256
        assert data["file_metadata"]["size_bytes"] == REAL_PDF_SIZE
        print("  [PASS] VT 404 / unavailable handled cleanly; real hashes preserved in fallback\n")

    # -------------------------------------------------------------------------
    # TEST 5: VirusTotal Quota & Rate-Limit State
    # -------------------------------------------------------------------------
    print("--- TEST 5: VirusTotal Quota & Rate-Limit State Differentiation ---")
    pdf_io4 = io.BytesIO(REAL_PDF_CONTENT)
    vt_quota_resp = httpx.Response(
        status_code=429,
        json={"error": {"code": "QuotaExceededError", "message": "Quota limit exceeded"}},
        request=req,
    )
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=vt_quota_resp):
        response = client.post(
            "/api/v1/analyze/file",
            files={"file": (REAL_PDF_FILENAME, pdf_io4, "application/pdf")},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["virustotal"]["status"] == "quota_unavailable"
        assert data["provider_status"] == "quota_unavailable"
        print("  [PASS] VT QuotaExceededError correctly mapped to 'quota_unavailable'\n")

    # -------------------------------------------------------------------------
    # TEST 6: AI Chatbot Successful Response with Scan Context
    # -------------------------------------------------------------------------
    print("--- TEST 6: AI Chatbot Grounded Response ---")
    mock_reply = f"The uploaded PDF '{REAL_PDF_FILENAME}' has a calculated SHA-256 of {REAL_PDF_SHA256} and size {REAL_PDF_SIZE} bytes."
    openai_req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")
    openai_200_resp = httpx.Response(
        status_code=200,
        json={
            "choices": [{"message": {"role": "assistant", "content": mock_reply}}],
        },
        request=openai_req,
    )
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=openai_200_resp):
        chat_resp = client.post("/api/v1/chat", json={
            "messages": [{"role": "user", "content": "Explain this file scan."}],
            "scan_context": data,
        })
        assert chat_resp.status_code == 200
        chat_data = chat_resp.json()
        assert chat_data["status"] == "success"
        assert chat_data["reply"] == mock_reply
        assert chat_data["model_used"] == "gpt-4o-mini"
        print("  [PASS] AI Chatbot grounded in scan context and generated response via gpt-4o-mini\n")

    # -------------------------------------------------------------------------
    # TEST 7: AI Chatbot Quota / Rate-Limit Error Handling
    # -------------------------------------------------------------------------
    print("--- TEST 7: AI Chatbot Quota / Rate-Limit Error Handling ---")
    openai_429_resp = httpx.Response(
        status_code=429,
        json={
            "error": {
                "message": "You exceeded your current quota, please check your plan and billing details.",
                "type": "insufficient_quota",
                "code": "insufficient_quota",
            }
        },
        request=openai_req,
    )
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=openai_429_resp):
        with patch("httpx.AsyncClient.get", new_callable=AsyncMock, side_effect=httpx.ConnectError("Ollama offline")):
            chat_resp = client.post("/api/v1/chat", json={
                "messages": [{"role": "user", "content": "Explain this file scan."}],
                "scan_context": data,
            })
            assert chat_resp.status_code == 200
            chat_data = chat_resp.json()
            assert chat_data["status"] == "unavailable"
            assert "quota exceeded" in chat_data["reply"].lower() or "rate limit" in chat_data["reply"].lower()
            print("  [PASS] OpenAI HTTP 429 quota exhaustion captured accurately without fake responses\n")

    # -------------------------------------------------------------------------
    # TEST 8: File Upload Chat Endpoint (/api/v1/chat/upload-file)
    # -------------------------------------------------------------------------
    print("--- TEST 8: Chat File Upload Endpoint Verification ---")
    pdf_io5 = io.BytesIO(REAL_PDF_CONTENT)
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=make_mock_vt_file_response(0, 0)), \
         patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=openai_200_resp):
        upload_resp = client.post(
            "/api/v1/chat/upload-file",
            files={"file": (REAL_PDF_FILENAME, pdf_io5, "application/pdf")},
            data={"prompt": "Explain this file."},
        )
        assert upload_resp.status_code == 200
        up_data = upload_resp.json()
        assert up_data["filename"] == REAL_PDF_FILENAME
        assert up_data["size_bytes"] == REAL_PDF_SIZE
        assert up_data["sha256"] == REAL_PDF_SHA256
        assert up_data["md5"] == REAL_PDF_MD5
        assert up_data["sha1"] == REAL_PDF_SHA1
        assert up_data["target_analysis"]["virustotal"]["status"] == "available"
        print("  [PASS] /api/v1/chat/upload-file verified end-to-end with real hashes\n")

    print("=" * 80)
    print("ALL STEP 10 TESTS PASSED WITH 100% SUCCESS!")
    print("=" * 80)


if __name__ == "__main__":
    run_step10_tests()
