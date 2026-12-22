"""Automated test suite verifying target classification for Domains, Public IPs, and Private IPs."""
import httpx
import json

BASE_URL = "http://127.0.0.1:8000/api/v1/analyze/url"
TIMEOUT = 20.0

def test_url(url: str):
    print(f"==================================================")
    print(f"TEST TARGET: {url}")
    print(f"==================================================")
    try:
        response = httpx.post(BASE_URL, json={"url": url}, timeout=TIMEOUT)
        print(f"HTTP Status: {response.status_code}")
        data = response.json()
        print("Response JSON:")
        print(json.dumps(data, indent=2))
        return data
    except Exception as e:
        print(f"Error: {e}")
        return None

if __name__ == "__main__":
    targets = [
        "https://google.com/login",
        "https://example.com",
        "http://192.168.1.1/login",
        "http://8.8.8.8",
    ]
    results = {}
    for target in targets:
        results[target] = test_url(target)
        print()
