import pytest
from backend import database
from backend.main import app
from backend.pdf_generator import generate_pdf


def test_database_crud_and_analytics():
    database.save_scan("https://example.com", 0.1, "benign")
    database.save_scan("https://evil-login.xyz", 0.9, "malicious")
    database.save_scan("https://maybe-phish.com", 0.5, "suspicious")

    history = database.get_history(limit=10)
    assert len(history) == 3
    newest = history[0]
    assert newest["url"] == "https://maybe-phish.com"

    assert database.update_feedback(newest["id"], "true_positive") is True
    assert database.update_feedback(newest["id"], "invalid_value") is False

    analytics = database.get_analytics()
    assert analytics == {"total_scans": 3, "benign": 1, "suspicious": 1, "malicious": 1}

    database.delete_scan(newest["id"])
    assert len(database.get_history()) == 2

    database.clear_history()
    assert database.get_history() == []


def test_health_and_cors_headers(client):
    resp = client.get("/", headers={"Origin": "https://phishing-sentinel-two.vercel.app"})
    assert resp.status_code == 200
    assert resp.json()["message"] == "Phishing Sentinel API is running!"
    assert resp.headers.get("access-control-allow-origin") == "https://phishing-sentinel-two.vercel.app"


@pytest.mark.parametrize("bad_payload", [
    {"url": ""},
    {"url": "   "},
    {"url": "not-a-url"},
    {"url": "ftp://example.com"},
    {"url": "https://example.com/" + "a" * 2050},
])
def test_scan_url_validation_errors(client, bad_payload):
    resp = client.post("/scan", json=bad_payload)
    assert resp.status_code == 422


def test_scan_and_history_endpoints(client, monkeypatch):
    monkeypatch.setattr(
        "backend.main.analyze_url",
        lambda url: {
            "url": url,
            "risk_score": 0.05,
            "verdict": "benign",
            "zero_trust_assessment": {"score": 95, "posture": "TRUSTED"},
            "details": {"checks": {}},
        },
    )
    resp = client.post("/scan", json={"url": "https://github.com"})
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "benign"

    hist = client.get("/history").json()
    assert len(hist) == 1
    scan_id = hist[0]["id"]

    fb = client.post("/feedback", json={"scan_id": scan_id, "feedback": "false_positive"})
    assert fb.status_code == 200

    analytics = client.get("/analytics").json()
    assert analytics["total_scans"] == 1

    del_one = client.delete(f"/history/{scan_id}")
    assert del_one.status_code == 200
    assert client.get("/history").json() == []

    del_bad = client.delete("/history/0")
    assert del_bad.status_code == 400


def test_stix_export_bundle_structure(client, monkeypatch):
    monkeypatch.setattr(
        "backend.main.analyze_url",
        lambda url: {
            "url": url,
            "risk_score": 0.88,
            "verdict": "malicious",
            "zero_trust_assessment": {"score": 15, "posture": "DENY / UNTRUSTED"},
            "deepfake_warning": "Advisory",
            "details": {"network_iocs": {"ip_address": "1.2.3.4"}, "checks": {}},
        },
    )
    resp = client.post("/scan/stix", json={"url": "https://evil.example.com"})
    assert resp.status_code == 200
    bundle = resp.json()
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) == 1
    indicator = bundle["objects"][0]
    assert indicator["type"] == "indicator"
    assert indicator["spec_version"] == "2.1"
    assert indicator["pattern_type"] == "stix"
    assert "malicious-activity" in indicator["indicator_types"]
    assert indicator["x_sentinel_zero_trust"]["posture"] == "DENY / UNTRUSTED"


def test_email_endpoint_validation(client):
    assert client.post("/scan_email", json={"text": ""}).status_code == 422
    assert client.post("/scan_email", json={"text": "x" * 10001}).status_code == 422


def test_pdf_generation_variants(client):
    # Empty payload -> 400
    assert client.post("/export/pdf", json={}).status_code == 400

    # Valid report with Unicode and long URL
    long_url = "https://example.com/" + ("a" * 300) + "?q=café_🔒"
    payload = {
        "url": long_url,
        "verdict": "malicious",
        "risk_score": 0.91,
        "zero_trust_assessment": {
            "score": 12,
            "posture": "DENY / UNTRUSTED",
            "pillars": {
                "identity_and_domain": {"score": 0, "max": 25, "breakdown": ["Typosquatting"]},
                "cryptographic_assurance": {"score": 5, "max": 25, "breakdown": ["HTTPS"]},
                "infrastructure_hygiene": {"score": 5, "max": 25, "breakdown": ["Clean"]},
                "content_integrity": {"score": 2, "max": 25, "breakdown": ["AiTM"]},
            },
        },
        "deepfake_warning": "⚠️ GenAI impersonation warning — café",
        "details": {
            "virustotal_stats": {"malicious": 5, "total_engines": 70},
            "urlhaus_stats": {"status": "online", "threat": "phishing"},
            "network_iocs": {"ip_address": "1.2.3.4"},
            "checks": {"quishing_attack_vector": "QR", "known_phishing_kit": "evilginx"},
        },
    }
    resp = client.post("/export/pdf", json=payload)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF")

    # Minimal / empty dict unit test
    pdf_bytes = bytes(generate_pdf({}))
    assert pdf_bytes.startswith(b"%PDF")


def test_rate_limiting_enforced(client, monkeypatch):
    monkeypatch.setattr(app.state.limiter, "enabled", True)
    app.state.limiter.reset()
    monkeypatch.setattr(
        "backend.main.analyze_url",
        lambda url: {"url": url, "risk_score": 0.0, "verdict": "benign", "details": {"checks": {}}},
    )

    for _ in range(5):
        r = client.post("/scan", json={"url": "https://example.com"})
        assert r.status_code == 200

    r6 = client.post("/scan", json={"url": "https://example.com"})
    assert r6.status_code == 429
