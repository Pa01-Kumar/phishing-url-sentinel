import socket
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest

from backend import detector


def _mock_clean_network(monkeypatch):
    """Helper to mock network/external calls for deterministic unit tests."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    monkeypatch.setattr(socket, "gethostbyname", lambda host: "93.184.216.34")
    monkeypatch.setattr(detector, "trace_redirects", lambda url: (url, [url], 0.0, {}))
    monkeypatch.setattr(detector, "check_hf_model", lambda url: 0.05)
    monkeypatch.setattr(detector, "check_virustotal", lambda url: {"malicious": 0, "suspicious": 0, "total_engines": 70, "vt_penalty": 0.0})
    monkeypatch.setattr(detector, "check_urlhaus", lambda url: None)
    monkeypatch.setattr(detector, "get_ssl_info", lambda host: {"issuer": "DigiCert", "subject": host, "valid_from": "Jan 01 00:00:00 2024 GMT", "valid_until": "Jan 01 00:00:00 2027 GMT", "days_old": 365, "is_self_signed": False})
    monkeypatch.setattr(detector, "get_favicon_hash", lambda url: None)
    monkeypatch.setattr(detector, "get_ip_info", lambda ip: {"country": "US", "city": "Mountain View", "isp": "Google LLC", "asn": "AS15169"})
    monkeypatch.setattr(detector, "check_ip_reputation", lambda ip: {"abuse_confidence_score": 0, "country": "US", "isp": "Google LLC"})
    monkeypatch.setattr(detector.requests, "get", lambda *a, **kw: MagicMock(status_code=200, text="<html></html>"))


@pytest.mark.parametrize("legit_url", [
    "https://www.google.com",
    "https://www.microsoft.com",
    "https://github.com",
    "https://www.stanford.edu",
])
def test_legitimate_domains_detected_as_benign(monkeypatch, legit_url):
    _mock_clean_network(monkeypatch)
    monkeypatch.setattr(
        detector.whois,
        "whois",
        lambda d: SimpleNamespace(creation_date=datetime.now() - timedelta(days=3650)),
    )

    res = detector.analyze_url(legit_url)
    assert res["verdict"] == "benign"
    assert res["risk_score"] < 0.3
    assert res["zero_trust_assessment"]["score"] >= 80
    assert res["details"]["checks"].get("trusted_domain") is True


def test_phishing_typosquatting_and_suspicious_tld(monkeypatch):
    _mock_clean_network(monkeypatch)
    monkeypatch.setattr(detector, "check_hf_model", lambda url: 0.85)
    monkeypatch.setattr(
        detector.whois,
        "whois",
        lambda d: SimpleNamespace(creation_date=datetime.now() - timedelta(days=5)),
    )

    res = detector.analyze_url("https://paypa1-login-verify.xyz/signin")
    assert res["verdict"] == "malicious"
    assert res["risk_score"] >= 0.7
    assert "typosquatting_warning" in res["details"]["checks"]
    assert res["deepfake_warning"] is not None


def test_ip_address_url_flagged(monkeypatch):
    _mock_clean_network(monkeypatch)
    monkeypatch.setattr(detector, "check_hf_model", lambda url: 0.4)

    res = detector.analyze_url("http://45.33.32.156/login")
    assert res["details"]["checks"].get("is_ip_address") is True
    assert res["verdict"] == "malicious"


def test_ssrf_url_short_circuits_analyze_url():
    res = detector.analyze_url("http://169.254.169.254/latest/meta-data/")
    assert res["verdict"] == "malicious"
    assert res["risk_score"] == 1.0
    assert res["details"]["checks"]["ssrf_blocked"] is True
    assert res["zero_trust_assessment"]["posture"] == "DENY / UNTRUSTED"


def test_hf_model_integration_variants(monkeypatch):
    # Missing token -> 0.5
    monkeypatch.setattr(detector, "HF_TOKEN", None)
    assert detector.check_hf_model("https://example.com") == 0.5

    # Available & malicious -> score
    monkeypatch.setattr(detector, "HF_TOKEN", "hf_test_token")
    monkeypatch.setattr(
        detector.requests,
        "post",
        lambda *a, **kw: MagicMock(status_code=200, json=lambda: [{"label": "LABEL_1", "score": 0.92}]),
    )
    assert detector.check_hf_model("https://evil.com") == pytest.approx(0.92)

    # Timeout / exception -> 0.1
    def raise_timeout(*a, **kw):
        raise TimeoutError("timed out")

    monkeypatch.setattr(detector.requests, "post", raise_timeout)
    assert detector.check_hf_model("https://example.com") == 0.1

    # Malformed response -> 0.1
    monkeypatch.setattr(
        detector.requests,
        "post",
        lambda *a, **kw: MagicMock(status_code=200, json=lambda: {"unexpected": "shape"}),
    )
    assert detector.check_hf_model("https://example.com") == 0.1


def test_threat_intel_failures_and_success(monkeypatch):
    detector.VT_CACHE.clear()

    # VirusTotal missing key
    monkeypatch.setattr(detector, "VT_API_KEY", None)
    vt_missing = detector.check_virustotal("https://example.com")
    assert "error" in vt_missing and vt_missing["vt_penalty"] == 0.0

    # VirusTotal 429 rate limit
    monkeypatch.setattr(detector, "VT_API_KEY", "vt_key")
    monkeypatch.setattr(detector.requests, "get", lambda *a, **kw: MagicMock(status_code=429))
    vt_rl = detector.check_virustotal("https://example.com")
    assert "Rate Limit" in vt_rl["error"]

    # URLhaus failure
    monkeypatch.setattr(detector.requests, "post", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("down")))
    assert detector.check_urlhaus("https://example.com") is None

    # AbuseIPDB missing key and private IP
    monkeypatch.setattr(detector, "ABUSE_API_KEY", None)
    assert "error" in detector.check_ip_reputation("8.8.8.8")
    monkeypatch.setattr(detector, "ABUSE_API_KEY", "abuse_key")
    assert "Skipped" in detector.check_ip_reputation("192.168.1.1")["error"]
