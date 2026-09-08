from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_analyze_returns_response():
    response = client.post("/analyze", json={"text": "You won a free iPhone! Click here to claim."})
    assert response.status_code == 200
    data = response.json()
    assert "id" in data
    assert "scam_probability" in data
    assert "risk_level" in data


def test_analyze_validates_text_length():
    response = client.post("/analyze", json={"text": "x" * 10001})
    assert response.status_code == 422


def test_analyze_empty_text():
    response = client.post("/analyze", json={"text": ""})
    assert response.status_code == 200
    assert response.json()["scam_probability"] < 30


def test_scan_url_requires_valid_scheme():
    response = client.post("/scan-url", json={"url": "ftp://evil.com"})
    assert response.status_code == 422


def test_scan_url_too_long():
    response = client.post("/scan-url", json={"url": f"http://x.com/{'a' * 2000}"})
    assert response.status_code == 422


def test_scan_url_ok():
    response = client.post("/scan-url", json={"url": "http://example.com"})
    assert response.status_code == 200
    assert "id" in response.json()


def test_history_returns_list():
    response = client.get("/history")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_metrics_returns_dict():
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "blocked_week" in response.json()


def test_report():
    response = client.post("/report", json={"url": "http://scam.com"})
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_explain_fallback():
    response = client.post("/explain", json={
        "text": "You won a prize!",
        "reasons": ["Urgent language"],
        "risk_level": "High",
        "scam_probability": 85,
    })
    assert response.status_code == 200
    assert "explanation" in response.json()
