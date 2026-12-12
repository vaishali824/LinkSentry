from app import create_app
from app.services.assessment import classify_score, is_reputable_domain


def test_score_severity_bands():
    threshold = 0.999975104880164
    assert classify_score(threshold, threshold) == ("Phishing", "red")
    assert classify_score(0.75, threshold) == ("Likely suspicious", "orange")
    assert classify_score(0.499, threshold) == ("No strong phishing signal", "green")


def test_reputable_domain_policy_matches_only_the_domain_and_subdomains():
    assert is_reputable_domain("github.com")
    assert is_reputable_domain("www.github.com")
    assert not is_reputable_domain("github.com.evil.example")


def test_index_renders():
    client = create_app().test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"Trace the signal." in response.data
    assert b"LOCAL ANALYSIS NODE" in response.data


def test_health_endpoint():
    response = create_app().test_client().get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_invalid_url_is_rejected():
    client = create_app().test_client()
    response = client.post("/", data={"url": "example.com"})
    assert response.status_code == 400
    assert b"explicit http://" in response.data


def test_output_escapes_submitted_markup():
    client = create_app({
        "MODEL_PATH": "models/does-not-exist.joblib",
    }).test_client()
    response = client.post("/", data={"url": "https://example.com/<script>alert(1)</script>"})
    assert response.status_code == 200
    assert b"<script>" not in response.data
    assert b"&lt;script&gt;" in response.data


def test_security_headers_are_present():
    response = create_app().test_client().get("/")
    assert "Content-Security-Policy" in response.headers
    assert response.headers["X-Frame-Options"] == "DENY"
