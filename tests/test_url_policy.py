import pytest

from app.services.url_policy import parse_url


@pytest.mark.parametrize("raw", [
    "",
    "example.com",
    "javascript:alert(1)",
    "https://",
    "https://user:pass@example.com",
    " https://example.com",
    "https://example.com/a b",
    "https://example.com:99999/",
    r"https:\\example.com",
])
def test_url_policy_rejects_invalid_input(raw):
    with pytest.raises(ValueError):
        parse_url(raw)


def test_url_policy_accepts_https_with_path():
    parsed = parse_url("https://Example.COM/login")
    assert parsed.host == "example.com"
    assert parsed.ascii_host == "example.com"
    assert parsed.port is None
