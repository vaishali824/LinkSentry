import socket

from linksentry.features import extract_features


def test_normal_url_lengths_counts_and_query_features():
    url = "https://shop.example.edu/a-file?x=1&y=two"
    features = extract_features(url)
    assert features["parse_failed"] is False
    assert features["url_length"] == len(url)
    assert features["hostname_length"] == len("shop.example.edu")
    assert features["path_length"] == len("/a-file")
    assert features["query_length"] == len("x=1&y=two")
    assert features["subdomain_count"] == 1
    assert features["query_parameter_count"] == 2
    assert features["scheme_is_https"] is True
    assert features["double_slash_count"] == 1
    assert features["hyphen_count"] == 1
    assert features["equals_count"] == 2
    assert features["ampersand_count"] == 1
    assert features["tld_in_suspicious_snapshot"] is False


def test_standard_ipv4_ipv6_and_legacy_numeric_host_forms():
    ipv4 = extract_features("http://192.0.2.4/login")
    assert ipv4["host_is_ipv4"] is True
    assert ipv4["host_is_ip"] is True

    ipv6 = extract_features("https://[2001:db8::1]/")
    assert ipv6["host_is_ipv6"] is True
    assert ipv6["host_is_ip"] is True

    decimal = extract_features("http://2130706433/")
    assert decimal["host_ip_decimal_form"] is True
    assert decimal["host_is_noncanonical_ip_like"] is True

    hexadecimal = extract_features("http://0x7f000001/")
    assert hexadecimal["host_ip_hex_form"] is True
    assert hexadecimal["host_is_noncanonical_ip_like"] is True

    octal = extract_features("http://0177.0.0.1/")
    assert octal["host_ip_octal_form"] is True
    assert octal["host_is_noncanonical_ip_like"] is True


def test_punycode_idn_homograph_and_brand_location_features():
    punycode = extract_features("https://xn--pple-43d.com/login")
    assert punycode["host_has_punycode"] is True

    homograph = extract_features("https://раypal.com/login")
    assert homograph["host_has_non_ascii"] is True

    off_domain = extract_features("https://paypal.evil.com/path")
    assert off_domain["brand_token_in_subdomain_or_path"] is True
    assert off_domain["brand_token_in_registrable_domain"] is False

    registered = extract_features("https://paypal.com/login")
    assert registered["brand_token_in_registrable_domain"] is True


def test_userinfo_non_default_port_and_percent_features():
    url = "http://paypal.com@evil.com:8080/a%2Fb?q=1&x=2"
    features = extract_features(url)
    assert features["parse_failed"] is False
    assert features["userinfo_present"] is True
    assert features["non_default_port_present"] is True
    assert features["percent_escape_count"] == 1
    assert features["percent_sign_count"] == 1
    assert features["percent_encoding_ratio"] == 1 / len(url)
    assert features["query_parameter_count"] == 2
    # The parser uses evil.com as the host; the userinfo text is not treated as
    # a subdomain or registrable-domain brand token.
    assert features["brand_token_in_subdomain_or_path"] is False
    assert features["brand_token_in_registrable_domain"] is False


def test_suspicious_tld_flag_comes_from_local_snapshot():
    assert extract_features("https://example.top/")["tld_in_suspicious_snapshot"] is True
    assert extract_features("https://example.com/")["tld_in_suspicious_snapshot"] is True


def test_long_url_is_measured_without_truncation():
    url = "https://example.com/" + ("a" * 10_000)
    features = extract_features(url)
    assert features["parse_failed"] is False
    assert features["url_length"] == len(url)
    assert features["path_length"] == 10_001


def test_empty_whitespace_missing_scheme_and_garbage_return_safe_defaults():
    for url in ("", "   ", "example.com/path", "not a url", "https://[broken"):
        features = extract_features(url)
        assert features["parse_failed"] is True
        assert features["host_shannon_entropy"] == 0.0
        assert features["query_parameter_count"] == 0
        assert features["hostname_length"] == 0


def test_feature_extraction_is_deterministic():
    url = "https://www.example.com/a?x=1#frag"
    assert extract_features(url) == extract_features(url)


def test_feature_extraction_never_calls_socket(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("feature extraction attempted a socket/network operation")

    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, fail)
    features = extract_features("https://sub.example.com/path?q=one")
    assert features["parse_failed"] is False
