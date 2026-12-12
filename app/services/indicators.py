from __future__ import annotations


def build_indicators(features: dict) -> list[dict]:
    indicators = []

    rules = [
        ("host_is_ip", "The host is an IP literal or a supported IP-like form."),
        ("host_is_ipv4", "The host is an IPv4 address."),
        ("host_is_ipv6", "The host is an IPv6 address."),
        ("host_has_punycode", "The hostname contains an xn-- punycode label."),
        ("host_has_non_ascii", "The hostname contains non-ASCII characters."),
        ("scheme_is_https", "The URL uses HTTPS."),
        ("non_default_port_present", "The URL uses a non-default port."),
        ("userinfo_present", "The URL authority contains userinfo."),
        ("tld_in_suspicious_snapshot", "The final TLD is in the project's suspicious-TLD snapshot."),
        ("brand_token_in_subdomain_or_path", "A configured brand token appears in the subdomain or path."),
        ("brand_token_in_registrable_domain", "A configured brand token appears in the registrable-domain label."),
        ("malformed_percent_escape_count", "The URL contains a malformed percent escape."),
    ]

    for feature_name, text in rules:
        value = features.get(feature_name)
        if value is True:
            indicators.append({"text": text, "feature": feature_name, "value": True})
        elif isinstance(value, (int, float)) and value not in (0, 0.0) and feature_name in {
            "brand_token_off_domain_count",
            "brand_token_registrable_domain_count",
            "malformed_percent_escape_count",
        }:
            indicators.append({"text": text, "feature": feature_name, "value": value})

    if features.get("parse_failed"):
        indicators.append({
            "text": "URL parsing failed; structural features use safe defaults.",
            "feature": "parse_failed",
            "value": True,
        })

    return indicators
