"""Offline lexical URL features. No DNS, sockets, HTTP, or page inspection."""
from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import TypeAlias
from urllib.parse import SplitResult, urlsplit

from scripts.audit_dataset import _EXTRACT
from scripts.create_split_manifest import PSL_SHA256, PSL_VERSION

FeatureValue: TypeAlias = float | int | bool
MAX_URL_LENGTH = 65_536
CONFIG_ROOT = Path(__file__).resolve().parents[3] / "config"
SUSPICIOUS_TLD_CONFIG_PATH = CONFIG_ROOT / "suspicious_tlds.json"
BRAND_CONFIG_PATH = CONFIG_ROOT / "brand_tokens.json"
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_PERCENT_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_MALFORMED_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")

_TLD_CONFIG = json.loads(SUSPICIOUS_TLD_CONFIG_PATH.read_text(encoding="utf-8"))
_SUSPICIOUS_TLDS = frozenset(str(tld).lower().lstrip(".") for tld in _TLD_CONFIG["tlds"])
_BRAND_CONFIG = json.loads(BRAND_CONFIG_PATH.read_text(encoding="utf-8"))
_BRAND_TOKENS = frozenset(str(token).casefold() for token in _BRAND_CONFIG["brand_tokens"])


def _empty_features(url_length: int = 0) -> dict[str, FeatureValue]:
    """Safe values for structurally invalid or over-limit input."""
    return {
        "url_length": int(url_length),
        "hostname_length": 0,
        "path_length": 0,
        "query_length": 0,
        "dot_count": 0,
        "hyphen_count": 0,
        "digit_count": 0,
        "subdomain_count": 0,
        "at_sign_count": 0,
        "double_slash_count": 0,
        "percent_sign_count": 0,
        "equals_count": 0,
        "ampersand_count": 0,
        "question_mark_count": 0,
        "underscore_count": 0,
        "host_is_ip": False,
        "host_is_ipv4": False,
        "host_is_ipv6": False,
        "host_is_noncanonical_ip_like": False,
        "host_ip_decimal_form": False,
        "host_ip_hex_form": False,
        "host_ip_octal_form": False,
        "host_has_punycode": False,
        "host_has_non_ascii": False,
        "scheme_is_https": False,
        "percent_escape_count": 0,
        "percent_encoding_ratio": 0.0,
        "malformed_percent_escape_count": 0,
        "query_parameter_count": 0,
        "host_shannon_entropy": 0.0,
        "url_shannon_entropy": 0.0,
        "non_default_port_present": False,
        "userinfo_present": False,
        "tld_in_suspicious_snapshot": False,
        "brand_token_in_subdomain_or_path": False,
        "brand_token_in_registrable_domain": False,
        "brand_token_off_domain_count": 0,
        "brand_token_registrable_domain_count": 0,
        "parse_failed": True,
    }


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return float(-sum((count / n) * math.log2(count / n) for count in Counter(value).values()))


def _tokens(value: str) -> set[str]:
    return {token.casefold() for token in _TOKEN_RE.findall(value)}


def _idna_decoded_tokens(labels: list[str]) -> set[str]:
    result: set[str] = set()
    for label in labels:
        result.update(_tokens(label))
        if label.lower().startswith("xn--"):
            try:
                result.update(_tokens(label.encode("ascii").decode("idna")))
            except (UnicodeError, ValueError):
                pass
    return result


def _legacy_ip_forms(host: str) -> tuple[bool, bool, bool]:
    """Return decimal/hex/octal-looking host flags, not browser-resolution claims."""
    value = host.rstrip(".").lower()
    parts = value.split(".")
    decimal = False
    hex_form = False
    octal = False

    if re.fullmatch(r"\d+", value):
        try:
            decimal = int(value, 10) <= 0xFFFFFFFF
        except ValueError:
            decimal = False
    elif 1 <= len(parts) <= 4 and all(part.isdigit() for part in parts):
        # Dotted decimal with a non-four-part or leading-zero component is a
        # legacy numeric-host candidate; ordinary dotted IPv4 is handled by
        # ipaddress and is not marked noncanonical.
        decimal = len(parts) != 4 or any(len(part) > 1 and part.startswith("0") for part in parts)

    if re.fullmatch(r"0x[0-9a-f]+", value) or (
        1 <= len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]+", part) for part in parts)
    ):
        hex_form = True

    if 1 <= len(parts) <= 4 and all(re.fullmatch(r"[0-7]+", part) for part in parts):
        octal = any(len(part) > 1 and part.startswith("0") for part in parts)

    return decimal, hex_form, octal


def _parse(url: str) -> tuple[SplitResult, str, int | None]:
    if not url or len(url) > MAX_URL_LENGTH:
        raise ValueError("empty or over-limit URL")
    if url != url.strip() or any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        raise ValueError("whitespace or control character")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("explicit http/https scheme and authority are required")
    host = parts.hostname
    if not host or "\\" in parts.netloc:
        raise ValueError("missing or ambiguous host")
    # Access validates bracket and port syntax; malformed values raise ValueError.
    port = parts.port
    return parts, host, port


def extract_features(url: str) -> dict[str, FeatureValue]:
    """Extract deterministic lexical features from one raw URL string.

    Malformed, unsupported, non-string, or over-limit input never escapes as
    an exception. It returns `parse_failed=True` and zero structural defaults;
    the original character length is retained when the input is a string.
    Features are observations of URL text, not a safety verdict.
    """
    if not isinstance(url, str):
        return _empty_features()
    if not url or len(url) > MAX_URL_LENGTH:
        return _empty_features(len(url))
    try:
        parts, host, port = _parse(url)
        normalized_host = host.rstrip(".").lower()
        host_is_ipv4 = False
        host_is_ipv6 = False
        try:
            parsed_ip = ipaddress.ip_address(normalized_host.strip("[]"))
            host_is_ipv4 = isinstance(parsed_ip, ipaddress.IPv4Address)
            host_is_ipv6 = isinstance(parsed_ip, ipaddress.IPv6Address)
        except ValueError:
            pass
        decimal_form, hex_form, octal_form = _legacy_ip_forms(normalized_host)
        legacy_ip_like = bool(decimal_form or hex_form or octal_form)

        ext = None
        try:
            ext = _EXTRACT(normalized_host)
        except Exception:
            # PSL extraction is local. A failure only removes suffix-dependent
            # features; it does not trigger a lookup or invalidate parsing.
            ext = None

        if ext is not None and ext.domain and ext.suffix:
            registrable_domain = f"{ext.domain}.{ext.suffix}"
            subdomain_labels = [x for x in ext.subdomain.split(".") if x]
            domain_labels = [x for x in ext.domain.split(".") if x]
            tld = ext.suffix.rsplit(".", 1)[-1].lower()
            tld_is_suspicious = tld in _SUSPICIOUS_TLDS
        else:
            registrable_domain = ""
            subdomain_labels = []
            domain_labels = []
            tld_is_suspicious = False

        off_domain_tokens = _idna_decoded_tokens(subdomain_labels) | _tokens(parts.path)
        registrable_tokens = _idna_decoded_tokens(domain_labels)
        off_domain_brands = off_domain_tokens & _BRAND_TOKENS
        registrable_brands = registrable_tokens & _BRAND_TOKENS
        percent_escapes = len(_PERCENT_ESCAPE_RE.findall(url))
        malformed_percent = len(_MALFORMED_PERCENT_RE.findall(url))
        query_parameters = sum(1 for item in parts.query.split("&") if item) if parts.query else 0
        is_default_port = (parts.scheme.lower() == "http" and port == 80) or (
            parts.scheme.lower() == "https" and port == 443
        )
        userinfo_present = "@" in parts.netloc

        features: dict[str, FeatureValue] = {
            "url_length": len(url),
            "hostname_length": len(host),
            "path_length": len(parts.path),
            "query_length": len(parts.query),
            "dot_count": url.count("."),
            "hyphen_count": url.count("-"),
            "digit_count": sum(char.isdigit() for char in url),
            "subdomain_count": len(subdomain_labels),
            "at_sign_count": url.count("@"),
            "double_slash_count": url.count("//"),
            "percent_sign_count": url.count("%"),
            "equals_count": url.count("="),
            "ampersand_count": url.count("&"),
            "question_mark_count": url.count("?"),
            "underscore_count": url.count("_"),
            "host_is_ip": bool(host_is_ipv4 or host_is_ipv6 or legacy_ip_like),
            "host_is_ipv4": bool(host_is_ipv4),
            "host_is_ipv6": bool(host_is_ipv6),
            "host_is_noncanonical_ip_like": legacy_ip_like,
            "host_ip_decimal_form": decimal_form,
            "host_ip_hex_form": hex_form,
            "host_ip_octal_form": octal_form,
            "host_has_punycode": any(label.startswith("xn--") for label in normalized_host.split(".")),
            "host_has_non_ascii": any(ord(char) > 127 for char in host),
            "scheme_is_https": parts.scheme.lower() == "https",
            "percent_escape_count": percent_escapes,
            "percent_encoding_ratio": float(percent_escapes / len(url)) if url else 0.0,
            "malformed_percent_escape_count": malformed_percent,
            "query_parameter_count": query_parameters,
            "host_shannon_entropy": _entropy(normalized_host),
            "url_shannon_entropy": _entropy(url),
            "non_default_port_present": bool(port is not None and not is_default_port),
            "userinfo_present": bool(userinfo_present),
            "tld_in_suspicious_snapshot": bool(tld_is_suspicious),
            "brand_token_in_subdomain_or_path": bool(off_domain_brands),
            "brand_token_in_registrable_domain": bool(registrable_brands),
            "brand_token_off_domain_count": len(off_domain_brands),
            "brand_token_registrable_domain_count": len(registrable_brands),
            "parse_failed": False,
        }
        # Keep this local value referenced to make the chosen registrable-domain
        # boundary explicit, even though only its tokens/counts are emitted.
        _ = registrable_domain
        return features
    except Exception:
        # Defensive boundary: malformed input returns a stable schema/defaults.
        # No exception message (which could include user input) is logged.
        return _empty_features(len(url))


__all__ = ["extract_features", "PSL_SHA256", "PSL_VERSION", "MAX_URL_LENGTH"]
