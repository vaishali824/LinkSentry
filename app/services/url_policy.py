from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit


MAX_URL_LENGTH = 2048


@dataclass(frozen=True)
class ParsedUrl:
    raw: str
    parts: SplitResult
    host: str
    ascii_host: str
    port: int | None


def parse_url(raw_url: str, max_length: int = MAX_URL_LENGTH) -> ParsedUrl:
    if not isinstance(raw_url, str):
        raise ValueError("Enter one URL as text.")
    if not raw_url:
        raise ValueError("Enter a URL.")
    if len(raw_url) > max_length:
        raise ValueError("URL is longer than the 2048-character limit.")
    if raw_url != raw_url.strip():
        raise ValueError("Leading or trailing whitespace is not allowed.")
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in raw_url):
        raise ValueError("Whitespace and control characters are not allowed.")

    try:
        parts = urlsplit(raw_url)
    except ValueError as exc:
        raise ValueError("The URL could not be parsed.") from exc

    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Use an explicit http:// or https:// scheme.")
    if not parts.netloc:
        raise ValueError("The URL must include an authority and host.")
    if "@" in parts.netloc:
        raise ValueError("URLs containing credentials or userinfo are not accepted.")
    if "\\" in parts.netloc:
        raise ValueError("Backslashes are not accepted in the authority.")
    if "%" in parts.hostname:
        raise ValueError("Percent-encoded hostnames are not accepted.")

    try:
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError("The URL has a malformed host or port.") from exc

    if not host:
        raise ValueError("The URL must include a host.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("The port must be between 1 and 65535.")

    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    ascii_host = host
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise ValueError("The hostname could not be converted to IDNA.") from exc
        if not re.fullmatch(r"[A-Za-z0-9._-]+", ascii_host):
            raise ValueError("The hostname contains unsupported characters.")

    return ParsedUrl(raw=raw_url, parts=parts, host=host, ascii_host=ascii_host, port=port)
