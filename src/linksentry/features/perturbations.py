"""Deterministic, offline URL surface-format perturbations for research only."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit


def _replace_host(parts, host: str) -> str:
    authority = parts.netloc
    userinfo = authority.rsplit("@", 1)[0] + "@" if "@" in authority else ""
    host_port = authority.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        end = host_port.find("]")
        suffix = host_port[end + 1:] if end >= 0 else ""
    elif host_port.count(":") == 1:
        tail = host_port.rsplit(":", 1)[1]
        suffix = ":" + tail if tail.isdigit() else ""
    else:
        suffix = ""
    return urlunsplit((parts.scheme, userinfo + host + suffix, parts.path, parts.query, parts.fragment))


def apply_perturbation(url: str, transformation: str) -> tuple[str, bool]:
    """Return (transformed URL, eligible); never fetches or resolves the URL.

    T3 toggles empty path and root slash; T4 only changes an exactly empty path.
    Other T3/T4 inputs are returned unchanged with eligible=False.
    """
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or not parts.netloc:
        return url, False
    if transformation == "T1":
        scheme = "http" if parts.scheme.lower() == "https" else "https"
        return urlunsplit((scheme, parts.netloc, parts.path, parts.query, parts.fragment)), True
    if transformation == "T2":
        host = parts.hostname
        try:
            ipaddress.ip_address(host)
            return url, False
        except ValueError:
            pass
        if host.lower().startswith("www."):
            new_host = host[4:]
        else:
            new_host = "www." + host
        return _replace_host(parts, new_host), True
    if transformation == "T3":
        if parts.path == "":
            new_path = "/"
        elif parts.path == "/":
            new_path = ""
        else:
            return url, False
        return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment)), True
    if transformation == "T4":
        if parts.path != "":
            return url, False
        return urlunsplit((parts.scheme, parts.netloc, "/index.html", parts.query, parts.fragment)), True
    if transformation == "T5":
        reduced = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        return reduced, reduced != url
    if transformation == "T6":
        query = parts.query + ("&" if parts.query else "") + "ref=1"
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment)), True
    raise ValueError(f"Unknown transformation: {transformation}")


__all__ = ["apply_perturbation"]
