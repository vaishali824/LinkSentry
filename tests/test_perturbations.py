import socket

import pytest

from linksentry.features.perturbations import apply_perturbation
from scripts.shortcut_surface_analysis import reject_test_ids_in_raw_join


@pytest.mark.parametrize("url", ["http://example.com", "https://www.example.com/a?x=1#f"])
def test_transformations_are_deterministic_and_offline(url, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network socket call attempted")
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, forbidden)
    for transform in ("T1", "T2", "T3", "T4", "T5", "T6"):
        first = apply_perturbation(url, transform)
        second = apply_perturbation(url, transform)
        assert first == second
        assert isinstance(first[0], str)
        assert isinstance(first[1], bool)


def test_path_transformations_and_query_append():
    assert apply_perturbation("https://example.com", "T3") == ("https://example.com/", True)
    assert apply_perturbation("https://example.com/", "T3") == ("https://example.com", True)
    assert apply_perturbation("https://example.com", "T4") == ("https://example.com/index.html", True)
    assert apply_perturbation("https://example.com/x", "T4") == ("https://example.com/x", False)
    assert apply_perturbation("https://example.com/x?a=1", "T6") == ("https://example.com/x?a=1&ref=1", True)


def test_host_transformations_preserve_explicit_port():
    assert apply_perturbation("https://example.com:8443/a", "T2")[0] == "https://www.example.com:8443/a"
    assert apply_perturbation("https://www.example.com:8443/a", "T2")[0] == "https://example.com:8443/a"


def test_raw_join_refuses_test_sample_ids():
    with pytest.raises(ValueError, match="test sample ID"):
        reject_test_ids_in_raw_join({"validation-id", "test-id"}, {"test-id"})
