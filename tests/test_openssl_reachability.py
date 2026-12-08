import copy

import pytest

from scripts.openssl_reachability import (
    REACHABILITY_SCOPE_LIMITATION,
    SOURCE_MARKERS,
    derive_reachability_invariants,
)


def observations(**overrides):
    values = {
        "consumers": [
            {"path": "/usr/local/lib/python3.13/lib-dynload/_ssl.cpython-313-x86_64-linux-gnu.so"},
            {"path": "/usr/local/lib/python3.13/lib-dynload/_hashlib.cpython-313-x86_64-linux-gnu.so"},
        ],
        "cryptography_maps": [],
        "markers": {name: [] for name in SOURCE_MARKERS},
        "quic_packages": [],
        "ssl_api": [],
        "command": ["uvicorn", "--http", "h11"],
        "protocol_index": 1,
        "sqlite_version": "3.54.1",
        "sqlite_cli_absent": True,
    }
    values.update(overrides)
    return values


def test_permitted_cpython_system_openssl_consumers_are_not_misclassified():
    unexpected, invariants = derive_reachability_invariants(**observations())
    assert unexpected == []
    assert invariants["python_tls_ca_loader_only"] is True
    assert "_ssl and _hashlib may consume system OpenSSL" in REACHABILITY_SCOPE_LIMITATION
    assert "not an exclusivity or non-reachability proof" in REACHABILITY_SCOPE_LIMITATION


def test_unexpected_elf_consumer_disables_observed_tls_loader_invariant():
    values = observations(consumers=[
        {"path": "/opt/vendor/lib/unreviewed_tls_extension.so"},
    ])
    unexpected, invariants = derive_reachability_invariants(**values)
    assert unexpected == ["/opt/vendor/lib/unreviewed_tls_extension.so"]
    assert invariants["python_tls_ca_loader_only"] is False


def test_cryptography_system_openssl_mapping_disables_observed_tls_loader_invariant():
    values = observations(cryptography_maps=["/lib/libcrypto.so.3"])
    unexpected, invariants = derive_reachability_invariants(**values)
    assert unexpected == []
    assert invariants["python_tls_ca_loader_only"] is False


def test_native_code_marker_disables_absence_based_invariants():
    markers = {name: [] for name in SOURCE_MARKERS}
    markers["native"] = ["ctypes."]
    unexpected, invariants = derive_reachability_invariants(**observations(markers=markers))
    assert unexpected == []
    assert invariants["python_tls_ca_loader_only"] is False
    assert invariants["no_dane_api"] is False
    assert invariants["no_quic_stack"] is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"consumers": [{"ldd": "libssl.so.3"}]},
        {"cryptography_maps": None},
        {"markers": {"native": []}},
        {"quic_packages": None},
        {"ssl_api": None},
        {"command": ["uvicorn", "--http"]},
        {"sqlite_version": "unknown"},
        {"sqlite_cli_absent": None},
    ],
)
def test_incomplete_or_malformed_observations_fail_closed(overrides):
    with pytest.raises(ValueError):
        derive_reachability_invariants(**observations(**overrides))


def test_reachability_caveat_is_explicit_even_when_all_observed_checks_pass():
    _, invariants = derive_reachability_invariants(**observations())
    assert all(invariants.values())
    assert "not exhaustive proofs" in REACHABILITY_SCOPE_LIMITATION
    assert "exact fixed package release" in REACHABILITY_SCOPE_LIMITATION
