"""Unit tests for scripts/tls_audit.py."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import tls_audit  # noqa: E402

FIXED_NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _make_snapshot(
    *,
    host: str = "node.example-tailnet.ts.net",
    port: int = 443,
    not_before_days: int = -15,
    not_after_days: int = 75,
    protocol_version: str = "TLSv1.3",
    cipher_name: str = "TLS_AES_256_GCM_SHA384",
    cipher_bits: int = 256,
) -> tls_audit.CertificateSnapshot:
    return tls_audit.CertificateSnapshot(
        host=host,
        port=port,
        subject=host,
        issuer="Let's Encrypt (Mock R11)",
        not_before=FIXED_NOW + timedelta(days=not_before_days),
        not_after=FIXED_NOW + timedelta(days=not_after_days),
        protocol_version=protocol_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
    )


def test_valid_certificate_passes() -> None:
    snap = _make_snapshot(not_after_days=75, protocol_version="TLSv1.3")
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "PASS"
    assert result.days_remaining == 75
    assert result.protocol_version == "TLSv1.3"
    assert any("meet baseline" in msg for msg in result.findings)


def test_expiring_soon_certificate_warns() -> None:
    snap = _make_snapshot(not_after_days=14, protocol_version="TLSv1.2")
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "WARN"
    assert result.days_remaining == 14
    assert any("expires soon" in msg for msg in result.findings)


def test_expired_certificate_fails() -> None:
    snap = _make_snapshot(not_before_days=-100, not_after_days=-10)
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "FAIL"
    assert result.days_remaining == -10
    assert any("EXPIRED" in msg for msg in result.findings)


def test_not_yet_valid_certificate_fails() -> None:
    snap = _make_snapshot(not_before_days=5, not_after_days=90)
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "FAIL"
    assert any("not yet valid" in msg for msg in result.findings)


@pytest.mark.parametrize("weak_proto", ["SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"])
def test_weak_tls_protocol_fails(weak_proto: str) -> None:
    snap = _make_snapshot(protocol_version=weak_proto)
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "FAIL"
    assert any(weak_proto in msg for msg in result.findings)


@pytest.mark.parametrize(
    ("cipher_name", "cipher_bits"),
    [
        ("TLS_RSA_WITH_RC4_128_SHA", 128),
        ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", 112),
        ("EXP-RC4-MD5", 40),
        ("TLS_RSA_WITH_NULL_SHA256", 0),
        ("ECDHE-RSA-AES128-GCM-SHA256", 64),
    ],
)
def test_weak_cipher_suite_fails(cipher_name: str, cipher_bits: int) -> None:
    snap = _make_snapshot(
        protocol_version="TLSv1.2",
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
    )
    result = tls_audit.evaluate_snapshot(snap, warn_days=30, now=FIXED_NOW)

    assert result.status == "FAIL"
    assert any("Weak cipher suite" in msg for msg in result.findings)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("node.example-tailnet.ts.net", ("node.example-tailnet.ts.net", 443)),
        ("node.example-tailnet.ts.net:8443", ("node.example-tailnet.ts.net", 8443)),
        ("https://node.example-tailnet.ts.net:443/", ("node.example-tailnet.ts.net", 443)),
        ("[::1]:4430", ("::1", 4430)),
    ],
)
def test_parse_target_valid(raw: str, expected: tuple[str, int]) -> None:
    assert tls_audit.parse_target(raw) == expected


@pytest.mark.parametrize("raw", ["", "node.example-tailnet.ts.net:99999", "https://"])
def test_parse_target_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        tls_audit.parse_target(raw)


def test_demo_mode_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = tls_audit.main(["--demo", "--json"])
    assert exit_code == 0

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    statuses = {entry["status"] for entry in payload}
    assert {"PASS", "WARN", "FAIL"}.issubset(statuses)
    assert len(payload) == 4


def test_demo_mode_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = tls_audit.main(["--demo"])
    assert exit_code == 0

    captured = capsys.readouterr()
    assert "OFFLINE DEMO MODE" in captured.out
    assert "node.example-tailnet.ts.net" in captured.out
    assert "Summary:" in captured.out
